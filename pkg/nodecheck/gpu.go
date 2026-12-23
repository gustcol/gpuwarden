// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// nvidiaMajor is the fixed device major of nvidia<N> and nvidiactl. Every
// process that uses a GPU holds nvidiactl.
const nvidiaMajor = 195

// gpuScan looks for stray processes that hold an NVIDIA device. It runs on its
// own goroutine and records what it finds as it goes, so a result is there
// even when a tenant has made the scan slow.
type gpuScan struct {
	stop atomic.Bool

	mu         sync.Mutex
	found      []process
	unreadable int
	overCap    int
	unchecked  int // processes not finished yet
}

func (s *gpuScan) update(f func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f()
}

// quickFDs is how many files of each process are looked at before any process
// is read further.
const quickFDs = 64

// openFiles lists up to limit open files of a process and says whether there
// are more.
func openFiles(dir string, limit int) ([]string, bool, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	names, err := f.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	if len(names) > limit {
		return names[:limit], true, nil
	}
	return names, false, nil
}

func isNvidiaDevice(st fileStat) bool { return st.isCharDevice() && st.major == nvidiaMajor }

func nvidiaPath(target string) bool { return strings.HasPrefix(target, "/dev/nvidia") }

// openTables calls visit for each open file of a process, those of its threads
// too, since a thread can have its own table; i is the file's place in its
// table. It reports whether there was more than it reads, and stops early when
// visit returns true.
func (s *gpuScan) openTables(base string, visit func(link string, i int, thread bool) bool) (holds, more bool, err error) {
	seen := 0
	table := func(dir string, thread bool) (bool, error) {
		names, over, err := openFiles(dir, maxFDs)
		if err != nil {
			return false, err
		}
		more = more || over
		for i, name := range names {
			if s.stop.Load() || seen >= maxProcFDs {
				more = true
				return false, nil
			}
			seen++
			if visit(filepath.Join(dir, name), i, thread) {
				return true, nil
			}
		}
		return false, nil
	}
	if holds, err = table(filepath.Join(base, "fd"), false); holds || err != nil {
		return holds, more, err
	}
	tasks, over, err := openFiles(filepath.Join(base, "task"), maxTasks)
	if err != nil {
		if missing(err) {
			err = nil
		}
		return false, more, err
	}
	more = more || over
	for _, tid := range tasks {
		if s.stop.Load() || tid == filepath.Base(base) {
			continue
		}
		holds, err = table(filepath.Join(base, "task", tid, "fd"), true)
		if holds || (err != nil && !gone(err)) {
			return holds, more, err
		}
	}
	return false, more, nil
}

// mapped looks for a device that is mapped into memory, which stays when the
// file is closed.
func (s *gpuScan) mapped(base string) (holds, more bool, err error) {
	f, _, err := openRegular(filepath.Join(base, "maps"))
	if err != nil {
		if missing(err) {
			err = nil
		}
		return false, false, err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 0, 4<<10), maxFileSize)
	for n := 0; lines.Scan(); n++ {
		if n >= maxMapLines || s.stop.Load() {
			return false, true, nil
		}
		line := lines.Bytes()
		if !bytes.Contains(line, []byte("/dev/nvidia")) {
			continue
		}
		if f := strings.Fields(string(line)); len(f) > 5 && nvidiaPath(f[5]) {
			return true, false, nil
		}
	}
	return false, false, lines.Err()
}

// run looks at the processes in three passes. The first reads where a few open
// files of each one point, which no file system can stall, and finds the usual
// case. The second reads everything: all files of all threads, and the
// mappings. The last asks what the other files are, to catch a device node
// under another name.
func (s *gpuScan) run(proc string, strays []process, stat func(string) (fileStat, error)) {
	finish := func(p process, holds bool, err error) {
		s.update(func() {
			s.unchecked--
			switch {
			case holds:
				s.found = append(s.found, p)
			case err != nil && !gone(err):
				s.unreadable++
			}
		})
	}
	base := func(p process) string { return filepath.Join(proc, strconv.Itoa(p.pid)) }
	var rest, last []process
	for _, p := range strays {
		if s.stop.Load() {
			return
		}
		dir := filepath.Join(base(p), "fd")
		names, _, err := openFiles(dir, quickFDs)
		if err != nil {
			finish(p, false, err)
			continue
		}
		if slices.ContainsFunc(names, func(name string) bool {
			target, err := os.Readlink(filepath.Join(dir, name))
			return err == nil && nvidiaPath(target)
		}) {
			finish(p, true, nil)
			continue
		}
		rest = append(rest, p)
	}
	for _, p := range rest {
		if s.stop.Load() {
			return
		}
		holds, more, err := s.openTables(base(p), func(link string, i int, thread bool) bool {
			if !thread && i < quickFDs {
				return false // read in the first pass
			}
			target, err := os.Readlink(link)
			return err == nil && nvidiaPath(target)
		})
		moreMaps := false
		if !holds && err == nil {
			holds, moreMaps, err = s.mapped(base(p))
		}
		switch {
		case holds || err != nil:
			finish(p, holds, err)
		default:
			if more || moreMaps {
				s.update(func() { s.overCap++ })
			}
			last = append(last, p)
		}
	}
	for _, p := range last {
		asked := map[string]bool{} // threads mostly share one table
		holds, _, err := s.openTables(base(p), func(link string, _ int, thread bool) bool {
			if thread {
				target, err := os.Readlink(link)
				key := filepath.Base(link) + " " + target
				if err != nil || asked[key] {
					return false
				}
				asked[key] = true
			}
			st, err := stat(link)
			return err == nil && isNvidiaDevice(st)
		})
		if s.stop.Load() && !holds {
			return
		}
		finish(p, holds, err)
	}
}

func (h *host) leftoverGPU() Result {
	node, early := h.slurmState()
	if early != nil {
		return *early
	}
	strays := h.strays(node)
	if len(strays) == 0 {
		return Result{State: OK}
	}
	dir, err := h.resolve("proc")
	if err != nil {
		return unknown("/proc could not be read")
	}
	s := &gpuScan{unchecked: len(strays)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = recover() }() // the processes stay unchecked
		s.run(dir, strays, h.opt.statFD)
	}()
	select {
	case <-done:
	case <-time.After(time.Until(h.stopBy)):
		s.stop.Store(true)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	holders := slices.DeleteFunc(slices.Clone(s.found), func(p process) bool { return !h.same(p) })
	switch {
	case len(holders) > 0:
		sure, unsure := h.split(node, holders)
		r := h.leftover(node, Critical, "processes holding a GPU", sure, unsure)
		if s.unchecked > 0 {
			r.Message += " (not every process was checked)"
		}
		return r
	case s.unchecked > 0:
		return unknown(fmt.Sprintf("the open files of %d processes were not checked in time", s.unchecked))
	case s.overCap > 0:
		return unknown(fmt.Sprintf("%d processes of users with no job have more open files, threads or mappings than are read", s.overCap))
	case s.unreadable > 0:
		return unknown(fmt.Sprintf("the open files of %d processes could not be read (run as root)", s.unreadable))
	}
	return Result{State: OK}
}
