// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	stop    atomic.Bool
	devices map[fileID]bool              // the node's /dev/nvidia*
	read    func(string) (string, error) // reads a link in the second pass

	mu         sync.Mutex
	found      []process
	unreadable int
	overCap    int
	changed    int // processes whose threads ended while being read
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

// errChanged is a part of a process that was gone while the process was not.
var errChanged = errors.New("a part of the process went away while it was read")

// vanished says whether a link went away between the listing and the look, as
// when its file is closed or moved to another number.
func vanished(link string, err error) bool {
	if !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	_, err = os.Lstat(link)
	return errors.Is(err, fs.ErrNotExist)
}

// lookAt opens the tables of a process and asks about each file. When a link
// vanishes while the process lives, it looks once more, because the file may
// now have another number. A second loss gives errChanged.
func (s *gpuScan) lookAt(base string, ask func(link string, i int, thread bool) (bool, error)) (holds, more bool, err error) {
	for again := false; ; again = true {
		lost := false
		holds, more, err = s.openTables(base, func(link string, i int, thread bool) bool {
			found, err := ask(link, i, thread)
			lost = lost || vanished(link, err)
			return found
		})
		switch {
		case holds || !lost || (err != nil && !errors.Is(err, errChanged)) || !running(base):
			return holds, more, err
		case again:
			return false, more, errChanged
		}
	}
}

// running says whether a process still has a thread that runs.
func running(base string) bool {
	data, _, err := readFile(filepath.Join(base, "status"))
	if err != nil {
		return !gone(err)
	}
	zombie, threads := false, 0
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) > 1 {
			switch f[0] {
			case "State:":
				zombie = f[1] == "Z"
			case "Threads:":
				threads, _ = strconv.Atoi(f[1])
			}
		}
	}
	return !zombie || threads > 1
}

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
	changed := false
	// lost notes a part that is gone; any other error ends the reading.
	lost := func(err error) bool {
		if err != nil && gone(err) {
			changed = true
			return false
		}
		return err != nil
	}
	if holds, err = table(filepath.Join(base, "fd"), false); holds || lost(err) {
		return holds, more, err
	}
	tasks, over, err := openFiles(filepath.Join(base, "task"), maxTasks)
	if err != nil && !missing(err) {
		return false, more, err
	}
	more = more || over
	for _, tid := range tasks {
		if s.stop.Load() || tid == filepath.Base(base) {
			continue
		}
		holds, err = table(filepath.Join(base, "task", tid, "fd"), true)
		if holds || lost(err) {
			return holds, more, err
		}
	}
	if changed && running(base) {
		return false, more, errChanged
	}
	return false, more, nil
}

// mapped looks for a device that is mapped into memory, which stays when the
// file is closed. When the main thread has ended, its mappings read as empty
// and those of another thread are read, which shares them.
func (s *gpuScan) mapped(base string) (holds, more bool, err error) {
	holds, more, seen, err := s.maps(filepath.Join(base, "maps"))
	if holds || seen || (err != nil && !gone(err)) {
		return holds, more, err
	}
	tasks, _, err := openFiles(filepath.Join(base, "task"), maxTasks)
	if err != nil && !missing(err) {
		return false, false, err
	}
	for _, tid := range tasks {
		holds, more, seen, err = s.maps(filepath.Join(base, "task", tid, "maps"))
		if holds || seen || (err != nil && !gone(err)) {
			return holds, more, err
		}
	}
	if running(base) {
		return false, false, errors.New("no mappings can be read")
	}
	return false, false, nil
}

// maps reads one list of mappings. A mapping is of a device of the node's by
// its path, or by the file behind it whatever the path says. seen is false
// when there was nothing to read.
func (s *gpuScan) maps(file string) (holds, more, seen bool, err error) {
	f, _, err := openRegular(file)
	if err != nil {
		return false, false, false, err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	lines.Buffer(make([]byte, 0, 4<<10), maxFileSize)
	for n := 0; lines.Scan(); n++ {
		if n >= maxMapLines || s.stop.Load() {
			return false, true, true, nil
		}
		seen = true
		// address, permissions, offset, device, inode, path
		fields := bytes.Fields(lines.Bytes())
		if len(fields) < 6 {
			continue // no file behind it
		}
		if bytes.HasPrefix(fields[5], []byte("/dev/nvidia")) || s.devices[mappedFile(fields[3], fields[4])] {
			return true, false, true, nil
		}
	}
	return false, false, seen, lines.Err()
}

func mappedFile(dev, inode []byte) fileID {
	major, minor, _ := strings.Cut(string(dev), ":")
	a, err1 := strconv.ParseUint(major, 16, 32)
	b, err2 := strconv.ParseUint(minor, 16, 32)
	ino, err3 := strconv.ParseUint(string(inode), 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || ino == 0 {
		return fileID{}
	}
	return fileID{uint32(a), uint32(b), ino}
}

// nvidiaNodes lists the files behind the node's NVIDIA devices.
func (h *host) nvidiaNodes() map[fileID]bool {
	nodes := map[fileID]bool{}
	for _, rel := range []string{"dev", "dev/nvidia-caps", "dev/nvidia-caps-imex-channels"} {
		dir, err := h.resolve(rel)
		if err != nil {
			continue
		}
		names, _ := h.names(rel) // mappings are also matched by path
		for _, name := range names {
			if rel == "dev" && !strings.HasPrefix(name, "nvidia") {
				continue
			}
			if st, err := h.opt.statEntry(filepath.Join(dir, name)); err == nil && st.node.ino != 0 {
				nodes[st.node] = true
			}
		}
	}
	return nodes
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
			case errors.Is(err, errChanged):
				s.changed++
			case err != nil && !gone(err):
				s.unreadable++
			}
		})
	}
	base := func(p process) string { return filepath.Join(proc, strconv.Itoa(p.pid)) }
	var rest []process
	type pending struct {
		process
		lost error // errChanged when a part went away in the second pass
	}
	var last []pending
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
		holds, more, err := s.lookAt(base(p), func(link string, i int, thread bool) (bool, error) {
			if !thread && i < quickFDs {
				return false, nil // read in the first pass
			}
			target, err := s.read(link)
			return err == nil && nvidiaPath(target), err
		})
		// A part that went away must not end the look at the rest, or a
		// process that keeps closing files could hide one that stays open.
		var lost error
		if errors.Is(err, errChanged) {
			lost, err = err, nil
		}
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
			last = append(last, pending{p, lost})
		}
	}
	for _, p := range last {
		// Threads can have tables of their own with the same text in a link,
		// so every file is asked.
		holds, _, err := s.lookAt(base(p.process), func(link string, _ int, _ bool) (bool, error) {
			st, err := stat(link)
			return err == nil && isNvidiaDevice(st), err
		})
		if s.stop.Load() && !holds {
			return
		}
		if err == nil {
			err = p.lost
		}
		finish(p.process, holds, err)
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
	s := &gpuScan{unchecked: len(strays), devices: h.nvidiaNodes(), read: h.opt.readLink}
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
	case s.changed > 0:
		return unknown(fmt.Sprintf("%d processes of users with no job closed files or ended threads while they were read", s.changed))
	case s.unreadable > 0:
		return unknown(fmt.Sprintf("the open files of %d processes could not be read (run as root)", s.unreadable))
	}
	return Result{State: OK}
}
