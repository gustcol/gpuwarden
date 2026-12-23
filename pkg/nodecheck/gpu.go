// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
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
	"syscall"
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
	found      []string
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

func isNvidiaDevice(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&fs.ModeCharDevice == 0 {
		return false
	}
	dev := uint64(st.Rdev)
	return (dev>>8)&0xfff|(dev>>32)&^uint64(0xfff) == nvidiaMajor
}

// run reads the open files of the processes. It first only reads where each
// link points, which no file system can stall, and finds the usual case: a few
// files of every process, then the rest, so that processes with very many
// files do not hold up the others. Last it follows the other links, to catch a
// device node under another name.
func (s *gpuScan) run(proc string, strays []process, stat func(string) (fs.FileInfo, error)) {
	finish := func(p process, holds bool) {
		s.update(func() {
			s.unchecked--
			if holds {
				s.found = append(s.found, fmt.Sprintf("pid %d uid %d", p.pid, p.uid))
			}
		})
	}
	// look reads the link targets of up to limit files of each process. It
	// finishes the holders, sorts the others by whether they have more files
	// and returns false when told to stop.
	look := func(procs []process, limit int, all, more *[]process) bool {
		for _, p := range procs {
			if s.stop.Load() {
				return false
			}
			dir := filepath.Join(proc, strconv.Itoa(p.pid), "fd")
			names, over, err := openFiles(dir, limit)
			if err != nil {
				s.update(func() {
					s.unchecked--
					if !gone(err) {
						s.unreadable++
					}
				})
				continue
			}
			holds := slices.ContainsFunc(names, func(name string) bool {
				target, err := os.Readlink(filepath.Join(dir, name))
				return err == nil && strings.HasPrefix(target, "/dev/nvidia")
			})
			switch {
			case holds:
				finish(p, true)
			case over:
				*more = append(*more, p)
			default:
				*all = append(*all, p)
			}
		}
		return true
	}
	var rest, big, over []process
	if !look(strays, quickFDs, &rest, &big) || !look(big, maxFDs, &rest, &over) {
		return
	}
	s.update(func() { s.overCap = len(over) })
	rest = append(rest, over...)
	for _, p := range rest {
		dir := filepath.Join(proc, strconv.Itoa(p.pid), "fd")
		names, _, err := openFiles(dir, maxFDs)
		holds := false
		for _, name := range names {
			if s.stop.Load() {
				return
			}
			if info, err := stat(filepath.Join(dir, name)); err == nil && isNvidiaDevice(info) {
				holds = true
				break
			}
		}
		if err != nil && !gone(err) {
			s.update(func() { s.unreadable++ })
		}
		finish(p, holds)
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
	switch {
	case len(s.found) > 0:
		r := h.leftover(node, Critical, "processes holding a GPU", s.found)
		if s.unchecked > 0 {
			r.Message += " (not every process was checked)"
		}
		return r
	case s.unchecked > 0:
		return unknown(fmt.Sprintf("the open files of %d processes were not checked in time", s.unchecked))
	case s.overCap > 0:
		return unknown(fmt.Sprintf("%d processes of users with no job have more than %d open files, which were not all read", s.overCap, maxFDs))
	case s.unreadable > 0:
		return unknown(fmt.Sprintf("the open files of %d processes could not be read (run as root)", s.unreadable))
	}
	return Result{State: OK}
}
