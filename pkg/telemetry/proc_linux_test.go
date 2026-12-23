// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package telemetry

import (
	"os"
	"runtime"
	"syscall"
	"testing"
)

// The real kcmp: a thread shares the table until it unshares it.
func TestSameFiles(t *testing.T) {
	if !sameFiles(os.Getpid(), os.Getpid()) {
		t.Skip("kcmp is not available here")
	}
	got := make(chan [2]bool)
	go func() {
		// Never unlocked, so the thread ends with the goroutine.
		runtime.LockOSThread()
		before := sameFiles(os.Getpid(), syscall.Gettid())
		if err := syscall.Unshare(syscall.CLONE_FILES); err != nil {
			got <- [2]bool{true, false}
			return
		}
		got <- [2]bool{before, sameFiles(os.Getpid(), syscall.Gettid())}
	}()
	if r := <-got; !r[0] || r[1] {
		t.Errorf("same before = %v, after unshare = %v", r[0], r[1])
	}
	if sameFiles(-1, -1) {
		t.Error("a failed call must not say the tables are the same")
	}
}
