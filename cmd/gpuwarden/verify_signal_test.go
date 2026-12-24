// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"context"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A verify run that is told to stop has pods to delete first.
func TestVerifyStopsCleanlyOnSignals(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP} {
		ctx, stop := verifySignals(context.Background())
		if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Errorf("%v did not cancel the run", sig)
		}
		stop()
	}
	// A closed output must not end the process before it cleaned up.
	if !signal.Ignored(syscall.SIGPIPE) {
		t.Error("SIGPIPE is not ignored")
	}
}

func TestVerifyRejectsKeepWithAllowFault(t *testing.T) {
	code, _, errOut := capture(t, func() int {
		return run([]string{"verify", "b7", "--allow-fault", "--keep", "--context", "x", "--cli", "gpuwarden-no-such-cli"})
	})
	if code != 2 || !strings.Contains(errOut, "--keep") {
		t.Errorf("exit %d %s", code, errOut)
	}
}
