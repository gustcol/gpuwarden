// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package costtest

import (
	"testing"
	"time"
)

// recorder keeps what Within reports instead of failing the test.
type recorder struct {
	testing.TB
	failed bool
}

func (r *recorder) Errorf(string, ...any) { r.failed = true }

func burn(d time.Duration) {
	for start := now(); now()-start < d; {
	}
}

func TestWithin(t *testing.T) {
	r := &recorder{TB: t}
	Within(r, "nothing", time.Second, func() {})
	if r.failed {
		t.Error("no work failed")
	}
	Within(r, "too much", time.Millisecond, func() { burn(raceFactor * 20 * time.Millisecond) })
	if !r.failed {
		t.Error("work over the limit passed")
	}
}

// Waiting is not work, where CPU time can be read.
func TestWithinDoesNotCountWaiting(t *testing.T) {
	if clock != "CPU" {
		t.Skip("only the clock here")
	}
	r := &recorder{TB: t}
	Within(r, "sleep", 100*time.Millisecond/raceFactor, func() { time.Sleep(300 * time.Millisecond) })
	if r.failed {
		t.Error("sleeping counted as work")
	}
}

func TestWithinRefusesAParallelTest(t *testing.T) {
	t.Parallel()
	defer func() {
		if recover() == nil {
			t.Error("a parallel test was measured")
		}
	}()
	Within(t, "parallel", time.Second, func() {})
}
