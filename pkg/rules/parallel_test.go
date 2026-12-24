// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"runtime"
	"sync/atomic"
	"testing"
)

func TestInParallelRunsAllAndPassesAPanicOn(t *testing.T) {
	var ran atomic.Int32
	defer func() {
		if p := recover(); p != "second" {
			t.Errorf("got panic %v, want the first one of the list", p)
		}
		if ran.Load() != 3 {
			t.Errorf("%d functions ended before the panic was passed on, want 3", ran.Load())
		}
	}()
	inParallel(
		func() { ran.Add(1) },
		func() { ran.Add(1); panic("second") },
		func() { ran.Add(1); panic("third") },
	)
	t.Error("the panic was lost")
}

func TestInParallelNoticesAFunctionThatDidNotReturn(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("a function that ended early was taken for one that returned")
		}
	}()
	inParallel(func() {}, runtime.Goexit)
}
