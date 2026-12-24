// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package costtest holds tests to a limit on the work a function does. It is
// for tests only.
//
// The limit is on the CPU time of the process, not on the clock, so that a
// busy build machine does not fail a test. Where CPU time cannot be read it
// falls back to the clock. It is not for tests of real waiting, such as
// timeouts and cancellation.
package costtest

import (
	"runtime"
	"testing"
	"time"
)

// Within runs f and fails t when f uses more CPU time than limit. Under the
// race detector the limit is raceFactor times larger.
//
// CPU time counts the whole process, so the test must not run in parallel
// with others. Within panics if t or a parent of it called t.Parallel, and
// t.Parallel panics after it.
func Within(t testing.TB, what string, limit time.Duration, f func()) {
	t.Helper()
	// The testing package refuses Setenv in a parallel test.
	t.Setenv("GPUWARDEN_COST_TEST", "1")
	// With one processor the garbage collector cannot spread over all idle
	// cores, which would count as work of f on a large machine.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	// Garbage from the setup of the test is not the work of f.
	runtime.GC()
	start := now()
	f()
	took := now() - start
	limit *= raceFactor
	t.Logf("%s: %s of %s time, limit %s", what, took, clock, limit)
	if took > limit {
		t.Errorf("%s took %s of %s time, limit %s", what, took, clock, limit)
	}
}
