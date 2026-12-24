// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestMemoryLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "memory.max")
	for text, want := range map[string]int64{
		"1073741824\n": 805306368, "max\n": 0, "": 0, "-1": 0, "0": 0, "99999999999999999999": 0,
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := memoryLimit(file); got != want {
			t.Errorf("memoryLimit of %q is %d, want %d", text, got, want)
		}
	}
	if got := memoryLimit(file + ".none"); got != 0 {
		t.Errorf("without a file the limit is %d, want 0", got)
	}
}

func TestLimitMemoryLeavesTheUsersOwnLimit(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	file := filepath.Join(t.TempDir(), "memory.max")
	if err := os.WriteFile(file, []byte("4294967296"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOMEMLIMIT", "2GiB")
	limitMemory(file)
	if got := debug.SetMemoryLimit(-1); got != before {
		t.Errorf("GOMEMLIMIT is set, but the limit changed to %d", got)
	}
	t.Setenv("GOMEMLIMIT", "")
	limitMemory(file)
	if got := debug.SetMemoryLimit(-1); got != 3221225472 {
		t.Errorf("the limit is %d, want three quarters of the container's", got)
	}
}
