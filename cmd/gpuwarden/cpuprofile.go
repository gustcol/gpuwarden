// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"runtime/pprof"
)

// withProfile runs f and, when GPUWARDEN_CPUPROFILE names a file, writes a CPU
// profile of the run there. It is a debugging aid for scan performance, not a
// documented option.
func withProfile(f func() int) int {
	path := os.Getenv("GPUWARDEN_CPUPROFILE")
	if path == "" {
		return f()
	}
	out, err := os.Create(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "GPUWARDEN_CPUPROFILE:", err)
		return f()
	}
	defer out.Close()
	if err := pprof.StartCPUProfile(out); err != nil {
		fmt.Fprintln(os.Stderr, "GPUWARDEN_CPUPROFILE:", err)
		return f()
	}
	defer pprof.StopCPUProfile()
	return f()
}
