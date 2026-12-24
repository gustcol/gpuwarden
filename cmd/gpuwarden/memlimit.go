// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// cgroupMemoryMax is where a container with cgroup v2 sees its memory limit.
const cgroupMemoryMax = "/sys/fs/cgroup/memory.max"

// limitMemory tells the garbage collector about the memory limit of the
// container. Go does not look at it: the scan of a large cluster would grow to
// twice what it needs and could be killed halfway. A quarter is left for what
// Go does not count, such as kubectl in the same container. GOMEMLIMIT wins.
func limitMemory(file string) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	if n := memoryLimit(file); n > 0 {
		debug.SetMemoryLimit(n)
	}
}

// memoryLimit is three quarters of the limit in the file, or 0 when there is
// none: the file says max, is not there or cannot be read.
func memoryLimit(file string) int64 {
	data, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n / 4 * 3
}
