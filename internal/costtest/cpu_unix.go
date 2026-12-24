// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package costtest

import (
	"syscall"
	"time"
)

const clock = "CPU"

// now is the CPU time the process has used, user and system.
func now() time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		panic("getrusage: " + err.Error())
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
