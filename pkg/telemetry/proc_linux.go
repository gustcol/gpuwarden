// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package telemetry

import (
	"os"
	"syscall"
)

// statDevice follows path (a /proc/<pid>/fd/<n> link) and reports the device
// the descriptor points at.
func statDevice(path string) (DevNode, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return DevNode{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return DevNode{}, errNoStat
	}
	rdev := uint64(st.Rdev) //nolint:unconvert // the type differs between architectures
	// Linux dev_t encoding, see makedev(3).
	major := uint32(((rdev >> 8) & 0xfff) | ((rdev >> 32) &^ 0xfff))
	minor := uint32((rdev & 0xff) | ((rdev >> 12) &^ 0xff))
	return DevNode{CharDev: fi.Mode()&os.ModeCharDevice != 0, Major: major, Minor: minor}, nil
}
