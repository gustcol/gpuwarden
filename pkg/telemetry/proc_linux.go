// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package telemetry

import (
	"os"
	"runtime"
	"syscall"
)

// kcmp(2) is not in the syscall package of every architecture.
var sysKCMP = map[string]uintptr{"amd64": 312, "arm64": 272}[runtime.GOARCH]

// sameFiles says whether two threads share one file table. It needs the same
// access as reading their links, and is false when the call fails.
func sameFiles(a, b int) bool {
	const kcmpFiles = 2
	if sysKCMP == 0 {
		return false
	}
	r, _, errno := syscall.Syscall6(sysKCMP, uintptr(a), uintptr(b), kcmpFiles, 0, 0, 0)
	return errno == 0 && r == 0
}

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
	major, minor := devNumbers(uint64(st.Rdev))      //nolint:unconvert // the type differs between architectures
	devMajor, devMinor := devNumbers(uint64(st.Dev)) //nolint:unconvert // the same
	return DevNode{CharDev: fi.Mode()&os.ModeCharDevice != 0, Major: major, Minor: minor,
		DevMajor: devMajor, DevMinor: devMinor, Inode: uint64(st.Ino)}, nil //nolint:unconvert // the same
}

// devNumbers splits a Linux dev_t, see makedev(3).
func devNumbers(dev uint64) (major, minor uint32) {
	return uint32(((dev >> 8) & 0xfff) | ((dev >> 32) &^ 0xfff)), uint32((dev & 0xff) | ((dev >> 12) &^ 0xff))
}
