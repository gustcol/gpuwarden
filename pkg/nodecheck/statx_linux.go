// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package nodecheck

import (
	"errors"
	"syscall"
	"unsafe"
)

// Flags and mask of statx(2), from linux/fcntl.h and linux/stat.h.
const (
	atSymlinkNofollow = 0x100
	atNoAutomount     = 0x800
	atStatxDontSync   = 0x4000
	statxWanted       = 0x1 | 0x2 | 0x8 | 0x100 // type, mode, user and inode
)

// atFDCWD is a variable so that it can be turned into a system call argument.
var atFDCWD = -100

// statxBuf is struct statx, which has the same layout on every architecture.
type statxBuf struct {
	mask, blksize        uint32
	attributes           uint64
	nlink, uid, gid      uint32
	mode, _              uint16
	ino, size, blocks    uint64
	attributesMask       uint64
	_                    [4][2]uint64 // four time stamps
	rdevMajor, rdevMinor uint32
	devMajor, devMinor   uint32
	_                    [14]uint64
}

// statNoSync is stat that takes what the kernel already knows and does not ask
// the file system again. A tenant can open a file of a FUSE file system that
// never answers, and an ordinary stat of it would hang, past SIGKILL.
func statNoSync(path string, follow bool) (fileStat, error) {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return fileStat{}, err
	}
	flags := atStatxDontSync | atNoAutomount
	if !follow {
		flags |= atSymlinkNofollow
	}
	var b statxBuf
	_, _, errno := syscall.Syscall6(sysStatx, uintptr(atFDCWD), uintptr(unsafe.Pointer(p)),
		uintptr(flags), statxWanted, uintptr(unsafe.Pointer(&b)), 0)
	switch {
	case errors.Is(errno, syscall.ENOSYS): // Linux before 4.11
		return statPortable(path, follow)
	case errno != 0:
		return fileStat{}, errno
	}
	return fileStat{mode: uint32(b.mode), major: b.rdevMajor, uid: b.uid, gid: b.gid,
		node: fileID{b.devMajor, b.devMinor, b.ino}}, nil
}
