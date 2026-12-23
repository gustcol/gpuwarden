// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"io/fs"
	"os"
	"syscall"
)

// fileStat is what node-check needs to know about a file it does not open.
type fileStat struct {
	mode  uint32 // type and permission bits, as in stat(2)
	major uint32 // device major, for character devices
	uid   uint32
	gid   uint32
	node  fileID // where the file itself is, as a mapping names it
}

// fileID is the device that holds a file and its number there.
type fileID struct {
	major, minor uint32
	ino          uint64
}

// devNumbers splits a Linux device number.
func devNumbers(dev uint64) (major, minor uint32) {
	return uint32((dev>>8)&0xfff | (dev>>32)&^uint64(0xfff)), uint32(dev&0xff | (dev>>12)&^uint64(0xff))
}

func fromInfo(info fs.FileInfo, err error) (fileStat, error) {
	if err != nil {
		return fileStat{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileStat{}, syscall.ENOSYS
	}
	rdev, _ := devNumbers(uint64(st.Rdev))
	major, minor := devNumbers(uint64(st.Dev))
	return fileStat{mode: uint32(st.Mode), uid: st.Uid, gid: st.Gid, major: rdev,
		node: fileID{major, minor, uint64(st.Ino)}}, nil
}

func (s fileStat) isCharDevice() bool { return s.mode&syscall.S_IFMT == syscall.S_IFCHR }

// statPortable is used where statx is not available.
func statPortable(path string, follow bool) (fileStat, error) {
	if follow {
		return fromInfo(os.Stat(path))
	}
	return fromInfo(os.Lstat(path))
}
