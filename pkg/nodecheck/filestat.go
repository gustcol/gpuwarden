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
}

func fromInfo(info fs.FileInfo, err error) (fileStat, error) {
	if err != nil {
		return fileStat{}, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileStat{}, syscall.ENOSYS
	}
	dev := uint64(st.Rdev)
	return fileStat{mode: uint32(st.Mode), uid: st.Uid,
		major: uint32((dev>>8)&0xfff | (dev>>32)&^uint64(0xfff))}, nil
}

func (s fileStat) isCharDevice() bool { return s.mode&syscall.S_IFMT == syscall.S_IFCHR }

// statPortable is used where statx is not available.
func statPortable(path string, follow bool) (fileStat, error) {
	if follow {
		return fromInfo(os.Stat(path))
	}
	return fromInfo(os.Lstat(path))
}
