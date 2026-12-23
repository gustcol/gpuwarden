// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	maxFileSize = 1 << 20
	maxEntries  = 10000
	maxLinks    = 40
)

// resolve turns a path below the root into a real path. It follows symlinks
// itself, so a link with an absolute target or with ".." stays inside the
// root.
func (h *host) resolve(rel string) (string, error) { return h.follow(rel, nil) }

// follow is resolve with a look at every folder, link and file on the way.
func (h *host) follow(rel string, visit func(full string, info fs.FileInfo) error) (string, error) {
	todo := strings.Split(rel, "/")
	done := ""
	links := 0
	for len(todo) > 0 {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			if done = filepath.Dir(done); done == "." {
				done = ""
			}
			continue
		}
		next := filepath.Join(done, part)
		full := filepath.Join(h.opt.Root, next)
		info, err := os.Lstat(full)
		if err != nil {
			return "", err
		}
		if visit != nil {
			if err := visit(full, info); err != nil {
				return "", err
			}
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			done = next
			continue
		}
		if links++; links > maxLinks {
			return "", syscall.ELOOP
		}
		target, err := os.Readlink(full)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			done = ""
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	return filepath.Join(h.opt.Root, done), nil
}

func (h *host) stat(rel string) (fs.FileInfo, error) {
	full, err := h.resolve(rel)
	if err != nil {
		return nil, err
	}
	return os.Lstat(full)
}

// read returns the content of a file below the root.
func (h *host) read(rel string) ([]byte, fs.FileInfo, error) {
	full, err := h.resolve(rel)
	if err != nil {
		return nil, nil, err
	}
	return readFile(full)
}

// openRegular opens a regular file. A FIFO in its place cannot make the check
// hang.
func openRegular(full string) (*os.File, fs.FileInfo, error) {
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("not a regular file")
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

// readFile reads a regular file of limited size.
func readFile(full string) ([]byte, fs.FileInfo, error) {
	f, info, err := openRegular(full)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	data, err := readLimited(f)
	return data, info, err
}

func readLimited(f io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err == nil && len(data) > maxFileSize {
		err = errors.New("file too large")
	}
	return data, err
}

var errTooMany = errors.New("too many entries")

// names lists a folder. Past maxEntries it returns what it has and errTooMany.
func (h *host) names(rel string) ([]string, error) {
	full, err := h.resolve(rel)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxEntries {
		return names[:maxEntries], errTooMany
	}
	return names, nil
}

func missing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// gone says that a process or file disappeared while it was being read.
func gone(err error) bool { return missing(err) || errors.Is(err, syscall.ESRCH) }
