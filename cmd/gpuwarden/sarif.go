// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/sarif"
)

// sarifOutput is where --sarif writes, and what its paths are relative to.
type sarifOutput struct {
	path string
	root string // repository root, absolute with symlinks resolved
}

// prepareSARIF runs before the scan. Once the command is known to make sense it
// removes an older log, so that a scan that stops cannot leave a clean looking
// one behind for a later upload. Only a regular file with a SARIF name is ever
// removed or replaced.
func prepareSARIF(path, dir string) (sarifOutput, error) {
	out := sarifOutput{path: path}
	if !strings.HasSuffix(path, ".sarif") && !strings.HasSuffix(path, ".sarif.json") {
		return out, fmt.Errorf("--sarif: %s must end in .sarif or .sarif.json", path)
	}
	old, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return out, fmt.Errorf("--sarif: %w", err)
	case !old.Mode().IsRegular():
		return out, fmt.Errorf("--sarif: %s is not a regular file", path)
	}
	written, err := asWritten(dir)
	if err != nil {
		return out, fmt.Errorf("--sarif: %w", err)
	}
	scanned, err := filepath.EvalSymlinks(written)
	if err != nil {
		return out, fmt.Errorf("--sarif: %w", err)
	}
	if st, err := os.Stat(scanned); err != nil || !st.IsDir() {
		return out, fmt.Errorf("--sarif: %s is not a directory", dir)
	}
	root, ok := repositoryRoot(scanned)
	if !ok {
		return out, fmt.Errorf("--sarif: no git repository holds %s (no .git in it or above it), so its files have no repository path", dir)
	}
	from, err := linkedFromAnotherRepository(written, root)
	if err != nil {
		return out, fmt.Errorf("--sarif: %w", err)
	}
	if from != "" {
		return out, fmt.Errorf("--sarif: %s goes through a link from the repository at %s into another repository at %s; give the directory of the repository you mean to scan", dir, from, root)
	}
	out.root = root
	if old != nil {
		if err := os.Remove(path); err != nil {
			return out, fmt.Errorf("--sarif: %w", err)
		}
	}
	return out, nil
}

// asWritten makes dir absolute without cleaning it: ".." after a link means
// the parent of the link's target, as it does for the scan.
func asWritten(dir string) (string, error) {
	if filepath.IsAbs(dir) {
		return dir, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return cwd + string(filepath.Separator) + dir, nil
}

// linkedFromAnotherRepository looks at every link on the way to path. When one
// sits in a repository other than root, the path was written in one checkout
// and leads into another, and that repository is returned. A link that is in no
// repository (a shortcut to a checkout) is fine.
func linkedFromAnotherRepository(path, root string) (string, error) {
	sep := string(filepath.Separator)
	for i := 1; i <= len(path); i++ {
		if i < len(path) && path[i] != filepath.Separator {
			continue
		}
		st, err := os.Lstat(path[:i])
		if err != nil {
			return "", err
		}
		if st.Mode()&fs.ModeSymlink == 0 {
			continue
		}
		parent := path[:strings.LastIndex(path[:i], sep)+1]
		parent, err = filepath.EvalSymlinks(parent)
		if err != nil {
			return "", err
		}
		if from, ok := repositoryRoot(parent); ok && from != root {
			return from, nil
		}
	}
	return "", nil
}

func realPath(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// repositoryRoot is the closest directory at or above dir that holds .git. It
// is found from the scanned directory, not the working directory, so a checkout
// into a subdirectory of a workspace gives paths relative to the checkout.
func repositoryRoot(dir string) (string, bool) {
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d, true
		}
		if filepath.Dir(d) == d {
			return "", false
		}
	}
}

// relative turns an absolute path into a repository path with forward slashes.
func (o sarifOutput) relative(path string) (string, bool) {
	rel, err := filepath.Rel(o.root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

// write builds the log for a --dir scan and replaces the output file in one
// step, so a failed write leaves no partial log.
func (o sarifOutput) write(dir string, dr collect.DirResult, in sarif.Input) error {
	in.Version = version
	// The scan's paths are relative when dir was, and the working directory may
	// be named through a link, so each file is resolved like the root.
	resolved := map[string]string{}
	places := map[uintptr]sarif.Location{}
	for i, r := range dr.Resources {
		file, ok := resolved[dr.Origins[i].File]
		if !ok {
			var err error
			if file, err = realPath(dr.Origins[i].File); err != nil {
				return err
			}
			resolved[dr.Origins[i].File] = file
		}
		if rel, ok := o.relative(file); ok {
			places[reflect.ValueOf(r).Pointer()] = sarif.Location{Path: rel, Line: dr.Origins[i].Line, Index: dr.Origins[i].Index}
		}
	}
	in.Locate = func(f rules.Finding) (sarif.Location, bool) {
		l, ok := places[reflect.ValueOf(f.Subject).Pointer()]
		return l, ok
	}
	scanned, err := realPath(dir)
	if err != nil {
		return err
	}
	for _, s := range dr.Skipped {
		file := filepath.Join(scanned, s.Path)
		if s.Real != "" {
			if file, err = realPath(s.Real); err != nil {
				return err
			}
		}
		rel, ok := o.relative(file)
		if !ok {
			return fmt.Errorf("skipped file %s has no repository path", s.Path)
		}
		in.Unchecked = append(in.Unchecked, sarif.Unchecked{Path: rel, Reason: s.Reason})
	}
	log, err := sarif.Build(in)
	if err != nil {
		return err
	}
	data, err := sarif.Marshal(log)
	if err != nil {
		return err
	}
	return replaceFile(o.path, data)
}

// replaceFile writes data to a new file and renames it over path. The mode is
// 0644 less the umask, as for --json (os.CreateTemp would ignore the umask).
func replaceFile(path string, data []byte) error {
	tmp := filepath.Join(filepath.Dir(path), fmt.Sprintf(".gpuwarden-%d-%d.tmp", os.Getpid(), time.Now().UnixNano()))
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // nothing to remove after the rename
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
