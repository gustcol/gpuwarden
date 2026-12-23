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

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/sarif"
)

// sarifOutput is where --sarif writes, and what its paths are relative to.
type sarifOutput struct {
	path string
	root string // repository root, absolute with symlinks resolved
}

// prepareSARIF runs before the scan. It removes an older log, so that a scan
// that stops cannot leave a clean looking one behind for a later upload. Only
// a regular file with a SARIF name is ever removed or replaced.
func prepareSARIF(path, dir string) (sarifOutput, error) {
	out := sarifOutput{path: path}
	if !strings.HasSuffix(path, ".sarif") && !strings.HasSuffix(path, ".sarif.json") {
		return out, fmt.Errorf("--sarif: %s must end in .sarif or .sarif.json", path)
	}
	switch st, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return out, fmt.Errorf("--sarif: %w", err)
	case !st.Mode().IsRegular():
		return out, fmt.Errorf("--sarif: %s is not a regular file", path)
	default:
		if err := os.Remove(path); err != nil {
			return out, fmt.Errorf("--sarif: %w", err)
		}
	}
	cwd, err := realPath(".")
	if err != nil {
		return out, fmt.Errorf("--sarif: %w", err)
	}
	out.root = repositoryRoot(cwd)
	scanned, err := realPath(dir)
	if err != nil {
		return out, fmt.Errorf("--sarif: %w", err)
	}
	if _, ok := out.relative(scanned); !ok {
		return out, fmt.Errorf("--sarif: %s is outside the repository of the working directory, so its files have no repository path; run gpuwarden from inside the repository", dir)
	}
	return out, nil
}

func realPath(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// repositoryRoot is the closest directory at or above dir that holds .git, or
// dir itself when there is none (an exported source tree).
func repositoryRoot(dir string) string {
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if filepath.Dir(d) == d {
			return dir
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
	places := map[uintptr]sarif.Location{}
	for i, r := range dr.Resources {
		file, err := filepath.Abs(dr.Origins[i].File)
		if err != nil {
			return err
		}
		if rel, ok := o.relative(file); ok {
			places[reflect.ValueOf(r).Pointer()] = sarif.Location{Path: rel, Line: dr.Origins[i].Line}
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
		rel, ok := o.relative(filepath.Join(scanned, s.Path))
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
	tmp, err := os.CreateTemp(filepath.Dir(o.path), ".gpuwarden-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nothing to remove after the rename
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), o.path)
}
