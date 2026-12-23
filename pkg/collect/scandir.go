// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/kubeyaml"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// SkippedInput is a file under the scanned directory that was not read, with
// a reason that names no file content.
type SkippedInput struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	// Real is the file with symlinks resolved, when it was inside the scanned
	// directory. Path keeps the name the file was found under.
	Real string `json:"-"`
}

// Origin is where an object was read from: the file, with symlinks resolved,
// and the line the object starts on (0 when not known).
type Origin struct {
	File string
	Line int
	// Index is the position of the object among those of the file, from 0.
	Index int
}

// DirResult is what ScanDir read.
type DirResult struct {
	Resources []model.Resource
	// Origins has one entry for each of Resources, in the same order. It is
	// empty when Budget.Check is set.
	Origins []Origin
	// Files is how many manifest files (.yaml, .yml, .json) were found, and
	// Skipped lists those that were not read. A scan with any skipped file is
	// incomplete.
	Files   int
	Skipped []SkippedInput
	// Ignored lists the files with a document that is not a Kubernetes object
	// (see kubeyaml.NotAnObject). They do not make a scan incomplete.
	Ignored []string
}

// ScanDir reads every .yaml, .yml and .json file under dir. It does not stop
// at a file it cannot use: a dangling symlink, a symlink that leaves dir, a
// file that is unreadable, not a regular file or not valid YAML is listed in
// Skipped and the scan goes on. An object that cannot be read as a Kubernetes
// resource (see model.Malformed) is listed there too, once per object. A
// document that is no object, such as Helm values, is only noted in Ignored. The
// reason never quotes file content beyond the parser's line and column. It
// returns an error when dir itself cannot be read, or when manifest files
// were found and every one of them was skipped.
//
// dir may itself be a symlink: the walk starts at its resolved path. A symlink
// to a directory inside it is followed, with the resolved paths already
// walked remembered so a link back up the tree cannot loop and a tree
// reached twice is read once. A symlink to a directory outside dir is not
// followed and is listed in Skipped, so a scan cannot look complete while a
// tree was never read.
func ScanDir(dir string) (DirResult, error) {
	return (&Budget{}).ScanDir(context.Background(), dir)
}

// ScanDir is the package function ScanDir within the budget. Reaching a limit
// or the end of ctx is an error, never a skipped file.
func (b *Budget) ScanDir(ctx context.Context, dir string) (DirResult, error) {
	var out DirResult
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return out, err
	}
	st, err := os.Stat(root)
	if err != nil {
		return out, err
	}
	if !st.IsDir() {
		return out, fmt.Errorf("%s is not a directory", dir)
	}
	// unreadable counts the skips that stand for a manifest file (a directory or
	// a malformed object inside a file that was read does not).
	unreadable := 0
	skip := func(rel, reason string, counts bool) {
		out.Skipped = append(out.Skipped, SkippedInput{Path: rel, Reason: reason})
		if counts {
			unreadable++
		}
	}
	visited := map[string]bool{}
	var walk func(real, rel string) error
	walk = func(real, rel string) error {
		visited[real] = true
		entries, err := os.ReadDir(real)
		if err != nil {
			if rel == "" {
				return err
			}
			skip(rel, "cannot be read: "+shortErr(err), false)
			return nil
		}
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			if b.MaxObjects > 0 && out.Files > b.MaxObjects {
				return fmt.Errorf("%w: more than %d files", ErrLimit, b.MaxObjects)
			}
			path := filepath.Join(real, e.Name())
			shown := filepath.Join(rel, e.Name())
			target, isLink := path, e.Type()&fs.ModeSymlink != 0
			if isLink {
				resolved, err := filepath.EvalSymlinks(path)
				if err != nil {
					if isManifest(e.Name()) {
						out.Files++
						skip(shown, "symlink does not resolve to a readable file", true)
					}
					continue
				}
				target = resolved
			}
			fi, err := os.Stat(target)
			if err != nil {
				if isManifest(e.Name()) {
					out.Files++
					skip(shown, "cannot be read: "+shortErr(err), true)
				}
				continue
			}
			if fi.IsDir() {
				if isLink && !within(root, target) {
					skip(shown, "symlink to a directory outside the scanned directory was not followed", false)
					continue
				}
				if visited[target] {
					continue
				}
				if err := walk(target, shown); err != nil {
					return err
				}
				continue
			}
			if !isManifest(e.Name()) {
				continue
			}
			out.Files++
			if isLink && !within(root, target) {
				skip(shown, "symlink points outside the scanned directory and was not followed", true)
				continue
			}
			if !fi.Mode().IsRegular() {
				skip(shown, "is not a regular file", true)
				continue
			}
			// The file is inside the directory, so a skip can name its real path.
			skipFile := func(reason string, counts bool) {
				skip(shown, reason, counts)
				out.Skipped[len(out.Skipped)-1].Real = target
			}
			data, err := readVerified(target, fi, b)
			if errors.Is(err, ErrLimit) {
				return err
			}
			if err != nil {
				skipFile("cannot be read: "+shortErr(err), true)
				continue
			}
			m, err := b.manifest(ctx, shown, data, true)
			if err != nil {
				return err
			}
			for _, sk := range m.skipped {
				skipFile(sk.Reason, !m.parsed)
			}
			if m.ignored {
				out.Ignored = append(out.Ignored, shown)
			}
			if b.Check != nil {
				out.Resources = append(out.Resources, b.Check(shown, m.resources)...)
				continue
			}
			for i, r := range m.resources {
				out.Resources = append(out.Resources, r)
				out.Origins = append(out.Origins, Origin{File: target, Line: m.lines[i], Index: i})
			}
		}
		return nil
	}
	if err := walk(root, ""); err != nil {
		return out, err
	}
	// Same filter as a live scan, so both input paths see the same ConfigMaps.
	// It runs once all files are read: which ConfigMaps matter depends on the
	// custom resources and workloads, which may be in other files.
	refs, devices := slurmRefs(out.Resources), deviceRefs(out.Resources)
	kept, origins := out.Resources[:0], out.Origins[:0]
	for i, r := range out.Resources {
		// One at a time, since each needs its origin.
		for _, k := range filterConfigMaps([]model.Resource{r}, refs, devices) {
			kept = append(kept, k)
			if len(out.Origins) > 0 {
				origins = append(origins, out.Origins[i])
			}
		}
	}
	out.Resources, out.Origins = kept, origins
	if out.Files > 0 && unreadable >= out.Files {
		return out, fmt.Errorf("none of the %d manifest files under %s could be read", out.Files, dir)
	}
	return out, nil
}

// isManifest reports whether a file name has a manifest extension.
func isManifest(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

// errChanged is returned when the file opened is not the one that was checked.
var errChanged = &fs.PathError{Op: "read", Err: errors.New("file changed while being read")}

// readVerified opens path and reads it only if the open handle is the file
// that was checked, want (the Stat of the resolved path). Checking the handle
// closes most of the window in which a path could be swapped for a link
// between the check and the read: the bytes come from the file that was
// checked, and a handle that is not a regular file is refused before reading.
// A file over what is left of the budget is refused without reading it.
// os.OpenRoot (Go 1.24) was considered; it refuses links that leave the root
// but follows none of the in-root links this scan wants to follow with its
// own loop guard, so it would replace more than it protects.
func readVerified(path string, want os.FileInfo, b *Budget) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	got, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !got.Mode().IsRegular() || !os.SameFile(got, want) {
		return nil, errChanged
	}
	if b.MaxBytes <= 0 {
		return io.ReadAll(f)
	}
	left := b.MaxBytes - b.bytes
	if got.Size() > left {
		return nil, b.tooManyBytes()
	}
	if left == math.MaxInt64 {
		return io.ReadAll(f)
	}
	return io.ReadAll(io.LimitReader(f, left+1)) // one more, so a file that grew is noticed
}

// within reports whether path is root or below it. Both must be resolved.
func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// shortErr is the operating system part of a file error (permission denied,
// no such file), without the path.
func shortErr(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return "read error"
}

var lineCol = regexp.MustCompile(`line (\d+)(?:, column (\d+))?`)

// parseLocation keeps only the line (and column) from a YAML parser error.
// The parser's text can quote the offending value, which for a file that was
// never meant to be a manifest could be anything. A kubeyaml.Refusal quotes
// nothing, so its reason is kept.
func parseLocation(err error) string {
	if why := kubeyaml.Reason(err); why != "" {
		return err.Error()[len("yaml: "):]
	}
	m := lineCol.FindStringSubmatch(err.Error())
	switch {
	case m == nil:
		return "no line reported"
	case m[2] != "":
		return "line " + m[1] + ", column " + m[2]
	}
	return "line " + m[1]
}
