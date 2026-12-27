// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/ocsf"
)

// lowerWindow makes a file of a few hundred KiB a large one.
func lowerWindow(t *testing.T) {
	t.Helper()
	old := ownWindow
	ownWindow = 64 << 10
	t.Cleanup(func() { ownWindow = old })
}

func exportOf(t *testing.T, flagName, path string) (int, []byte) {
	t.Helper()
	code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/bad", flagName, path}) })
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return code, data
}

// Each export recognizes its own large file, and still keeps a file that is
// not its own, also one that only starts or only ends like it.
func TestLargeExportsAreReplaced(t *testing.T) {
	for _, flagName := range []string{"--ocsf", "--openreports", "--policyreport"} {
		t.Run(flagName, func(t *testing.T) {
			lowerWindow(t)
			path := filepath.Join(t.TempDir(), "export")
			code, own := exportOf(t, flagName, path)
			if code != 1 {
				t.Fatalf("first scan: exit %d", code)
			}
			large := bytes.Repeat(own, 3) // past both windows
			if err := os.WriteFile(path, large, 0o600); err != nil {
				t.Fatal(err)
			}
			if code, got := exportOf(t, flagName, path); code != 1 || len(got) >= len(large) {
				t.Fatalf("over our own file of %d bytes: exit %d", len(large), code)
			}
			mine := []byte(strings.Repeat("mine: keep me\n", int(4*ownWindow)/14+1))
			for name, file := range map[string][]byte{
				"not ours":                {'x', '\n'},
				"a large file, not ours":  mine,
				"ours after foreign text": append(bytes.Clone(mine), large...),
				"only starts like ours":   append(bytes.Clone(own), mine...),
				"large start of ours":     append(bytes.Clone(large), mine...),
				"one line added to ours":  append(bytes.Clone(large), "mine: keep me\n"...),
				"cut in the last record":  large[:len(large)-20],
			} {
				if err := os.WriteFile(path, file, 0o600); err != nil {
					t.Fatal(err)
				}
				if code, got := exportOf(t, flagName, path); code != 2 || !bytes.Equal(got, file) {
					t.Errorf("%s: exit %d, changed: %t", name, code, !bytes.Equal(got, file))
				}
			}
		})
	}
}

// Recognizing a file reads its two ends only, whatever its size. The files
// here are sparse: 64 GiB that take no space.
func TestExportOfAnySizeIsRecognizedByItsEnds(t *testing.T) {
	lowerWindow(t)
	dir := t.TempDir()
	_, own := exportOf(t, "--ocsf", filepath.Join(dir, "first"))
	records := bytes.Repeat(own, int(ownWindow)/len(own)+1)
	const size = 64 << 30
	for name, c := range map[string]struct {
		head, tail []byte
		ours       bool
	}{
		"ours":          {records, records, true},
		"foreign start": {[]byte("mine\n"), records, false},
		"foreign end":   {records, []byte("mine\n"), false},
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
		f, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		_, err1 := f.Write(c.head)
		_, err2 := f.WriteAt(c.tail, size-int64(len(c.tail)))
		if err := f.Close(); err != nil || err1 != nil || err2 != nil {
			t.Skip("no sparse file of this size here:", err, err1, err2)
		}
		err = replaceable("--ocsf", path, ocsf.IsExport, jsonLines)
		if (err == nil) != c.ours {
			t.Errorf("%s: %v", name, err)
		}
	}
}
