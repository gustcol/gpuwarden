// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type exportDoc struct {
	Kind     string
	Metadata struct{ Namespace string }
	Results  []struct {
		Policy, Result string
		Properties     map[string]string
	}
}

func exportDocs(t *testing.T, path string) []exportDoc {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []exportDoc
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var d exportDoc
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
}

// failures are the finding ids in the objects of one namespace.
func failures(docs []exportDoc, namespace string) []string {
	var out []string
	for _, d := range docs {
		for _, r := range d.Results {
			if d.Metadata.Namespace == namespace && r.Result == "fail" {
				out = append(out, r.Properties["resultID"])
			}
		}
	}
	slices.Sort(out)
	return out
}

// For every namespace, a narrowed scan writes the same findings as the full
// scan has in that namespace, and nothing else, so applying it loses none.
func TestNarrowedExportLosesNoFinding(t *testing.T) {
	dir := t.TempDir()
	full, narrow := filepath.Join(dir, "full.yaml"), filepath.Join(dir, "narrow.yaml")
	args := []string{"--dir", "../../test/fixtures/bad", "--platform", "kubernetes"}
	scan(append(args, "--openreports", full))
	all := exportDocs(t, full)
	seen := 0
	for _, d := range all {
		ns := d.Metadata.Namespace
		if ns == "" {
			continue
		}
		seen++
		for _, flag := range []string{"--openreports", "--policyreport"} {
			_ = os.Remove(narrow)
			scan(append(args, "--namespace", ns, flag, narrow))
			got := exportDocs(t, narrow)
			for _, g := range got {
				if g.Metadata.Namespace != ns {
					t.Fatalf("%s %s: wrote a %s for %q", ns, flag, g.Kind, g.Metadata.Namespace)
				}
			}
			if !slices.Equal(failures(got, ns), failures(all, ns)) {
				t.Errorf("%s %s: %d findings, the full scan has %d", ns, flag, len(failures(got, ns)), len(failures(all, ns)))
			}
		}
	}
	if seen < 10 {
		t.Fatalf("only %d namespaces", seen)
	}
}

func TestExportSaysSystemNamespacesWereLeftOut(t *testing.T) {
	out := filepath.Join(t.TempDir(), "or.yaml")
	scan([]string{"--dir", "../../test/fixtures/bad", "--platform", "kubernetes", "--system-namespaces", "*", "--openreports", out})
	n := 0
	for _, d := range exportDocs(t, out) {
		for _, r := range d.Results {
			if r.Policy == "system-namespaces" && r.Result == "skip" {
				n++
			}
		}
	}
	if n != 1 {
		t.Errorf("%d results about the namespaces left out", n)
	}
}

// When one of the two report files cannot be written, neither is replaced.
func TestExportsReplaceBothReportFilesOrNeither(t *testing.T) {
	dir := t.TempDir()
	or, polr := filepath.Join(dir, "or.yaml"), filepath.Join(dir, "polr.yaml")
	missing := filepath.Join(dir, "no-such-folder", "x.yaml")
	scan([]string{"--dir", "../../test/fixtures/good", "--openreports", or, "--policyreport", polr})
	for name, c := range map[string]struct{ keep, first, second string }{
		"policyreport fails": {keep: or, first: or, second: missing},
		"openreports fails":  {keep: polr, first: missing, second: polr},
	} {
		before, err := os.ReadFile(c.keep)
		if err != nil {
			t.Fatal(err)
		}
		if code := scan([]string{"--dir", "../../test/fixtures/bad", "--openreports", c.first, "--policyreport", c.second}); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
		if after, _ := os.ReadFile(c.keep); !bytes.Equal(before, after) {
			t.Errorf("%s: the other file was replaced", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// A rename that fails after another went through leaves one file new and one
// old. The error has to say which is which.
func TestFailedRenameSaysWhichFileWasReplaced(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "or.yaml"), filepath.Join(dir, "polr.yaml")
	var staged []*stagedFile
	for _, path := range []string{first, second} {
		s, err := stageExport(path, []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		staged = append(staged, s)
	}
	if err := os.Remove(staged[1].tmp); err != nil {
		t.Fatal(err)
	}
	err := commitExports(staged)
	if err == nil || !strings.Contains(err.Error(), "replaced "+first+", not replaced "+second+":") {
		t.Errorf("error: %v", err)
	}
}
