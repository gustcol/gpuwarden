// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestExportPaths(t *testing.T) {
	const bad = "../../test/fixtures/bad"
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	dir := t.TempDir()
	old := filepath.Join(dir, "old.json")
	if code := scan([]string{"--dir", bad, "--defectdojo", old, "--defectdojo-partial"}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	before := read(old)
	if before == "" {
		t.Fatal("nothing written")
	}

	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(old, link); err != nil {
		t.Skip(err)
	}
	folder := filepath.Join(dir, "folder.json")
	if err := os.Mkdir(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"defectdojo symlink":     {"--defectdojo", link},
		"defectdojo directory":   {"--defectdojo", folder},
		"openreports symlink":    {"--openreports", link},
		"openreports directory":  {"--openreports", folder},
		"policyreport symlink":   {"--policyreport", link},
		"policyreport directory": {"--policyreport", folder},
		"not .json":              {"--defectdojo", filepath.Join(dir, "r.txt")},
	} {
		if code := scan(append([]string{"--dir", bad}, args...)); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	if read(old) != before {
		t.Error("the file behind the symlink changed")
	}
	if code := scan([]string{"--dir", bad, "--defectdojo", filepath.Join(dir, "R.JSON"), "--defectdojo-partial"}); code != 1 {
		t.Errorf("upper case extension: exit %d", code)
	}

	// A new file replaces the old one and is never written over it in place.
	out, keep := filepath.Join(dir, "or.yaml"), filepath.Join(dir, "keep.yaml")
	scan([]string{"--dir", "../../test/fixtures/good", "--openreports", out})
	before = read(out)
	if err := os.Link(out, keep); err != nil {
		t.Skip(err)
	}
	scan([]string{"--dir", bad, "--openreports", out})
	if read(keep) != before || !strings.Contains(read(out), "openreports.io") {
		t.Error("written in place")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

func TestExportsOfALiveScanWithGaps(t *testing.T) {
	for name, c := range map[string]struct{ deny, discovery, rule string }{
		"refused statefulsets": {deny: "statefulsets", rule: "GPW-001"},
		"discovery timeout":    {discovery: "timeout", rule: "GPW-025"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeKubectl(t)
			t.Setenv("FAKE_DENY", c.deny)
			t.Setenv("FAKE_DISCOVERY", c.discovery)
			dir := t.TempDir()
			dojo, or := filepath.Join(dir, "d.json"), filepath.Join(dir, "or.yaml")
			polr := filepath.Join(dir, "polr.yaml")
			scan([]string{"--live", "--cli", "kubectl", "--fail-on", "critical", "--defectdojo", dojo, "--openreports", or, "--policyreport", polr})
			if _, err := os.Stat(dojo); !os.IsNotExist(err) {
				t.Error("DefectDojo file of an incomplete scan")
			}
			for _, path := range []string{or, polr} {
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, result := range strings.Split(string(data), "\n  - ") {
					if strings.Contains(result, `policy: "`+c.rule+`"`) {
						got = append(got, regexp.MustCompile(`result: "(\w+)"`).FindStringSubmatch(result)[1])
					}
				}
				if strings.Join(got, ",") != "error" {
					t.Errorf("%s is written to %s as %v, want error", c.rule, filepath.Base(path), got)
				}
			}
		})
	}
}
