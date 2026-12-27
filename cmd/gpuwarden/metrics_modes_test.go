// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// copyWithout copies a fixture folder, leaving out one file.
func copyWithout(t *testing.T, src, skip string) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := os.CopyFS(filepath.Join(dir, e.Name()), os.DirFS(filepath.Join(src, e.Name()))); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if e.Name() == skip {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Every scan mode writes --metrics on the same runs, so a mode that is added
// later belongs in this table.
func TestEveryScanModeWritesMetrics(t *testing.T) {
	// A folder with one file that can be read and one that can't.
	partDir := t.TempDir()
	for name, body := range map[string]string{
		"ok.yaml":     "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: a\n",
		"broken.yaml": "kind: [\n",
	} {
		if err := os.WriteFile(filepath.Join(partDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range []struct {
		flag, bad, good, partial string
	}{
		{"--dir", "../../test/fixtures/bad", "../../test/fixtures/good", partDir},
		{"--slurm-dir", "../../test/fixtures/slurm/bad", "../../test/fixtures/slurm/good",
			copyWithout(t, "../../test/fixtures/slurm/good", "scontrol-show-node.txt")},
		{"--fabric-dir", "../../test/fixtures/fabric/bad", "../../test/fixtures/fabric/good",
			copyWithout(t, "../../test/fixtures/fabric/good", "opensm.conf")},
		{"--ufm-dir", "../../test/fixtures/ufm/bad", "../../test/fixtures/ufm/good",
			copyWithout(t, "../../test/fixtures/ufm/good", "ufm-smconf.json")},
	} {
		t.Run(strings.TrimPrefix(m.flag, "--"), func(t *testing.T) {
			noFolder := filepath.Join(t.TempDir(), "missing", "out")
			for _, c := range []struct {
				name     string
				args     []string
				codes    []int
				complete string
				findings bool // the file may hold counts
			}{
				{"findings", []string{m.flag, m.bad, "--allow-skipped"}, []int{1}, "", true},
				{"clean", []string{m.flag, m.good}, []int{0}, "1", true},
				{"nothing to read", []string{m.flag, t.TempDir()}, []int{3}, "0", true},
				{"partly read", []string{m.flag, m.partial, "--fail-on", "critical"}, []int{3}, "0", true},
				{"partly read, accepted", []string{m.flag, m.partial, "--allow-skipped", "--fail-on", "critical"}, []int{0}, "0", true},
				{"report not written", []string{m.flag, m.good, "--json", noFolder}, []int{2}, "0", true},
				{"no such folder", []string{m.flag, noFolder}, []int{2}, "0", false},
				{"bad severity", []string{m.flag, m.good, "--fail-on", "bogus"}, []int{2}, "0", false},
				{"two sources", []string{m.flag, m.good, "--live"}, []int{2}, "0", false},
			} {
				path := filepath.Join(t.TempDir(), "scan.prom")
				code, _, errOut := capture(t, func() int {
					return run(append([]string{"scan", "--metrics", path}, c.args...))
				})
				if !slices.Contains(c.codes, code) {
					t.Errorf("%s: exit %d, want %v: %s", c.name, code, c.codes, errOut)
				}
				data, err := os.ReadFile(path)
				if err != nil {
					t.Errorf("%s: no metrics file", c.name)
					continue
				}
				out := string(data)
				if c.complete != "" && !strings.Contains(out, `gpuwarden_run_complete{command="scan"} `+c.complete) {
					t.Errorf("%s: run_complete is not %s:\n%s", c.name, c.complete, out)
				}
				if c.name == "findings" && !strings.Contains(out, `gpuwarden_findings{command="scan",rule="GPW-`) {
					t.Errorf("%s: no finding series:\n%s", c.name, out)
				}
				if !c.findings && strings.Contains(out, "gpuwarden_findings") {
					t.Errorf("%s: a run that failed reports findings:\n%s", c.name, out)
				}
				checkLabels(t, out)
			}
			// A clean scan whose metrics can't be written is not clean.
			code, _, errOut := capture(t, func() int {
				return run([]string{"scan", m.flag, m.good, "--metrics", noFolder})
			})
			if code != 2 || !strings.Contains(errOut, "metrics") {
				t.Errorf("unwritable metrics: exit %d, %q", code, errOut)
			}
		})
	}
}
