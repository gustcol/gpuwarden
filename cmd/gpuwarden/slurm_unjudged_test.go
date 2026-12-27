// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// slurmCopy copies the current-good fixture, changing the config output.
func slurmCopy(t *testing.T, old, repl string) string {
	t.Helper()
	const src = "../../test/fixtures/slurm/current-good"
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			if err := os.CopyFS(filepath.Join(dst, e.Name()), os.DirFS(filepath.Join(src, e.Name()))); err != nil {
				t.Fatal(err)
			}
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "scontrol-show-config.txt" {
			if !strings.Contains(string(data), old) {
				t.Fatalf("fixture does not contain %q", old)
			}
			data = []byte(strings.Replace(string(data), old, repl, 1))
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func TestScanSlurmExitCodeForUnjudgedSettings(t *testing.T) {
	gap := slurmCopy(t, "PrivateData ", "PrivateDataX ")
	metrics := slurmCopy(t, "MetricsType ", "MetricsTypeX ")
	newer := slurmCopy(t, "= 26.11.1", "= 27.05.0")
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"a setting not judged", []string{"--slurm-dir", gap}, 3},
		{"accepted", []string{"--slurm-dir", gap, "--allow-skipped"}, 0},
		{"GPW-114 not judged", []string{"--slurm-dir", metrics}, 3},
		{"newer release, every line printed", []string{"--slurm-dir", newer}, 0},
	}
	for _, c := range cases {
		if got := scan(c.args); got != c.want {
			t.Errorf("%s: want exit %d, got %d", c.name, c.want, got)
		}
	}

	// A rule with both a gap and a release note is one partial series.
	out := filepath.Join(t.TempDir(), "m.prom")
	both := slurmCopy(t, "= 26.11.1", "= unknown")
	data, err := os.ReadFile(filepath.Join(both, "scontrol-show-config.txt"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "PrivateData ", "PrivateDataX ", 1)
	if err := os.WriteFile(filepath.Join(both, "scontrol-show-config.txt"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := scan([]string{"--slurm-dir", both, "--metrics", out}); got != 3 {
		t.Errorf("want exit 3, got %d", got)
	}
	prom, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`gpuwarden_rule_partial{command="scan",rule="GPW-109"} 1`,
		`gpuwarden_run_complete{command="scan"} 0`,
	} {
		if n := strings.Count(string(prom), want); n != 1 {
			t.Errorf("want %q once, got %d in:\n%s", want, n, prom)
		}
	}
}
