// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanUFMDir(t *testing.T) {
	const bad, good = "../../test/fixtures/ufm/bad", "../../test/fixtures/ufm/good"
	out := filepath.Join(t.TempDir(), "r.json")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"scan", "--ufm-dir", bad, "--json", out}, 1},
		{[]string{"scan", "--ufm-dir", good}, 0},
		{[]string{"scan", "--ufm-dir", t.TempDir()}, 3},
		{[]string{"scan", "--ufm-dir", t.TempDir(), "--allow-skipped"}, 0},
		{[]string{"scan", "--ufm-dir", good, "--dir", good}, 2},
		{[]string{"scan", "--ufm-dir", good, "--slurm"}, 2},
		{[]string{"scan", "--ufm-dir", good, "--fabric-dir", good}, 2},
		{[]string{"scan", "--ufm-dir", filepath.Join(good, "nothing")}, 2},
	} {
		if got := run(c.args); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
	if st, err := os.Stat(out); err != nil || st.Size() == 0 {
		t.Errorf("no JSON report: %v", err)
	}
}

func TestCollectUFMUsage(t *testing.T) {
	t.Setenv("GPUWARDEN_UFM_TOKEN", "")
	out := filepath.Join(t.TempDir(), "out")
	for _, args := range [][]string{
		{"collect-ufm"},
		{"collect-ufm", "--url", "https://ufm.invalid"},
		{"collect-ufm", "--url", "https://ufm.invalid", "--out", out},
		{"collect-ufm", "--url", "http://ufm.invalid", "--out", out},
		{"collect-ufm", "--url", "https://ufm.invalid", "--out", out, "extra"},
	} {
		if got := run(args); got != 2 {
			t.Errorf("%v: exit %d, want 2", args, got)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the folder was created by a run that could not start")
	}
}
