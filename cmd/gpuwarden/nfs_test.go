// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanNFSDir(t *testing.T) {
	const bad, good = "../../test/fixtures/nfs/bad", "../../test/fixtures/nfs/good"
	out := filepath.Join(t.TempDir(), "r.json")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"scan", "--nfs-dir", bad, "--json", out}, 1},
		{[]string{"scan", "--nfs-dir", good}, 0},
		{[]string{"scan", "--nfs-dir", t.TempDir()}, 3},
		{[]string{"scan", "--nfs-dir", t.TempDir(), "--allow-skipped"}, 0},
		{[]string{"scan", "--nfs-dir", good, "--dir", good}, 2},
		{[]string{"scan", "--nfs-dir", good, "--live"}, 2},
		{[]string{"scan", "--nfs-dir", good, "--slurm-dir", good}, 2},
		{[]string{"scan", "--nfs-dir", good, "--fabric-dir", good}, 2},
		{[]string{"scan", "--nfs-dir", good, "--ufm-dir", good}, 2},
		{[]string{"scan", "--nfs-dir", good, "--sarif", filepath.Join(t.TempDir(), "s.sarif")}, 2},
		{[]string{"scan", "--nfs-dir", good, "--rules", "../../pkg/rules/catalogue.yaml"}, 2},
		{[]string{"scan", "--nfs-dir", filepath.Join(good, "nothing")}, 2},
		{[]string{"scan", "--nfs-dir", good, "--openreports", filepath.Join(t.TempDir(), "o.yaml")}, 2},
		{[]string{"scan", "--nfs-dir", good, "--policyreport", filepath.Join(t.TempDir(), "p.yaml")}, 2},
	} {
		if got := run(c.args); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"platform": "nfs"`, "GPW-073", "GPW-077"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("report lacks %s", want)
		}
	}
}
