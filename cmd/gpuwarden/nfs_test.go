// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A list that was only partly read is incomplete, even without a finding.
func TestScanNFSPartlyRead(t *testing.T) {
	dir := t.TempDir()
	list := "/a\t192.0.2.1(sync,sec=krb5,rw,secure,root_squash,no_all_squash)\nexportfs: something\n"
	if err := os.WriteFile(filepath.Join(dir, "exportfs-v.txt"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := run([]string{"scan", "--nfs-dir", dir}); got != 3 {
		t.Errorf("exit %d, want 3", got)
	}
}

// What an admin host was let off is printed and written to the report.
func TestScanNFSExempted(t *testing.T) {
	const good = "../../test/fixtures/nfs/good"
	out := filepath.Join(t.TempDir(), "r.json")
	code, text, _ := capture(t, func() int { return run([]string{"scan", "--nfs-dir", good, "--json", out}) })
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	const want = "192.0.2.10 on /srv/nfs/backup"
	if code != 0 || !strings.Contains(text, want) || !strings.Contains(string(data), want) {
		t.Errorf("exit %d\n%s", code, text)
	}
}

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
