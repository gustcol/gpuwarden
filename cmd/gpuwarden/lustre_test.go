// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanLustreDir(t *testing.T) {
	const bad, good = "../../test/fixtures/lustre/bad", "../../test/fixtures/lustre/good"
	out := filepath.Join(t.TempDir(), "r.json")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"scan", "--lustre-dir", bad, "--json", out}, 1},
		{[]string{"scan", "--lustre-dir", good}, 0},
		{[]string{"scan", "--lustre-dir", t.TempDir()}, 3},
		{[]string{"scan", "--lustre-dir", t.TempDir(), "--allow-skipped"}, 0},
		{[]string{"scan", "--lustre-dir", good, "--dir", good}, 2},
		{[]string{"scan", "--lustre-dir", good, "--live"}, 2},
		{[]string{"scan", "--lustre-dir", good, "--nfs-dir", good}, 2},
		{[]string{"scan", "--lustre-dir", good, "--fabric-dir", good}, 2},
		{[]string{"scan", "--lustre-dir", good, "--sarif", filepath.Join(t.TempDir(), "s.sarif")}, 2},
		{[]string{"scan", "--lustre-dir", good, "--rules", "../../pkg/rules/catalogue.yaml"}, 2},
		{[]string{"scan", "--lustre-dir", filepath.Join(good, "nothing")}, 2},
		{[]string{"scan", "--lustre-dir", good, "--policyreport", filepath.Join(t.TempDir(), "p.yaml")}, 2},
	} {
		if got := run(c.args); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"platform": "lustre"`, "GPW-083", "GPW-084"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("report lacks %s", want)
		}
	}
}

// The messages of an NFS scan read as before.
func TestSavedScanMessages(t *testing.T) {
	const nfs, lustre = "../../test/fixtures/nfs/good", "../../test/fixtures/lustre/good"
	out := filepath.Join(t.TempDir(), "o")
	for want, args := range map[string][]string{
		"does not take an NFS scan":                                 {"scan", "--nfs-dir", nfs, "--policyreport", out},
		"does not take a Lustre scan":                               {"scan", "--lustre-dir", lustre, "--policyreport", out},
		"InfiniBand or an NFS server has no file":                   {"scan", "--nfs-dir", nfs, "--sarif", out},
		"a finding from a Lustre server has no file and line to po": {"scan", "--lustre-dir", lustre, "--sarif", out},
	} {
		if _, _, errOut := capture(t, func() int { return run(args) }); !strings.Contains(errOut, want) {
			t.Errorf("%v: want %q in %q", args, want, errOut)
		}
	}
}
