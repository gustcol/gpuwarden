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

// --kubelet-config is refused with every saved source, not ignored.
func TestKubeletConfigWithSavedSources(t *testing.T) {
	dir := t.TempDir()
	for _, source := range []string{"--slurm-dir", "--fabric-dir", "--ufm-dir", "--nfs-dir", "--lustre-dir", "--nvlink-dir", "--bluefield-dir", "--libvirt-dir", "--proxmox-dir"} {
		args := []string{"scan", source, dir, "--kubelet-config", dir}
		code, _, errOut := capture(t, func() int { return run(args) })
		if code != 2 || !strings.Contains(errOut, "--kubelet-config goes with --dir or --live") {
			t.Errorf("%s: exit %d, %q", source, code, errOut)
		}
	}
}

// Two saved sources in one call are refused: none is dropped without a word.
// So are the tenant flags, which only a Kubernetes scan reads.
func TestSavedSourcesTogether(t *testing.T) {
	dir := t.TempDir()
	sources := []string{"--slurm-dir", "--fabric-dir", "--ufm-dir", "--nfs-dir", "--lustre-dir", "--nvlink-dir", "--bluefield-dir", "--libvirt-dir", "--proxmox-dir"}
	for i, one := range sources {
		for _, two := range append(sources[i+1:], "--tenant-label") {
			args := []string{"scan", one, dir, two, dir}
			if code, _, _ := capture(t, func() int { return run(args) }); code != 2 {
				t.Errorf("%s with %s: exit %d, want 2", one, two, code)
			}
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

// Saved output of aws fsx describe-file-systems goes through the same rule.
func TestScanLustreFSx(t *testing.T) {
	const bad, good = "../../test/fixtures/lustre/aws-bad", "../../test/fixtures/lustre/aws-good"
	code, out, _ := capture(t, func() int { return run([]string{"scan", "--lustre-dir", bad}) })
	if code != 1 || strings.Count(out, "GPW-083") < 3 || !strings.Contains(out, "fs-0123456789abcdef3") ||
		strings.Contains(out, "fs-0123456789abcdef4") {
		t.Errorf("bad: exit %d\n%s", code, out)
	}
	code, out, _ = capture(t, func() int { return run([]string{"scan", "--lustre-dir", good}) })
	if code != 0 || !strings.Contains(out, "which user IDs a client sends") {
		t.Errorf("good: exit %d\n%s", code, out)
	}
}

// A list of AWS without a Lustre file system has nothing to judge. It does not
// pass the rule, and a list that may not be whole is not judged.
func TestScanLustreFSxNone(t *testing.T) {
	for name, c := range map[string]struct {
		file, want string
		code       int
	}{
		"empty list":      {`{"FileSystems":[]}`, "nothing to check", 0},
		"other types":     {`{"FileSystems":[{"FileSystemId":"fs-1","FileSystemType":"ONTAP"}]}`, "nothing to check", 0},
		"cut list":        {`{"FileSystems":[],"NextToken":"a"}`, "NextToken", 3},
		"no key":          {`{}`, "no FileSystems list", 3},
		"empty file":      {"", "no FileSystems list", 3},
		"a plain array":   {"[]", "describe-file-systems", 3},
		"unknown type":    {`{"FileSystems":[{"FileSystemType":"FOO"}]}`, "not known", 3},
		"byte order mark": {"\xef\xbb\xbf" + `{"FileSystems":[]}`, "describe-file-systems", 3},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "list.json"), []byte(c.file), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := capture(t, func() int { return run([]string{"scan", "--lustre-dir", dir}) })
		if all := out + errOut; code != c.code || !strings.Contains(all, c.want) || strings.Contains(all, "nodemap.active") {
			t.Errorf("%s: exit %d\n%s", name, code, all)
		}
	}
}
