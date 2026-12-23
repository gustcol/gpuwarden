//go:build unix

// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

const badFixtures = "../../test/fixtures/bad"

// Exports follow the umask like any file the user writes, and a file that
// exists keeps the mode it was given.
func TestExportModes(t *testing.T) {
	dir := t.TempDir()
	dojo, or := filepath.Join(dir, "d.json"), filepath.Join(dir, "or.yaml")
	args := []string{"--dir", badFixtures, "--platform", "kubernetes", "--defectdojo", dojo, "--defectdojo-partial", "--openreports", or}
	mode := func(p string) os.FileMode {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	defer syscall.Umask(syscall.Umask(0o077))
	scan(args)
	if mode(dojo) != 0o600 || mode(or) != 0o600 {
		t.Errorf("umask 077: %o %o", mode(dojo), mode(or))
	}
	syscall.Umask(0o022)
	if err := os.Chmod(or, 0o640); err != nil {
		t.Fatal(err)
	}
	scan(args)
	if mode(or) != 0o640 {
		t.Errorf("an existing file changed mode to %o", mode(or))
	}
}

func TestExportsOnlyReplaceTheirOwnFiles(t *testing.T) {
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	write := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run := func(extra ...string) int {
		return scan(append([]string{"--dir", badFixtures, "--platform", "kubernetes"}, extra...))
	}
	for name, c := range map[string]struct{ flag, content string }{
		"a json file":          {"--defectdojo", `{"mine":true}`},
		"a yaml file":          {"--openreports", "apiVersion: v1\nkind: Secret\n"},
		"a text file":          {"--openreports", "notes"},
		"somebody's report":    {"--openreports", "apiVersion: openreports.io/v1alpha1\nkind: Report\nmetadata: {name: x, labels: {}}\nsource: other\n"},
		"our OpenReports file": {"--policyreport", "apiVersion: openreports.io/v1alpha1\nkind: ClusterReport\nmetadata: {name: gpuwarden, labels: {app.kubernetes.io/managed-by: gpuwarden}}\nsource: gpuwarden\n"},
		"somebody's policies":  {"--policyreport", "apiVersion: wgpolicyk8s.io/v1alpha2\nkind: PolicyReport\nmetadata: {name: x}\nresults: [{source: kyverno, policy: p}]\n"},
		"ours plus a secret":   {"--openreports", "apiVersion: openreports.io/v1alpha1\nkind: ClusterReport\nmetadata: {name: gpuwarden, labels: {app.kubernetes.io/managed-by: gpuwarden}}\nsource: gpuwarden\n---\nkind: Secret\n"},
		"a json report of us":  {"--defectdojo", `{"tool":{"name":"gpuwarden"},"findings":[]}`},
	} {
		p := path("foreign.json")
		write(p, c.content)
		if code := run(c.flag, p); code != 2 || read(p) != c.content {
			t.Errorf("%s: exit %d, content %q", name, code, read(p))
		}
	}
	// Our own earlier files and empty ones are replaced.
	dojo, or, polr := path("d.json"), path("or.yaml"), path("polr.yaml")
	write(or, "")
	for range 2 {
		if code := run("--defectdojo", dojo, "--defectdojo-partial", "--openreports", or, "--policyreport", polr); code != 1 {
			t.Fatalf("own files: exit %d", code)
		}
	}
	// One path cannot hold two outputs, however it is spelled.
	same := path("same.json")
	for _, other := range []string{"--openreports", "--policyreport", "--json", "--html"} {
		if code := run("--defectdojo", same, other, dir+"/./same.json"); code != 2 {
			t.Errorf("--defectdojo and %s on one file: exit %d", other, code)
		}
		if _, err := os.Stat(same); err == nil {
			t.Errorf("%s: something was written", other)
			_ = os.Remove(same)
		}
	}
	for _, other := range []string{"--openreports", "--json"} {
		if code := run("--policyreport", same, other, same); code != 2 {
			t.Errorf("--policyreport and %s on one file: exit %d", other, code)
		}
	}
	if err := os.Link(or, path("hard.json")); err == nil {
		if code := run("--defectdojo", path("hard.json"), "--openreports", or); code != 2 {
			t.Errorf("two names of one file: exit %d", code)
		}
	}
}
