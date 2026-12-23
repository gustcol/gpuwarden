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

func TestScanExports(t *testing.T) {
	out := t.TempDir()
	dojo, or := filepath.Join(out, "dojo.json"), filepath.Join(out, "or.yaml")
	manifests := t.TempDir()
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\nspec: {hostIPC: true, containers: [{name: c, image: i}]}\n"
	if err := os.WriteFile(filepath.Join(manifests, "pod.yaml"), []byte(pod), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"--dir", manifests, "--defectdojo", dojo, "--openreports", or}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }

	// A lone pod leaves rules not judged. The refusal prints the flag that
	// accepts them, and that flag works.
	var code int
	said := stderrOf(t, func() { code = scan(args) })
	flag := regexp.MustCompile(`--accept-not-judged (GPW-[0-9,GPW-]+)`).FindStringSubmatch(said)
	if code != 1 || flag == nil || read(dojo) != "" {
		t.Fatalf("not judged: exit %d, file %q, said %q", code, read(dojo), said)
	}
	quietly := filepath.Join(out, "clean.json")
	if code := scan([]string{"--dir", "../../test/fixtures/good", "--defectdojo", quietly, "--fail-on", "critical"}); code != 3 {
		t.Fatalf("a refused export must not exit 0: exit %d", code)
	}
	args = append(args, "--accept-not-judged", flag[1])
	if code := scan(args); code != 1 || !strings.Contains(read(dojo), "Accepted as not judged") {
		t.Fatalf("accepted: exit %d", code)
	}
	if !strings.Contains(read(dojo), `"GPW-001"`) || !strings.Contains(read(or), "openreports.io/v1alpha1") {
		t.Fatal("exports not written")
	}

	// A file that cannot be read makes the scan incomplete. The earlier export
	// must not stay behind to be uploaded again.
	if err := os.WriteFile(filepath.Join(manifests, "broken.yaml"), []byte("a: ["), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{nil, {"--allow-skipped", "--fail-on", "critical"}} {
		scan(append(append([]string{}, args...), extra...))
		if _, err := os.Stat(dojo); !os.IsNotExist(err) {
			t.Fatalf("%v: DefectDojo file of an incomplete scan exists", extra)
		}
		if !strings.Contains(read(or), "input-files") {
			t.Fatalf("%v: OpenReports must show the unread file", extra)
		}
	}
	quiet := []string{"--dir", manifests, "--defectdojo", dojo, "--allow-skipped"}
	if err := os.Remove(filepath.Join(manifests, "pod.yaml")); err != nil {
		t.Fatal(err)
	}
	ns := "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: c, namespace: a}\n"
	if err := os.WriteFile(filepath.Join(manifests, "sa.yaml"), []byte(ns), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := scan(quiet); code != 3 {
		t.Fatalf("a refused export must not look like success: exit %d", code)
	}
	scan(append(quiet, "--defectdojo-partial"))
	if !strings.Contains(read(dojo), "close_old_findings=false") {
		t.Fatal("partial export not written")
	}

	// No objects at all: the old file goes too.
	if code := scan([]string{"--dir", t.TempDir(), "--defectdojo", dojo}); code != 3 {
		t.Fatalf("empty: exit %d", code)
	}
	if _, err := os.Stat(dojo); !os.IsNotExist(err) {
		t.Fatal("stale export after an empty scan")
	}
	// Somebody else's file is left alone when nothing is written.
	if err := os.WriteFile(dojo, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := scan([]string{"--dir", t.TempDir(), "--defectdojo", dojo}); code != 2 {
		t.Fatalf("a foreign file at the path: exit %d", code)
	}
	if read(dojo) != "{}" {
		t.Fatal("removed a file it did not write")
	}

	for _, flag := range []string{"--openreports", "--policyreport"} {
		if code := scan([]string{"--slurm-dir", "../../test/fixtures/slurm/bad", flag, or}); code != 2 {
			t.Fatalf("%s with slurm: exit %d", flag, code)
		}
	}
	slurm := filepath.Join(out, "slurm.json")
	scan([]string{"--slurm-dir", "../../test/fixtures/slurm/bad", "--defectdojo", slurm})
	if !strings.Contains(read(slurm), "Slurm") {
		t.Fatal("slurm export not written")
	}
}

// InfiniBand and UFM scans give reports like any other. OpenReports is for
// Kubernetes objects.
func TestFabricScansExportToDefectDojoOnly(t *testing.T) {
	for flag, dir := range map[string]string{"--fabric-dir": "../../test/fixtures/fabric/bad", "--ufm-dir": "../../test/fixtures/ufm/bad"} {
		if _, err := os.Stat(dir); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "d.json")
		scan([]string{flag, dir, "--defectdojo", out, "--defectdojo-partial"})
		if b, err := os.ReadFile(out); err != nil || !strings.Contains(string(b), `"vuln_id_from_tool"`) {
			t.Errorf("%s: no DefectDojo file: %v", flag, err)
		}
		for _, export := range []string{"--openreports", "--policyreport"} {
			if code := scan([]string{flag, dir, export, out + ".yaml"}); code != 2 {
				t.Errorf("%s with %s: exit %d", flag, export, code)
			}
		}
	}
}

func TestAcceptNotJudgedUsage(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.json")
	for name, args := range map[string][]string{
		"unknown rule":       {"--defectdojo", out, "--accept-not-judged", "GPW-320,GPW-999"},
		"not a rule":         {"--defectdojo", out, "--accept-not-judged", "all"},
		"without the export": {"--accept-not-judged", "GPW-320"},
	} {
		if code := scan(append([]string{"--dir", "../../test/fixtures/good"}, args...)); code != 2 {
			t.Errorf("%s: exit %d, want 2", name, code)
		}
	}
	// Rules of the other catalogues are known too.
	for _, id := range []string{"GPW-101", "GPW-201"} {
		if code := scan([]string{"--dir", "../../test/fixtures/good", "--defectdojo", out, "--accept-not-judged", id, "--defectdojo-partial"}); code == 2 {
			t.Errorf("%s: taken for unknown", id)
		}
	}
}

// stderrOf returns what f writes to standard error.
func stderrOf(t *testing.T, f func()) string {
	t.Helper()
	tmp, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer tmp.Close()
	old := os.Stderr
	os.Stderr = tmp
	defer func() { os.Stderr = old }()
	f()
	data, err := os.ReadFile(tmp.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
