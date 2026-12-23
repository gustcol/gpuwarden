// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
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

	if code := scan(args); code != 1 {
		t.Fatalf("complete scan: exit %d", code)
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

	if code := scan([]string{"--slurm-dir", "../../test/fixtures/slurm/bad", "--openreports", or}); code != 2 {
		t.Fatalf("openreports with slurm: exit %d", code)
	}
	slurm := filepath.Join(out, "slurm.json")
	scan([]string{"--slurm-dir", "../../test/fixtures/slurm/bad", "--defectdojo", slurm})
	if !strings.Contains(read(slurm), "Slurm") {
		t.Fatal("slurm export not written")
	}
}
