// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportCommandWithVerify(t *testing.T) {
	dir := t.TempDir()
	scanJSON := filepath.Join(dir, "scan.json")
	if code := scan([]string{"--dir", "../../test/fixtures/gpu-inventory", "--json", scanJSON, "--allow-skipped", "--fail-on", "critical"}); code != 0 {
		t.Fatalf("scan exit %d", code)
	}
	verifyJSON := filepath.Join(dir, "verify.json")
	body := `{"schemaVersion":"1","tool":{"name":"gpuwarden","version":"t"},"cli":"oc","platform":"openshift","runId":"r1","node":"","kept":false,
"startedAt":"2026-01-01T00:00:00Z","finishedAt":"2026-01-01T00:01:00Z","summary":{"pass":0,"leak":1,"inconclusive":0},"exitCode":1,
"probes":[{"id":"B1","name":"gpu-memory","verdict":"LEAK","reason":"reader saw the marker","isolated":{"outcome":"FOUND","detail":"marker","namespaces":[],"node":"n"}}]}`
	if err := os.WriteFile(verifyJSON, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.html")
	if code := renderReport([]string{"--from", scanJSON, "--verify", verifyJSON, "--html", out}); code != 0 {
		t.Fatalf("report exit %d", code)
	}
	page, _ := os.ReadFile(out)
	for _, want := range []string{"GPU inventory", "gpu-timeslice", "Probe results", "reader saw the marker"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if code := renderReport([]string{"--from", scanJSON, "--verify", filepath.Join(dir, "none.json"), "--html", out}); code != 2 {
		t.Errorf("missing verify file: want exit 2, got %d", code)
	}
}
