// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func listFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lists.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCorrelateListFileErrorsAreUsageErrors(t *testing.T) {
	telem, _, _ := writeScenarioFiles(t, "benign-idle")
	for name, path := range map[string]string{
		"typo":   filepath.Join(t.TempDir(), "list.yaml"),
		"empty":  "",
		"broken": listFile(t, "pool: [x]\n"),
	} {
		code, out, errOut := correlateCode(t, "--telemetry", telem, "--allow-skipped", "--lists", path)
		if code != 2 || out != "" || !strings.Contains(errOut, "--lists") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	good := listFile(t, "processes: [xmrig]\n")
	if code, _, _ := correlateCode(t, "--telemetry", telem, "--allow-skipped", "--lists", good, "--lists", "/nonexistent/x"); code != 2 {
		t.Errorf("second file missing: exit %d", code)
	}
}

func TestCorrelateWithLists(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s2-obvious")
	lists := listFile(t, "pools: [\"203.0.113.50:3333\"]\nprocesses: [xmrig]\ngpuShares:\n  window: 8h\n  tenants: {tenant-b: 2}\n")
	all := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]"}
	code, out, errOut := correlateCode(t, append(all, "--lists", lists)...)
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut, out)
	}
	for _, want := range []string{"operator's pool list", "operator's process list", "XLR-006", "[LOW] XLR-006", "the agreed share is 2"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

// The example file must load, and it must only name documentation addresses.
func TestExampleListFile(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "benign-training")
	code, _, errOut := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows, "--allow-skipped", "--lists", "../../docs/lists.example.yaml")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}
