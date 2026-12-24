// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A scan that lost the pods part way reports the other kinds and is never
// clean, also with --allow-skipped.
func TestScanWithACutListOfPods(t *testing.T) {
	dir := cutPodsCLI(t)
	for _, extra := range [][]string{nil, {"--allow-skipped"}} {
		out := filepath.Join(dir, "report.json")
		code := run(append([]string{"scan", "--live", "--cli=kubectl", "--json", out}, extra...))
		if code != 3 {
			t.Errorf("%v: exit %d", extra, code)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "not-collected") || strings.Contains(string(data), `"inventory"`) {
			t.Errorf("%v: the report does not say what is missing", extra)
		}
		// The rules say it themselves, nothing is added.
		if strings.Contains(string(data), "no pod is in this scan") {
			t.Errorf("%v: the default catalogue got an extra note", extra)
		}
	}
}

// A catalogue with no rule that reads pods must not make the loss of them look
// like a complete run.
func TestCutListOfPodsWithoutAPodRule(t *testing.T) {
	dir := cutPodsCLI(t)
	file := func(name string) string { return filepath.Join(dir, name) }
	const catalogue = `rules:
  - id: GPW-021
    title: Binding grants cluster-admin to a broad group
    severity: critical
    check: broad-admin-binding
    controls: ["tenant-isolation/rbac"]
    remediation: Remove the binding.
`
	if err := os.WriteFile(file("rules.yaml"), []byte(catalogue), 0o600); err != nil {
		t.Fatal(err)
	}
	outputs := []string{"report.json", "report.html", "ocsf.jsonl", "policy.yaml"}
	code := run([]string{"scan", "--live", "--cli=kubectl", "--rules", file("rules.yaml"), "--allow-skipped",
		"--metrics", file("scan.prom"), "--json", file(outputs[0]), "--html", file(outputs[1]),
		"--ocsf", file(outputs[2]), "--policyreport", file(outputs[3])})
	if code != 3 {
		t.Errorf("exit %d", code)
	}
	metrics, err := os.ReadFile(file("scan.prom"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(metrics), `gpuwarden_run_complete{command="scan"} 0`) {
		t.Errorf("the run counts as complete:\n%s", metrics)
	}
	for _, name := range outputs {
		data, err := os.ReadFile(file(name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "could not read Pod") {
			t.Errorf("%s does not say that the pods are missing", name)
		}
	}
}

// cutPodsCLI puts a kubectl on PATH whose second page of pods fails.
func cutPodsCLI(t *testing.T) string {
	t.Helper()
	const script = `#!/bin/sh
for a in "$@"; do
  case "$a" in
    config) printf 'https://10.0.0.1:6443'; exit 0 ;;
    --raw=/version) echo '{"gitVersion":"v1.34.0"}'; exit 0 ;;
    --raw=/apis/security*) echo 'Error from server (NotFound): none' >&2; exit 1 ;;
    *pods?limit=500) echo '{"kind":"PodList","metadata":{"continue":"x"},"items":[{"metadata":{"name":"p","namespace":"t"},"spec":{"hostPID":true}}]}'; exit 0 ;;
    *continue=x) echo 'Error from server (InternalError): broke' >&2; exit 1 ;;
    --raw=*) echo 'error: unknown flag: --raw' >&2; exit 1 ;;
  esac
done
echo '{"kind":"List","items":[]}'
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}
