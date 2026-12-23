// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A network type that is not modeled is said, in the text and the JSON report,
// and does not change the exit code.
func TestScanSaysWhatItDidNotJudgeOnNetworks(t *testing.T) {
	dir := t.TempDir()
	manifest := `apiVersion: v1
kind: Namespace
metadata: {name: team-a, labels: {pod-security.kubernetes.io/enforce: restricted}}
---
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: sw, namespace: team-a}
spec: {config: '{"type":"ovs","bridge":"br1"}'}
`
	if err := os.WriteFile(filepath.Join(dir, "net.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "report.json")
	code, out, errOut := capture(t, func() int {
		return run([]string{"scan", "--dir", dir, "--fail-on", "critical", "--json", report})
	})
	if code != 0 || !strings.Contains(out, "Settings not judged") || !strings.Contains(out, "ovs (team-a/sw)") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
	b, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	notes := string(b)[strings.Index(string(b), `"notes"`)+1:]
	if !strings.Contains(notes, `"not-judged"`) {
		t.Errorf("no note in the report:\n%s", b)
	}
}
