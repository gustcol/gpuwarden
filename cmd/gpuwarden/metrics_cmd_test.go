// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func readMetrics(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func has(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(out, l) {
			t.Errorf("missing %q in:\n%s", l, out)
		}
	}
}

// Only these label names may appear, plus tenant_namespace when asked for.
func checkLabels(t *testing.T, out string, extra ...string) {
	t.Helper()
	allowed := map[string]bool{"command": true, "rule": true, "severity": true}
	for _, e := range extra {
		allowed[e] = true
	}
	for _, line := range strings.Split(out, "\n") {
		open := strings.IndexByte(line, '{')
		if open < 0 || strings.HasPrefix(line, "#") {
			continue
		}
		for _, pair := range strings.Split(line[open+1:strings.LastIndexByte(line, '}')], `",`) {
			if name, _, _ := strings.Cut(pair, "="); !allowed[name] {
				t.Errorf("label %q in %s", name, line)
			}
		}
	}
}

func scanMetrics(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scan.prom")
	code, _, errOut := capture(t, func() int { return run(append([]string{"scan", "--metrics", path}, args...)) })
	return code, readMetrics(t, path), errOut
}

func TestScanMetrics(t *testing.T) {
	code, out, _ := scanMetrics(t, "--dir", "../../test/fixtures/bad")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	has(t, out, `gpuwarden_findings{command="scan",rule="GPW-001",severity="critical"} `,
		`gpuwarden_run_complete{command="scan"} 1`, "gpuwarden_last_run_timestamp_seconds")
	checkLabels(t, out)
	// Nothing from the manifests: no namespace, pod or resource name.
	for _, private := range []string{"tenant-", "host-namespaces", "fixtures"} {
		if strings.Contains(out, private) {
			t.Errorf("%q leaked into the metrics", private)
		}
	}
}

func TestScanMetricsNamespacesOptIn(t *testing.T) {
	_, out, _ := scanMetrics(t, "--dir", "../../test/fixtures/bad", "--metrics-namespaces")
	has(t, out, `tenant_namespace="tenant-bad"`)
	checkLabels(t, out, "tenant_namespace")
	if strings.Contains(out, "host-namespaces") {
		t.Error("pod name leaked")
	}
	code, _, errOut := capture(t, func() int {
		return run([]string{"scan", "--dir", "../../test/fixtures/good", "--metrics-namespaces"})
	})
	if code != 2 || !strings.Contains(errOut, "--metrics") {
		t.Errorf("exit %d, %q", code, errOut)
	}
}

func TestCleanScanWritesZeros(t *testing.T) {
	code, out, _ := scanMetrics(t, "--dir", "../../test/fixtures/good")
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	has(t, out, `gpuwarden_findings{command="scan",rule="GPW-001",severity="critical"} 0`, `gpuwarden_run_complete{command="scan"} 1`)
}

func TestIncompleteScanIsNeverComplete(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// No objects at all.
	code, out, _ := scanMetrics(t, "--dir", dir)
	if code != 3 {
		t.Errorf("empty: exit %d", code)
	}
	has(t, out, `gpuwarden_run_complete{command="scan"} 0`)
	// One file cannot be read: the rules saw part of the input, so no rule
	// may claim zero. --allow-skipped changes the exit code, not the metric.
	write("ok.yaml", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: a\n")
	write("broken.yaml", "kind: [\n")
	_, out, _ = scanMetrics(t, "--dir", dir, "--allow-skipped")
	has(t, out, `gpuwarden_run_complete{command="scan"} 0`)
	if strings.Contains(out, "} 0\ngpuwarden_findings") || strings.Contains(out, `severity="critical"} 0`) {
		t.Errorf("zero series for a partly read input:\n%s", out)
	}
}

func TestFailedScanIsNeverClean(t *testing.T) {
	for _, args := range [][]string{
		{"--dir", "/does/not/exist"},
		{"--dir", "x", "--live"},
		{"--dir", "../../test/fixtures/good", "--fail-on", "bogus"},
		{"--slurm-dir", "/does/not/exist"},
	} {
		code, out, _ := scanMetrics(t, args...)
		if code == 0 {
			t.Errorf("%v: exit 0", args)
		}
		has(t, out, `gpuwarden_run_complete{command="scan"} 0`)
		if strings.Contains(out, "gpuwarden_findings") {
			t.Errorf("%v: a run that failed reports findings:\n%s", args, out)
		}
	}
}

func TestSlurmScanMetrics(t *testing.T) {
	code, out, _ := scanMetrics(t, "--slurm-dir", "../../test/fixtures/slurm/bad")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	has(t, out, `rule="GPW-1`, `gpuwarden_run_complete{command="scan"} `)
	checkLabels(t, out)
}

func TestMetricsWriteFailureIsNotClean(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "missing", "scan.prom")
	for _, c := range []struct {
		dir  string
		want int
	}{{"good", 2}, {"bad", 1}} {
		code, out, errOut := capture(t, func() int {
			return run([]string{"scan", "--dir", "../../test/fixtures/" + c.dir, "--metrics", bad})
		})
		if code != c.want || !strings.Contains(errOut, "metrics") {
			t.Errorf("%s: exit %d, stderr %q", c.dir, code, errOut)
		}
		if c.dir == "bad" && !strings.Contains(out, "GPW-001") {
			t.Error("findings were not printed")
		}
	}
}

func TestAnomalyMetrics(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	zero, fb, util := 0, 900.0, 50.0
	recs := []telemetry.Record{
		{SchemaVersion: "1", Type: telemetry.TypePod, Time: now, Node: "secret-node", Namespace: "tenant-a", Pod: "secret-pod", GPURequest: &zero},
		{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Time: now, Node: "secret-node", Namespace: "tenant-a", Pod: "secret-pod", FBUsedMiB: &fb, GPUUtilPercent: &util},
	}
	path := filepath.Join(t.TempDir(), "anomaly.prom")
	var lines []byte
	for _, rec := range recs {
		b, _ := json.Marshal(rec)
		lines = append(append(lines, b...), '\n')
	}
	in := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(in, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := capture(t, func() int {
		return run([]string{"anomaly", "--in", in, "--metrics", path})
	})
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	out := readMetrics(t, path)
	// No process records and too few samples for a baseline: incomplete.
	has(t, out, `gpuwarden_findings{command="anomaly",rule="ANM-001",severity="high"} 1`,
		`gpuwarden_rule_not_evaluated{command="anomaly",rule="ANM-002"} 1`,
		`gpuwarden_rule_not_evaluated{command="anomaly",rule="ANM-003"} 1`,
		`gpuwarden_run_complete{command="anomaly"} 0`)
	checkLabels(t, out)
	if strings.Contains(out, "secret") || strings.Contains(out, "tenant-a") {
		t.Errorf("private value:\n%s", out)
	}
	if strings.Contains(out, `rule="ANM-002",severity`) {
		t.Error("a rule that was not evaluated reports a count")
	}
	// Unreadable input.
	code, _, _ = capture(t, func() int {
		return run([]string{"anomaly", "--in", "/does/not/exist", "--metrics", path})
	})
	if code != 2 {
		t.Errorf("exit %d", code)
	}
	has(t, readMetrics(t, path), `gpuwarden_run_complete{command="anomaly"} 0`)
}

func TestCorrelateMetrics(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s2-obvious")
	path := filepath.Join(t.TempDir(), "correlate.prom")
	_, _, _ = correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows,
		"--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]", "--metrics", path)
	out := readMetrics(t, path)
	has(t, out, `command="correlate",rule="XLR-002"`, "gpuwarden_run_complete")
	checkLabels(t, out)

	// Only one layer: rules are not evaluated, never clean.
	code, _, _ := correlateCode(t, "--sacct", sacct, "--metrics", path, "--allow-skipped")
	out = readMetrics(t, path)
	has(t, out, `gpuwarden_run_complete{command="correlate"} 0`)
	if code == 0 && !strings.Contains(out, "gpuwarden_rule_not_evaluated") {
		t.Errorf("exit 0 with no rule marked:\n%s", out)
	}
	// A usage error after --metrics was given.
	code, _, _ = correlateCode(t, "--metrics", path)
	if code != 2 {
		t.Errorf("exit %d", code)
	}
	has(t, readMetrics(t, path), `gpuwarden_run_complete{command="correlate"} 0`)
}

func TestExporterUsage(t *testing.T) {
	code, _, errOut := capture(t, func() int { return run([]string{"exporter"}) })
	if code != 2 || !strings.Contains(errOut, "--file") {
		t.Errorf("exit %d, %q", code, errOut)
	}
}
