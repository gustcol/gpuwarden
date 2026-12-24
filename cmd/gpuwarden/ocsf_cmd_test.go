// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ocsfLines reads an export: one JSON object on each line. Empty when there is
// no file.
func ocsfLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []map[string]any
	for _, line := range strings.SplitAfter(string(data), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil || !strings.HasSuffix(line, "\n") {
			t.Fatalf("%s: not one object per line: %v", path, err)
		}
		out = append(out, e)
	}
	return out
}

func ocsfUIDs(events []map[string]any) string {
	var b strings.Builder
	for _, e := range events {
		info, _ := e["finding_info"].(map[string]any)
		uid, _ := info["uid"].(string)
		b.WriteString(uid + "\n")
	}
	return b.String()
}

func TestScanOCSFWithARefusedList(t *testing.T) {
	fakeKubectl(t)
	t.Setenv("FAKE_DENY", "statefulsets")
	path := filepath.Join(t.TempDir(), "o.jsonl")
	if code := scan([]string{"--live", "--cli", "kubectl", "--fail-on", "critical", "--ocsf", path}); code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	uids := ocsfUIDs(ocsfLines(t, path))
	if !strings.Contains(uids, "gpuwarden/error/GPW-001\n") || strings.Contains(uids, "gpuwarden/pass/GPW-001\n") {
		t.Errorf("a rule whose input was refused:\n%s", uids)
	}
}

func TestScanOCSFEmptyInputAndOwnFile(t *testing.T) {
	out := t.TempDir()
	path := filepath.Join(out, "o.jsonl")
	if code := scan([]string{"--dir", "../../test/fixtures/bad", "--ocsf", path}); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if n := len(ocsfLines(t, path)); n < 10 {
		t.Fatalf("%d events", n)
	}
	// A run over nothing replaces the file and says nothing was checked.
	if code := scan([]string{"--dir", t.TempDir(), "--ocsf", path}); code != 3 {
		t.Fatalf("empty: exit %d, want 3", code)
	}
	if uids := ocsfUIDs(ocsfLines(t, path)); uids != "gpuwarden/error/input-objects\ngpuwarden/run/scan\n" {
		t.Errorf("empty input: %q", uids)
	}
	// Another file is never replaced, and one path takes one output.
	mine := filepath.Join(out, "mine")
	if err := os.WriteFile(mine, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--ocsf", mine}, {"--ocsf", path, "--json", path}, {"--ocsf", path, "--openreports", path}, {"--ocsf", path, "--metrics", path}} {
		if code := scan(append([]string{"--dir", "../../test/fixtures/good"}, args...)); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if b, _ := os.ReadFile(mine); string(b) != "keep me\n" {
		t.Error("another file was replaced")
	}
}

func TestSlurmScanOCSF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "o.jsonl")
	scan([]string{"--slurm-dir", "../../test/fixtures/slurm/bad", "--ocsf", path})
	if len(ocsfLines(t, path)) == 0 {
		t.Error("no events")
	}
}

func TestAnomalyOCSF(t *testing.T) {
	dir := t.TempDir()
	in, path := filepath.Join(dir, "t.jsonl"), filepath.Join(dir, "o.jsonl")
	rec := `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpuRequest":0}
{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpu":"0","gpuUtilPercent":50}
`
	if err := os.WriteFile(in, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) int {
		code, _, _ := capture(t, func() int { return runAnomaly(args) })
		return code
	}
	if code := run("--in", in, "--ocsf", path); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if es := ocsfLines(t, path); len(es) == 0 || es[0]["class_uid"] != 2004.0 || !strings.HasPrefix(ocsfUIDs(es), "v1:") {
		t.Errorf("events: %v", es)
	}
	run("--in", in, "--ignore-namespaces", "a", "--ocsf", path)
	if es := ocsfLines(t, path); !strings.Contains(ocsfUIDs(es), "gpuwarden/not_judged/") {
		t.Errorf("a skipped namespace does not show: %v", es)
	}
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run("--in", empty, "--ocsf", path); code != 3 {
		t.Fatalf("empty: exit %d", code)
	}
	if es := ocsfLines(t, path); !strings.Contains(ocsfUIDs(es), "gpuwarden/not_judged/records\n") ||
		!strings.Contains(ocsfUIDs(es), "gpuwarden/not_evaluated/ANM-001\n") {
		t.Errorf("empty input: %v", es)
	}
	// A run that fails leaves no events of an earlier one behind.
	if code := run("--in", filepath.Join(dir, "missing"), "--ocsf", path); code != 2 {
		t.Fatalf("missing: exit %d", code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the file of an earlier run is still there")
	}
	if code := run("--in", in, "--ocsf", in); code != 2 {
		t.Errorf("output over input: exit %d", code)
	}
}

func TestCorrelateOCSF(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s3-obvious")
	path := filepath.Join(t.TempDir(), "o.jsonl")
	code, _, errOut := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring", "--ocsf", path)
	if code != 3 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	es := ocsfLines(t, path)
	if uids := ocsfUIDs(es); !strings.Contains(uids, "v1:") || !strings.Contains(uids, "gpuwarden/degraded/XLR-005") {
		t.Errorf("uids:\n%s", uids)
	}
	code, _, _ = correlateCode(t, "--telemetry", filepath.Join(t.TempDir(), "missing"), "--ocsf", path)
	if code != 3 || !strings.Contains(ocsfUIDs(ocsfLines(t, path)), "gpuwarden/not_evaluated/XLR-001") {
		t.Errorf("unreadable input: exit %d, %s", code, ocsfUIDs(ocsfLines(t, path)))
	}
	if code, _, _ = correlateCode(t, "--telemetry", telem, "--ocsf", path, "--json", path); code != 2 {
		t.Errorf("one path for two outputs: exit %d", code)
	}
}

// A recording with only the pod inventory and DCGM leaves rules that need
// process records without an input. The file must say so, and a run that found
// nothing must not leave an empty file.
func TestAnomalyOCSFSaysWhichRulesDidNotRun(t *testing.T) {
	dir := t.TempDir()
	in, path := filepath.Join(dir, "t.jsonl"), filepath.Join(dir, "o.jsonl")
	rec := `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpuRequest":1}
{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpu":"0","gpuUtilPercent":50}
`
	if err := os.WriteFile(in, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := capture(t, func() int { return runAnomaly([]string{"--in", in, "--ocsf", path}) })
	uids := ocsfUIDs(ocsfLines(t, path))
	for _, want := range []string{"gpuwarden/run/anomaly\n", "gpuwarden/not_evaluated/ANM-002\n", "gpuwarden/not_evaluated/ANM-006\n", "gpuwarden/not_evaluated/ANM-003\n"} {
		if code != 0 || !strings.Contains(uids, want) {
			t.Errorf("exit %d, no %q in:\n%s", code, want, uids)
		}
	}
}

// The file gives the same reasons as the text for what the idle GPU and driver
// fault rules did not judge, and does not blame missing records.
func TestAnomalyOCSFSaysWhyIdleAndFaultsWereNotJudged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "o.jsonl")
	short := `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpuRequest":1}
{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpu":"0","gpuUtilPercent":50}
`
	var noSamples string
	for _, at := range []string{"12:00", "12:02"} {
		noSamples += `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T` + at + `:00Z","node":"n","namespace":"t","pod":"p","gpuRequest":1}` + "\n"
	}
	for name, c := range map[string]struct {
		in   string
		args []string
		want []string
	}{
		"too short":  {short, nil, []string{"gpuwarden/not_evaluated/ANM-008", "A shorter recording cannot show an idle pod", "no Xid value"}},
		"no samples": {noSamples, []string{"--idle-after", "1m"}, []string{"gpuwarden/not_judged/ANM-008/samples", "utilization samples are missing for 1 pod(s)"}},
	} {
		if code, _, errOut := anomalyOn(t, c.in, append(c.args, "--ocsf", path)...); code != 0 {
			t.Fatalf("%s: exit %d, %s", name, code, errOut)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(string(data), want) {
				t.Errorf("%s: no %q in:\n%s", name, want, data)
			}
		}
	}
}

// Correlate says that it ran, and that the share rule needs --lists.
func TestCorrelateOCSFRunRecord(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "benign-idle")
	path := filepath.Join(t.TempDir(), "o.jsonl")
	correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]", "--ocsf", path)
	uids := ocsfUIDs(ocsfLines(t, path))
	for _, want := range []string{"gpuwarden/run/correlate\n", "gpuwarden/not_evaluated/XLR-006\n"} {
		if !strings.Contains(uids, want) {
			t.Errorf("no %q in:\n%s", want, uids)
		}
	}
}

// A platform pod the operator declared is not reported by ANM-002. The file
// says so, as the text output does.
func TestAnomalyOCSFListsDeclaredPlatformPods(t *testing.T) {
	dir := t.TempDir()
	in, path := filepath.Join(dir, "t.jsonl"), filepath.Join(dir, "o.jsonl")
	rec := `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"gpu","pod":"plugin-x","gpuRequest":0,"ownerKind":"DaemonSet"}
{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"gpu","pod":"plugin-x","pid":7,"devices":["/dev/nvidia0"],"comm":"plugin"}
`
	if err := os.WriteFile(in, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := capture(t, func() int {
		return runAnomaly([]string{"--in", in, "--platform-namespaces", "gpu", "--ocsf", path})
	})
	if code != 0 || !strings.Contains(out, "gpu/plugin-x on n1") {
		t.Fatalf("exit %d, %s%s", code, out, errOut)
	}
	if uids := ocsfUIDs(ocsfLines(t, path)); !strings.Contains(uids, "gpuwarden/note/platform-namespaces\n") {
		t.Errorf("uids:\n%s", uids)
	}
}

// Declarations on the command line or in a config file leave no pass behind.
func TestScanOCSFNoPassUnderDeclarations(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(config, []byte("tenantNamespaces: [tennant-*]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"platform": {"--platform-namespaces", "tenant-a"},
		"tenant":   {"--config", config},
		"profile":  {"--profile", "openshift"},
	} {
		path := filepath.Join(dir, name+".jsonl")
		scan(append([]string{"--dir", "../../test/fixtures/good", "--ocsf", path}, args...))
		if uids := ocsfUIDs(ocsfLines(t, path)); !strings.Contains(uids, "gpuwarden/skip/GPW-034\n") || strings.Contains(uids, "gpuwarden/pass/") {
			t.Errorf("%s:\n%s", name, uids)
		}
	}
}

func TestDeclarationsLeaveARecordInOCSF(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "benign-idle")
	path := filepath.Join(t.TempDir(), "o.jsonl")
	check := func(run string, names ...string) {
		t.Helper()
		uids := ocsfUIDs(ocsfLines(t, path))
		for _, n := range names {
			if !strings.Contains(uids, "gpuwarden/note/"+n+"\n") {
				t.Errorf("%s: no record for --%s:\n%s", run, n, uids)
			}
		}
	}
	capture(t, func() int {
		return runAnomaly([]string{"--in", telem, "--host-allow", "x", "--platform-namespaces", "p", "--ignore-namespaces", "i", "--ocsf", path})
	})
	check("anomaly", "host-allow", "platform-namespaces")
	for _, e := range ocsfLines(t, path) {
		if said, _ := e["message"].(string); strings.Contains(said, "--ignore-namespaces") &&
			(!strings.Contains(said, "ANM-001, ANM-002, ANM-005 and ANM-007") || !strings.Contains(said, "ANM-003, ANM-004 and ANM-006")) {
			t.Errorf("ignore text: %s", said)
		}
	}
	correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring",
		"--host-allow", "x", "--known-peers", "10.0.0.1", "--platform-namespaces", "p", "--ocsf", path)
	check("correlate", "host-allow", "platform-tenants", "known-peers", "platform-namespaces")
}

// Every file a run reads is safe from --ocsf, an empty one too.
func TestCorrelateOCSFDoesNotTakeAnInput(t *testing.T) {
	telem, sacct, _ := writeScenarioFiles(t, "benign-idle")
	dir := t.TempDir()
	pids, jobs := filepath.Join(dir, "pids.txt"), filepath.Join(dir, "jobs.json")
	for _, p := range []string{pids, jobs} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, _, _ := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--scontrol-jobs", jobs, "--scontrol-pids", "n1="+pids, "--ocsf", pids)
	if _, err := os.Stat(pids); code != 2 || err != nil {
		t.Errorf("exit %d, %v", code, err)
	}
}

func TestScanOCSFDoesNotTakeItsConfig(t *testing.T) {
	config := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(config, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code := scan([]string{"--dir", "../../test/fixtures/good", "--config", config, "--ocsf", config})
	if _, err := os.Stat(config); code != 2 || err != nil {
		t.Errorf("exit %d, %v", code, err)
	}
}
