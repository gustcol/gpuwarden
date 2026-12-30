// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// capture runs f and returns what it wrote to stdout and stderr.
func capture(t *testing.T, f func() int) (code int, stdout, stderr string) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	ro, wo, _ := os.Pipe()
	re, we, _ := os.Pipe()
	os.Stdout, os.Stderr = wo, we
	// Read both pipes at the same time. Reading one after the other blocks
	// forever when f fills the second pipe first. The kernel can give a pipe
	// less room than the usage text needs.
	outc, errc := make(chan string, 1), make(chan string, 1)
	go func() { b, _ := io.ReadAll(ro); outc <- string(b) }()
	go func() { b, _ := io.ReadAll(re); errc <- string(b) }()
	func() {
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		code = f()
		wo.Close()
		we.Close()
	}()
	return code, <-outc, <-errc
}

// More than a pipe can hold, on either stream, must not block the helper.
func TestCaptureReadsBothStreams(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	code, out, errOut := capture(t, func() int {
		_, _ = os.Stderr.WriteString(big)
		_, _ = os.Stdout.WriteString(big)
		return 7
	})
	if code != 7 || out != big || errOut != big {
		t.Errorf("exit %d, %d bytes on stdout, %d on stderr", code, len(out), len(errOut))
	}
}

func TestHelpAndVersionExitZeroOnStdout(t *testing.T) {
	for _, a := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		code, out, _ := capture(t, func() int { return run(a) })
		if code != 0 || !strings.Contains(out, "gpuwarden verify [b1|b2|b3|b4|b5|b6|b7|b8]") {
			t.Errorf("%v: exit %d, usage on stdout = %v", a, code, strings.Contains(out, "Usage:"))
		}
	}
	for _, a := range [][]string{{"--version"}, {"version"}} {
		code, out, _ := capture(t, func() int { return run(a) })
		if code != 0 || strings.TrimSpace(out) != version {
			t.Errorf("%v: exit %d, out %q", a, code, out)
		}
	}
	code, out, errOut := capture(t, func() int { return run(nil) })
	if code != 2 || out != "" || !strings.Contains(errOut, "Usage:") {
		t.Errorf("no args: exit %d, stdout %q", code, out)
	}
	if code, _, errOut = capture(t, func() int { return run([]string{"nope"}) }); code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Errorf("unknown command: exit %d, %q", code, errOut)
	}
}

func TestAnomalyUsageNamesFailOnDefault(t *testing.T) {
	code, _, errOut := capture(t, func() int { return runAnomaly([]string{"--fail-on", "bogus", "--in", "x"}) })
	if code != 2 || !strings.Contains(errOut, "low, medium or high") {
		t.Errorf("exit %d, %q", code, errOut)
	}
	_, out, _ := capture(t, func() int { return run([]string{"help"}) })
	if !strings.Contains(out, "--fail-on low|medium|high") || !strings.Contains(out, "default: never") {
		t.Error("usage does not describe anomaly --fail-on")
	}
}

func TestAnomalyRejectsNonsenseTuning(t *testing.T) {
	file := writeTelemetry(t, nil)
	for _, args := range [][]string{
		{"--window", "0"}, {"--window", "-3"}, {"--k", "-1"}, {"--k", "0"}, {"--min-samples", "0"},
		{"--window", "0", "--k", "-1"},
		{"--idle-after", "0"}, {"--idle-after", "-1h"}, {"--idle-util", "0"}, {"--idle-util", "101"}, {"--idle-util", "NaN"},
	} {
		code, _, errOut := capture(t, func() int { return runAnomaly(append([]string{"--in", file}, args...)) })
		if code != 2 || !strings.Contains(errOut, "error: --") {
			t.Errorf("%v: exit %d, %q", args, code, errOut)
		}
	}
	if code, _, _ := capture(t, func() int { return runAnomaly([]string{"--in", file, "--window", "1", "--k", "0.5"}) }); code != 0 {
		t.Errorf("valid tuning: exit %d", code)
	}
}

func TestAnomalyWithNoRecordsIsIncomplete(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := capture(t, func() int { return runAnomaly([]string{"--in", empty}) })
	if code != 3 || !strings.Contains(errOut, "no telemetry records") {
		t.Errorf("exit %d, %q", code, errOut)
	}
}

const okPod = `apiVersion: v1
kind: Pod
metadata: {name: p, namespace: team-a}
spec:
  containers:
  - {name: c, image: busybox}
`

func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func scanDirCode(t *testing.T, args ...string) (int, string) {
	t.Helper()
	code, _, errOut := capture(t, func() int { return scan(args) })
	return code, errOut
}

func TestScanEmptyDirectoryIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	code, errOut := scanDirCode(t, "--dir", dir)
	if code != 3 || !strings.Contains(errOut, "no Kubernetes objects") {
		t.Errorf("empty dir: exit %d, %q", code, errOut)
	}
	writeFile(t, dir, "notes.yaml", "just: a map\n")
	if code, _ = scanDirCode(t, "--dir", dir); code != 3 {
		t.Errorf("no objects: exit %d, want 3", code)
	}
	// --allow-skipped does not turn an empty input into a pass.
	if code, _ = scanDirCode(t, "--dir", dir, "--allow-skipped"); code != 3 {
		t.Errorf("allow-skipped on empty input: exit %d, want 3", code)
	}
}

func TestScanSymlinksAndBadFiles(t *testing.T) {
	outside := t.TempDir()
	secret := "SECRET-TOKEN-VALUE: unquotable\n- broken: [\n"
	writeFile(t, outside, "passwd.yaml", secret)

	dir := t.TempDir()
	writeFile(t, dir, "pod.yaml", okPod)
	if err := os.Symlink(filepath.Join(outside, "passwd.yaml"), filepath.Join(dir, "out.yaml")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	_ = os.Symlink(filepath.Join(dir, "missing.yaml"), filepath.Join(dir, "dangling.yaml"))
	writeFile(t, dir, "bad.yaml", "key: [unclosed SECRET-TOKEN-VALUE\n")
	jsonPath := filepath.Join(t.TempDir(), "r.json")

	code, errOut := scanDirCode(t, "--dir", dir, "--fail-on", "critical", "--json", jsonPath)
	if code != 3 {
		t.Fatalf("exit %d, want 3 (incomplete); stderr:\n%s", code, errOut)
	}
	if strings.Contains(errOut, "SECRET-TOKEN-VALUE") || strings.Contains(errOut, "unquotable") {
		t.Errorf("stderr quotes file content:\n%s", errOut)
	}
	for _, want := range []string{"out.yaml", "outside the scanned directory", "dangling.yaml", "bad.yaml", "line 1"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		SkippedInputs []struct{ Path, Reason string } `json:"skippedInputs"`
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.SkippedInputs) != 3 {
		t.Errorf("skippedInputs = %+v, want 3", rep.SkippedInputs)
	}
	if strings.Contains(string(data), "SECRET-TOKEN-VALUE") {
		t.Error("report quotes file content")
	}
	// Skipped files are accepted with --allow-skipped.
	if code, _ = scanDirCode(t, "--dir", dir, "--fail-on", "critical", "--allow-skipped"); code != 0 {
		t.Errorf("allow-skipped: exit %d, want 0", code)
	}
}

func TestScanEveryFileFailingIsAnError(t *testing.T) {
	dir := t.TempDir()
	_ = os.Symlink(filepath.Join(dir, "missing.yaml"), filepath.Join(dir, "dangling.yaml"))
	writeFile(t, dir, "bad.yaml", "key: [unclosed\n")
	code, errOut := scanDirCode(t, "--dir", dir)
	if code != 2 || !strings.Contains(errOut, "none of the 2 manifest files") {
		t.Errorf("exit %d, %q", code, errOut)
	}
}

func TestScopeRecordsFailOnOnlyWhenSet(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "pod.yaml", okPod)
	read := func(args ...string) map[string]any {
		jsonPath := filepath.Join(t.TempDir(), "r.json")
		scanDirCode(t, append([]string{"--dir", dir, "--json", jsonPath}, args...)...)
		data, err := os.ReadFile(jsonPath)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		return m
	}
	// A Kubernetes scan always says whether --namespace limited it.
	m0 := read()
	if sc, _ := m0["scope"].(map[string]any); len(sc) != 1 || sc["namespace"] != "" {
		t.Errorf("default run recorded scope %v", m0["scope"])
	}
	m := read("--fail-on", "medium")
	if sc, _ := m["scope"].(map[string]any); sc["failOn"] != "medium" {
		t.Errorf("scope = %v", m["scope"])
	}
}
