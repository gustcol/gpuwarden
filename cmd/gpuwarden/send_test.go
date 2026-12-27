// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestSendScanFile(t *testing.T) {
	var got atomic.Value
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got.Store(r.Header.Get("Authorization") + " " + string(data))
		calls.Add(1)
	}))
	defer srv.Close()
	dir := t.TempDir()
	file := filepath.Join(dir, "o.jsonl")
	if code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/bad", "--ocsf", file}) }); code != 1 {
		t.Fatalf("scan: exit %d", code)
	}
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	send := func(args ...string) (int, string) {
		code, stdout, stderr := capture(t, func() int { return run(append([]string{"send"}, args...)) })
		return code, stdout + stderr
	}
	t.Setenv("GPUWARDEN_WEBHOOK_TOKEN", "from-env")
	t.Setenv("GPUWARDEN_OTLP_TOKEN", "")
	if code, out := send("--in", file, "--webhook", srv.URL); code != 0 || !strings.HasPrefix(got.Load().(string), "Bearer from-env {") || strings.Contains(out, "from-env") {
		t.Fatalf("exit %d: %s", code, out)
	}
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := send("--in", file, "--webhook", srv.URL, "--webhook-token-file", tokenFile); code != 0 || !strings.HasPrefix(got.Load().(string), "Bearer from-file {") {
		t.Fatalf("exit %d: %s", code, out)
	}
	// A target that fails gives 4, and the other target is still tried.
	n := calls.Load()
	code, out := send("--in", file, "--otlp", "http://127.0.0.1:1", "--webhook", srv.URL, "--max-time", "20s")
	if code != 4 || calls.Load() != n+1 || !strings.Contains(out, "not delivered") {
		t.Fatalf("exit %d, %d calls: %s", code, calls.Load()-n, out)
	}
	// A cut file is sent, and the exit code says it was cut.
	cut := filepath.Join(dir, "cut.jsonl")
	if err := os.WriteFile(cut, before[:len(before)-30], 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := send("--in", cut, "--webhook", srv.URL); code != 3 || !strings.Contains(got.Load().(string), `"complete":false`) {
		t.Fatalf("cut: exit %d: %s", code, out)
	}
	n = calls.Load()
	for name, args := range map[string][]string{
		"no target":                         {"--in", file},
		"no file":                           {"--webhook", srv.URL},
		"absent file":                       {"--in", filepath.Join(dir, "none"), "--webhook", srv.URL},
		"a directory":                       {"--in", dir, "--webhook", srv.URL},
		"foreign file":                      {"--in", tokenFile, "--webhook", srv.URL},
		"token flag":                        {"--in", file, "--webhook", srv.URL, "--webhook-token", "sesame"},
		"bad bool":                          {"--in", file, "--webhook", srv.URL, "--insecure-http=sesame"},
		"empty url":                         {"--in", file, "--webhook", ""},
		"lone token":                        {"--in", file, "--webhook", srv.URL, "--otlp-token-file", tokenFile},
		"plain http":                        {"--in", file, "--webhook", "http://192.0.2.1/sesame"},
		"missing CA":                        {"--in", file, "--webhook", srv.URL, "--ca-file", filepath.Join(dir, "none")},
		"empty CA":                          {"--in", file, "--webhook", srv.URL, "--ca-file", os.DevNull},
		"no time":                           {"--in", file, "--webhook", srv.URL, "--timeout", "0s"},
		"short alert":                       {"--in", file, "--alertmanager", srv.URL, "--alert-ttl", "900ms"},
		"alert ends before the sending can": {"--in", file, "--alertmanager", srv.URL, "--alert-ttl", "2m"},
		"extra argument":                    {"--in", file, "--webhook", srv.URL, "sesame"},
	} {
		if code, out := send(args...); code != 2 || strings.Contains(out, "sesame") || strings.Contains(out, "from-file") {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
	}
	if calls.Load() != n {
		t.Error("something was sent after a usage error")
	}
	if after, _ := os.ReadFile(file); string(after) != string(before) {
		t.Error("send changed the file")
	}
}

// The alert for an incomplete report follows the scan's own verdict, over
// every set of example files.
func TestRunRecordFollowsTheExitCode(t *testing.T) {
	cases := map[string][]string{
		"empty":        {"--dir", t.TempDir()},
		"other names":  {"--dir", "../../test/fixtures/good", "--namespace", "none"},
		"declarations": {"--dir", "../../test/fixtures/good", "--platform-namespaces", "tenant-a"},
	}
	for flagName, dirs := range map[string][]string{
		"--dir":        {"bad", "good", "policies", "noclaim", "gpu-inventory"},
		"--slurm-dir":  {"slurm/good", "slurm/bad"},
		"--nfs-dir":    {"nfs/good", "nfs/bad"},
		"--lustre-dir": {"lustre/good", "lustre/bad"},
		"--fabric-dir": {"fabric/good", "fabric/bad"},
		"--ufm-dir":    {"ufm/good", "ufm/bad"},
	} {
		for _, d := range dirs {
			path := filepath.Join("../../test/fixtures", d)
			if _, err := os.Stat(path); err == nil {
				cases[d] = []string{flagName, path}
			}
		}
	}
	seen := map[bool]int{}
	for name, args := range cases {
		dir := t.TempDir()
		file, report := filepath.Join(dir, "o.jsonl"), filepath.Join(dir, "r.json")
		code, _, stderr := capture(t, func() int {
			return run(append([]string{"scan", "--ocsf", file, "--json", report}, args...))
		})
		lines := ocsfLines(t, file)
		if len(lines) == 0 {
			t.Logf("%s: no file, exit %d: %s", name, code, stderr)
			continue
		}
		unmapped, _ := lines[len(lines)-1]["unmapped"].(map[string]any)
		got, said := unmapped["incomplete"].(bool)
		if !said {
			t.Errorf("%s: the run record does not say", name)
			continue
		}
		// Exit 1 hides the verdict, so take the JSON report's gaps then.
		want := code == 3
		if code == 1 {
			var r struct {
				SkippedRules, Notes []struct{ Reason string }
				SkippedInputs       []any
			}
			data, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			want = len(r.SkippedInputs) > 0
			for _, s := range append(r.SkippedRules, r.Notes...) {
				want = want || s.Reason == "not-collected" || s.Reason == "setting-unknown"
			}
		}
		if got != want {
			t.Errorf("%s: incomplete=%t, exit %d", name, got, code)
		}
		seen[got]++
	}
	if seen[true] == 0 || seen[false] == 0 {
		t.Errorf("only one kind of verdict: %v", seen)
	}
}

// sendTo runs send against a server that keeps the bodies and answers with
// nothing, as Alertmanager does.
func sendTo(t *testing.T, flagName string, args ...string) (int, string) {
	t.Helper()
	var mu sync.Mutex
	var got strings.Builder
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got.Write(data)
	}))
	defer srv.Close()
	code, _, _ := capture(t, func() int { return run(append([]string{"send", flagName, srv.URL}, args...)) })
	return code, got.String()
}

// The input that stopped all delivery: three pods of one tenant, each with 5000
// containers, and one pod of another tenant. The file is about 97 MB.
func TestSendAFileOfManyContainers(t *testing.T) {
	if testing.Short() {
		t.Skip("writes about 100 MB")
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "in")
	if err := os.Mkdir(in, 0o700); err != nil {
		t.Fatal(err)
	}
	pod := func(name, namespace, containers string) {
		data := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"` + name + `","namespace":"` + namespace + `"},"spec":{"containers":[` + containers + `]}}`
		if err := os.WriteFile(filepath.Join(in, name+".json"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var many []string
	for j := range 5000 {
		many = append(many, fmt.Sprintf(`{"name":"c%d","image":"x","ports":[{"hostPort":%d}],"securityContext":{"privileged":true,"capabilities":{"add":["SYS_ADMIN"]}}}`, j, j+1))
	}
	for i := range 3 {
		pod(fmt.Sprintf("m%d", i), "tenant-a", strings.Join(many, ","))
	}
	pod("victim", "tenant-b", `{"name":"c","image":"x","securityContext":{"privileged":true}}`)
	file := filepath.Join(dir, "o.jsonl")
	if code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", in, "--ocsf", file}) }); code != 1 {
		t.Fatalf("scan: exit %d", code)
	}
	if st, err := os.Stat(file); err != nil || st.Size() <= 64<<20 {
		t.Fatalf("the file is not over the old limit: %v", err)
	}
	code, got := sendTo(t, "--alertmanager", "--in", file)
	if code != 0 || !strings.Contains(got, `"namespace":"tenant-b"`) {
		t.Errorf("exit %d, tenant-b delivered: %t", code, strings.Contains(got, "tenant-b"))
	}
}

// A clean scan that says what it left unjudged raises no incomplete alert. One
// that could not read its input does.
func TestIncompleteAlertFollowsTheScan(t *testing.T) {
	file := filepath.Join(t.TempDir(), "o.jsonl")
	scanInto := func(want int, args ...string) {
		t.Helper()
		if code, _, _ := capture(t, func() int { return run(append([]string{"scan", "--ocsf", file}, args...)) }); code != want {
			t.Fatalf("scan %v: exit %d, want %d", args, code, want)
		}
	}
	alerted := func() bool {
		t.Helper()
		code, got := sendTo(t, "--alertmanager", "--in", file)
		if code != 0 {
			t.Fatalf("send: exit %d", code)
		}
		return strings.Contains(got, "GPUWardenReportIncomplete")
	}
	scanInto(0, "--dir", "../../test/fixtures/good")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"status_code":"not_judged"`) {
		t.Fatal("the example has nothing left unjudged, so this proves nothing")
	}
	if alerted() {
		t.Error("an alert for a scan that exits 0")
	}
	scanInto(3, "--dir", t.TempDir())
	if !alerted() {
		t.Error("no alert for a scan that read nothing")
	}
	bin := cutPodsCLI(t)
	scanInto(3, "--live", "--cli=kubectl", "--kubeconfig", filepath.Join(bin, "none"), "--allow-skipped")
	if !alerted() {
		t.Error("no alert for a scan that lost its pods")
	}
}

// A first target that hangs does not use up the time of the second.
func TestSendSlowTarget(t *testing.T) {
	file := filepath.Join(t.TempDir(), "o.jsonl")
	if code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/bad", "--ocsf", file}) }); code != 1 {
		t.Fatalf("scan: exit %d", code)
	}
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hung.Close()
	defer close(release)
	code, got := sendTo(t, "--alertmanager", "--in", file, "--otlp", hung.URL, "--timeout", "3s", "--max-time", "2s")
	if code != 4 || !strings.Contains(got, "GPUWardenFinding") {
		t.Errorf("exit %d, second target got %d bytes", code, len(got))
	}
}
