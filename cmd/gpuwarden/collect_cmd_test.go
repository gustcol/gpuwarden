// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collection"
)

func collectCode(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	return capture(t, func() int { return run(append([]string{"collect"}, args...)) })
}

func put(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runFolders returns the published runs of an output folder.
func runFolders(t *testing.T, out string) []string {
	t.Helper()
	dirs, err := filepath.Glob(filepath.Join(out, "run-*"))
	if err != nil {
		t.Fatal(err)
	}
	return dirs
}

func sourcesOf(t *testing.T, dir string) map[string]collection.Source {
	t.Helper()
	l, err := collection.Load(dir)
	if err != nil || len(l.Broken) > 0 || l.Unnamed > 0 {
		t.Fatalf("%+v %v", l, err)
	}
	out := map[string]collection.Source{}
	for _, s := range l.Manifest.Sources {
		out[s.Name] = s
	}
	return out
}

const (
	sacctHead = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n"
	sacctRow  = "1001|user-a|acct-a|gpu|COMPLETED|2026-03-02T06:00:00|2026-03-02T07:00:00|node-1|gres/gpu=1\n"
	journal   = `{"_UID":"0","_COMM":"sshd-session","_SYSTEMD_CGROUP":"/system.slice/system-sshd.slice/sshd@1.service","__REALTIME_TIMESTAMP":"1772431200000000","_HOSTNAME":"node-1","MESSAGE":"Accepted publickey for user-b from 192.0.2.10 port 1 ssh2: ED25519 SHA256:abc"}` + "\n"
	sshdLog   = "2026-03-02T06:00:00+00:00 node-1 sshd[1]: Accepted publickey for user-b from 192.0.2.10 port 50000 ssh2: ED25519 SHA256:abc\n"
	psList    = "    42      1  1000 Mon Mar  2 06:00:00 2026 0::/user.slice\n"
	auditLog  = `type=SYSCALL msg=audit(1772431200.250:7): arch=c000003e syscall=59 success=yes exit=0 a0=1 ppid=1 pid=42 auid=1000 uid=1000 exe="/usr/bin/true"` + "\n"
)

// Every source type gives valid records.
func TestCollectEverySource(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	in := func(name, text string) string { return put(t, filepath.Join(dir, name), text) }
	netobs, err := filepath.Abs(netobservFixture)
	if err != nil {
		t.Fatal(err)
	}
	config := in("collect.yaml", fmt.Sprintf(`every: 1h
sources:
  - {name: acct, type: sacct, in: [%s]}
  - {name: objects, type: kube, in: [%s]}
  - {name: journal, type: sshd-journal, in: [%s]}
  - {name: secure, type: sshd-log, in: [%s]}
  - {name: procs, type: ps, in: [%s], options: {node: node-1}}
  - {name: audit, type: auditd, in: [%s], options: {node: node-1}}
  - name: flows
    type: netobserv
    in: [%s]
    options: {cluster-cidr: [192.0.2.0/24], external-cidr: "0.0.0.0/0,::/0", node-traffic: ignore}
  - {name: node, type: node, options: {node: node-1, cadvisor: [%s, %s]}}
`, in("sacct.txt", sacctHead+sacctRow), in("objects.json", `{"kind":"List","items":[
{"kind":"Pod","metadata":{"uid":"u1","name":"p","namespace":"team-a","creationTimestamp":"2026-03-02T06:00:00Z"},"spec":{"containers":[{}]},"status":{"phase":"Running"}}]}`),
		in("journal.jsonl", journal), in("secure", sshdLog), in("ps.txt", psList), in("audit.log", auditLog), netobs,
		in("a.prom", fmt.Sprintf(nodeCadvisor, 10, 1767225600000)), in("b.prom", fmt.Sprintf(nodeCadvisor, 250, 1767225660000))))
	code, stdout, stderr := collectCode(t, "--config", config, "--out", out)
	if code != 0 || stdout != "" {
		t.Fatalf("code %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	runs := runFolders(t, out)
	if len(runs) != 1 {
		t.Fatal(runs)
	}
	got := sourcesOf(t, runs[0])
	if len(got) != len(sourceTypes)-1 { // rdma has a test of its own
		t.Fatalf("%d sources for %d types", len(got), len(sourceTypes))
	}
	for name, s := range got {
		data, err := os.ReadFile(filepath.Join(runs[0], s.File))
		if err != nil {
			t.Fatal(err)
		}
		times, err := recordTimes(s.Format, data)
		if s.Status != collection.OK || err != nil || len(times) == 0 || len(times) != s.Records || s.First == nil {
			t.Errorf("%s: %+v, %d records, %v\n%s", name, s, len(times), err, stderr)
		}
		if st, _ := os.Stat(filepath.Join(runs[0], s.File)); st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", name, st.Mode())
		}
	}
	// correlate reads the flows and says what the collection covers.
	_, text, errs := correlateCode(t, "--collection", runs[0])
	if !strings.Contains(text, "network    present") || !strings.Contains(errs, "note: collection source flows: read in 1 run(s)") ||
		strings.Contains(errs, "warning: collection") {
		t.Fatal(text, errs)
	}
}

// A healthy source with nothing to report is ok with 0 records.
func TestCollectEmptySource(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: objects, type: kube, in: [%s]}
  - {name: acct, type: sacct, in: [%s]}
  - {name: flows, type: netobserv, in: [%s], allowEmpty: true}
`, put(t, filepath.Join(dir, "o.json"), `{"kind":"List","items":[]}`),
		put(t, filepath.Join(dir, "s.txt"), sacctHead), put(t, filepath.Join(dir, "f.jsonl"), "")))
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	if code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	for name, s := range sourcesOf(t, runFolders(t, out)[0]) {
		if s.Status != collection.OK || s.Records != 0 {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

// One source fails and one is partial: the others are written, the exit code
// and the manifest say it, and correlate is not clean.
func TestCollectFailureAndPartial(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	good := put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow)
	cut := put(t, filepath.Join(dir, "cut.txt"), sacctHead+sacctRow+"1002|user-a|acct")
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: gone, type: netobserv, in: [%s]}
  - {name: cut, type: sacct, in: [%s]}
  - {name: good, type: sacct, in: [%s]}
  - {name: notfile, type: netobserv, in: [%s]}
  - {name: stale, type: sacct, in: [%s], maxAge: 1ns}
`, filepath.Join(dir, "missing"), cut, good, dir, good))
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	if code != 3 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	runDir := runFolders(t, out)[0]
	want := map[string]string{"gone": "failed", "cut": "partial", "good": "ok", "notfile": "failed", "stale": "partial"}
	for name, s := range sourcesOf(t, runDir) {
		if s.Status != want[name] || (s.Status == collection.Partial) != strings.HasSuffix(s.File, ".jsonl.partial") {
			t.Errorf("%s: %+v", name, s)
		}
	}
	if whole, _ := filepath.Glob(filepath.Join(runDir, "*.jsonl")); len(whole) != 1 {
		t.Error("*.jsonl picks up:", whole)
	}
	// --allow-skipped does not accept a failure, and never changes the manifest.
	if code, _, _ := collectCode(t, "--config", config, "--out", out, "--allow-skipped"); code != 3 {
		t.Fatal(code)
	}
	code, _, errs := correlateCode(t, "--collection", runDir, "--format", "json")
	if code != 3 || !strings.Contains(errs, "source gone: failed") || !strings.Contains(errs, "source cut: partial") {
		t.Fatal(code, errs)
	}

	only := put(t, filepath.Join(dir, "p.yaml"), fmt.Sprintf("sources:\n  - {name: cut, type: sacct, in: [%s]}\n", cut))
	out2 := filepath.Join(dir, "out2")
	if code, _, stderr := collectCode(t, "--config", only, "--out", out2, "--allow-skipped"); code != 0 {
		t.Fatal(code, stderr)
	}
	if s := sourcesOf(t, runFolders(t, out2)[0])["cut"]; s.Status != collection.Partial {
		t.Fatalf("%+v", s)
	}
}

// A collection that is not whole makes correlate incomplete even when every
// rule could run on the other inputs.
func TestCorrelateCollection(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	netobs, err := filepath.Abs(netobservFixture)
	if err != nil {
		t.Fatal(err)
	}
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`every: 1h
sources:
  - {name: flows, type: netobserv, in: [%s], options: {cluster-cidr: 192.0.2.0/24, external-cidr: "0.0.0.0/0,::/0", node-traffic: ignore}}
`, netobs))
	if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
		t.Fatal(code, stderr)
	}
	runDir := runFolders(t, out)[0]
	layer := func(args ...string) (int, string, string) {
		_, text, errs := correlateCode(t, append(args, "--format", "json")...)
		var rep struct {
			Layers []struct{ Layer, Status, Reason string }
		}
		if err := json.Unmarshal([]byte(text), &rep); err != nil {
			t.Fatal(err, errs)
		}
		for _, l := range rep.Layers {
			if l.Layer == "network" {
				return 0, l.Status, errs
			}
		}
		t.Fatal(text)
		return 0, "", ""
	}
	if _, status, errs := layer("--collection", runDir, "--collection", runDir+"/"); status != "present" || !strings.Contains(errs, "in 1 run(s)") {
		t.Fatal(status, errs)
	}
	// An extra file, then a folder that is no run folder.
	put(t, filepath.Join(runDir, "added.jsonl"), "")
	if _, status, errs := layer("--collection", runDir); status != "degraded" || !strings.Contains(errs, "does not name") {
		t.Fatal(status, errs)
	}
	if err := os.Remove(filepath.Join(runDir, "added.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, status, errs := layer("--collection", runDir, "--collection", out); status != "degraded" || !strings.Contains(errs, "no manifest.json") {
		t.Fatal(status, errs)
	}
	// A second run three hours later than the schedule says is a gap.
	if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
		t.Fatal(code, stderr)
	}
	var later string
	for _, d := range runFolders(t, out) {
		if d != runDir {
			later = d
		}
	}
	path := filepath.Join(later, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m collection.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m.Started = m.Started.Add(3 * 3600e9)
	data, _ = json.Marshal(m)
	put(t, path, string(data))
	if _, status, errs := layer("--collection", runDir, "--collection", later); status != "degraded" || !strings.Contains(errs, "no run between") {
		t.Fatal(status, errs)
	}
}

// The live read asks for pages, keeps only the fields it needs and stores
// nothing else.
func TestCollectLive(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	pods := put(t, filepath.Join(dir, "pods.json"), `{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[
{"metadata":{"uid":"u1","name":"p","namespace":"team-a","creationTimestamp":"2026-03-02T06:00:00Z","annotations":{"a":"hunter2"}},
 "spec":{"nodeName":"node-1","containers":[{"command":["hunter2"],"env":[{"name":"T","value":"hunter2"}]}]},"status":{"phase":"Running"}}]}`)
	jobs := put(t, filepath.Join(dir, "jobs.json"), `{"kind":"JobList","apiVersion":"batch/v1","metadata":{},"items":[]}`)
	calls := filepath.Join(dir, "calls")
	script := fmt.Sprintf(`#!/bin/sh
echo "$*" >>%s
case "$*" in
  *"config view"*) echo https://192.0.2.1:6443 ;;
  *--raw=/api/v1/pods*|*--raw=/api/v1/namespaces/team-a/pods*) cat %s ;;
  *--raw=/apis/batch/v1/*) [ -e %s/nojobs ] && { echo "Error from server (Forbidden): jobs is forbidden" >&2; exit 1; }; cat %s ;;
  *) exit 1 ;;
esac
`, calls, pods, dir, jobs)
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	config := put(t, filepath.Join(dir, "c.yaml"), "sources:\n  - {name: live, type: kube, live: true}\n")
	code, _, stderr := collectCode(t, "--config", config, "--out", out, "--kubeconfig", filepath.Join(dir, "kc"))
	if code != 0 {
		t.Fatal(code, stderr)
	}
	runDir := runFolders(t, out)[0]
	s := sourcesOf(t, runDir)["live"]
	if s.Status != collection.OK || s.Records != 1 || !s.Live {
		t.Fatalf("%+v %s", s, stderr)
	}
	for _, p := range []string{s.File, "manifest.json"} {
		if data, err := os.ReadFile(filepath.Join(runDir, p)); err != nil || strings.Contains(string(data), "hunter2") {
			t.Fatal(p, err)
		}
	}
	asked, _ := os.ReadFile(calls)
	for l := range strings.Lines(string(asked)) {
		if !strings.Contains(l, "--kubeconfig "+dir) && !strings.Contains(l, "--kubeconfig="+dir) {
			t.Error("a call without the kubeconfig:", l)
		}
		if !strings.Contains(l, "config view") && !strings.Contains(l, " get ") {
			t.Error("a call that is not get:", l)
		}
	}

	// Jobs that may not be listed: what was read is written, as partial.
	put(t, filepath.Join(dir, "nojobs"), "")
	ns := put(t, filepath.Join(dir, "n.yaml"), "sources:\n  - {name: live, type: kube, live: true, namespaces: [team-a]}\n")
	out2 := filepath.Join(dir, "out2")
	if code, _, stderr := collectCode(t, "--config", ns, "--out", out2, "--kubeconfig", filepath.Join(dir, "kc")); code != 3 {
		t.Fatal(code, stderr)
	}
	s = sourcesOf(t, runFolders(t, out2)[0])["live"]
	if s.Status != collection.Partial || s.Records != 1 || s.Reason != "jobs could not be read" {
		t.Fatalf("%+v", s)
	}
}

// The options and the result of one source do not reach the next one.
// Empty files and error text are no evidence of a healthy source.
func TestCollectNoEvidence(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	text := put(t, filepath.Join(dir, "err.txt"), "bash: auditd: command not found\n")
	empty := put(t, filepath.Join(dir, "empty"), "")
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: audit, type: auditd, in: [%[1]s], options: {node: n}}
  - {name: secure, type: sshd-log, in: [%[1]s], allowEmpty: true}
  - {name: journal, type: sshd-journal, in: [%[1]s]}
  - {name: procs, type: ps, in: [%[2]s], options: {node: n}}
  - {name: flows, type: netobserv, in: [%[2]s]}
  - {name: quiet, type: sshd-journal, in: [%[2]s], allowEmpty: true}
  - {name: other, type: sshd-log, in: [%[3]s]}
`, text, empty, put(t, filepath.Join(dir, "secure"), "Mar  1 12:00:01 node-1 CRON[7]: session opened\n")))
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	got := sourcesOf(t, runFolders(t, out)[0])
	if code != 3 {
		t.Fatal(code, stderr)
	}
	for name, s := range got {
		want := collection.Partial
		if name == "quiet" || name == "other" {
			want = collection.OK
		}
		if s.Status != want && s.Status != collection.Failed || name == "quiet" && (s.Status != want || !s.AllowEmpty) || name == "other" && s.Status != want {
			t.Errorf("%s: %+v", name, s)
		}
	}
}

// One run given by several paths, and two runs over one export, count once.
func TestCorrelateCollectionOnce(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	netobs, err := filepath.Abs(netobservFixture)
	if err != nil {
		t.Fatal(err)
	}
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: flows, type: netobserv, in: [%s], options: {cluster-cidr: 192.0.2.0/24, external-cidr: "0.0.0.0/0,::/0", node-traffic: ignore}}
`, netobs))
	for range 2 {
		if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
			t.Fatal(code, stderr)
		}
	}
	runs := runFolders(t, out)
	link, copied := filepath.Join(dir, "link"), filepath.Join(dir, "copy")
	if err := os.Symlink(runs[0], link); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(copied, os.DirFS(runs[0])); err != nil {
		t.Fatal(err)
	}
	report := func(folders ...string) (string, string) {
		var args []string
		for _, f := range folders {
			args = append(args, "--collection", f)
		}
		_, text, errs := correlateCode(t, append(args, "--format", "json")...)
		return text, errs
	}
	one, _ := report(runs[0])
	records := regexp.MustCompile(`"layer": "network",\s+"status": "[a-z]+",\s+"records": [0-9]+`)
	want := records.FindString(one)
	if want == "" {
		t.Fatal(one)
	}
	same, errs := report(runs[0], link, copied)
	if records.FindString(same) != want || !strings.Contains(errs, "in 1 run(s)") {
		t.Fatal(same, errs)
	}
	two, errs := report(runs[0], runs[1])
	if records.FindString(two) != want || !strings.Contains(errs, "read once") || !strings.Contains(errs, "cannot be seen") {
		t.Fatal(two, errs)
	}
}

// The rdma source runs, and a partial one reaches the RDMA rules.
func TestCollectRDMA(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	counters := filepath.Join(dir, "root", "sys", "class", "infiniband", "mlx5_0", "ports", "1", "hw_counters")
	if err := os.MkdirAll(counters, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(counters, "resp_remote_access_errors"), "3\n")
	put(t, filepath.Join(counters, "symbol_error"), "3\n")
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: rdma, type: rdma, live: true, options: {node: node-1, root: %s, qp: %s}}
`, filepath.Join(dir, "root"), filepath.Join(dir, "missing.json")))
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	if code != 3 {
		t.Fatal(code, stderr)
	}
	put(t, filepath.Join(dir, "missing.json"), "not json")
	code, _, stderr = collectCode(t, "--config", config, "--out", out)
	var partial string
	for _, d := range runFolders(t, out) {
		if s := sourcesOf(t, d)["rdma"]; s.Status == collection.Partial && s.Records > 0 {
			partial = d
		}
	}
	if code != 3 || partial == "" {
		t.Fatal(code, stderr)
	}
	code, text, errs := correlateCode(t, "--collection", partial)
	if code != 3 || !strings.Contains(text, "XLR-02") || !strings.Contains(text+errs, "source rdma: partial") {
		t.Fatal(code, text, errs)
	}
	// The RDMA rules say what is missing: from a failed source, and from a
	// run that cannot be read next to a run that is complete.
	reasons := func(args ...string) map[string]string {
		_, text, errs := correlateCode(t, append(args, "--format", "json")...)
		var rep struct {
			Rules []struct{ ID, Status, Reason string }
		}
		if err := json.Unmarshal([]byte(text), &rep); err != nil {
			t.Fatal(err, errs)
		}
		out := map[string]string{}
		for _, r := range rep.Rules {
			out[r.ID] = r.Status + " " + r.Reason
		}
		return out
	}
	failedOut := filepath.Join(dir, "failed")
	os.Remove(filepath.Join(dir, "missing.json"))
	if code, _, stderr := collectCode(t, "--config", config, "--out", failedOut); code != 3 {
		t.Fatal(code, stderr)
	}
	got := reasons("--collection", runFolders(t, failedOut)[0], "--sacct", put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow))
	for _, id := range []string{"XLR-020", "XLR-021", "XLR-022"} {
		if !strings.Contains(got[id], "source rdma: failed") {
			t.Error(id, got[id])
		}
	}
	put(t, filepath.Join(dir, "missing.json"), "[]")
	okOut := filepath.Join(dir, "ok")
	if code, _, stderr := collectCode(t, "--config", config, "--out", okOut); code != 0 {
		t.Fatal(code, stderr)
	}
	got = reasons("--collection", runFolders(t, okOut)[0], "--collection", filepath.Join(dir, "run-without-manifest"))
	for _, id := range []string{"XLR-021", "XLR-022"} {
		if !strings.HasPrefix(got[id], "degraded ") || !strings.Contains(got[id], "run-without-manifest") {
			t.Error(id, got[id])
		}
	}
	later := filepath.Join(dir, "later")
	if err := os.CopyFS(later, os.DirFS(runFolders(t, okOut)[0])); err != nil {
		t.Fatal(err)
	}
	for i, d := range []string{runFolders(t, okOut)[0], later} {
		data, err := os.ReadFile(filepath.Join(d, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m collection.Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		m.EverySeconds, m.Started = 3600, m.Started.Add(time.Duration(i-1)*4*time.Hour)
		m.RunID = m.RunID[:len(m.RunID)-1] + []string{"a", "b"}[i]
		data, _ = json.Marshal(m)
		put(t, filepath.Join(d, "manifest.json"), string(data))
	}
	got = reasons("--collection", runFolders(t, okOut)[0], "--collection", later)
	for _, id := range []string{"XLR-021", "XLR-022"} {
		if !strings.HasPrefix(got[id], "degraded ") || !strings.Contains(got[id], "no run between") {
			t.Error(id, got[id])
		}
	}
	for _, bad := range []string{
		"sources: [{name: a, type: rdma, live: true}]", "sources: [{name: a, type: rdma, in: [x], options: {node: n}}]",
		"sources: [{name: a, type: kube, live: true, allowEmpty: true}]",
	} {
		if _, _, err := parseCollectConfig([]byte(bad)); err == nil {
			t.Error("accepted:", bad)
		}
	}
}

func TestCollectSourcesAreApart(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	netobs, err := filepath.Abs(netobservFixture)
	if err != nil {
		t.Fatal(err)
	}
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: ignore, type: netobserv, in: [%[1]s], options: {cluster-cidr: 192.0.2.0/24, external-cidr: "0.0.0.0/0,::/0", node-traffic: ignore}}
  - {name: report, type: netobserv, in: [%[1]s], options: {cluster-cidr: 192.0.2.0/24, external-cidr: "0.0.0.0/0,::/0"}}
  - {name: again, type: netobserv, in: [%[1]s], options: {cluster-cidr: 192.0.2.0/24, external-cidr: "0.0.0.0/0,::/0", node-traffic: ignore}}
`, netobs))
	code, stdout, stderr := collectCode(t, "--config", config, "--out", out)
	got := sourcesOf(t, runFolders(t, out)[0])
	if code != 3 || stdout != "" || got["ignore"].Status != "ok" || got["report"].Status != "partial" || got["again"].Status != "ok" ||
		got["ignore"].Records != got["again"].Records {
		t.Fatal(code, stdout, got, stderr)
	}
}

func TestCollectUsageAndBusy(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf("sources:\n  - {name: a, type: sacct, in: [%s]}\n",
		put(t, filepath.Join(dir, "s.txt"), sacctHead)))
	for _, args := range [][]string{
		{}, {"--config", config}, {"--out", out}, {"--config", config, "--out", "-"},
		{"--config", config, "--out", out, "--keep", "-1h"}, {"--config", config, "--out", out, "--cli", "sh"},
		{"--config", filepath.Join(dir, "missing"), "--out", out}, {"--config", config, "--out", config},
	} {
		if code, _, _ := collectCode(t, args...); code != 2 {
			t.Error(args, code)
		}
	}
	busy, err := collection.Start(out, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	if code != 2 || !strings.Contains(stderr, "another collect run") || len(runFolders(t, out)) != 0 {
		t.Fatal(code, stderr)
	}
}

func TestCollectConfig(t *testing.T) {
	for _, bad := range []string{
		"", "sources: []", "sources: [{name: A, type: sacct, in: [x]}]", "sources: [{name: a, type: nope, in: [x]}]",
		"sources: [{name: a, type: sacct}]", "sources: [{name: a, type: sacct, live: true}]",
		"sources: [{name: a, type: kube, live: true, in: [x]}]", "sources: [{name: a, type: kube, live: true, namespaces: [--all]}]",
		"sources: [{name: a, type: sacct, in: [x], options: {out: /etc/x}}]",
		"sources: [{name: a, type: sacct, in: [x], options: {allow-skipped: true}}]",
		"sources: [{name: a, type: sacct, in: [x], option: {}}]", "every: 1s\nsources: [{name: a, type: sacct, in: [x]}]",
		"sources: [{name: a, type: sacct, in: [x]}, {name: a, type: sacct, in: [x]}]",
		"sources: [{name: a, type: sacct, in: [x]}]\n---\nsources: []",
	} {
		if _, _, err := parseCollectConfig([]byte(bad)); err == nil {
			t.Error("accepted:", bad)
		}
	}
}

func FuzzCollectConfig(f *testing.F) {
	f.Add("every: 1h\nsources: [{name: a, type: netobserv, in: [x], options: {cluster-cidr: [a, b]}}]")
	f.Fuzz(func(t *testing.T, s string) {
		c, _, err := parseCollectConfig([]byte(s))
		if err != nil {
			return
		}
		for _, src := range c.Sources {
			for _, a := range src.args {
				if strings.HasPrefix(a, "--out=") || strings.HasPrefix(a, "--from=") || strings.HasPrefix(a, "--allow") {
					t.Fatal(a)
				}
			}
		}
	})
}

// collect is never weaker than the command it wraps: what makes the command
// exit other than 0 never gives an ok source.
func TestCollectNoWeakerThanCommand(t *testing.T) {
	bad := map[string]string{
		"error text": "bash: auditd: command not found\n",
		"token":      "eyJhbGciOiJSUzI1NiIsImtpZCI6IngifQ.eyJpc3MiOiJ4In0.c2ln\n",
		"other JSON": `{"a":1}` + "\n",
		"blank":      "\n\n",
		"nothing":    "",
		"cut sacct":  sacctHead + "1002|user-a|acct",
		"cut JSON":   `{"MESSAGE":"Accepted`,
		"cut ps":     "    42      1  1000 Mon Mar  2 06:0",
		"cut audit":  "type=SYSCALL msg=audit(17724",
		"cut login":  "Mar  1 12:00:01 node-1 sshd[1]: Accepted publi",
	}
	for source, typ := range sourceTypes {
		if typ.noInput || typ.inOptions {
			continue // the node type has its own loop below
		}
		for name, content := range bad {
			dir := t.TempDir()
			in := put(t, filepath.Join(dir, "in"), content)
			command := []string{"events", "--from", source, "--in", in, "--out", filepath.Join(dir, "cmd.jsonl")}
			if typ.format == collection.FormatFlows {
				command[0] = "flows"
			}
			options := ""
			if len(typ.required) > 0 {
				command, options = append(command, "--node", "n"), ", options: {node: n}"
			}
			code, _, _ := capture(t, func() int { return run(command) })
			config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf("sources: [{name: s, type: %s, in: [%s]%s}]\n", source, in, options))
			out := filepath.Join(dir, "out")
			collectCode(t, "--config", config, "--out", out)
			got := sourcesOf(t, runFolders(t, out)[0])["s"]
			if code != 0 && got.Status == collection.OK {
				t.Errorf("%s, %s: the command exits %d and collect says ok", source, name, code)
			}
			if got.Status == collection.OK {
				t.Errorf("%s, %s: ok", source, name)
			}
		}
	}
}

// The same for the saved files of a node source.
func TestCollectNodeNoEvidence(t *testing.T) {
	for _, content := range []string{"", "\n\n", "bash: ss: command not found\n", "# HELP x\n", `{"a":1}` + "\n"} {
		for _, option := range []string{`cadvisor: [%[1]s, %[1]s]`, `ss: ["2026-03-02T06:00:00Z=%[1]s", "2026-03-02T06:01:00Z=%[1]s"]`} {
			dir := t.TempDir()
			in := put(t, filepath.Join(dir, "in"), content)
			config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf("sources: [{name: s, type: node, options: {node: n, "+option+"}}]\n", in))
			out := filepath.Join(dir, "out")
			code, _, stderr := collectCode(t, "--config", config, "--out", out)
			if got := sourcesOf(t, runFolders(t, out)[0])["s"]; code != 3 || got.Status == collection.OK {
				t.Errorf("%q as %s: code %d, %+v\n%s", content, option, code, got, stderr)
			}
		}
	}
	// One whole answer, also given twice, and roots that are not those of a
	// node. A node without pods is one.
	dir := t.TempDir()
	one := put(t, filepath.Join(dir, "one.prom"), fmt.Sprintf(nodeCadvisor, 10, 1767225600000))
	empty, idle := filepath.Join(dir, "empty"), filepath.Join(dir, "idle")
	for _, d := range []string{filepath.Join(empty, "system.slice"), filepath.Join(idle, "kubepods.slice")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range []struct {
		source string
		status string
	}{
		{fmt.Sprintf("options: {node: n, cadvisor: %s}", one), collection.Partial},
		{fmt.Sprintf("options: {node: n, cadvisor: [%[1]s, %[1]s]}", one), collection.Partial},
		{fmt.Sprintf("live: true, options: {node: n, cgroup-root: %s, interval: 1s}", empty), collection.Partial},
		{fmt.Sprintf("live: true, options: {node: n, cgroup-root: %s, interval: 1s}", idle), collection.OK},
	} {
		config := put(t, filepath.Join(dir, "c.yaml"), "sources: [{name: s, type: node, "+c.source+"}]\n")
		out := filepath.Join(dir, fmt.Sprint(i))
		code, _, stderr := collectCode(t, "--config", config, "--out", out)
		if got := sourcesOf(t, runFolders(t, out)[0])["s"]; got.Status != c.status {
			t.Errorf("%s: %+v\n%s", c.source, got, stderr)
		}
		if i == 0 {
			// Ordinary at the start, and not after it.
			_, text, errs := correlateCode(t, "--collection", runFolders(t, out)[0])
			if code != 0 || !sourcesOf(t, runFolders(t, out)[0])["s"].Warmup || !strings.Contains(text+errs, "needs a second scrape") {
				t.Error(code, text, errs)
			}
			if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 3 {
				t.Error("one scrape in the second run:", code, stderr)
			}
		}
	}
}

// A healthy collection does not make a clean run incomplete, whatever it
// collects.
func TestCorrelateHealthyCollection(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "benign-idle")
	base := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--slurm-nodes", "slurm-node-[0-1]"}
	if code, out, errs := correlateCode(t, base...); code != 0 {
		t.Fatal(code, out, errs)
	}
	dir := t.TempDir()
	in := func(name, text string) string { return put(t, filepath.Join(dir, name), text) }
	acct := "{name: acct, type: sacct, in: [" + in("s.txt", sacctHead+sacctRow) + "]}"
	quiet := "{name: logins, type: sshd-journal, in: [" + in("empty", "") + "], allowEmpty: true}"
	objects := in("objects.json", `{"kind":"List","items":[{"kind":"Pod","metadata":{"uid":"u1","name":"p","namespace":"team-a","creationTimestamp":"2026-03-02T06:00:00Z"},"spec":{"containers":[{}]},"status":{"phase":"Running"}}]}`)
	for i, sources := range []string{
		acct,
		"{name: k, type: kube, in: [" + objects + "]}",
		"{name: p, type: ps, in: [" + in("ps.txt", psList) + "], options: {node: node-1}}",
		"{name: a, type: auditd, in: [" + in("audit.log", auditLog) + "], options: {node: node-1}}",
		acct + ", " + quiet,
	} {
		config := in("c.yaml", "sources: ["+sources+"]\n")
		out := filepath.Join(dir, fmt.Sprint(i))
		if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
			t.Fatal(sources, code, stderr)
		}
		code, text, errs := correlateCode(t, append(base, "--collection", runFolders(t, out)[0])...)
		if code != 0 {
			t.Error(sources, code, text, errs)
		}
		if missing := strings.Contains(text, "this collection has no login source"); missing == strings.Contains(sources, "sshd") {
			t.Error(sources, "XLR-007 without a login source:", missing, text)
		}
		if !strings.Contains(text, "this collection has no node source") {
			t.Error(sources, text)
		}
	}
}

// allowEmpty covers 0 bytes only, and is told where it was used. A quiet run
// does not say that it failed.
func TestCollectAllowEmpty(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: quiet, type: sshd-journal, in: [%s], allowEmpty: true}
  - {name: full, type: sshd-journal, in: [%s], allowEmpty: true}
`, put(t, filepath.Join(dir, "empty"), ""), put(t, filepath.Join(dir, "j"), journal)))
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	got := sourcesOf(t, runFolders(t, out)[0])
	if code != 0 || !got["quiet"].AllowEmpty || got["full"].AllowEmpty || strings.Contains(stderr, "exit 3") {
		t.Fatal(code, got, stderr)
	}
	_, _, errs := correlateCode(t, "--collection", runFolders(t, out)[0])
	if !strings.Contains(errs, "source quiet: an empty input file was accepted") || strings.Contains(errs, "source full: an empty") {
		t.Fatal(errs)
	}
	// allowEmpty is about 0 bytes, not about a file of blank lines.
	blank := put(t, filepath.Join(dir, "blank"), "\n")
	for _, source := range []string{"sshd-journal", "sshd-log", "ps", "auditd", "netobserv"} {
		if why, allowed := emptyOrForeign(source, blank, true); why == "" || allowed {
			t.Error(source, why, allowed)
		}
	}
	// A List on one line, longer than the read buffer, is judged by its start.
	long := put(t, filepath.Join(dir, "long"), `{"kind":"List","x":"`+strings.Repeat("a", 17<<20)+`"}`)
	if why, _ := emptyOrForeign("kube", long, false); why != "" {
		t.Error(why)
	}
	foreign := put(t, filepath.Join(dir, "foreign"), strings.Repeat("a", 3<<20)+"\n")
	if why, _ := emptyOrForeign("kube", foreign, false); why == "" {
		t.Error("a long line of other text was taken as evidence")
	}
	middle := put(t, filepath.Join(dir, "middle"), strings.Repeat("a", 1<<20)+"{}\n")
	if why, _ := emptyOrForeign("kube", middle, false); why == "" {
		t.Error("the middle of a long line was taken as the start of one")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "192.0.2.1")
	every := put(t, filepath.Join(dir, "e.yaml"), "every: 1h\nsources: [{name: a, type: sacct, in: [x]}]\n")
	if code, _, errs := capture(t, func() int { return run([]string{"collect", "--config", every, "--out", out}) }); code != 2 || !strings.Contains(errs, "set collector") {
		t.Fatal(code, errs)
	}
}

// Another collector does not fill a gap, and one run id means one content.
func TestCorrelateCollectors(t *testing.T) {
	dir := t.TempDir()
	in := put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow)
	var runs []string
	for i, c := range []struct {
		collector string
		hour      int
	}{{"a", 0}, {"a", 4}, {"b", 1}, {"b", 2}, {"b", 3}} {
		out := filepath.Join(dir, fmt.Sprint(i))
		config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf("every: 1h\ncollector: %s\nsources: [{name: acct, type: sacct, in: [%s]}]\n", c.collector, in))
		if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
			t.Fatal(code, stderr)
		}
		d := runFolders(t, out)[0]
		path := filepath.Join(d, "manifest.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m collection.Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		m.Started = time.Date(2026, 3, 2, 6+c.hour, 0, 0, 0, time.UTC)
		data, _ = json.Marshal(m)
		put(t, path, string(data))
		runs = append(runs, "--collection", d)
	}
	_, _, errs := correlateCode(t, runs...)
	if !strings.Contains(errs, "collector a: no run between") || strings.Contains(errs, "collector b: no run") {
		t.Fatal(errs)
	}
	copied := filepath.Join(dir, "copy")
	if err := os.CopyFS(copied, os.DirFS(runs[1])); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(copied, "more"), "")
	code, _, errs := correlateCode(t, "--collection", runs[1], "--collection", copied)
	if code != 2 || !strings.Contains(errs, "run id") {
		t.Fatal(code, errs)
	}
}

// The same data is read once, whatever it was given as.
func TestCorrelateSameContentOnce(t *testing.T) {
	dir := t.TempDir()
	a := put(t, filepath.Join(dir, "a.txt"), sacctHead+sacctRow)
	b := put(t, filepath.Join(dir, "b.txt"), sacctHead+sacctRow)
	_, _, errs := correlateCode(t, "--sacct", a, "--sacct", b)
	if !strings.Contains(errs, b+" has the same content as "+a) {
		t.Fatal(errs)
	}
}

// Telemetry given twice is read once. Equal process lists of two nodes are
// two lists, and the same list of one node is one.
func TestCorrelateSameContentByKind(t *testing.T) {
	dir := t.TempDir()
	telem := put(t, filepath.Join(dir, "agent.jsonl"), `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T12:00:00Z","node":"n1","pid":1,"devices":["/dev/nvidia0"]}`+"\n")
	copied := put(t, filepath.Join(dir, "copy.jsonl"), `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T12:00:00Z","node":"n1","pid":1,"devices":["/dev/nvidia0"]}`+"\n")
	sacct := put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow)
	jobs := put(t, filepath.Join(dir, "jobs.json"), `{"jobs":[],"errors":[]}`)
	pids := put(t, filepath.Join(dir, "pids.txt"), "PID      JOBID    STEPID   LOCALID GLOBALID\n")

	_, _, errs := correlateCode(t, "--telemetry", telem, "--telemetry", copied)
	if !strings.Contains(errs, "copy.jsonl has the same content") {
		t.Error("a telemetry copy was read twice:", errs)
	}
	lists := []string{"--sacct", sacct, "--scontrol-jobs", jobs, "--scontrol-pids", "n1=" + pids}
	_, _, errs = correlateCode(t, append(lists, "--scontrol-pids", "n2="+pids)...)
	if strings.Contains(errs, "same content") {
		t.Error("the list of a second node was skipped:", errs)
	}
	_, _, errs = correlateCode(t, append(lists, "--scontrol-pids", "n1="+pids)...)
	if !strings.Contains(errs, "pids.txt has the same content") {
		t.Error("one list given twice was read twice:", errs)
	}
}

const nodeCadvisor = `container_cpu_usage_seconds_total{container="",cpu="total",id="/kubepods.slice/kubepods-pod11111111_1111_1111_1111_111111111111.slice",image="",name="",namespace="team-a",pod="p"} %d %d
container_spec_cpu_period{container="",id="/x",image="",name="",namespace="",pod=""} 100000
machine_cpu_cores 8
`

// The logins, jobs and node records of a collection reach correlate, and a
// source of them that is missing is not passed over.
func TestCollectEventsAreRead(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	s := put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow)
	logins := put(t, filepath.Join(dir, "j"), journal)
	a := put(t, filepath.Join(dir, "a.prom"), fmt.Sprintf(nodeCadvisor, 10, 1767225600000))
	b := put(t, filepath.Join(dir, "b.prom"), fmt.Sprintf(nodeCadvisor, 250, 1767225660000))
	config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf(`sources:
  - {name: jobs, type: sacct, in: [%s]}
  - {name: logins, type: sshd-journal, in: [%s]}
  - {name: node, type: node, options: {node: n1, cadvisor: [%s, %s]}}
`, s, logins, a, b))
	code, _, stderr := collectCode(t, "--config", config, "--out", out)
	got := sourcesOf(t, runFolders(t, out)[0])
	if code != 0 || got["node"].Records == 0 || got["logins"].Records == 0 {
		t.Fatal(code, got, stderr)
	}
	rules := func(args ...string) (map[string]string, string) {
		_, text, errs := correlateCode(t, append(args, "--format", "json")...)
		var rep struct {
			Rules []struct{ ID, Status, Reason string }
		}
		if err := json.Unmarshal([]byte(text), &rep); err != nil {
			t.Fatal(err, errs)
		}
		m := map[string]string{}
		for _, r := range rep.Rules {
			m[r.ID] = r.Status + " " + r.Reason
		}
		return m, errs
	}
	all, errs := rules("--collection", runFolders(t, out)[0])
	if !strings.HasPrefix(all["XLR-007"], "evaluated") || strings.Contains(all["XLR-030"], "held none") {
		t.Fatal(all, errs)
	}

	// The same events given by hand too are read once.
	events := filepath.Join(runFolders(t, out)[0], got["logins"].File)
	_, errs = rules("--collection", runFolders(t, out)[0], "--events", events)
	if !strings.Contains(errs, "has the same content") {
		t.Error(errs)
	}

	put(t, logins, "not a journal\n")
	partOut := filepath.Join(dir, "part")
	if code, _, stderr := collectCode(t, "--config", config, "--out", partOut); code != 3 {
		t.Fatal(code, stderr)
	}
	// With the good run too there are logins, and the rule is still not clean.
	all, errs = rules("--collection", runFolders(t, out)[0], "--collection", runFolders(t, partOut)[0])
	if !strings.HasPrefix(all["XLR-007"], "degraded ") || !strings.Contains(all["XLR-007"], "source logins: partial") {
		t.Error(all["XLR-007"], errs)
	}
	all, errs = rules("--collection", runFolders(t, partOut)[0])
	if !strings.Contains(all["XLR-007"], "source logins: partial") {
		t.Error(all["XLR-007"], errs)
	}

	// A run that cannot be read may have held logins.
	all, errs = rules("--collection", runFolders(t, out)[0], "--collection", filepath.Join(dir, "run-without-manifest"))
	if !strings.HasPrefix(all["XLR-007"], "degraded ") || !strings.Contains(all["XLR-007"], "run-without-manifest") {
		t.Error(all["XLR-007"], errs)
	}
	// A failed node source is a network input that could not be read, and
	// XLR-030 is asked for.
	os.Remove(a)
	failedOut := filepath.Join(dir, "failed")
	nodeOnly := put(t, filepath.Join(dir, "n.yaml"), fmt.Sprintf("sources: [{name: node, type: node, options: {node: n1, cadvisor: [%s, %s]}}]\n", a, b))
	if code, _, stderr := collectCode(t, "--config", nodeOnly, "--out", failedOut); code != 3 {
		t.Fatal(code, stderr)
	}
	_, text, errs := correlateCode(t, "--collection", runFolders(t, failedOut)[0], "--format", "json")
	var rep struct {
		Layers []struct{ Layer, Status string }
		Rules  []struct{ ID string }
	}
	if err := json.Unmarshal([]byte(text), &rep); err != nil {
		t.Fatal(err, errs)
	}
	network, miner := "", false
	for _, l := range rep.Layers {
		if l.Layer == "network" {
			network = l.Status
		}
	}
	for _, r := range rep.Rules {
		miner = miner || r.ID == "XLR-030"
	}
	if network != "unreadable" || !miner {
		t.Error(network, miner, text)
	}

	for _, bad := range []string{
		"sources: [{name: a, type: node, options: {node: n}}]",
		"sources: [{name: a, type: node, live: true, options: {node: n, cadvisor: x}}]",
		"sources: [{name: a, type: node, options: {node: n, cgroup-root: /x}}]",
		"sources: [{name: a, type: node, in: [x], options: {node: n, cadvisor: x}}]",
	} {
		if _, _, err := parseCollectConfig([]byte(bad)); err == nil {
			t.Error("accepted:", bad)
		}
	}
}

// "needs a second scrape" is believed for the first run only. With a new --out
// for every run, each one says that it is the first.
func TestCorrelateWarmupOnlyFirst(t *testing.T) {
	dir := t.TempDir()
	a := put(t, filepath.Join(dir, "a.prom"), fmt.Sprintf(nodeCadvisor, 10, 1767225600000))
	b := put(t, filepath.Join(dir, "b.prom"), fmt.Sprintf(nodeCadvisor, 250, 1767225660000))
	n := 0
	collectRun := func(hour int, files string) string {
		n++
		out := filepath.Join(dir, fmt.Sprint(n))
		config := put(t, filepath.Join(dir, "c.yaml"), "collector: c\nsources: [{name: node, type: node, options: {node: n1, cadvisor: ["+files+"]}}]\n")
		collectCode(t, "--config", config, "--out", out)
		path := filepath.Join(runFolders(t, out)[0], "manifest.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m collection.Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		m.Started = time.Date(2026, 3, 2, hour, 0, 0, 0, time.UTC)
		data, _ = json.Marshal(m)
		put(t, path, string(data))
		return runFolders(t, out)[0]
	}
	excused := func(runs ...string) bool {
		var args []string
		for _, r := range runs {
			args = append(args, "--collection", r)
		}
		_, _, errs := correlateCode(t, args...)
		return !strings.Contains(errs, "source node: partial")
	}
	both := a + ", " + b
	first, good := collectRun(1, a), collectRun(2, both)
	if !excused(first, good) {
		t.Error("a first run was not excused")
	}
	if excused(good, collectRun(3, a), collectRun(4, both)) {
		t.Error("a single scrape after a good run was excused")
	}
	if excused(first, collectRun(2, a), collectRun(3, both)) {
		t.Error("a second single scrape was excused")
	}
}

// A collector that stops is seen where another one goes on.
func TestCorrelateCollectorStopped(t *testing.T) {
	dir := t.TempDir()
	in := put(t, filepath.Join(dir, "s.txt"), sacctHead+sacctRow)
	var args []string
	for i, c := range []struct {
		collector string
		hour      int
	}{{"a", 1}, {"b", 1}, {"b", 2}, {"b", 3}} {
		out := filepath.Join(dir, fmt.Sprint(i))
		config := put(t, filepath.Join(dir, "c.yaml"), fmt.Sprintf("every: 1h\ncollector: %s\nsources: [{name: acct, type: sacct, in: [%s]}]\n", c.collector, in))
		if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
			t.Fatal(code, stderr)
		}
		path := filepath.Join(runFolders(t, out)[0], "manifest.json")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var m collection.Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		m.Started = time.Date(2026, 3, 2, c.hour, 0, 0, 0, time.UTC)
		data, _ = json.Marshal(m)
		put(t, path, string(data))
		args = append(args, "--collection", runFolders(t, out)[0])
	}
	if _, _, errs := correlateCode(t, args...); !strings.Contains(errs, "collector a: no run after 2026-03-02T01:00:00Z") {
		t.Error(errs)
	}
}

// Sources are compared per collector: one that is lost degrades, one that is
// added is a note.
func TestCorrelateSourcesChange(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "benign-idle")
	base := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--slurm-nodes", "slurm-node-[0-1]"}
	dir := t.TempDir()
	in := func(name, text string) string { return put(t, filepath.Join(dir, name), text) }
	acct := "{name: acct, type: sacct, in: [" + in("s.txt", sacctHead+sacctRow) + "]}"
	logins := "{name: logins, type: sshd-journal, in: [" + in("j", journal) + "]}"
	renamed := "{name: other, type: sshd-journal, in: [" + in("j2", journal) + "]}"
	n := 0
	collectRun := func(collector string, hour int, sources ...string) string {
		n++
		out := filepath.Join(dir, fmt.Sprint(n))
		config := in("c.yaml", "collector: "+collector+"\nsources: ["+strings.Join(sources, ", ")+"]\n")
		if code, _, stderr := collectCode(t, "--config", config, "--out", out); code != 0 {
			t.Fatal(code, stderr)
		}
		d := runFolders(t, out)[0]
		data, err := os.ReadFile(filepath.Join(d, "manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		var m collection.Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		m.Started = time.Date(2026, 3, 2, hour, 0, 0, 0, time.UTC)
		data, _ = json.Marshal(m)
		in(filepath.Join(fmt.Sprint(n), filepath.Base(d), "manifest.json"), string(data))
		return d
	}
	judge := func(runs ...string) (int, string, string) {
		args := slices.Clone(base)
		for _, r := range runs {
			args = append(args, "--collection", r)
		}
		return correlateCode(t, args...)
	}
	for name, c := range map[string]struct {
		runs []string
		code int
		says string
	}{
		"lost in the last run": {[]string{collectRun("a", 1, acct, logins), collectRun("a", 2, acct)}, 3, "not in the run of 2026-03-02T02:00:00Z"},
		"lost in the middle":   {[]string{collectRun("a", 3, acct, logins), collectRun("a", 1, acct, logins), collectRun("a", 2, acct)}, 3, "not in the run of 2026-03-02T02:00:00Z"},
		"renamed":              {[]string{collectRun("a", 1, logins), collectRun("a", 2, renamed)}, 3, "not in the run of"},
		"added":                {[]string{collectRun("a", 1, acct), collectRun("a", 2, acct, logins)}, 0, "is judged from 2026-03-02T02:00:00Z on"},
		"two collectors":       {[]string{collectRun("node", 1, logins), collectRun("cluster", 2, acct)}, 0, "collector cluster: 1 run(s)"},
	} {
		code, text, errs := judge(c.runs...)
		if code != c.code || !strings.Contains(errs, c.says) {
			t.Error(name, code, errs, text)
		}
		if c.code == 3 && !strings.Contains(text, "XLR-007 DEGRADED") {
			t.Error(name, "XLR-007 is not degraded:", text)
		}
	}
}
