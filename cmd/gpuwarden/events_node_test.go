// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeRecordsThenCorrelate(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	sock := header + "ESTAB 0 0 192.0.2.1:5000 203.0.113.9:443 cgroup:/system.slice/slurmstepd.scope/job_42/step_0 bytes_sent:"
	a := write("a.txt", sock+"10 bytes_received:10\n")
	b := write("b.txt", sock+"20 bytes_received:30\n")
	out := filepath.Join(dir, "events.jsonl")
	args := []string{"--node", "n1", "--out", out, "--ss", "2026-03-02T06:01:00Z=" + b, "--ss", "2026-03-02T06:00:00Z=" + a}
	code, _, errOut := capture(t, func() int { return runEvents(append([]string{"--from", "node"}, args...)) })
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	data, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(data), `"jobId":"slurm:42"`) || !strings.Contains(string(data), `"bytes":10,"bytesReceived":20`) {
		t.Fatalf("%s %v", data, err)
	}
	code, stdout, errOut := correlateCode(t, "--events", out, "--allow-skipped")
	if !strings.Contains(stdout, "XLR-030 NOT EVALUATED") || code != 0 {
		t.Errorf("exit %d: %s %s", code, stdout, errOut)
	}
	// One poll says nothing, and a line that is not read is not clean.
	for want, args := range map[int][]string{
		2: {"--node", "n1", "--out", out, "--ss", "2026-03-02T06:00:00Z=" + a},
		3: {"--node", "n1", "--out", out, "--ss", "2026-03-02T06:00:00Z=" + write("c.txt", "junk\n"), "--ss", "2026-03-02T06:01:00Z=" + b},
	} {
		if code, _, errOut := capture(t, func() int { return runEvents(append([]string{"--from", "node"}, args...)) }); code != want {
			t.Errorf("exit %d, want %d: %s", code, want, errOut)
		}
	}
}

// An input that says nothing is not read as nothing there.
func TestNodeRecordsBadFilesAreNotClean(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	real := func(name string) string { return filepath.Join("..", "..", "pkg", "noderecords", "testdata", name) }
	// The captures hold the four metrics that are read; a kubelet writes more
	// after them.
	answer := func(name string) string {
		b, err := os.ReadFile(real(name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b) + "container_start_time_seconds{id=\"/\"} 1\n"
	}
	m1, m2 := write("m1.txt", answer("metrics-1.txt")), write("m2.txt", answer("metrics-2.txt"))
	whole := answer("metrics-2.txt")
	cut := write("cut.txt", whole[:strings.Index(whole, "\ncontainer_spec_cpu_quota{")+1])
	bad := write("err.txt", "Error from server (Forbidden): nodes \"n1\" is forbidden\n")
	empty := write("empty.txt", "")
	forged := []string{"--cadvisor", m1, "--cadvisor", m2}
	clean := func(name string) string {
		var out strings.Builder
		for _, line := range strings.SplitAfter(answer(name), "\n") {
			// The forged series is the one below a container scope.
			if !strings.Contains(line, ".scope/kubelet-kubepods") {
				out.WriteString(line)
			}
		}
		return write("clean-"+name, out.String())
	}
	m := []string{"--cadvisor", clean("metrics-1.txt"), "--cadvisor", clean("metrics-2.txt")}
	s := func(files ...string) []string {
		var out []string
		for i, f := range files {
			out = append(out, "--ss", "2026-03-02T06:0"+string(rune('0'+i))+":00Z="+f)
		}
		return out
	}
	polls := []string{real("ss-pod-1.txt"), real("ss-pod-2.txt")}
	// A control plane node with its static pods is healthy.
	node := []string{real("ss-node-1.txt"), real("ss-node-2.txt")}
	root := filepath.Join(dir, "cg")
	captured, err := os.ReadFile(real("cgroup-1.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split(string(captured), "== ")[1:] {
		file, body, _ := strings.Cut(part, "\n")
		p := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		args []string
		want int
	}{
		"two polls":              {s(polls...), 0},
		"a control plane node":   {append(append([]string{"--cgroup-root", root, "--interval", "1s"}, m...), s(node...)...), 0},
		"whole answers":          {append(append([]string{}, m...), s(polls...)...), 0},
		"a forged series":        {append(append([]string{}, forged...), s(polls...)...), 3},
		"a third file, an error": {append(append([]string{}, m...), "--cadvisor", bad), 3},
		"a cut file":             {append(append([]string{}, m...), "--cadvisor", cut), 3},
		"good and error polls":   {append(append([]string{}, m...), s(polls[0], polls[1], bad)...), 3},
		"empty polls":            {append(append([]string{}, m...), s(empty, empty)...), 3},
	} {
		args := append([]string{"--node", "n1", "--out", filepath.Join(dir, "out.jsonl")}, c.args...)
		if code, _, errOut := capture(t, func() int { return runEvents(append([]string{"--from", "node"}, args...)) }); code != c.want {
			t.Errorf("%s: exit %d, want %d: %s", name, code, c.want, errOut)
		}
	}
}
