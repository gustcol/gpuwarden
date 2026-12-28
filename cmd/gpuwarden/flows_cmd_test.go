// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func flowsCode(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return capture(t, func() int { return run(append([]string{"flows"}, args...)) })
}

const netobservFixture = "../../test/fixtures/netobserv/synthetic-attack.jsonl"

func TestFlowsCommand(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "flows.jsonl")
	ranges := []string{"--from", "netobserv", "--in", netobservFixture, "--out", out,
		"--cluster-cidr", "192.0.2.0/24", "--external-cidr", "0.0.0.0/0,::/0"}

	// Node traffic is not judged by default, so the run is incomplete.
	code, stdout, stderr := flowsCode(t, ranges...)
	if code != 3 || stdout != "" || !strings.Contains(stderr, "not judged") || !strings.Contains(stderr, "read ") {
		t.Fatalf("code %d, stdout %q, stderr %s", code, stdout, stderr)
	}
	if code, _, stderr = flowsCode(t, append(ranges, "--allow-skipped")...); code != 0 {
		t.Fatalf("code %d: %s", code, stderr)
	}
	if code, _, stderr = flowsCode(t, append(ranges, "--node-traffic", "ignore")...); code != 0 || !strings.Contains(stderr, "ignored") {
		t.Fatalf("code %d: %s", code, stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), `"peer":"203.0.113.9"`) {
		t.Fatalf("%v", err)
	}
	// correlate reads it.
	_, text, _ := correlateCode(t, "--flows", out)
	if !strings.Contains(text, "XLR-003") || !strings.Contains(text, "network    present") {
		t.Fatal(text)
	}
	// Nothing converted stays exit 3, and leaves no older output behind.
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ = flowsCode(t, "--from", "netobserv", "--in", empty, "--out", out, "--allow-skipped")
	if b, _ = os.ReadFile(out); code != 3 || len(b) != 0 {
		t.Fatalf("code %d, %d bytes", code, len(b))
	}
	// "-" writes to stdout.
	ranges[5] = "-"
	if _, stdout, _ = flowsCode(t, ranges...); !strings.Contains(stdout, `"schemaVersion":"1"`) {
		t.Fatal("nothing on stdout")
	}
}

func TestFlowsUsageErrors(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in.jsonl"), filepath.Join(dir, "out.jsonl")
	if err := os.WriteFile(in, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := []string{"--from", "netobserv", "--in", in, "--out", out}
	for _, args := range [][]string{
		{},
		{"--from", "tcpdump", "--in", in, "--out", out},
		{"--from", "hubble", "--in", in, "--out", out, "--sampling", "1"},
		{"--from", "netobserv", "--out", out},
		{"--from", "netobserv", "--in", in},
		{"--from", "netobserv", "--in", in, "--out", in},
		{"--from", "netobserv", "--in", filepath.Join(dir, "missing"), "--out", out},
		{"--from", "netobserv", "--in", dir, "--out", out},
		append(ok, "--cluster-cidr", "10.0.0.0"),
		append(ok, "--external-cidr", "nope"),
		append(ok, "--sampling", "-1"),
		append(ok, "--node-traffic", "keep"),
		append(ok, "--skew", "-1s"),
		append(ok, "--max-records", "0"),
		append(ok, "--service-limit-gib", "-1"),
		append(ok, "--known-backend", "0.0.0.0/0"),
		append(ok, "--known-backend", "::/0"),
		append(ok, "--known-backend", "10.0.0.1/0"),
		append(ok, "--known-backend", "storage"),
		append(ok, "extra"),
		append(ok, "--unknown"),
	} {
		if code, _, stderr := flowsCode(t, args...); code != 2 {
			t.Errorf("%v: code %d, %s", args, code, stderr)
		}
	}
	if b, err := os.ReadFile(in); err != nil || string(b) != "{}\n" {
		t.Fatalf("the input was changed: %q %v", b, err)
	}
	if code, stdout, _ := flowsCode(t, "-h"); code != 0 || !strings.Contains(stdout, "--cluster-cidr") {
		t.Fatalf("help: %d", code)
	}
}

func TestFlowsOutputKinds(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{link, dir, os.DevNull} {
		if code, _, stderr := flowsCode(t, "--from", "netobserv", "--in", netobservFixture, "--out", out); code != 2 {
			t.Errorf("%s: code %d, %s", out, code, stderr)
		}
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "keep" {
		t.Fatalf("%q %v", b, err)
	}
	// An output file is private, also when it replaces one that was not.
	flowsCode(t, "--from", "netobserv", "--in", netobservFixture, "--out", target)
	if st, err := os.Stat(target); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st.Mode(), err)
	}
}

// gpuwarden collect reads the messages and whether the source was incomplete.
func TestFlowsHubbleTellsItsCaller(t *testing.T) {
	dir := t.TempDir()
	lost := filepath.Join(dir, "lost.jsonl")
	if err := os.WriteFile(lost, []byte(`{"lost_events":{"num_events_lost":"1"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   []string
		want bool
	}{
		{[]string{lost}, true},
		{[]string{"../../test/fixtures/hubble/hubble-0.jsonl", "../../test/fixtures/hubble/hubble-1.jsonl"}, false},
	} {
		args := []string{"--from", "hubble", "--out", filepath.Join(dir, "out.jsonl"), "--allow-skipped"}
		for _, in := range c.in {
			args = append(args, "--in", in)
		}
		var msg strings.Builder
		incomplete := false
		flowsRun(args, &msg, &incomplete)
		if incomplete != c.want || !strings.Contains(msg.String(), "Hubble counts no bytes") {
			t.Errorf("%v: incomplete=%v, %s", c.in, incomplete, msg.String())
		}
	}
}

func TestFlowsHubble(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.jsonl")
	in := []string{"--from", "hubble", "--in", "../../test/fixtures/hubble/hubble-0.jsonl", "--in", "../../test/fixtures/hubble/hubble-1.jsonl", "--out", out}
	code, _, stderr := flowsCode(t, in...)
	if code != 0 || !strings.Contains(stderr, "Hubble counts no bytes") {
		t.Fatalf("code %d: %s", code, stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), `"type":"contact"`) || strings.Contains(string(b), "bytesOut") {
		t.Fatalf("%v: %s", err, b)
	}
	lost := filepath.Join(t.TempDir(), "lost.jsonl")
	if err := os.WriteFile(lost, []byte(`{"lost_events":{"num_events_lost":"1"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := flowsCode(t, append(in, "--in", lost)...); code != 3 {
		t.Errorf("lost events: code %d: %s", code, stderr)
	}
	if code, _, stderr := flowsCode(t, append(in, "--in", lost, "--allow-skipped")...); code != 0 {
		t.Errorf("allow-skipped: code %d: %s", code, stderr)
	}
}
