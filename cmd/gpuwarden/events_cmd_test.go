// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEventsCommand(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "auth.log"), filepath.Join(dir, "events.jsonl")
	line := func(msg string) []byte { return []byte("Mar  1 12:00:00 node-1 sshd[1]: " + msg + "\n") }
	write := func(b []byte) {
		if err := os.WriteFile(in, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"events", "--from", "sshd-log", "--in", in, "--out", out}
	good := line("Accepted publickey for user-a from 192.0.2.10 port 5 ssh2")
	for _, c := range []struct {
		name string
		in   []byte
		args []string
		want int
	}{
		{"read", good, append(args, "--log-year", "2026"), 0},
		{"no year", good, args, 3},
		{"nothing written", line("Failed password for x"), append(args, "--allow-skipped"), 3},
		{"out is the input", good, []string{"events", "--from", "sshd-log", "--in", in, "--out", in}, 2},
		{"unknown source", good, []string{"events", "--from", "x", "--in", in, "--out", out}, 2},
		{"node is missing", good, []string{"events", "--from", "ps", "--in", in, "--out", out}, 2},
	} {
		write(c.in)
		if got := run(c.args); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
	if st, err := os.Stat(out); err != nil || st.Mode().Perm() != 0o600 {
		t.Error("output file", st, err)
	}
}

func TestEventsTetragon(t *testing.T) {
	out := filepath.Join(t.TempDir(), "events.jsonl")
	args := []string{"events", "--from", "tetragon", "--in", "../../test/fixtures/tetragon/tetragon.log", "--out", out}
	if got := run(args); got != 0 {
		t.Fatalf("exit %d", got)
	}
	b, err := os.ReadFile(out)
	if err != nil || !bytes.Contains(b, []byte(`"source":"tetragon"`)) || bytes.Contains(b, []byte("SECRET")) {
		t.Fatalf("%v: %s", err, b)
	}
	args = append(args, "--in", "../../test/fixtures/tetragon/ratelimit.log")
	if got := run(args); got != 3 {
		t.Errorf("dropped events: exit %d", got)
	}
}
