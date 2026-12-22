// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"io"
	"testing"
	"time"
)

func TestClusterSelectionOnEveryCall(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("NOT_FOUND")
	var seen int
	run := func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
		seen++
		if len(args) < 4 || args[0] != "--context" || args[1] != "lab" || args[2] != "--kubeconfig" || args[3] != "/tmp/kc" {
			t.Fatalf("call without cluster selection: %v", args)
		}
		return f.run(ctx, stdin, name, args[4:]...)
	}
	c := &Cluster{CLI: "kubectl", Context: "lab", Kubeconfig: "/tmp/kc", Run: run, Poll: time.Millisecond, Sleep: func(time.Duration) {}}
	e, err := NewEnv(context.Background(), c, Options{
		Images: DefaultImages(), Log: io.Discard, RunID: "abc123", Timeout: 5 * time.Millisecond,
		Token: func() string { return "0123456789abcdef" },
	})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := Lookup("B4")
	e.RunProbe(context.Background(), p)
	if seen < 5 {
		t.Fatalf("only %d calls seen", seen)
	}
}
