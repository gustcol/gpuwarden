// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"strings"
	"testing"
)

// selectingFake strips the selection flags, checks they are there, and passes
// the call to the table based fake.
func selectingFake(t *testing.T, f *fakeCluster, count *int) Runner {
	return func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		*count++
		if len(args) < 4 || args[0] != "--kubeconfig" || args[1] != "/k/cfg" || args[2] != "--context" || args[3] != "lab" {
			t.Fatalf("call without --kubeconfig/--context: %v", args)
		}
		return f.run(ctx, name, args[4:]...)
	}
}

func TestLiveAddsKubeconfigAndContextToEveryCall(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{}}
	n := 0
	var warn strings.Builder
	_, err := Live(Options{CLI: "kubectl", Kubeconfig: "/k/cfg", Context: "lab", Run: selectingFake(t, f, &n), Warn: &warn})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("only %d calls", n)
	}
}

func TestResolveCLISelAddsFlagsAndAnnounces(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{}}
	n := 0
	var announced []string
	sel := Selection{Kubeconfig: "/k/cfg", Context: "lab", Before: func(cli string) { announced = append(announced, cli) }}
	got, err := ResolveCLISel(sel, "kubectl", lookOnly("kubectl"), selectingFake(t, f, &n))
	if err != nil || got != "kubectl" {
		t.Fatalf("got %q, %v", got, err)
	}
	if n != 1 || len(announced) != 1 || announced[0] != "kubectl" {
		t.Fatalf("calls=%d announced=%v", n, announced)
	}
}

func TestDescribe(t *testing.T) {
	var got []string
	run := func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		got = append([]string{name}, args...)
		return []byte("lab\nhttps://10.0.0.1:6443\n"), nil, nil
	}
	info := Describe(context.Background(), "kubectl", Selection{Context: "lab"}, run)
	if info.Context != "lab" || info.Server != "https://10.0.0.1:6443" {
		t.Fatalf("info %+v", info)
	}
	line := strings.Join(got, " ")
	if !strings.Contains(line, "--context lab") || !strings.Contains(line, "config view --minify") {
		t.Fatalf("args %q", line)
	}
	if s := info.String(); !strings.Contains(s, "kubeconfig=from environment") || !strings.Contains(s, "https://10.0.0.1:6443") {
		t.Fatalf("string %q", s)
	}
	// Current context is read when none was given.
	info = Describe(context.Background(), "oc", Selection{}, run)
	if info.Context != "lab" {
		t.Fatalf("context %q", info.Context)
	}
}
