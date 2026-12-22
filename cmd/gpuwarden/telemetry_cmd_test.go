// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func writeTelemetry(t *testing.T, inj []telemetry.Injection) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.jsonl")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := telemetry.NewWriter(f)
	for _, r := range telemetry.Synthetic(telemetry.SynthOptions{Seed: 4, Ticks: 200, Inject: inj}) {
		if err := w.Write(r); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestAnomalyCommandExitCodes(t *testing.T) {
	clean := writeTelemetry(t, nil)
	bad := writeTelemetry(t, []telemetry.Injection{{Kind: telemetry.InjectUsageNoRequest, Tenant: 0, Tick: 100}})
	if got := runAnomaly([]string{"--in", clean, "--fail-on", "low"}); got != 0 {
		t.Errorf("clean data: exit %d, want 0", got)
	}
	if got := runAnomaly([]string{"--in", bad, "--fail-on", "high", "--format", "json"}); got != 1 {
		t.Errorf("bad data: exit %d, want 1", got)
	}
	if got := runAnomaly([]string{"--in", bad}); got != 0 {
		t.Errorf("no --fail-on: exit %d, want 0", got)
	}
	if got := runAnomaly([]string{"--in", filepath.Join(t.TempDir(), "missing")}); got != 2 {
		t.Errorf("missing file: exit %d, want 2", got)
	}
}

func TestAgentCommandOnce(t *testing.T) {
	out := filepath.Join(t.TempDir(), "o.jsonl")
	pods := filepath.Join(t.TempDir(), "pods.json")
	if err := os.WriteFile(pods, []byte(`{"items":[{"metadata":{"uid":"u","name":"p","namespace":"ns"},"spec":{"nodeName":"n","containers":[]},"status":{"phase":"Running"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runAgent([]string{"--node", "n", "--once", "--pods-file", pods, "--out", out}); got != 0 {
		t.Fatalf("exit %d", got)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	recs, err := telemetry.ReadAll(f)
	if err != nil || len(recs) != 1 || recs[0].Pod != "p" {
		t.Errorf("recs=%+v err=%v", recs, err)
	}
}
