// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The scontrol flags need their companions, and a run with them reads the
// files. The sample data is synthetic.
func TestCorrelateScontrolFlags(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sacct := write("sacct.txt", "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n1|alice|a1|p|RUNNING|2026-03-01T12:00:00|Unknown|n1|gres/gpu=1\n")
	telemetry := write("agent.jsonl", `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T12:00:00Z","node":"n1","pid":1,"devices":["/dev/nvidia0"]}`+"\n")
	jobs := write("jobs.json", `{"jobs":[],"errors":[]}`)
	pids := write("pids.txt", "PID      JOBID    STEPID   LOCALID GLOBALID\n")
	for _, args := range [][]string{
		{"--scontrol-jobs", jobs},
		{"--sacct", sacct, "--scontrol-pids", "n1=" + pids},
		{"--sacct", sacct, "--scontrol-jobs", jobs, "--scontrol-pids", pids},
		{"--sacct", sacct, "--gpu-index-nodes", "n[1-"},
		{"--sacct", sacct, "--gpu-constrained-nodes", "n[1-"},
	} {
		if code := runCorrelate(args); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	args := []string{"--telemetry", telemetry, "--sacct", sacct, "--scontrol-jobs", jobs, "--scontrol-pids", "n1=" + pids,
		"--gpu-index-nodes", "n[1-2]", "--gpu-constrained-nodes", "n1", "--allow-skipped"}
	if code := runCorrelate(args); code != 0 {
		t.Errorf("exit %d, want 0", code)
	}
}
