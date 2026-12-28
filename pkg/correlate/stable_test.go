// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A note that lists only some of the programs lists the same ones every time.
// The scenarios that TestCorrelateOutputIsStable runs have no such note.
func TestAllowedProgramsNoteIsStable(t *testing.T) {
	ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 95 },
		procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
	sameNumbers(ds)
	heartbeats(ds, 90)
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"/opt/a", "/opt/b", "/opt/c", "/opt/d", "/opt/e"}
	var recs []telemetry.Record
	for i := range 90 {
		at, util := useStart.Add(time.Duration(i)*time.Minute), 95.0
		recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM, Time: at, Node: "n1", NoPod: true, GPU: "3", GPUMinors: []int{3}, GPUUtilPercent: &util})
		for n, exe := range cfg.HostAllow {
			pid := 200 + n
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: at, Node: "n1", Comm: "x", Exe: exe, ExeVerified: true, UID: new(int), Cgroup: "host",
				PID: &pid, GPUMinors: []int{3}, Devices: []string{"/dev/nvidia3"}})
		}
	}
	ds.AddTelemetry("allowed.jsonl", recs)
	first := ""
	for i := range 40 {
		got, err := json.Marshal(Analyze(ds, cfg))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = string(got)
			if !containsAll(first, "which does not explain load", "/opt/a, /opt/b, /opt/c") {
				t.Fatalf("no note about the programs: %s", first)
			}
		} else if string(got) != first {
			t.Fatalf("run %d differs:\n%s\n%s", i+1, first, got)
		}
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
