// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A program at a daemon's path that the agent did not confirm to be the node's
// file is judged like any other program, wherever it starts.
func TestSlurmDaemonPathNotConfirmed(t *testing.T) {
	const from = 30
	at := func(i int) time.Time { return useStart.Add(time.Duration(i) * time.Minute) }
	for _, c := range []struct {
		name       string
		job        bool // a job holds GPU 2 of the node
		gpu        int  // what the program holds
		busy       func(i int) bool
		unattended bool // no finding once the file check passes
	}{
		{"an idle node, no load", false, 2, func(int) bool { return false }, true},
		{"beside a job, on its GPU, which it does not load", true, 2, func(i int) bool { return false }, true},
		{"beside a job, bursty load on its GPU", true, 2, func(i int) bool { return i >= from && i%6 < 3 }, true},
		{"beside a job, on a free GPU", true, 3, func(int) bool { return false }, true},
	} {
		for _, verified := range []bool{false, true} {
			jobs := []string{"7 a n1 1"}
			if !c.job {
				jobs = pastJob
			}
			ds := slurmRounds{n: 90, step: time.Minute, util: func(i int) float64 {
				if c.gpu == 2 && c.busy(i) {
					return 95
				}
				return 0
			}, procs: func(int) []string {
				if c.job {
					return []string{"7"}
				}
				return nil
			}}.dataset(t, jobs)
			sameNumbers(ds)
			heartbeats(ds, 90)
			var recs []telemetry.Record
			for i := range 90 {
				if c.gpu != 2 {
					util := 0.0
					recs = append(recs, usageOf(i, c.gpu, &util))
				}
				if i >= from {
					pid := 900
					recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: at(i), Node: "n1",
						Comm: "nv", Exe: "/usr/bin/nv-fabricmanager", ExeVerified: verified, UID: new(int), Cgroup: "host", PID: &pid, GPUMinors: []int{c.gpu}})
				}
			}
			ds.AddTelemetry("late.jsonl", recs)
			fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
			switch {
			case !verified && (len(fs) != 1 || fs[0].Severity == "low"):
				t.Errorf("%s: %+v", c.name, fs)
			case verified && c.unattended && len(fs) != 0:
				t.Errorf("%s, checked: %+v", c.name, fs)
			}
		}
	}
}

// Flat load beside a job by a late program under a daemon's path is not put on
// the job's owner.
func TestSlurmDaemonPathNotConfirmedFlatLoad(t *testing.T) {
	ds := slurmRounds{n: 90, step: time.Minute, procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
	sameNumbers(ds)
	heartbeats(ds, 90)
	var recs []telemetry.Record
	for i := 30; i < 90; i++ {
		pid := 900
		recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1",
			Comm: "nv", Exe: "/usr/bin/nv-fabricmanager", Cgroup: "host", PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
	}
	ds.AddTelemetry("late.jsonl", recs)
	rep := Analyze(ds, DefaultConfig())
	if fs := findings(rep, IDOutsideJob); len(fs) != 1 {
		t.Errorf("outside the job: %+v", fs)
	}
	for _, f := range append(findings(rep, IDHiddenMiner), rep.flatJobLoads...) {
		if f.Entities.Job != "" || f.Entities.Tenant != "" {
			t.Errorf("put on the job: %+v", f)
		}
	}
	if len(findings(rep, IDHiddenMiner)) != 1 {
		t.Errorf("notes: %v", status(rep, IDHiddenMiner).Notes)
	}
}

// Short pieces of load on a GPU that nothing explains are all in the total.
func TestSlurmUnexplainedShortPieces(t *testing.T) {
	step := 30 * time.Second
	ds := slurmRounds{n: 720, step: step, util: func(int) float64 { return 0 },
		procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
	var recs []telemetry.Record
	for i := range 720 {
		util := 0.0
		if i%3 == 0 {
			util = 95
		}
		r := usageOf(0, 3, &util)
		r.Time = useStart.Add(time.Duration(i) * step)
		recs = append(recs, r)
	}
	ds.AddTelemetry("free.jsonl", recs)
	cfg := DefaultConfig()
	cfg.HostAllow = slices.Clone(nvidiaDaemons)
	if notes := strings.Join(status(Analyze(ds, cfg), IDOutsideJob).Notes, "\n"); !strings.Contains(notes, "GPU 3 of n1 for 2h0m0s in all") {
		t.Errorf("%s", notes)
	}
}

// What a daemon's note says of load that no allocation explains has its time.
func TestSlurmDaemonNoteHasTheTime(t *testing.T) {
	ds := slurmRounds{n: 90, step: time.Minute, util: func(i int) float64 {
		if i >= 30 && i < 40 {
			return 95
		}
		return 0
	}}.dataset(t, []string{"7 a n1 1"})
	sameNumbers(ds)
	heartbeats(ds, 90)
	persistenced(ds, 90)
	notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n")
	if !strings.Contains(notes, "load that no job or process explains: GPU 2 for 10m0s in all") {
		t.Errorf("%s", notes)
	}
}

// One failure of the exporter excuses only the records missing then, not later.
func TestSlurmLaterExporterFailure(t *testing.T) {
	ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 }}.dataset(t, pastJob)
	sameNumbers(ds)
	heartbeats(ds, 90)
	persistenced(ds, 90)
	for i := range ds.Telemetry {
		if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUProcess {
			r.GPUMinors, r.Devices = []int{2, 3}, []string{"/dev/nvidia2", "/dev/nvidia3"}
		}
	}
	for i := 80; i < 90; i++ {
		ds.Beats[i].Heartbeat.Sources = map[string]string{telemetry.SourceDCGM: telemetry.StateError}
	}
	if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}
