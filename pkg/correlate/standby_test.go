// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// daemonsAndLoad is an idle node with NVIDIA's daemons, on which GPU 2 shows
// load in the rounds from 30 to 30+minutes, and a process of exe holds it then.
func daemonsAndLoad(t *testing.T, minutes int, exe string) *Dataset {
	t.Helper()
	in := func(i int) bool { return i >= 30 && i < 30+minutes }
	ds := slurmRounds{n: 90, step: time.Minute, exe: exe,
		util: func(i int) float64 {
			if in(i) {
				return 95
			}
			return 0
		},
		procs: func(i int) []string {
			if exe != "" && in(i) {
				return []string{""}
			}
			return nil
		}}.dataset(t, pastJob)
	sameNumbers(ds)
	heartbeats(ds, 90)
	var recs []telemetry.Record
	for i := range 90 {
		for n, path := range nvidiaDaemons {
			pid := 2 + n
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
				Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Comm: "nv", Exe: path, ExeVerified: true, UID: new(int), Cgroup: "host",
				PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
		}
	}
	ds.AddTelemetry("daemons.jsonl", recs)
	return ds
}

// Load that lasted is one finding, and it names the daemons as present. A check
// shorter than XLR-001 reports leaves the node as it was without load.
func TestSlurmDaemonsBesideLoad(t *testing.T) {
	for _, minutes := range []int{3, 40} {
		rep := Analyze(daemonsAndLoad(t, minutes, ""), DefaultConfig())
		fs := findings(rep, IDOutsideJob)
		if minutes == 3 {
			if len(fs) != 0 {
				t.Errorf("3 minutes: %+v", fs)
			}
			continue
		}
		if len(fs) != 1 || fs[0].Entities.Process != "" || !strings.Contains(strings.Join(fs[0].Notes, "; "), "so they are not named as the cause") {
			t.Fatalf("40 minutes: %+v", fs)
		}
		for _, e := range fs[0].Evidence {
			if e.Layer == Host {
				t.Errorf("a daemon is evidence: %+v", e)
			}
		}
	}
	fs := findings(Analyze(daemonsAndLoad(t, 40, "/tmp/xy"), DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || fs[0].Entities.PID == nil || *fs[0].Entities.PID != 100 || strings.Contains(fmt.Sprintf("%+v", fs[0].Evidence), "nvidia-persiste") {
		t.Fatalf("a process beside the daemons: %+v", fs)
	}
}

// Beside a job, where load that names no pod is no finding of its own, a daemon
// is reported only once the load on a GPU nobody was given has lasted.
func TestSlurmDaemonBesideAJob(t *testing.T) {
	for minutes, want := range map[int]int{3: 0, 20: 1} {
		ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 95 },
			procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
		sameNumbers(ds)
		heartbeats(ds, 90)
		persistenced(ds, 90)
		var recs []telemetry.Record
		for i := range 90 {
			pid, util := 3, 0.0
			if i >= 30 && i < 30+minutes {
				util = 95
			}
			at := useStart.Add(time.Duration(i) * time.Minute)
			recs = append(recs,
				telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM, Time: at, Node: "n1", NoPod: true, GPU: "3", GPUMinors: []int{3}, GPUUtilPercent: &util},
				telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: at, Node: "n1", Comm: "nv-hostengine", Exe: "/usr/bin/nv-hostengine", ExeVerified: true, UID: new(int), Cgroup: "host",
					PID: &pid, GPUMinors: []int{2, 3}, Devices: []string{"/dev/nvidia2", "/dev/nvidia3"}})
		}
		ds.AddTelemetry("free.jsonl", recs)
		if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != want {
			t.Errorf("%d minutes: %+v", minutes, fs)
		}
	}
}

// With short rounds, a sample that stays after a job ended is still that job's.
func TestLingerTime(t *testing.T) {
	start := useStart
	job := &Job{ID: "7", Kind: "slurm"}
	for _, step := range []time.Duration{5 * time.Second, time.Minute} {
		h := &hostGPU{rounds: map[string][]time.Time{}, ends: map[string][]ended{"n1": {{start.Add(10 * step), job}}}}
		for i := range 100 {
			h.rounds["n1"] = append(h.rounds["n1"], start.Add(time.Duration(i)*step))
		}
		for after, want := range map[time.Duration]bool{31 * time.Second: true, 10 * time.Minute: false} {
			if got := len(h.justEnded("n1", "slurm", start.Add(10*step+after))) == 1; got != want {
				t.Error(step, after, got)
			}
		}
	}
}

func TestCauseFirst(t *testing.T) {
	proc := func(exe, comm string, pid int) *TRec {
		return &TRec{Record: telemetry.Record{Type: telemetry.TypeGPUProcess, Exe: exe, Comm: comm, PID: &pid, Cgroup: "host"}}
	}
	d, a, b := proc("/usr/bin/nv-hostengine", "nv-hostengine", 1), proc("/tmp/a", "a", 2), proc("/tmp/b", "b", 3)
	for _, c := range []struct {
		procs []*TRec
		first string
		one   bool
	}{
		{[]*TRec{d, a}, procName(a), true},
		{[]*TRec{d, a, b}, procName(a), false},
		{[]*TRec{d}, procName(d), true},
		{[]*TRec{a}, procName(a), true},
	} {
		var names []string
		for _, p := range c.procs {
			names = append(names, procName(p))
		}
		out, one, _ := causeFirst(names, c.procs)
		if out[0] != c.first || one != c.one || len(out) != len(names) || !slices.Contains(out, names[0]) {
			t.Error(names, out, one)
		}
	}
}
