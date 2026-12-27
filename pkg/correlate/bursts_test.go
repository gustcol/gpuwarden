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

// Load outside every job in pieces too short to count alone adds up, one check
// a day does not, and neither a missing sample nor a restart of the agent
// starts the sum again.
func TestSlurmBurstsAddUp(t *testing.T) {
	const m, h = time.Minute, time.Hour
	between := func(d, from, length time.Duration) bool { return d >= from && d < from+length }
	for _, c := range []struct {
		name    string
		busy    func(d time.Duration) bool
		missing func(d time.Duration) bool
		want    int
		adds    string
	}{
		{"4 minutes, one idle, for an hour", func(d time.Duration) bool { return between(d, h, h) && d%(5*m) < 4*m }, nil, 1, ""},
		{"3 minutes twice", func(d time.Duration) bool { return between(d, h, 3*m) || between(d, h+30*m, 3*m) }, nil, 1, "adds up 2 stretches"},
		{"3 minutes twice, two hours apart", func(d time.Duration) bool { return between(d, h, 3*m) || between(d, 3*h, 3*m) }, nil, 0, ""},
		{"once a day", func(d time.Duration) bool { return d%(24*h) >= h && d%(24*h) < h+3*m }, nil, 0, ""},
		{"two rounds a time", func(d time.Duration) bool { return between(d, h, h) && d%(10*m) < 2*m }, nil, 0, ""},
		{"3 minutes and 2 rounds", func(d time.Duration) bool { return between(d, h, 3*m) || between(d, h+30*m, 2*m) }, nil, 0, ""},
		{"a sample missing in each", func(d time.Duration) bool { return between(d, h, 4*m) || between(d, h+30*m, 4*m) },
			func(d time.Duration) bool { return d == h+m || d == h+31*m }, 1, "adds up 2 stretches"},
		{"nothing recorded from one to the next", func(d time.Duration) bool { return between(d, h, 3*m) || between(d, h+30*m, 3*m) },
			func(d time.Duration) bool { return between(d, h+3*m, 27*m) }, 1, ""},
		{"no records between", func(d time.Duration) bool { return between(d, h, 3*m) || between(d, h+30*m, 3*m) },
			func(d time.Duration) bool { return between(d, h+5*m, 20*m) }, 1, "adds up 2 stretches"},
	} {
		var at []time.Duration
		for d := time.Duration(0); d < 30*h; d += m {
			if c.missing == nil || !c.missing(d) {
				at = append(at, d)
			}
		}
		ds := slurmRounds{at: at, util: func(i int) float64 {
			if c.busy(at[i]) {
				return 80
			}
			return 0
		}}.dataset(t, pastJob)
		fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
		if len(fs) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(fs), c.want)
		} else if c.adds != "" && (!strings.Contains(strings.Join(fs[0].Notes, "\n"), c.adds) || !strings.Contains(strings.Join(fs[0].Notes, "\n"), "health check that runs after jobs")) {
			t.Errorf("%s: %q", c.name, fs[0].Notes)
		}
	}
}

// restarted is an idle node with NVIDIA's daemons on GPU 2 for 90 minutes, on
// which the daemons of exes have a new pid from round 40 on.
func restarted(t *testing.T, util func(i int) float64, blank func(i int) bool, jobs ...string) *Dataset {
	t.Helper()
	if jobs == nil {
		jobs = pastJob
	}
	ds := slurmRounds{n: 90, step: time.Minute, util: util, procs: func(int) []string {
		if jobs[0] == pastJob[0] {
			return nil
		}
		return []string{"7"}
	}}.dataset(t, jobs)
	sameNumbers(ds)
	heartbeats(ds, 90)
	n := 0
	for i := range ds.Telemetry {
		if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
			if blank != nil && blank(n) {
				r.GPUUtilPercent = nil
			}
			n++
		}
	}
	var recs []telemetry.Record
	for i := range 90 {
		for k, path := range nvidiaDaemons {
			pid := 2 + k
			if i == 40 {
				continue
			}
			if i > 40 {
				pid += 100
			}
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
				Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Comm: "nv", Exe: path, ExeVerified: true, UID: new(int), Cgroup: "host",
				PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
		}
	}
	ds.AddTelemetry("daemons.jsonl", recs)
	return ds
}

// A daemon at its usual path that was restarted is a note where no load is
// unexplained, and load that comes later is not joined to it.
func TestSlurmDaemonRestart(t *testing.T) {
	idle := func(int) float64 { return 0 }
	for name, blank := range map[string]func(int) bool{
		"no blank":        nil,
		"6 blank minutes": func(i int) bool { return i >= 40 && i < 46 },
		"8 blank minutes": func(i int) bool { return i >= 40 && i < 48 },
	} {
		rep := Analyze(restarted(t, idle, blank), DefaultConfig())
		if fs := findings(rep, IDOutsideJob); len(fs) != 0 {
			t.Errorf("%s: %+v", name, fs)
		}
		if r := status(rep, IDOutsideJob); strings.Contains(r.Reason, "not judged") {
			t.Errorf("%s: %s", name, r.Reason)
		}
	}
	// Beside a GPU job too.
	if fs := findings(Analyze(restarted(t, idle, nil, "7 a n1 1"), DefaultConfig()), IDOutsideJob); len(fs) != 0 {
		t.Errorf("beside a job: %+v", fs)
	}
	for _, minutes := range []int{2, 4, 20} {
		rep := Analyze(restarted(t, func(i int) float64 {
			if i >= 70 && i < 70+minutes {
				return 95
			}
			return 0
		}, nil), DefaultConfig())
		fs := findings(rep, IDOutsideJob)
		if want := minutes / 20; len(fs) != want {
			t.Fatalf("%d minutes of load: %+v", minutes, fs)
		}
		if len(fs) == 1 && (fs[0].Entities.Process != "" || fs[0].Severity == "high" || !strings.Contains(strings.Join(fs[0].Notes, "\n"), "also held the GPU")) {
			t.Errorf("load after a restart: %+v", fs[0])
		}
	}
}

// A daemon is left out only where the load of every GPU it holds was recorded,
// or the exporter gave nothing at all.
func TestSlurmDaemonWithoutItsUsage(t *testing.T) {
	dataset := func(last int, down bool) *Dataset {
		ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 }}.dataset(t, pastJob)
		sameNumbers(ds)
		heartbeats(ds, 90)
		persistenced(ds, 90)
		n := 0
		for i := range ds.Telemetry {
			r := &ds.Telemetry[i]
			if r.Type == telemetry.TypeGPUProcess {
				r.GPUMinors, r.Devices = []int{2, 3}, []string{"/dev/nvidia2", "/dev/nvidia3"}
			}
		}
		for i := range ds.Beats {
			if down && i >= last {
				ds.Beats[i].Heartbeat.Sources = map[string]string{telemetry.SourceDCGM: telemetry.StateError}
			}
		}
		var recs []telemetry.Record
		for i := range last {
			util := 0.0
			n++
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM,
				Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", NoPod: true, GPU: "3", GPUMinors: []int{3}, GPUUtilPercent: &util})
		}
		ds.AddTelemetry("second.jsonl", recs)
		return ds
	}
	for _, c := range []struct {
		name string
		last int // rounds with usage of the second GPU
		down bool
		want int
	}{
		{"both recorded", 90, false, 0},
		{"the second never recorded", 0, false, 1},
		{"one record of the second", 1, false, 1},
		{"the second stops", 30, false, 1},
	} {
		if fs := findings(Analyze(dataset(c.last, c.down), DefaultConfig()), IDOutsideJob); len(fs) != c.want {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
	// The exporter gave nothing at all after round 30.
	// The exporter having failed at another time says nothing about this one.
	ds := dataset(30, false)
	for i := 5; i < 8; i++ {
		ds.Beats[i].Heartbeat.Sources = map[string]string{telemetry.SourceDCGM: telemetry.StateError}
	}
	if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != 1 {
		t.Errorf("an earlier failure: %+v", fs)
	}
	ds = dataset(30, true)
	ds.Telemetry = slices.DeleteFunc(ds.Telemetry, func(r TRec) bool {
		return r.Type == telemetry.TypeGPUUsage && !r.Time.Before(useStart.Add(30*time.Minute))
	})
	if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != 0 {
		t.Errorf("the exporter down: %+v", fs)
	}
}

// Memory on a GPU that only daemons hold, with no load, is said.
func TestSlurmMemoryBesideDaemons(t *testing.T) {
	for mib, want := range map[float64]bool{4: false, 9216: true} {
		ds := daemonsAndLoad(t, 0, "")
		for i := range ds.Telemetry {
			if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
				v := mib
				r.FBUsedMiB = &v
			}
		}
		rep := Analyze(ds, DefaultConfig())
		got := strings.Contains(strings.Join(status(rep, IDOutsideJob).Notes, "\n"), "memory was in use")
		if got != want || len(findings(rep, IDOutsideJob)) != 0 {
			t.Errorf("%v MiB: %v", mib, status(rep, IDOutsideJob))
		}
	}
}

// The note of a load names the daemons that held its GPU while it lasted, and no
// other.
func TestSlurmDaemonNoteIsOfTheLoad(t *testing.T) {
	ds := daemonsAndLoad(t, 40, "")
	ds.Telemetry = slices.DeleteFunc(ds.Telemetry, func(r TRec) bool {
		return r.Exe == "/usr/bin/nv-hostengine" && !r.Time.Before(useStart.Add(10*time.Minute))
	})
	for i := range ds.Telemetry {
		if r := &ds.Telemetry[i]; r.Exe == "/usr/bin/nv-fabricmanager" {
			r.GPUMinors, r.Devices = []int{5}, []string{"/dev/nvidia5"}
		}
	}
	var recs []telemetry.Record
	for i := range 90 {
		util := 0.0
		recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", NoPod: true, GPU: "5", GPUMinors: []int{5}, GPUUtilPercent: &util})
	}
	ds.AddTelemetry("other.jsonl", recs)
	fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	notes := strings.Join(fs[0].Notes, "\n")
	if !strings.Contains(notes, "/usr/bin/dcgm-exporter, /usr/bin/nvidia-persistenced also held the GPU") ||
		strings.Contains(notes, "nv-hostengine also") || strings.Contains(notes, "nv-fabricmanager, ") {
		t.Errorf("%s", notes)
	}
}

// Beside another process, memory on a GPU is not the daemons' alone.
func TestSlurmMemoryBesideAProcess(t *testing.T) {
	ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 },
		procs: func(int) []string { return []string{""} }}.dataset(t, pastJob)
	sameNumbers(ds)
	heartbeats(ds, 90)
	persistenced(ds, 90)
	for i := range ds.Telemetry {
		if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
			v := 9216.0
			r.FBUsedMiB = &v
		}
	}
	if notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n"); strings.Contains(notes, "memory was in use") {
		t.Errorf("%s", notes)
	}
}

// A daemon's path alone is not enough on a node with a pod inventory, where a
// restarted one stays a finding, nor for two processes under it at once.
func TestSlurmDaemonPathIsNotEnough(t *testing.T) {
	idle := func(twice, pods bool) []Finding {
		ds := slurmRounds{n: 60, step: time.Minute, util: func(int) float64 { return 0 }}.dataset(t, pastJob)
		sameNumbers(ds)
		heartbeats(ds, 60)
		persistenced(ds, 60)
		var recs []telemetry.Record
		none := 0
		for i := range 60 {
			at := useStart.Add(time.Duration(i) * time.Minute)
			if pid := 9; (twice || pods) && i >= 20 {
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
					Time: at, Node: "n1", Comm: "nvidia-persiste", Exe: "/usr/bin/nvidia-persistenced", ExeVerified: true, UID: new(int), Cgroup: "host",
					PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
			}
			if pods {
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypePod, Source: telemetry.SourceKube,
					Time: at, Node: "n1", Namespace: "x", Pod: "p", PodUID: "u", GPURequest: &none})
			}
		}
		if pods { // restarted, not running twice
			ds.Telemetry = slices.DeleteFunc(ds.Telemetry, func(r TRec) bool {
				return r.Type == telemetry.TypeGPUProcess && !r.Time.Before(useStart.Add(20*time.Minute))
			})
		}
		ds.AddTelemetry("more.jsonl", recs)
		return findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	}
	if fs := idle(false, false); len(fs) != 0 {
		t.Errorf("one daemon: %+v", fs)
	}
	if fs := idle(true, false); len(fs) != 1 {
		t.Errorf("two under one path: %+v", fs)
	}
	if fs := idle(false, true); len(fs) != 1 {
		t.Errorf("a node with pods: %+v", fs)
	}
}

// A GPU with no value in the whole recording was not judged, however short the
// recording is.
func TestSlurmShortRecordingWithoutValues(t *testing.T) {
	ds := slurmRounds{n: 8, step: time.Minute}.dataset(t, pastJob)
	for i := range ds.Telemetry {
		ds.Telemetry[i].GPUUtilPercent = nil
	}
	if r := status(Analyze(ds, DefaultConfig()), IDOutsideJob); !strings.Contains(r.Reason, "use outside a job was not judged") {
		t.Errorf("%+v", r)
	}
}
