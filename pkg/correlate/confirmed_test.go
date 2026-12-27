// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func TestConfirmedDaemon(t *testing.T) {
	const (
		pd    = "/usr/bin/nvidia-persistenced"
		he    = "/usr/bin/nv-hostengine"
		dcgm  = "nvidia-dcgm.service"
		pdSvc = "nvidia-persistenced.service"
	)
	for _, c := range []struct {
		name, exe, unit string
		uid             int // -1 for not read
		change          func(*telemetry.Record)
		want            bool
	}{
		{"root", pd, pdSvc, 0, nil, true},
		{"root without a service", he, "", 0, nil, true},
		{"persistenced under its account", pd, pdSvc, 999, nil, true},
		{"DCGM under its account", he, dcgm, 994, nil, true},
		{"DCGM under its alias", he, "dcgm.service", 994, nil, true},
		{"the exporter's service", "/usr/bin/dcgm-exporter", "nvidia-dcgm-exporter.service", 998, nil, true},
		{"the fabric manager's service", "/usr/bin/nv-fabricmanager", "nvidia-fabricmanager.service", 998, nil, true},
		{"an ordinary user in ssh", pd, "ssh.service", 1000, nil, false},
		{"an ordinary user in cron", pd, "cron.service", 1001, nil, false},
		{"an ordinary user in slurmd", he, "slurmd.service", 5000, nil, false},
		{"an ordinary user in the daemon's service", pd, pdSvc, 1000, nil, false},
		{"a runner's service with a low user ID", pd, "ci-runner.service", 500, nil, false},
		{"a system account in ssh", he, "ssh.service", 999, nil, false},
		{"another daemon's service", pd, dcgm, 999, nil, false},
		{"a system account in a login session", pd, "", 999, nil, false},
		{"no user ID", pd, pdSvc, -1, nil, false},
		{"file not confirmed", pd, pdSvc, 0, func(r *telemetry.Record) { r.ExeVerified = false }, false},
		{"root in a job", pd, pdSvc, 0, func(r *telemetry.Record) { r.SlurmJob = "7" }, false},
		{"root in a pod", pd, pdSvc, 0, func(r *telemetry.Record) { r.PodUID = "u" }, false},
		{"root in a named pod", pd, pdSvc, 0, func(r *telemetry.Record) { r.Namespace, r.Pod = "n", "p" }, false},
		{"root in a container", pd, pdSvc, 0, func(r *telemetry.Record) { r.ContainerID = "c" }, false},
		{"cgroup not judged", pd, pdSvc, 0, func(r *telemetry.Record) { r.Cgroup = telemetry.CgroupUnjudged }, false},
		{"another program", "/usr/bin/mon", pdSvc, 999, nil, false},
		{"a system account in cron", pd, "cron.service", 999, nil, false},
		{"no program path", "", pdSvc, 0, nil, false},
	} {
		r := &TRec{Record: telemetry.Record{Exe: c.exe, SystemdUnit: c.unit, Cgroup: telemetry.CgroupHost, ExeVerified: true}}
		if c.uid >= 0 {
			r.UID = &c.uid
		}
		if c.change != nil {
			c.change(&r.Record)
		}
		if got := confirmedDaemon(r); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// A daemon that is only there from the start, and not confirmed, is a finding
// on a node without a job once short pieces of load add up, as before usage was
// recorded. One that only watches an idle GPU is not.
func TestSlurmShortPiecesOfAnUnconfirmedDaemon(t *testing.T) {
	step := 30 * time.Second
	for _, c := range []struct {
		name      string
		busy      int // rounds of 30 s in all, one in three
		load      float64
		confirmed bool
		want      int
	}{
		{"idle", 0, 95, false, 0},
		{"4 minutes in all", 8, 95, false, 0},
		{"5 minutes in all", 10, 95, false, 1},
		{"an hour in all", 120, 95, false, 1},
		{"an hour at 9%", 120, 9, false, 0},
		{"confirmed, an hour in all", 120, 95, true, 0},
	} {
		ds := slurmRounds{n: 720, step: step, util: func(i int) float64 {
			if i%3 == 0 && i/3 < c.busy {
				return c.load
			}
			return 0
		}}.dataset(t, pastJob)
		sameNumbers(ds)
		var recs []telemetry.Record
		for i := range 720 {
			pid := 2
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
				Time: useStart.Add(time.Duration(i) * step), Node: "n1", Exe: "/usr/bin/nvidia-persistenced", ExeVerified: c.confirmed, UID: new(int),
				Cgroup: "host", PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
		}
		ds.AddTelemetry("pd.jsonl", recs)
		heartbeats(ds, 360)
		fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
		if len(fs) != c.want || c.want == 1 && fs[0].Severity != "medium" {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
}

// The pool text compares with the records that go to the pool, not with the
// whole finding of the node, which other flows can stretch.
func TestSlurmPoolContactAfterTheFlatJob(t *testing.T) {
	ds := slurmRounds{n: 60, step: time.Minute, procs: func(int) []string { return []string{"13"} }}.dataset(t,
		[]string{"13 b n1 1 2026-03-01T11:00:00", "12 a n1 1 2026-03-01T11:00:00"})
	var flows []Flow
	flow := func(i int, peer string) {
		flows = append(flows, Flow{SchemaVersion: "1", Type: "flow", Time: useStart.Add(time.Duration(i) * time.Minute), DurationSeconds: 5,
			Node: "n1", Peer: peer, PeerPort: 443, PeerScope: "external", BytesOut: 1, BytesIn: 1})
	}
	for i := range 120 {
		flow(i, "203.0.113.200") // a metrics server, all the time
		if i >= 100 {
			flow(i, "203.0.113.9") // the pool, after both jobs
		}
	}
	ds.AddFlows("f.jsonl", flows)
	rep := withLists(t, ds, miningLists)
	notes := strings.Join(status(rep, IDHiddenMiner).Notes, "\n")
	if strings.Contains(notes, "the node also contacted a listed pool") || !strings.Contains(notes, "with no second sign") {
		t.Errorf("%s\n%+v", notes, findings(rep, IDHiddenMiner))
	}
}

// Neither the load of jobs nor what is left of them for a moment counts as load
// of a node without a job.
func TestSlurmShortPiecesNotOfJobs(t *testing.T) {
	jobs := []string{}
	// Ten jobs of 4 minutes, one every 10, each leaving load for a minute.
	for k := range 10 {
		from := useStart.Add(time.Duration(k*10+5) * time.Minute)
		jobs = append(jobs, fmt.Sprintf("%d a n1 1 %s %s", 20+k, from.Add(4*time.Minute).Format("2006-01-02T15:04:05"), from.Format("2006-01-02T15:04:05")))
	}
	ds := slurmRounds{n: 120, step: time.Minute, util: func(i int) float64 {
		if i <= 100 && (i%10 >= 5 || i > 0 && i%10 == 0) {
			return 95 // minutes 5 to 9 of each ten are the job, the next is left over
		}
		return 0
	}}.dataset(t, jobs)
	sameNumbers(ds)
	heartbeats(ds, 120)
	var recs []telemetry.Record
	for i := range 120 {
		pid := 2
		recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Exe: "/usr/bin/nvidia-persistenced",
			Cgroup: "host", PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
	}
	ds.AddTelemetry("pd.jsonl", recs)
	if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

// A program at a daemon's path is rated medium at most,
// also where load on an idle node gives a third layer.
func TestSlurmUnconfirmedDaemonWithLoadIsMedium(t *testing.T) {
	const exporter = "/usr/bin/dcgm-exporter"
	for _, c := range []struct {
		name     string
		exes     []string
		change   func(*telemetry.Record)
		severity string // "" for no finding
	}{
		{"a file that did not match", []string{exporter}, func(r *telemetry.Record) { r.ContainerID, r.UID, r.ExeMismatch = "c", new(int), true }, "medium"},
		{"an older recording", []string{exporter}, func(*telemetry.Record) {}, "medium"},
		{"confirmed", []string{exporter}, func(r *telemetry.Record) { r.ExeVerified, r.UID = true, new(int) }, ""},
		{"another program", []string{"/opt/mon"}, func(*telemetry.Record) {}, "high"},
		{"another program beside it", []string{exporter, "/opt/mon"}, func(*telemetry.Record) {}, "high"},
	} {
		step := 30 * time.Second
		ds := slurmRounds{n: 240, step: step, util: func(i int) float64 {
			if i >= 120 && i < 124 {
				return 95
			}
			return 0
		}}.dataset(t, pastJob)
		sameNumbers(ds)
		heartbeats(ds, 120)
		var recs []telemetry.Record
		for i := 100; i < 240; i++ {
			for k, exe := range c.exes {
				pid := 900 + k
				r := telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
					Time: useStart.Add(time.Duration(i) * step), Node: "n1", Exe: exe, Cgroup: "host", PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}}
				c.change(&r)
				recs = append(recs, r)
			}
		}
		ds.AddTelemetry("late.jsonl", recs)
		fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
		high := 0
		for _, f := range fs {
			if f.Severity == "high" {
				high++
			}
		}
		switch c.severity {
		case "":
			if len(fs) != 0 {
				t.Errorf("%s: %+v", c.name, fs)
			}
		case "medium":
			if len(fs) == 0 || high != 0 || fs[0].Severity != "medium" || fs[0].Confidence != 0.6 {
				t.Errorf("%s: %+v", c.name, fs)
			}
		case "high":
			if high == 0 {
				t.Errorf("%s: %+v", c.name, fs)
			}
		}
	}
}
