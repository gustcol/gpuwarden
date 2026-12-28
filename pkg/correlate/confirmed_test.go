// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"cmp"
	"fmt"
	"slices"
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

// An unconfirmed daemon that was there from the start and load of its GPU are
// one finding, with the evidence of both, rated as the load is alone.
func TestSlurmDaemonAndItsLoadAreOneFinding(t *testing.T) {
	const pd = "/usr/bin/nvidia-persistenced"
	step := 30 * time.Second
	always := func(int) bool { return true }
	for _, c := range []struct {
		name     string
		gpu      int  // the GPU the daemon holds; the load is on GPU 2
		both     bool // GPU 3 has the same load
		allow    []string
		unstated bool           // no --sacct-span
		from     int            // the first round the stated period covers
		cpuJob   bool           // a job without a GPU on the node during the load
		to       int            // the last round of the load, from round 100
		seen     func(int) bool // the rounds the daemon was recorded in
		mon      int            // the first of twenty rounds in which /opt/mon holds GPU 2, or 0
		want     int
	}{
		{name: "the daemon held the GPU", gpu: 2, want: 1},
		{name: "without --sacct-span", gpu: 2, unstated: true, want: 1},
		{name: "the period begins after the load", gpu: 2, from: 200, want: 1},
		{name: "a job without a GPU during the load", gpu: 2, unstated: true, cpuJob: true, want: 1},
		{name: "two rounds missing", gpu: 2, seen: func(i int) bool { return i != 107 && i != 108 }, want: 1},
		{name: "it held one of two loaded GPUs", gpu: 2, both: true, want: 2},
		{name: "it held another GPU", gpu: 3, want: 2},
		{name: "another program beside it", gpu: 2, mon: 400, want: 2},
		{name: "an allowed program held the loaded GPU", gpu: 2, mon: 98, allow: []string{"/opt/mon"}, want: 2},
		{name: "three rounds missing", gpu: 2, seen: func(i int) bool { return i < 107 || i > 109 }, want: 2},
		{name: "gone after the load began", gpu: 2, to: 580, seen: func(i int) bool { return i <= 101 }, want: 2},
		{name: "there before and after the load", gpu: 2, to: 340, seen: func(i int) bool { return i < 10 || i >= 710 }, want: 2},
		{name: "there from the start to the middle of the load", gpu: 2, to: 720, seen: func(i int) bool { return i < 110 }, want: 2},
	} {
		last := cmp.Or(c.to, 116)
		rounds := slurmRounds{n: 720, step: step, util: func(i int) float64 {
			if i >= 100 && i < last {
				return 95
			}
			return 0
		}}
		jobs := pastJob
		if c.cpuJob {
			jobs = append(slices.Clone(pastJob), "9 c n1 0 2026-03-01T11:00:00 2026-03-01T10:45:00")
		}
		ds := rounds.dataset(t, jobs)
		if c.unstated {
			ds.spans = nil
		}
		if c.from > 0 {
			ds.spans[0].Start = useStart.Add(time.Duration(c.from) * step)
		}
		sameNumbers(ds)
		heartbeats(ds, 360)
		var recs []telemetry.Record
		add := func(i, pid, gpu int, exe string) {
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
				Time: useStart.Add(time.Duration(i) * step), Node: "n1", Exe: exe, Cgroup: "host", PID: &pid, GPUMinors: []int{gpu}})
		}
		for i := range 720 {
			if c.seen == nil {
				c.seen = always
			}
			if c.seen(i) {
				add(i, 2, c.gpu, pd)
			}
			if c.mon > 0 && i >= c.mon && i < c.mon+20 {
				add(i, 4, 2, "/opt/mon")
			}
		}
		for i := 100; c.both && i < last; i++ {
			util := 95.0
			r := usageOf(0, 3, &util)
			r.Time = useStart.Add(time.Duration(i) * step)
			recs = append(recs, r)
		}
		ds.AddTelemetry("pd.jsonl", recs)
		cfg := DefaultConfig()
		cfg.HostAllow = c.allow
		fs := findings(Analyze(ds, cfg), IDOutsideJob)
		if len(fs) != c.want {
			t.Errorf("%s: %d findings %+v", c.name, len(fs), fs)
			continue
		}
		severity := "medium"
		if c.unstated {
			severity = "low"
		}
		if c.want != 1 {
			continue
		}
		f := fs[0]
		var layers []Layer
		for _, e := range f.Evidence {
			layers = append(layers, e.Layer)
		}
		want := []Layer{Scheduler, GPU, Host}
		if c.unstated {
			want = []Layer{GPU, Host}
		}
		notes := strings.Join(f.Notes, "\n")
		// What the finding about the daemon said stays with it.
		if c.cpuJob && !strings.Contains(notes, "no Slurm job in the sacct file holds n1 at that time") {
			t.Errorf("%s: %v", c.name, f.Notes)
		}
		if string(f.Severity) != severity || f.Entities.Process != "" || f.Entities.GPU != "2" || !slices.Equal(layers, want) ||
			!strings.Contains(notes, "not named as the cause") ||
			!f.Window.Start.Equal(useStart) {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}

// Where the accounting records no GPUs, a job of 0 GPUs may have had one.
func TestSlurmSacctWithoutGPUs(t *testing.T) {
	const flatNote = "no process was recorded on the node, so it cannot be told which job it was"
	// A flat load without process records.
	ds := slurmRounds{n: 60, step: time.Minute}.dataset(t, []string{"7 a n1 0"})
	rep := Analyze(ds, DefaultConfig())
	if notes := strings.Join(status(rep, IDHiddenMiner).Notes, "\n"); len(findings(rep, IDHiddenMiner)) != 0 || !strings.Contains(notes, flatNote) {
		t.Errorf("flat: %s\n%+v", notes, findings(rep, IDHiddenMiner))
	}
	// Load that no process explains while the job holds the node.
	ds = slurmRounds{n: 60, step: time.Minute, procs: func(int) []string { return []string{"7"} }, util: func(int) float64 { return 0 }}.dataset(t, []string{"7 a n1 0"})
	var recs []telemetry.Record
	for i := range 60 {
		util := 80.0
		recs = append(recs, usageOf(i, 3, &util))
	}
	ds.AddTelemetry("free.jsonl", recs)
	if notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n"); !strings.Contains(notes, "GPU 3 of n1 for 1h0m0s in all") {
		t.Errorf("unexplained: %s", notes)
	}
	// Load of the job is not load of a node without a job.
	ds = slurmRounds{n: 120, step: time.Minute, util: func(i int) float64 {
		if i < 60 {
			return 99
		}
		return 0
	}}.dataset(t, []string{"7 a n1 0 2026-03-01T11:00:00"})
	sameNumbers(ds)
	heartbeats(ds, 120)
	var daemon []telemetry.Record
	for i := range 120 {
		pid := 2
		daemon = append(daemon, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Exe: "/usr/bin/nvidia-persistenced", Cgroup: "host", PID: &pid, GPUMinors: []int{2}})
	}
	ds.AddTelemetry("pd.jsonl", daemon)
	if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != 0 {
		t.Errorf("a daemon, after the load of a job: %+v", fs)
	}
}
