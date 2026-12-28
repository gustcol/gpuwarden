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

// usageOf is one sample with no pod of GPU gpu of n1 in round i.
func usageOf(i int, gpu int, util *float64) telemetry.Record {
	r := telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM,
		Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", NoPod: true, GPUUtilPercent: util}
	if gpu >= 0 {
		r.GPU, r.GPUMinors = string(rune('0'+gpu)), []int{gpu}
	}
	return r
}

// Training at full load is flat. A job whose only sign that is gives a note
// which names it, and no finding.
func TestSlurmFlatJobIsANote(t *testing.T) {
	ds := slurmRounds{n: 60, step: time.Minute, procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
	rep := Analyze(ds, DefaultConfig())
	if fs := findings(rep, IDHiddenMiner); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	if notes := strings.Join(status(rep, IDHiddenMiner).Notes, "\n"); !strings.Contains(notes, "job 7 of tenant a on GPU 0 of n1") {
		t.Errorf("%s", notes)
	}
}

// Load beside a job, on a GPU on which no job and no process was seen, is said
// with its time, whoever --host-allow names.
func TestSlurmUnexplainedLoadBesideAJob(t *testing.T) {
	const note = "no job or process was seen that explains it"
	for _, c := range []struct {
		name     string
		from, to int // the rounds in which GPU 3 is busy
		proc     string
		end      string // of the job
		want     string
	}{
		{"nobody", 20, 30, "", "", "GPU 3 of n1 for 10m0s in all"},
		{"a daemon on --host-allow", 20, 30, "/usr/bin/nv-hostengine", "", "GPU 3 of n1 for 10m0s in all"},
		{"a program on --host-allow", 20, 30, "/usr/bin/mon", "", "which does not explain load: /usr/bin/mon"},
		{"a process nobody allowed", 20, 30, "/usr/bin/other", "", ""},
		{"two rounds", 20, 22, "", "", "GPU 3 of n1 for 2m0s in all"},
		{"no load", 0, 0, "", "", ""},
		{"left by a job seen on that GPU", 30, 32, "", "2026-03-01T10:29:30", ""},
		{"a job ended that was not seen there", 20, 30, "", "2026-03-01T10:22:00", "GPU 3 of n1 for 10m0s in all"},
		{"no job at all", 20, 30, "", "", ""}, // a finding there
	} {
		end := c.end
		if c.name == "no job at all" {
			end = "2026-03-01T09:00:00"
		}
		if end == "" {
			end = "2026-03-01T23:00:00"
		}
		jobs := []string{"7 a n1 1 " + end, "8 b n1 1"}
		if c.name == "no job at all" {
			jobs[1] = "8 b n2 1"
		}
		ds := slurmRounds{n: 60, step: time.Minute, util: func(int) float64 { return 0 },
			procs: func(int) []string { return []string{"8"} }}.dataset(t, jobs)
		var recs []telemetry.Record
		for i := range 60 {
			util := 0.0
			if i >= c.from && i < c.to {
				util = 80
			}
			recs = append(recs, usageOf(i, 3, &util))
			if c.name == "left by a job seen on that GPU" && i == 20 {
				pid := 6
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
					Time: useStart.Add(20 * time.Minute), Node: "n1", Exe: "/usr/bin/python3", Cgroup: "host", SlurmJob: "7", PID: &pid, GPUMinors: []int{3}, Devices: []string{"/dev/nvidia3"}})
			}
			if c.proc != "" {
				pid := 5
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
					Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Exe: c.proc, Cgroup: "host", PID: &pid, GPUMinors: []int{3}, Devices: []string{"/dev/nvidia3"}})
			}
		}
		ds.AddTelemetry("free.jsonl", recs)
		cfg := DefaultConfig()
		cfg.HostAllow = []string{"/usr/bin/nv-hostengine", "/usr/bin/mon"}
		got := strings.Join(status(Analyze(ds, cfg), IDOutsideJob).Notes, "\n")
		if c.want == "" && strings.Contains(got, note) || c.want != "" && (!strings.Contains(got, note) || !strings.Contains(got, c.want)) {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}

// What a blank GPU leaves unjudged: not on a node with a pod inventory, but
// where a job with no GPU holds it, where its number is unknown, and with
// rounds far apart.
func TestSlurmBlankEdges(t *testing.T) {
	const notJudged = "use outside a job was not judged"
	for _, c := range []struct {
		name   string
		gpu    int
		step   int // minutes
		holder string
		pods   bool
		blanks int
		want   bool
		rounds int
	}{
		{"idle, 8 rounds", 3, 1, "", false, 8, false, 60},
		{"a job with no GPU holds it", 3, 1, "9", false, 8, true, 60},
		{"its number is unknown", -1, 1, "", false, 8, true, 60},
		{"a node with pods", 3, 1, "", true, 30, false, 60},
		{"rounds 15 minutes apart", 3, 15, "", false, 4, true, 30},
	} {
		ds := slurmRounds{n: c.rounds, step: time.Duration(c.step) * time.Minute, util: func(int) float64 { return 0 }}.
			dataset(t, []string{"7 a n1 1", "9 b n1 0"})
		var recs []telemetry.Record
		none := 0
		for i := range c.rounds {
			util := new(float64)
			if i >= 10 && i < 10+c.blanks {
				util = nil
			}
			r := usageOf(i*c.step, c.gpu, util)
			recs = append(recs, r)
			if c.holder != "" {
				pid := 5
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
					Time: r.Time, Node: "n1", Exe: "/bin/x", Cgroup: "host", SlurmJob: c.holder, PID: &pid, GPUMinors: []int{3}, Devices: []string{"/dev/nvidia3"}})
			}
			if c.pods {
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypePod, Source: telemetry.SourceKube,
					Time: r.Time, Node: "n1", Namespace: "x", Pod: "p", PodUID: "u", GPURequest: &none})
			}
		}
		ds.AddTelemetry("second.jsonl", recs)
		r := status(Analyze(ds, DefaultConfig()), IDOutsideJob)
		if got := strings.Contains(r.Reason, notJudged); got != c.want {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}

// Where the processes could not be read, the note says so and does not say that
// no job or process was seen.
func TestSlurmUnexplainedLoadUnread(t *testing.T) {
	ds := slurmRounds{n: 60, step: time.Minute, util: func(int) float64 { return 0 },
		blind: func(i int) bool { return i >= 20 && i < 30 },
		procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
	var recs []telemetry.Record
	for i := range 60 {
		util := 0.0
		if i >= 20 && i < 30 {
			util = 80
		}
		recs = append(recs, usageOf(i, 3, &util))
	}
	ds.AddTelemetry("free.jsonl", recs)
	notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n")
	if strings.Contains(notes, "no job or process was seen that explains it") || !strings.Contains(notes, "cannot be told (GPU 3 of n1 for 10m0s in all)") {
		t.Errorf("%s", notes)
	}
}

// The note on flat load says what was checked for a second sign.
func TestSlurmFlatJobNoteTexts(t *testing.T) {
	const quiet, pool, unchecked = "with no second sign on the job", "the node also contacted a listed pool in that time; it is not known which job did", "there were no flow records of the node to check"
	for _, c := range []struct {
		name, peer string
		jobs       []string
		want       string
	}{
		{"flows with no pool", "203.0.113.200", []string{"13 b n1 1"}, quiet},
		{"a pool contact two jobs match", "203.0.113.9", []string{"12 a n1 1", "13 b n1 1"}, pool},
		{"no flow records", "", []string{"13 b n1 1"}, unchecked},
	} {
		ds := slurmRounds{n: 60, step: time.Minute, procs: func(int) []string { return []string{"13"} }}.dataset(t, c.jobs)
		if c.peer != "" {
			var flows []Flow
			for i := range 60 {
				flows = append(flows, Flow{SchemaVersion: "1", Type: "flow", Time: useStart.Add(time.Duration(i) * time.Minute), DurationSeconds: 60,
					Node: "n1", Peer: c.peer, PeerPort: 443, PeerScope: "external", BytesOut: 1, BytesIn: 1})
			}
			ds.AddFlows("f.jsonl", flows)
		}
		rep := withLists(t, ds, miningLists)
		notes := strings.Join(status(rep, IDHiddenMiner).Notes, "\n")
		for _, text := range []string{quiet, pool, unchecked} {
			if strings.Contains(notes, text) != (text == c.want) {
				t.Errorf("%s: %s\n%+v", c.name, notes, findings(rep, IDHiddenMiner))
			}
		}
		if !strings.Contains(notes, "job 13 of tenant b") || strings.Contains(notes, "as in training") {
			t.Errorf("%s: %s", c.name, notes)
		}
	}
}

// The flat load of a job that was given no GPU says so.
func TestSlurmFlatJobWithoutGPU(t *testing.T) {
	ds := slurmRounds{n: 60, step: time.Minute, procs: func(int) []string { return []string{"13"} }}.dataset(t, []string{"13 b n1 0", "12 a n2 1"})
	notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDHiddenMiner).Notes, "\n")
	if !strings.Contains(notes, "job 13 of tenant b, for which sacct shows no GPU, on GPU 0 of n1") {
		t.Errorf("%s", notes)
	}
}

// A node with no process record at all says nothing about who held a GPU. The
// note does not say that reading failed where nothing says so.
func TestSlurmUnexplainedLoadWithoutProcessRecords(t *testing.T) {
	const none, unread = "no process was recorded on the node", "not every process of the node could be read"
	for _, c := range []struct {
		state string // of proc in the heartbeats
		want  string
	}{{telemetry.StateOK, none}, {telemetry.StateError, unread}} {
		ds := slurmRounds{n: 60, step: time.Minute}.dataset(t, []string{"7 a n1 1"})
		heartbeats(ds, 60)
		for i := range ds.Beats {
			ds.Beats[i].Heartbeat.Sources = map[string]string{telemetry.SourceProc: c.state}
		}
		notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n")
		for _, text := range []string{none, unread} {
			if strings.Contains(notes, text) != (text == c.want) {
				t.Errorf("proc %s: %s", c.state, notes)
			}
		}
		if strings.Contains(notes, "no job or process was seen that explains it") || !strings.Contains(notes, "cannot be told (GPU 0 of n1 for 1h0m0s in all)") {
			t.Errorf("proc %s: %s", c.state, notes)
		}
	}
}

// A job that ended just before excuses the GPUs it held. It excuses all of them
// only where it cannot be told which it held.
func TestSlurmEndedJobAndUnknownGPU(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*telemetry.Record)
		noted  bool
	}{
		{"it named no GPU", func(r *telemetry.Record) { r.Devices = []string{"/dev/nvidiactl"} }, true},
		{"a GPU known by its name only", func(r *telemetry.Record) {
			r.Devices, r.GPUMinors, r.Match = []string{"/dev/nvidia1"}, []int{1}, telemetry.MatchPath
		}, false},
		{"a usage record without a GPU number", func(r *telemetry.Record) { r.Devices = []string{"/dev/nvidiactl"} }, false},
		{"a MIG device only", func(r *telemetry.Record) {
			r.Devices, r.CapMinors = []string{"/dev/nvidia-caps/nvidia-cap12"}, []int{12}
		}, true},
	} {
		ds := slurmRounds{n: 60, step: time.Minute, util: func(int) float64 { return 0 }}.dataset(t,
			[]string{"7 a n1 1 2026-03-01T10:29:30", "8 b n1 1"})
		var recs []telemetry.Record
		for i := range 60 {
			util := 0.0
			if i == 30 {
				util = 80
			}
			if c.name == "a usage record without a GPU number" {
				recs = append(recs, usageOf(i, -1, &util))
			} else {
				recs = append(recs, usageOf(i, 3, &util))
			}
		}
		pid := 6
		r := telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
			Time: useStart.Add(20 * time.Minute), Node: "n1", Exe: "/usr/bin/python3", Cgroup: "host", SlurmJob: "7", PID: &pid}
		c.change(&r)
		ds.AddTelemetry("free.jsonl", append(recs, r))
		notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n")
		if strings.Contains(notes, "of n1 for") != c.noted {
			t.Errorf("%s: %s", c.name, notes)
		}
	}
}

// The note of a flat load still says which of NVIDIA's daemons held the GPU,
// in the plural for two.
func TestSlurmFlatJobNoteNamesTheDaemons(t *testing.T) {
	for _, c := range []struct {
		exes []string
		want string
	}{
		{[]string{"/usr/bin/nvidia-persistenced"}, "/usr/bin/nvidia-persistenced also held the GPU. It is taken"},
		{[]string{"/usr/bin/nvidia-persistenced", "/usr/bin/dcgm-exporter"}, "/usr/bin/dcgm-exporter, /usr/bin/nvidia-persistenced also held the GPU. They are taken"},
	} {
		ds := slurmRounds{n: 60, step: time.Minute, procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
		sameNumbers(ds)
		heartbeats(ds, 60)
		var recs []telemetry.Record
		for i := range 60 {
			for k, exe := range c.exes {
				pid := 2 + k
				recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
					Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Exe: exe, ExeVerified: true, UID: new(int), Cgroup: "host",
					PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
			}
		}
		ds.AddTelemetry("pd.jsonl", recs)
		notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDHiddenMiner).Notes, "\n")
		if !strings.Contains(notes, "job 7 of tenant a") || !strings.Contains(notes, c.want) {
			t.Errorf("%v: %s", c.exes, notes)
		}
	}
}

// A confirmed daemon that started late is left out only where the agent's usage
// is recorded: without it, what the daemon's GPU did is not known.
func TestSlurmConfirmedDaemonNeedsUsage(t *testing.T) {
	for _, c := range []struct{ usage, down bool }{{false, false}, {false, true}, {true, false}} {
		ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 }, procs: func(int) []string { return []string{"7"} }}.dataset(t, []string{"7 a n1 1"})
		sameNumbers(ds)
		if !c.usage {
			ds.Telemetry = slices.DeleteFunc(ds.Telemetry, func(r TRec) bool { return r.Type == telemetry.TypeGPUUsage })
		}
		heartbeats(ds, 90)
		if c.down {
			for i := range ds.Beats {
				ds.Beats[i].Heartbeat.Sources = map[string]string{telemetry.SourceDCGM: telemetry.StateError}
			}
		}
		var recs []telemetry.Record
		for i := 30; i < 90; i++ {
			pid := 900
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1",
				Exe: "/usr/bin/nv-fabricmanager", ExeVerified: true, UID: new(int), Cgroup: "host", PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
		}
		ds.AddTelemetry("late.jsonl", recs)
		fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
		if (len(fs) == 0) != c.usage {
			t.Errorf("%+v: %+v", c, fs)
		}
	}
}

// Short jobs that open only /dev/nvidiactl held no GPU, so load on one is
// counted in full between them.
func TestSlurmShortJobsWithoutAGPU(t *testing.T) {
	const step = 5 * time.Second
	for _, every := range []int{8, 12} { // 40 and 60 seconds
		jobs := []string{"7 a n1 1"}
		var recs []telemetry.Record
		for i := range 720 {
			util := 95.0
			r := usageOf(0, 3, &util)
			r.Time = useStart.Add(time.Duration(i) * step)
			recs = append(recs, r)
		}
		for k := 0; k*every < 720; k++ {
			from := useStart.Add(time.Duration(k*every) * step)
			id := 100 + k
			jobs = append(jobs, fmt.Sprintf("%d b n1 1 %s %s", id, from.Add(20*time.Second).Format("2006-01-02T15:04:05"), from.Format("2006-01-02T15:04:05")))
			pid := 1000 + k
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: from.Add(10 * time.Second),
				Node: "n1", Exe: "/usr/bin/python3", Cgroup: "host", SlurmJob: fmt.Sprint(id), PID: &pid, Devices: []string{"/dev/nvidiactl"}})
		}
		ds := slurmRounds{n: 720, step: step, util: func(int) float64 { return 0 }}.dataset(t, jobs)
		ds.AddTelemetry("free.jsonl", recs)
		notes := strings.Join(status(Analyze(ds, DefaultConfig()), IDOutsideJob).Notes, "\n")
		if !strings.Contains(notes, "GPU 3 of n1 for 1h0m0s in all") {
			t.Errorf("every %d rounds: %s", every, notes)
		}
	}
}

// Without a process record on the node, the flat load of a node whose GPUs are
// given to jobs is a note: an agent without --host-pid would else report every
// long training job.
func TestSlurmFlatLoadWithoutProcessRecords(t *testing.T) {
	const note = "no process was recorded on the node, so it cannot be told which job it was"
	for _, c := range []struct {
		name  string
		jobs  []string
		peer  string
		found bool
	}{
		{"a job holds the node", []string{"7 a n1 1"}, "", false},
		{"two jobs one after the other", []string{"7 a n1 1 2026-03-01T10:30:00", "8 b n1 1 2026-03-01T23:00:00 2026-03-01T10:30:00"}, "", false},
		{"flows to a peer on no list, once", []string{"7 a n1 1"}, "203.0.113.200", false},
		{"no job", pastJob, "", true},
		{"a job for a part of the time", []string{"7 a n1 1 2026-03-01T10:20:00"}, "", true},
		{"a job with no GPU", []string{"7 a n1 0", "9 b n2 1"}, "", true},
		{"a pool contact of another node", []string{"7 a n1 1"}, "203.0.113.9 n2", false},
		{"regular flows to a peer on no list", []string{"7 a n1 1"}, "203.0.113.77 regular", true},
		{"regular flows after the load", []string{"7 a n1 1"}, "203.0.113.77 regular later", false},
		{"contact with a listed pool", []string{"7 a n1 1"}, "203.0.113.9", true},
		{"contact with a listed pool after the load", []string{"7 a n1 1"}, "203.0.113.9 later", false},
	} {
		peer, later := strings.CutSuffix(c.peer, " later")
		peer, away := strings.CutSuffix(peer, " n2")
		peer = strings.TrimSuffix(peer, " regular")
		node := "n1"
		if away {
			node = "n2"
		}
		ds := slurmRounds{n: 120, step: time.Minute, util: func(i int) float64 {
			if i < 60 {
				return 99
			}
			return 0
		}}.dataset(t, c.jobs)
		if peer != "" {
			var flows []Flow
			for i := range 120 {
				if later != (i >= 90) {
					continue
				}
				if peer == "203.0.113.200" && i != 5 {
					continue
				}
				flows = append(flows, Flow{SchemaVersion: "1", Type: "flow", Time: useStart.Add(time.Duration(i) * time.Minute), DurationSeconds: 60,
					Node: node, Peer: peer, PeerPort: 443, PeerScope: "external", BytesOut: 1, BytesIn: 1})
			}
			ds.AddFlows("f.jsonl", flows)
		}
		rep := withLists(t, ds, miningLists)
		load := 0
		for _, f := range findings(rep, IDHiddenMiner) {
			if slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Layer == GPU }) {
				load++
			}
		}
		notes := strings.Join(status(rep, IDHiddenMiner).Notes, "\n")
		if (load > 0) != c.found || strings.Contains(notes, note) == c.found {
			t.Errorf("%s: %d load findings\n%s", c.name, load, notes)
		}
	}
}
