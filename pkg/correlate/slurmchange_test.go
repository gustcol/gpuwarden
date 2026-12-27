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

// slurmRounds is a recording of one GPU of n1: a sample every step, and the
// processes and states that each round adds.
type slurmRounds struct {
	n     int
	step  time.Duration
	util  func(i int) float64
	procs func(i int) []string // job of each process, "" for one outside every job
	exe   string
	blind func(i int) bool // some process could not be read
	late  time.Duration    // processes recorded this long before the sample
	span  time.Duration    // where the stated sacct period ends, 0 for after all
	at    []time.Duration  // the times of the rounds, instead of n and step
	gpu   int              // what the processes hold, 0 for the GPU of the samples
}

func (s slurmRounds) dataset(t *testing.T, jobs []string) *Dataset {
	t.Helper()
	start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	var b strings.Builder
	for i := range max(s.n, len(s.at)) {
		at := start.Add(time.Duration(i) * s.step)
		if s.at != nil {
			at = start.Add(s.at[i])
		}
		util := 99.0
		if s.util != nil {
			util = s.util(i)
		}
		fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":%q,"node":"n1","noPod":true,"gpu":"0","gpuMinors":[2],"gpuUtilPercent":%v}`+"\n", at.Format(time.RFC3339), util)
		var procs []string
		if s.procs != nil {
			procs = s.procs(i)
		}
		for n, job := range procs {
			exe := s.exe
			if exe == "" {
				exe = "/usr/bin/python3"
			}
			gpu := cmp.Or(s.gpu, 2)
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":%q,"node":"n1","pid":%d,"cgroup":"host","slurmJob":%q,"gpuMinors":[%d],"devices":["/dev/nvidia%d"],"exe":%q}`+"\n", at.Add(-s.late).Format(time.RFC3339), 100+n, job, gpu, gpu, exe)
		}
		if s.blind != nil && s.blind(i) {
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"source_state","source":"proc","time":%q,"node":"n1","state":"error","unreadableProcesses":3}`+"\n", at.Format(time.RFC3339))
		}
	}
	recs, err := telemetry.ReadAll(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	ds := NewDataset()
	ds.AddTelemetry("t.jsonl", recs)
	if jobs == nil {
		return ds
	}
	sacct := "JobID|User|Account|State|Start|End|NodeList|AllocTRES\n"
	for _, j := range jobs { // id account node gpus [end [start]]
		f := strings.Split(j, " ")
		end := "2026-03-02T23:00:00"
		if len(f) > 4 {
			end = f[4]
		}
		from := "2026-03-01T00:00:00"
		if len(f) > 5 {
			from = f[5]
		}
		sacct += fmt.Sprintf("%s|u|%s|COMPLETED|%s|%s|%s|gres/gpu=%s\n", f[0], f[1], from, end, f[2], f[3])
	}
	if err := ds.AddSacct("sacct.txt", sacct, time.UTC); err != nil {
		t.Fatal(err)
	}
	span := s.span
	if span == 0 {
		span = 48 * time.Hour
	}
	if err := ds.StateSacctSpan(Window{start.Add(-time.Hour), start.Add(span)}); err != nil {
		t.Fatal(err)
	}
	return ds
}

// No change of job, and no hole in what is known of the owner, takes a flat
// load away.
func TestSlurmLoadSurvivesOwners(t *testing.T) {
	one := []string{"7 a n1 1"}
	var chain, users []string
	for i := range 20 {
		chain = append(chain, fmt.Sprintf("%d a n1 1", 100+i))
		users = append(users, fmt.Sprintf("%d t%d n1 1", 100+i, i%4))
	}
	link := func(i int) []string { return []string{fmt.Sprint(100 + i/20)} }
	always := func(int) []string { return []string{"7"} }
	cases := []struct {
		name        string
		rounds      slurmRounds
		jobs        []string
		job, tenant string
		note        string
	}{
		{"one job", slurmRounds{n: 60, procs: always}, one, "7", "a", "the job comes from"},
		{"a chain of one owner's jobs", slurmRounds{n: 360, procs: link}, chain, "", "a", "18 jobs held the GPU during the load (100, 101, 102, 103, 104, 105, 106, 107, 108, 109 and 8 more)"},
		{"a chain of many owners' jobs", slurmRounds{n: 360, procs: link}, users, "", "", "no single job is named"},
		{"a second process in a chain of jobs", slurmRounds{n: 120, procs: func(i int) []string { return []string{"7", fmt.Sprint(100 + i/4)} }}, append(chain, "7 a n1 1", "120 a n1 1", "121 a n1 1", "122 a n1 1", "123 a n1 1", "124 a n1 1", "125 a n1 1", "126 a n1 1", "127 a n1 1", "128 a n1 1", "129 a n1 1"), "", "a", "no single job is named"},
		{"the process seen in every other round", slurmRounds{n: 120, step: 2 * time.Minute, procs: func(i int) []string { return always(i)[:1-i%2] }}, one, "", "", "in 60 of"},
		{"one round with unreadable processes", slurmRounds{n: 60, procs: always, blind: func(i int) bool { return i == 30 }}, one, "7", "a", "the agent could not read every process"},
		{"unreadable processes in every round", slurmRounds{n: 60, procs: always, blind: func(int) bool { return true }}, one, "", "", "so no job or tenant is named"},
		{"an allowed daemon beside the job", slurmRounds{n: 60, exe: "/usr/bin/nv-hostengine", procs: func(int) []string { return []string{"7", ""} }}, one, "7", "a", ""},
		// A tenant's job stays counted whatever its program is called.
		{"a job with an allowed path", slurmRounds{n: 60, exe: "/usr/bin/nv-hostengine", procs: func(int) []string { return []string{"7", "8"} }}, []string{"7 a n1 1", "8 b n1 1"}, "", "", "2 jobs held the GPU"},
		{"processes of the round before", slurmRounds{n: 60, procs: always, late: time.Minute}, one, "7", "a", ""},
		{"processes between the rounds", slurmRounds{n: 60, procs: always, late: 30 * time.Second}, one, "", "", "no process of a Slurm job"},
		{"no sacct", slurmRounds{n: 60, procs: always}, nil, "", "", "sacct"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.rounds.step == 0 {
				c.rounds.step = time.Minute
			}
			cfg := DefaultConfig()
			cfg.HostAllow = []string{"/usr/bin/nv-hostengine"}
			got := loads(Analyze(c.rounds.dataset(t, c.jobs), cfg))
			if len(got) != 1 {
				t.Fatalf("%d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.Entities.Job != c.job || f.Entities.Tenant != c.tenant || f.Severity != "low" {
				t.Errorf("job %q tenant %q %s, want %q %q low", f.Entities.Job, f.Entities.Tenant, f.Severity, c.job, c.tenant)
			}
			if n := strings.Join(f.Notes, "\n"); !strings.Contains(n, c.note) {
				t.Errorf("notes %q, want %q", n, c.note)
			}
		})
	}
}

// XLR-001 on a node where no job runs.
func TestSlurmUseOnAnIdleNode(t *testing.T) {
	other := []string{"8 b n2 1"}
	daemon := func(int) []string { return []string{""} }
	// load is percent from round 100 for n rounds, and idle otherwise.
	load := func(percent float64, n int) func(int) float64 {
		return func(i int) float64 {
			if i >= 100 && i < 100+n {
				return percent
			}
			return 0
		}
	}
	long := load(80, 10)
	cases := []struct {
		name     string
		rounds   slurmRounds
		severity string // "" for no finding
		quiet    string // the count in the note, "" for no note
	}{
		{"1% hours apart", slurmRounds{n: 1440, exe: "/usr/bin/nv-hostengine", procs: daemon, util: func(i int) float64 {
			if i == 130 || i == 620 || i == 1120 {
				return 1
			}
			return 0
		}}, "", "3 sample(s)"},
		{"1% for an hour", slurmRounds{n: 200, util: load(1, 60)}, "", "60 sample(s)"},
		{"9% for an hour", slurmRounds{n: 200, util: load(9, 60)}, "", "60 sample(s)"},
		{"busy hours apart", slurmRounds{n: 1440, util: func(i int) float64 {
			if i%500 == 1 {
				return 80
			}
			return 0
		}}, "", "3 sample(s)"},
		{"three busy minutes", slurmRounds{n: 200, util: load(80, 3)}, "", "3 sample(s)"},
		{"just under five minutes", slurmRounds{n: 200, util: load(80, 4)}, "", "4 sample(s)"},
		{"five minutes", slurmRounds{n: 200, util: load(80, 5)}, "medium", ""},
		{"an allowed daemon only", slurmRounds{n: 200, exe: "/usr/bin/nv-hostengine", procs: daemon, util: long}, "low", ""},
		{"nobody seen", slurmRounds{n: 200, util: long}, "medium", ""},
		{"dips do not end it", slurmRounds{n: 200, util: func(i int) float64 {
			if i >= 100 && i < 130 && i%3 != 0 {
				return 80
			}
			return 0
		}}, "medium", ""},
		{"the daemon not seen in one of the rounds", slurmRounds{n: 200, exe: "/usr/bin/nv-hostengine", util: long, procs: func(i int) []string {
			if i == 101 {
				return nil
			}
			return []string{""}
		}}, "medium", ""},
		{"processes unreadable", slurmRounds{n: 200, exe: "/usr/bin/nv-hostengine", procs: daemon, util: long, blind: func(int) bool { return true }}, "medium", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.rounds.step = time.Minute
			cfg := DefaultConfig()
			cfg.HostAllow = []string{"/usr/bin/nv-hostengine"}
			rep := Analyze(c.rounds.dataset(t, other), cfg)
			got := findings(rep, IDOutsideJob)
			switch {
			case c.severity == "" && len(got) != 0:
				t.Fatalf("%+v", got)
			case c.severity != "" && (len(got) != 1 || string(got[0].Severity) != c.severity):
				t.Fatalf("want one %s finding, got %+v", c.severity, got)
			}
			var notes []string
			for _, r := range rep.Rules {
				if r.ID == IDOutsideJob {
					notes = r.Notes
				}
			}
			n := strings.Join(notes, "\n")
			if c.quiet == "" && strings.Contains(n, "names no pod") || c.quiet != "" && !strings.Contains(n, c.quiet) {
				t.Errorf("notes %q, want the count %q", notes, c.quiet)
			}
		})
	}
}

// A stretch without a utilization value is never read as idle. 30 minutes of it
// leave XLR-002 not judged. XLR-001 is not judged from 5 minutes on, in
// --min-rounds records in a row, where no job held the GPU or a process outside
// every job did.
func TestSlurmLoadWithoutUtilization(t *testing.T) {
	const notJudged, note = "use outside a job was not judged", "have no utilization value"
	for _, c := range []struct {
		name     string
		from, to int // the rounds without a value
		long     bool
		flat     bool // XLR-002 is not judged
	}{
		{"none", 0, 0, false, false},
		{"one", 30, 31, false, false},
		{"3 minutes", 30, 33, false, false},
		{"4 minutes", 30, 34, true, false}, // 5 from the value before to the one after
		{"8 minutes", 30, 38, true, false},
		{"29 minutes", 30, 58, true, false},
		{"31 minutes", 20, 52, true, true},
		{"all", 0, 90, true, true},
	} {
		for _, what := range []string{"nothing", "a stray process", "an allowed monitor", "a daemon", "MIG cut",
			"a job", "a job and a stray process", "a job, a daemon and a monitor", "a job on another GPU", "a job with no GPU"} {
			job := strings.HasPrefix(what, "a job")
			sacct := map[bool]string{true: "a job"}[job]
			if what == "a job with no GPU" {
				sacct = what
			}
			ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 },
				procs: func(i int) []string {
					var out []string
					if job {
						out = append(out, "7")
					}
					if what == "a stray process" || what == "a job and a stray process" {
						out = append(out, "")
					}
					return out
				},
			}.dataset(t, map[string][]string{"": pastJob, "a job": {"7 a n1 1"}, "a job with no GPU": {"7 a n1 0"}}[sacct])
			n := 0
			for i := range ds.Telemetry {
				r := &ds.Telemetry[i]
				if r.Type == telemetry.TypeGPUProcess && what == "a job on another GPU" {
					r.GPUMinors, r.Devices = []int{3}, []string{"/dev/nvidia3"}
				}
				if r.Type != telemetry.TypeGPUUsage {
					continue
				}
				if n >= c.from && n < c.to {
					r.GPUUtilPercent, r.MIG = nil, what == "MIG cut"
				}
				n++
			}
			// The order of the records decides nothing.
			slices.Reverse(ds.Telemetry)
			cfg := DefaultConfig()
			cfg.HostAllow = []string{"/usr/bin/mon"}
			if what == "an allowed monitor" || what == "a job, a daemon and a monitor" {
				ds.AddTelemetry("mon.jsonl", allowedMonitor(90))
			}
			if what == "a daemon" || what == "a job, a daemon and a monitor" {
				sameNumbers(ds)
				heartbeats(ds, 90)
				persistenced(ds, 90)
			}
			// With nothing to judge, up to 10 minutes are a note.
			idle := what == "nothing" || what == "an allowed monitor" || what == "a daemon" || what == "a job on another GPU"
			long := c.long && !(idle && c.to-c.from <= 8)
			open := what != "a job" && what != "a job, a daemon and a monitor"
			for _, r := range Analyze(ds, cfg).Rules {
				text := fmt.Sprintf("%+v", r)
				switch r.ID {
				case IDOutsideJob:
					if got := strings.Contains(text, notJudged); got != (long && open) {
						t.Errorf("%s, %s: %s", c.name, what, text)
					}
					if long && open && (!strings.Contains(text, " of n1 from 2026-03-01T") || strings.Contains(text, "MIG instances") != (what == "MIG cut")) {
						t.Errorf("%s, %s: no stretch or reason: %s", c.name, what, text)
					}
					if c.to > 0 && !(long && open) && !strings.Contains(text, note) {
						t.Errorf("%s, %s: no note: %s", c.name, what, text)
					}
				case IDHiddenMiner:
					want := c.flat && what != "MIG cut"
					if got := strings.Contains(text, "without a utilization value, so their load then"); got != want {
						t.Errorf("%s, %s: %s", c.name, what, text)
					}
				}
			}
		}
	}
}

// A job ends in the middle of a stretch without a value: what is left of it has
// no owner.
func TestSlurmBlankAfterAJob(t *testing.T) {
	for end, want := range map[string]bool{"2026-03-01T10:35:00": true, "2026-03-02T23:00:00": false} {
		ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 },
			procs: func(i int) []string {
				if i < 35 || want == false {
					return []string{"7"}
				}
				return nil
			}}.dataset(t, []string{"7 a n1 1 " + end})
		n := 0
		for i := range ds.Telemetry {
			if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
				if n >= 30 && n < 55 {
					r.GPUUtilPercent = nil
				}
				n++
			}
		}
		if got := fmt.Sprintf("%+v", Analyze(ds, DefaultConfig()).Rules); strings.Contains(got, "use outside a job was not judged") != want {
			t.Error(end, got)
		}
	}
}

// Records that are not there are not blank ones: two short holes an hour apart
// are not one stretch.
func TestSlurmBlanksAroundAPause(t *testing.T) {
	ds := slurmRounds{n: 200, step: time.Minute, util: func(int) float64 { return 0 }}.dataset(t, pastJob)
	var recs []TRec
	for i, r := range ds.Telemetry {
		switch {
		case i >= 52 && i < 120:
			continue
		case i >= 50 && i < 122:
			r.GPUUtilPercent = nil
		}
		recs = append(recs, r)
	}
	ds.Telemetry = recs
	if got := fmt.Sprintf("%+v", Analyze(ds, DefaultConfig()).Rules); strings.Contains(got, "use outside a job was not judged") {
		t.Error(got)
	}
}

// One missing value in a day is a note at any collection interval, also where
// the hole it leaves is 5 minutes or more.
func TestSlurmOneMissingValue(t *testing.T) {
	for _, step := range []time.Duration{15 * time.Second, time.Minute, 150 * time.Second, 3 * time.Minute, 5 * time.Minute} {
		ds := slurmRounds{n: int(24 * time.Hour / step), step: step, util: func(int) float64 { return 0 }}.dataset(t, pastJob)
		ds.Telemetry[100].GPUUtilPercent = nil
		if got := fmt.Sprintf("%+v", Analyze(ds, DefaultConfig()).Rules); strings.Contains(got, "use outside a job was not judged") || !strings.Contains(got, "1 GPU sample(s) with no pod have no utilization value") {
			t.Error(step, got)
		}
	}
}

// With scontrol input the same holds: load that no process explains has to be
// real use before XLR-001 reports it.
func TestSlurmScontrolUseWithoutProcess(t *testing.T) {
	for _, c := range []struct {
		name    string
		percent float64
		minutes int
		want    string
	}{
		{"1% for half an hour", 1, 30, ""},
		{"a short check", 80, 3, ""},
		{"real use", 80, 20, " 3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			sc := twoJobs()
			sc.recs = seen()
			for i := range c.minutes {
				u := c.percent
				sc.recs = append(sc.recs, telemetry.Record{
					SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: "dcgm", Time: mid.Add(time.Duration(i) * time.Minute),
					Node: "n1", NoPod: true, GPU: "0", GPUMinors: []int{3}, GPUUtilPercent: &u, // the exporter numbers it otherwise
				})
			}
			fs, st := sc.run(t)
			if got(fs) != c.want {
				t.Errorf("findings %q, want %q (%+v)", got(fs), c.want, st)
			}
		})
	}
}

// On a node with no job, the processes and the load are one finding, with and
// without scontrol input. Without processes the load still makes one.
func TestSlurmIdleNodeOneFinding(t *testing.T) {
	load := func(i int) float64 {
		if i >= 100 && i < 130 {
			return 80
		}
		return 0
	}
	outside := func(i int) []string {
		if load(i) > 0 {
			return []string{""}
		}
		return nil
	}
	brief := func(i int) float64 {
		if i >= 100 && i < 103 {
			return 80
		}
		return 0
	}
	briefProcs := func(i int) []string {
		if brief(i) > 0 {
			return []string{""}
		}
		return nil
	}
	for _, c := range []struct {
		name     string
		util     func(int) float64
		procs    func(int) []string
		jobs     []string
		severity string
	}{
		{"processes and load", load, outside, []string{"6 a n1 1 2026-03-01T01:00:00", "8 b n2 1"}, "high"},
		{"three minutes that a process holds", brief, briefProcs, []string{"6 a n1 1 2026-03-01T01:00:00", "8 b n2 1"}, "high"},
		{"load only", load, nil, []string{"6 a n1 1 2026-03-01T01:00:00", "8 b n2 1"}, "medium"},
		{"beside a job with no GPU", load, outside, []string{"7 a n1 0", "8 b n2 1"}, "high"},
	} {
		for _, scontrol := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, scontrol %t", c.name, scontrol), func(t *testing.T) {
				ds := slurmRounds{n: 200, step: time.Minute, util: c.util, procs: c.procs}.dataset(t, c.jobs)
				if scontrol {
					if err := ds.AddScontrolJobs("jobs.json", jobsDoc(oneNode(8, "n2", "gpu:a100:1(IDX:0)")), nil); err != nil {
						t.Fatal(err)
					}
				}
				rep := Analyze(ds, DefaultConfig())
				fs := findings(rep, IDOutsideJob)
				if len(fs) != 1 || string(fs[0].Severity) != c.severity {
					t.Fatalf("want one %s finding, got %+v", c.severity, fs)
				}
			})
		}
	}
}

// A sample that is not counted says nothing for the scheduler layer: here only
// a spike that is too short is inside the stated sacct period.
func TestSlurmReasonFromCountedUse(t *testing.T) {
	util := func(i int) float64 {
		if i == 10 || (i >= 100 && i < 130) {
			return 80
		}
		return 0
	}
	jobs := []string{"8 b n2 1"}
	ds := slurmRounds{n: 200, step: time.Minute, util: util, span: 30 * time.Minute}.dataset(t, jobs)
	fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	for _, e := range fs[0].Evidence {
		if e.Layer == Scheduler {
			t.Errorf("scheduler evidence from a sample that does not count: %+v", e)
		}
	}
}

// On a GPU that a process holds, one busy round or a low load is no gpu layer.
func TestSlurmHeldGPUNeedsUse(t *testing.T) {
	always := func(i int) []string {
		if i >= 100 && i < 130 {
			return []string{""}
		}
		return nil
	}
	jobs := []string{"6 a n1 1 2026-03-01T01:00:00", "8 b n2 1"}
	for _, c := range []struct {
		name     string
		util     func(int) float64
		severity string
	}{
		{"low load", func(int) float64 { return 9 }, "medium"},
		{"one busy round", func(i int) float64 {
			if i == 110 {
				return 80
			}
			return 0
		}, "medium"},
		{"busy", func(int) float64 { return 80 }, "high"},
	} {
		for _, scontrol := range []bool{false, true} {
			ds := slurmRounds{n: 200, step: time.Minute, util: c.util, procs: always}.dataset(t, jobs)
			if scontrol {
				if err := ds.AddScontrolJobs("jobs.json", jobsDoc(oneNode(8, "n2", "gpu:a100:1(IDX:0)")), nil); err != nil {
					t.Fatal(err)
				}
			}
			fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
			if len(fs) != 1 || string(fs[0].Severity) != c.severity {
				t.Errorf("%s, scontrol %t: want one %s finding, got %+v", c.name, scontrol, c.severity, fs)
			}
		}
	}
}
