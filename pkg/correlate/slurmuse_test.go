// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

var useStart = time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)

// pastJob makes n1 a node that sacct knows, and another job runs elsewhere.
var pastJob = []string{"6 a n1 1 2026-03-01T01:00:00", "8 b n2 1"}

// busyEvery is 80% for the first on of each period, from the start.
func busyEvery(step, period, on time.Duration) func(int) float64 {
	return func(i int) float64 {
		if (time.Duration(i)*step)%period < on {
			return 80
		}
		return 0
	}
}

// Five minutes of load within ten is use, and so are stretches of
// --min-rounds rounds or more that add up to it within an hour.
func TestSlurmUseInAWindow(t *testing.T) {
	const m = time.Minute
	once := func(step, on time.Duration) func(int) float64 {
		return func(i int) float64 {
			if d := time.Duration(i) * step; d >= 100*m && d < 100*m+on {
				return 80
			}
			return 0
		}
	}
	for _, step := range []time.Duration{15 * time.Second, 30 * time.Second, m, 2 * m} {
		for _, c := range []struct {
			name string
			util func(int) float64
			want int
		}{
			{"a 1 minute check every 5", busyEvery(step, 5*m, m), counts(step, m)},
			{"a 2 minute check every 10", busyEvery(step, 10*m, 2*m), counts(step, 2*m)},
			{"a 2 minute check every 30", busyEvery(step, 30*m, 2*m), 0},
			{"one 3 minute check", once(step, 3*m), 0},
			{"6 minutes", once(step, 6*m), 1},
			{"6 on, 4 off", busyEvery(step, 10*m, 6*m), 1},
			{"steady", busyEvery(step, m, m), 1},
		} {
			ds := slurmRounds{n: int(6 * time.Hour / step), step: step, util: c.util}.dataset(t, pastJob)
			if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != c.want {
				t.Errorf("%s at %s rounds: %d findings, want %d", c.name, step, len(fs), c.want)
			}
		}
	}
}

// counts is 1 when a check of this length has the rounds to count in a sum.
func counts(step, check time.Duration) int {
	if int(check/step) >= DefaultConfig().MinRounds {
		return 1
	}
	return 0
}

// Rounds far apart widen the window with them.
func TestSlurmUseWithLongRounds(t *testing.T) {
	ds := slurmRounds{n: 24, step: 15 * time.Minute}.dataset(t, pastJob)
	fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || !fs[0].DetectableAt.Equal(useStart.Add(30*time.Minute)) {
		t.Fatalf("%+v", fs)
	}
}

// Load alone is detectable when its busy rounds add up, and the busy rounds
// that count are those of one window.
func TestSlurmUseWindowEdges(t *testing.T) {
	spread := func(gap int) func(int) float64 {
		return func(i int) float64 {
			if i >= 100 && i < 100+5*gap && (i-100)%gap == 0 {
				return 80
			}
			return 0
		}
	}
	run := func(util func(int) float64, rounds int) []Finding {
		cfg := DefaultConfig()
		cfg.MinRounds = rounds
		ds := slurmRounds{n: 200, step: time.Minute, util: util}.dataset(t, pastJob)
		return findings(Analyze(ds, cfg), IDOutsideJob)
	}
	fs := run(spread(2), 3)
	if len(fs) != 1 || !fs[0].DetectableAt.Equal(useStart.Add(108*time.Minute)) {
		t.Errorf("5 busy rounds in 9 minutes: %+v", fs)
	}
	if fs := run(spread(3), 3); len(fs) != 0 {
		t.Errorf("5 busy rounds in 13 minutes: %+v", fs)
	}
	// 6 minutes are fewer than the 10 rounds asked for.
	if fs := run(busyEvery(time.Minute, 200*time.Minute, 6*time.Minute), 10); len(fs) != 0 {
		t.Errorf("fewer busy rounds than --min-rounds: %+v", fs)
	}
}

// A job with a GPU between two checks ends the stretch, and the checks still
// add up.
func TestSlurmUseBetweenJobs(t *testing.T) {
	jobs := []string{"8 b n2 1"}
	for k := range 15 {
		at := useStart.Add(time.Duration(4*k) * time.Minute)
		jobs = append(jobs, fmt.Sprintf("%d a n1 1 %s %s", 100+k, at.Add(100*time.Second).Format("2006-01-02T15:04:05"), at.Format("2006-01-02T15:04:05")))
	}
	for _, step := range []time.Duration{15 * time.Second, 30 * time.Second} {
		// Each job is followed by two minutes of checking.
		util := func(i int) float64 {
			if d := time.Duration(i) * step; d%(4*time.Minute) >= 2*time.Minute && d < time.Hour {
				return 80
			}
			return 0
		}
		cfg := DefaultConfig()
		cfg.Skew = 0
		ds := slurmRounds{n: int(time.Hour / step), step: step, util: util}.dataset(t, jobs)
		fs := findings(Analyze(ds, cfg), IDOutsideJob)
		if len(fs) != 1 || !strings.Contains(strings.Join(fs[0].Notes, "\n"), "adds up 15 stretches") {
			t.Errorf("%s: %+v", step, fs)
		}
	}
}

// A sample that does not count leaves nothing in a finding.
func TestSlurmReasonNeedsCountedSample(t *testing.T) {
	spike := func(i int) float64 {
		if i == 130 {
			return 1
		}
		return 0
	}
	procAt := func(from int) func(int) []string {
		return func(i int) []string {
			if i >= from && i < from+5 {
				return []string{""}
			}
			return nil
		}
	}
	// The stated period ends at 13:00, the process runs at 13:30.
	ds := slurmRounds{n: 240, step: time.Minute, util: spike, procs: procAt(210), span: 3 * time.Hour}.dataset(t, pastJob)
	fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || string(fs[0].Severity) != "low" {
		t.Errorf("outside the period: %+v", fs)
	}
	// A job with no GPU ran when the spike did, and not when the process did.
	ds = slurmRounds{n: 200, step: time.Minute, util: spike, procs: procAt(160)}.dataset(t,
		append([]string{"5 b n1 0 2026-03-01T12:15:00"}, pastJob...))
	fs = findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || strings.Contains(fmt.Sprintf("%+v", fs[0].Evidence), "allocated no GPU") {
		t.Errorf("the job of the spike: %+v", fs)
	}
}

// sacct without a GPU column says nothing about who was given one.
func TestSlurmUseWithUnknownGPUCount(t *testing.T) {
	recs, err := telemetry.ReadAll(strings.NewReader(loadRecs(nil)))
	if err != nil {
		t.Fatal(err)
	}
	ds := NewDataset()
	ds.AddTelemetry("t.jsonl", recs)
	if err := ds.AddSacct("sacct.txt", "JobID|User|Account|State|Start|End|NodeList\n7|alice|a|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n1\n", time.UTC); err != nil {
		t.Fatal(err)
	}
	rep := Analyze(ds, DefaultConfig())
	if fs := findings(rep, IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	i := slices.IndexFunc(rep.Rules, func(r RuleStatus) bool { return r.ID == IDOutsideJob })
	if i < 0 || !strings.Contains(fmt.Sprintf("%+v", rep.Rules[i]), "no usable GPU count") {
		t.Errorf("the unjudged samples are not counted: %+v", rep.Rules)
	}
}

// Where the node has a pod inventory, the pods say who holds a GPU.
func TestSlurmUseOnNodeWithPods(t *testing.T) {
	ds := slurmRounds{n: 60, step: time.Minute}.dataset(t, pastJob)
	none := 0
	var pods []telemetry.Record
	for i := range 60 {
		pods = append(pods, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypePod, Source: telemetry.SourceKube,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Namespace: "x", Pod: "p", PodUID: "u", GPURequest: &none})
	}
	ds.AddTelemetry("pods.jsonl", pods)
	if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

// A process on --host-allow that sits in a job is not the node's monitoring.
func TestSlurmAllowedProcessInAJob(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"/usr/bin/nv-hostengine"}
	load := busyEvery(time.Minute, time.Minute, time.Minute)
	ds := slurmRounds{n: 30, step: time.Minute, util: load, exe: "/usr/bin/nv-hostengine",
		procs: func(int) []string { return []string{"99"} }}.dataset(t, pastJob)
	for _, f := range findings(Analyze(ds, cfg), IDOutsideJob) {
		if string(f.Severity) == "low" {
			t.Errorf("rated as the monitoring alone: %+v", f)
		}
	}
}

// Flat load joins a listed flow only for the same tenant at the same time.
func TestSlurmLoadJoinsListedFlow(t *testing.T) {
	row := func(id, account string) string {
		return id + "|u|" + account + "|COMPLETED|2026-03-01T09:00:00|2026-03-01T13:00:00|n1|gres/gpu=1\n"
	}
	one := row("7", "a")
	two := row("7", "a") + row("8", "b")
	for _, c := range []struct {
		name, sacct string
		procs       []string
		flowAt      time.Duration
		want        int
	}{
		{"same job and time", one, []string{"7"}, 5 * time.Minute, 1},
		{"the flow long after", one, []string{"7"}, 2 * time.Hour, 2},
		{"neither has a tenant", two, nil, 5 * time.Minute, 2},
	} {
		recs, err := telemetry.ReadAll(strings.NewReader(loadRecs(nil, c.procs...)))
		if err != nil {
			t.Fatal(err)
		}
		ds := NewDataset()
		ds.AddTelemetry("t.jsonl", recs)
		if err := ds.AddSacct("sacct.txt", "JobID|User|Account|State|Start|End|NodeList|AllocTRES\n"+c.sacct, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := ds.StateSacctSpan(Window{useStart.Add(-time.Hour), useStart.Add(3 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		one := int64(1)
		ds.AddFlows("f.jsonl", []Flow{{SchemaVersion: "1", Type: "flow", Time: useStart.Add(c.flowAt), DurationSeconds: 60,
			Node: "n1", Peer: "203.0.113.9", PeerPort: 443, PeerScope: "external", BytesOut: one, BytesIn: one}})
		fs := findings(withLists(t, ds, miningLists), IDHiddenMiner)
		if c.name == "the flow long after" {
			fs = loads(withLists(t, ds, miningLists))
		}
		if len(fs) != c.want {
			t.Errorf("%s: %d findings, want %d: %+v", c.name, len(fs), c.want, fs)
		}
	}
}

// With scontrol input too, a process and the load of the GPU it holds are one
// finding, though the exporter and the driver number that GPU differently. A
// low load is no gpu layer.
func TestSlurmScontrolHeldGPUByDriverNumber(t *testing.T) {
	for _, c := range []struct {
		percent  float64
		severity string
	}{{80, "high"}, {9, "medium"}} {
		sc := twoJobs()
		sc.recs = seen()
		for i := range 20 {
			at, u := mid.Add(time.Duration(i)*time.Minute), c.percent
			sc.recs = append(sc.recs, gpuProc("n1", "", 7, 3, at)...)
			sc.recs = append(sc.recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: "dcgm", Time: at,
				Node: "n1", NoPod: true, GPU: "0", GPUMinors: []int{3}, GPUUtilPercent: &u})
		}
		if fs, st := sc.run(t); len(fs) != 1 || string(fs[0].Severity) != c.severity {
			t.Errorf("%g%%: %+v (%+v)", c.percent, fs, st)
		}
	}
}

// Only a job that holds a GPU, and that sacct does not contradict, ends a
// stretch of load.
func TestSlurmUseBesideOtherJobs(t *testing.T) {
	const during = "2026-03-01T11:45:00 "
	for _, c := range []struct {
		name    string
		minutes int
		jobs    []string
		idle    int // a round in the load without any, or 0
	}{
		{"a job with no GPU", 7, []string{"9 c n1 0 2026-03-01T11:43:00 2026-03-01T11:43:00"}, 103},
		{"a job that sacct contradicts", 10, []string{"9 c n1 1 " + during + "2026-03-01T11:44:00", "9 d n1 1 " + during + "2026-03-01T11:44:00"}, 0},
	} {
		util := func(i int) float64 {
			if i >= 100 && i < 100+c.minutes && i != c.idle {
				return 80
			}
			return 0
		}
		cfg := DefaultConfig()
		cfg.Skew = 0
		ds := slurmRounds{n: 200, step: time.Minute, util: util}.dataset(t, append(c.jobs, pastJob...))
		if fs := findings(Analyze(ds, cfg), IDOutsideJob); len(fs) != 1 {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
}

// The round length is that of the time around a sample, so a changed interval
// or a second recorder neither hides load nor makes it up.
func TestSlurmUseWithChangingRounds(t *testing.T) {
	const h = time.Hour
	rounds := func(from, to, step time.Duration) (out []time.Duration) {
		for d := from; d < to; d += step {
			out = append(out, d)
		}
		return out
	}
	all := func(time.Duration) bool { return true }
	for _, c := range []struct {
		name string
		at   []time.Duration
		busy func(time.Duration) bool
		want int
	}{
		{"load once the interval grew", append(rounds(0, 13*h, 15*time.Second), rounds(13*h, 24*h, time.Minute)...), func(d time.Duration) bool { return d >= 13*h }, 1},
		{"checks once the interval shrank", append(rounds(0, 13*h, time.Minute), rounds(13*h, 16*h, 15*time.Second)...), func(d time.Duration) bool { return d >= 13*h && d%(30*time.Minute) < 90*time.Second }, 0},
		{"two recorders a second apart", append(rounds(0, 12*h, time.Minute), rounds(time.Second, 12*h, time.Minute)...), all, 1},
		{"three recorders a second apart", slices.Concat(rounds(0, 12*h, time.Minute), rounds(time.Second, 12*h, time.Minute), rounds(2*time.Second, 12*h, time.Minute)), all, 1},
		{"one check seen by two recorders", append(rounds(0, 12*h, time.Minute), rounds(5*time.Second, 12*h, time.Minute)...), func(d time.Duration) bool { return d >= 10*time.Minute && d < 14*time.Minute }, 0},
		{"a check right before an outage", append(rounds(0, 13*time.Minute, time.Minute), rounds(30*time.Minute, h, time.Minute)...), func(d time.Duration) bool { return d >= 10*time.Minute && d < 13*time.Minute }, 0},
	} {
		slices.Sort(c.at)
		util := func(i int) float64 {
			if c.busy(c.at[i]) {
				return 80
			}
			return 0
		}
		ds := slurmRounds{at: c.at, util: util}.dataset(t, pastJob)
		if fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob); len(fs) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(fs), c.want)
		}
	}
}

// Load joins the processes of the node only where it has to do with them.
func TestSlurmProcessAndUnrelatedLoad(t *testing.T) {
	jobs := []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"}
	load := func(from, to int) func(int) float64 {
		return func(i int) float64 {
			if i >= from && i < to {
				return 80
			}
			return 0
		}
	}
	procs := func(from, to int) func(int) []string {
		return func(i int) []string {
			if i >= from && i < to {
				return []string{""}
			}
			return nil
		}
	}
	for _, c := range []struct {
		name  string
		procs func(int) []string
		want  []string // severity of each finding, sorted
		said  string   // in the host evidence
		gpu   int
	}{
		{"one round, hours before", procs(130, 131), []string{"medium"}, "", 0},
		{"five rounds, hours before", procs(130, 135), []string{"medium", "medium"}, "in 5 rounds", 0},
		{"during the load", procs(300, 303), []string{"high"}, "in 3 rounds", 0},
		{"during the load, on another GPU", procs(300, 303), []string{"medium", "medium"}, "in 3 rounds", 3},
	} {
		ds := slurmRounds{n: 400, step: time.Minute, util: load(300, 315), procs: c.procs, gpu: c.gpu}.dataset(t, jobs)
		fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
		var got []string
		text := ""
		for _, f := range fs {
			got = append(got, string(f.Severity))
			for _, e := range f.Evidence {
				if e.Layer == Host {
					text += e.Reason
				}
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) || !strings.Contains(text, c.said) {
			t.Errorf("%s: %v %q, want %v %q", c.name, got, text, c.want, c.said)
		}
	}
}

// Where a process beside a job is last seen as the job ends, the reason for the
// load after it is that of the idle time.
func TestSlurmLoadGivesTheStrongerReason(t *testing.T) {
	util := func(i int) float64 { return 80 }
	procs := func(i int) []string {
		if i <= 60 {
			return []string{"6", ""}
		}
		return nil
	}
	ds := slurmRounds{n: 120, step: time.Minute, util: util, procs: procs}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
	cfg := DefaultConfig()
	cfg.MinRounds = 1 // so that the last round of the job joins it to the load
	fs := findings(Analyze(ds, cfg), IDOutsideJob)
	if len(fs) != 1 || string(fs[0].Severity) != "high" || strings.Contains(fmt.Sprintf("%+v", fs[0].Evidence), "while the job(s)") {
		t.Errorf("%+v", fs)
	}
}

// Rounds too far apart to fill the window leave a flat load unjudged, as for a
// pod.
func TestSlurmLoadWithFarRounds(t *testing.T) {
	for step, far := range map[time.Duration]bool{2 * time.Minute: false, 5 * time.Minute: true, 15 * time.Minute: true} {
		ds := slurmRounds{n: int(24 * time.Hour / step), step: step}.dataset(t, []string{"7 a n1 1"})
		rep := Analyze(ds, DefaultConfig())
		i := slices.IndexFunc(rep.Rules, func(r RuleStatus) bool { return r.ID == IDHiddenMiner })
		if got := strings.Contains(fmt.Sprintf("%+v", rep.Rules[i]), "records too far apart"); got != far {
			t.Errorf("%s: %+v", step, rep.Rules[i])
		}
	}
}

// Which samples without a value each rule counts.
func TestSlurmMissingValuesByRule(t *testing.T) {
	said := func(ds *Dataset, rule string) bool {
		rep := Analyze(ds, DefaultConfig())
		i := slices.IndexFunc(rep.Rules, func(r RuleStatus) bool { return r.ID == rule })
		return strings.Contains(fmt.Sprintf("%+v", rep.Rules[i]), "without a utilization value, so their load then")
	}
	blank := func(jobs []string, change func(*TRec)) *Dataset {
		ds := slurmRounds{n: 60, step: time.Minute}.dataset(t, jobs)
		for i := range ds.Telemetry {
			ds.Telemetry[i].GPUUtilPercent = nil
			if change != nil {
				change(&ds.Telemetry[i])
			}
		}
		return ds
	}
	// A job holds the GPU: nothing about use outside a job is missing.
	ds := blank([]string{"7 a n1 1"}, nil)
	if said(ds, IDOutsideJob) || !said(ds, IDHiddenMiner) {
		t.Error("samples while a job holds the node")
	}
	// The pods of a node say who holds a GPU.
	ds = blank(pastJob, nil)
	var pods []telemetry.Record
	for i := range 60 {
		none := 0
		pods = append(pods, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypePod, Source: telemetry.SourceKube,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Namespace: "x", Pod: "p", PodUID: "u", GPURequest: &none})
	}
	ds.AddTelemetry("pods.jsonl", pods)
	if said(ds, IDOutsideJob) {
		t.Error("a node with a pod inventory")
	}
	// MIG samples are not judged for flat load at all.
	if ds := blank(pastJob, func(r *TRec) { r.MIG = true }); said(ds, IDHiddenMiner) {
		t.Error("MIG samples counted as missing")
	}
}

// What XLR-002 says about rounds that cannot fill the window: not for a short
// run, not for XLR-001, and "too few" when only the values are thin.
func TestSlurmLoadWithFewValues(t *testing.T) {
	reason := func(ds *Dataset, rule string) string {
		rep := Analyze(ds, DefaultConfig())
		i := slices.IndexFunc(rep.Rules, func(r RuleStatus) bool { return r.ID == rule })
		return fmt.Sprintf("%+v", rep.Rules[i])
	}
	held := []string{"7 a n1 1"}
	short := slurmRounds{n: 5, step: 5 * time.Minute}.dataset(t, held)
	if got := reason(short, IDHiddenMiner); strings.Contains(got, "too far apart") {
		t.Error("a run of 25 minutes:", got)
	}
	far := slurmRounds{n: 96, step: 15 * time.Minute}.dataset(t, pastJob)
	if got := reason(far, IDOutsideJob); strings.Contains(got, "of load") {
		t.Error("XLR-001:", got)
	}
	thin := slurmRounds{n: 120, step: time.Minute}.dataset(t, held)
	n := 0
	for i := range thin.Telemetry {
		if thin.Telemetry[i].Type == telemetry.TypeGPUUsage {
			if n%5 != 0 {
				thin.Telemetry[i].GPUUtilPercent = nil
			}
			n++
		}
	}
	if got := reason(thin, IDHiddenMiner); !strings.Contains(got, "too few utilization values") {
		t.Error("one value in 5:", got)
	}
}

// A process has to be seen in --min-rounds rounds, during the load and on its
// GPU, before it says anything about load.
func TestSlurmProcessSeenLittle(t *testing.T) {
	at := func(from, to int) func(int) bool { return func(i int) bool { return i >= from && i < to } }
	either := func(a, b func(int) bool) func(int) bool { return func(i int) bool { return a(i) || b(i) } }
	for _, c := range []struct {
		name string
		load func(int) bool
		seen func(int) bool // the rounds of a process that is not allowed
		gpu  int            // what it holds, 0 for the GPU of the load
		want []string       // severity of each finding, sorted
		note string
	}{
		{"once during a check", at(300, 315), at(305, 306), 0, []string{"low"}, "in 1 round(s)"},
		{"once, a round before", at(300, 315), at(299, 300), 0, []string{"low"}, "in 1 round(s)"},
		{"once, during a short check", at(300, 303), at(301, 302), 0, nil, ""},
		{"once on another GPU", at(300, 315), at(305, 306), 3, []string{"low"}, "GPU 3"},
		{"enough rounds, on its GPU", at(300, 304), at(300, 304), 0, []string{"high"}, ""},
		{"enough rounds, then load for long", at(300, 340), at(300, 305), 0, []string{"high"}, ""},
		{"enough rounds, on another GPU", at(300, 315), at(0, 400), 3, []string{"low", "medium"}, ""},
		{"enough rounds before, once during", at(300, 315), either(at(100, 105), at(305, 306)), 0, []string{"low", "medium"}, ""},
		{"two rounds in the round before and during", at(300, 315), at(299, 301), 0, []string{"low"}, "in 2 round(s)"},
		{"the third in the round before", at(300, 315), at(299, 302), 0, []string{"high"}, ""},
		{"the third in the round after", at(300, 315), at(313, 316), 0, []string{"high"}, ""},
		{"once, hours before the load", at(300, 315), at(100, 101), 0, []string{"low"}, ""},
		{"three times hours apart, once in a short check", at(300, 303), either(either(at(100, 101), at(200, 201)), at(301, 302)), 0, []string{"medium"}, ""},
		{"between two loads hours apart", either(at(100, 115), at(300, 315)), at(200, 205), 0, []string{"low", "medium"}, ""},
	} {
		s := slurmRounds{n: 400, step: time.Minute, gpu: c.gpu,
			util: func(i int) float64 {
				if c.load(i) {
					return 80
				}
				return 0
			},
			procs: func(i int) []string {
				if c.seen(i) {
					return []string{""}
				}
				return nil
			}}
		ds := s.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
		// An allowed monitor is seen in every round, on the GPU of the load.
		ds.AddTelemetry("mon.jsonl", allowedMonitor(400))
		cfg := DefaultConfig()
		cfg.HostAllow = []string{"/usr/bin/mon"}
		var got []string
		notes := ""
		for _, f := range findings(Analyze(ds, cfg), IDOutsideJob) {
			got = append(got, string(f.Severity))
			notes += fmt.Sprint(f.Notes)
		}
		slices.Sort(got)
		if !slices.Equal(got, c.want) || !strings.Contains(notes, c.note) || strings.Contains(notes, "too few to count") != (c.note != "") {
			t.Errorf("%s: %v %s, want %v %q", c.name, got, notes, c.want, c.note)
		}
	}
}

// A process whose GPU is not known is not joined to load, and is not dropped.
func TestSlurmProcessOnUnknownGPU(t *testing.T) {
	load := func(i int) float64 {
		if i >= 300 && i < 315 {
			return 80
		}
		return 0
	}
	for name, rounds := range map[string][2]int{"once": {305, 306}, "all the time": {0, 400}, "once, hours before": {100, 101}, "from the round before": {299, 302}, "to the round after": {313, 316}} {
		for kind, change := range map[string]func(*TRec){
			"no device number": func(r *TRec) { r.GPUMinors, r.Devices = nil, []string{"/dev/nvidiactl"} },
			"MIG":              func(r *TRec) { r.GPUMinors, r.Devices, r.CapMinors = nil, nil, []int{12} },
		} {
			ds := slurmRounds{n: 400, step: time.Minute,
				util: load,
				procs: func(i int) []string {
					if i >= rounds[0] && i < rounds[1] {
						return []string{""}
					}
					return nil
				}}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
			for i := range ds.Telemetry {
				if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUProcess {
					change(r)
				}
			}
			// An allowed monitor is seen in every round on the GPU of the load.
			ds.AddTelemetry("mon.jsonl", allowedMonitor(400))
			cfg := DefaultConfig()
			cfg.HostAllow = []string{"/usr/bin/mon"}
			var got []string
			notes := ""
			for _, f := range findings(Analyze(ds, cfg), IDOutsideJob) {
				hasGPU, hasHost := false, false
				for _, e := range f.Evidence {
					hasGPU = hasGPU || e.Layer == GPU
					hasHost = hasHost || e.Layer == Host
				}
				if hasGPU && hasHost {
					t.Error(name, kind, "joined:", f.Evidence)
				}
				got = append(got, string(f.Severity))
				notes += fmt.Sprint(f.Notes)
			}
			// Seen with the load in --min-rounds rounds, the process leaves
			// open who held the GPU. Seen less, the monitor explains it.
			want := []string{"low"}
			if name == "all the time" || name == "from the round before" || name == "to the round after" {
				want = []string{"medium", "medium"}
			}
			slices.Sort(got)
			if !slices.Equal(got, want) || strings.Contains(notes, "holding a GPU that is not known") != (name != "once, hours before") {
				t.Errorf("%s, %s: %v %s", name, kind, got, notes)
			}
		}
	}
}

func allowedMonitor(rounds int) []telemetry.Record {
	var out []telemetry.Record
	for i := range rounds {
		pid := 9
		out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1", Comm: "mon", Exe: "/usr/bin/mon",
			PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
	}
	return out
}

// Load that stray sightings held for a moment is judged again without them.
func TestSlurmShortCheckWithSightings(t *testing.T) {
	for name, seen := range map[string][]int{"around the start": {296, 300, 304}, "just before": {297, 298, 299}} {
		for _, minutes := range []int{3, 4} {
			ds := slurmRounds{n: 400, step: time.Minute,
				util: func(i int) float64 {
					if i >= 300 && i < 300+minutes {
						return 95
					}
					return 0
				},
				procs: func(i int) []string {
					if slices.Contains(seen, i) {
						return []string{""}
					}
					return nil
				}}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
			rep := Analyze(ds, DefaultConfig())
			for _, f := range findings(rep, IDOutsideJob) {
				for _, e := range f.Evidence {
					if e.Layer == GPU {
						t.Error(name, minutes, "minutes:", f.Severity, f.Evidence)
					}
				}
			}
			// The load that no finding holds is still said.
			if got := fmt.Sprintf("%+v", rep.Rules); !strings.Contains(got, "showed GPU use that names no pod") {
				t.Error(name, minutes, "minutes: no note:", got)
			}
		}
	}
}

// A finding lists every GPU of its load, and a sample with no device number
// joins the processes by time.
func TestSlurmLoadGPUs(t *testing.T) {
	ds := slurmRounds{n: 400, step: time.Minute,
		util: func(i int) float64 {
			if i >= 300 && i < 315 {
				return 80
			}
			return 0
		}}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
	var more []telemetry.Record
	for i, r := range ds.Telemetry {
		if r.Type == telemetry.TypeGPUUsage {
			ds.Telemetry[i].GPU = "2"
			c := r.Record
			c.GPU, c.GPUMinors = "10", []int{10}
			more = append(more, c)
		}
	}
	ds.AddTelemetry("more.jsonl", more)
	fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || fs[0].Entities.GPU != "2,10" {
		t.Errorf("%+v", fs)
	}

	ds = slurmRounds{n: 400, step: time.Minute, gpu: 3,
		util: func(i int) float64 {
			if i >= 300 && i < 315 {
				return 80
			}
			return 0
		},
		procs: func(i int) []string {
			if i >= 300 && i < 303 {
				return []string{""}
			}
			return nil
		}}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
	for i := range ds.Telemetry {
		if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
			r.GPU, r.GPUMinors = "gpu-a", nil
		}
	}
	fs = findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || string(fs[0].Severity) != "high" {
		t.Errorf("%+v", fs)
	}
}

// heartbeats adds the heartbeats of an agent that started with the recording.
func heartbeats(ds *Dataset, rounds int) {
	var out []telemetry.Record
	for i := range rounds {
		out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeHeartbeat, Source: telemetry.SourceAgent,
			Time: useStart.Add(time.Duration(i) * time.Minute), Node: "n1",
			Heartbeat: &events.Heartbeat{Seq: uint64(i + 1), AgentVersion: "v", ConfigHash: "c", RunID: "r", IntervalSeconds: 60, Sources: map[string]string{}}})
	}
	ds.AddTelemetry("beats.jsonl", out)
}

// persistenced holds a GPU in every round of a recording of the agent, with a
// heartbeat that shows when the agent started.
func persistenced(ds *Dataset, rounds int) {
	var out []telemetry.Record
	for i := range rounds {
		pid := 2
		at := useStart.Add(time.Duration(i) * time.Minute)
		out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc,
			Time: at, Node: "n1", Comm: "nvidia-persiste", Exe: "/usr/bin/nvidia-persistenced", ExeVerified: true, UID: new(int), Cgroup: "host",
			PID: &pid, GPUMinors: []int{2}, Devices: []string{"/dev/nvidia2"}})
	}
	ds.AddTelemetry("pd.jsonl", out)
}

// sameNumbers gives the usage records of slurmRounds the index 2, which is the
// device number there: the daemon rule asks for the usage of what it holds.
func sameNumbers(ds *Dataset) {
	for i := range ds.Telemetry {
		if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
			r.GPU = "2"
		}
	}
}

// NVIDIA's daemon does not keep flat load from being put on its job, and load
// with no job is judged as without it.
func TestSlurmLoadBesideDaemon(t *testing.T) {
	run := func(jobs []string, daemon bool, util float64) (load []Finding, outside []string) {
		ds := slurmRounds{n: 120, step: time.Minute, util: func(int) float64 { return util },
			procs: func(int) []string {
				if len(jobs) > 0 && jobs[0][0] == '7' {
					return []string{"7"}
				}
				return nil
			}}.dataset(t, jobs)
		sameNumbers(ds)
		if daemon {
			persistenced(ds, 120)
		}
		heartbeats(ds, 120)
		rep := Analyze(ds, DefaultConfig())
		for _, f := range append(rep.Findings, rep.flatJobLoads...) {
			switch f.ID {
			case IDHiddenMiner:
				load = append(load, f)
			case IDOutsideJob:
				outside = append(outside, string(f.Severity))
			}
		}
		return load, outside
	}
	if load, outside := run([]string{"7 a n1 1"}, false, 99); len(load) != 1 || load[0].Entities.Job != "7" {
		t.Fatalf("without the daemon: %+v, %v", load, outside)
	}
	load, outside := run([]string{"7 a n1 1"}, true, 99)
	if len(load) != 1 || load[0].Entities.Job != "7" || len(outside) != 0 {
		t.Errorf("job load beside the daemon: %+v, %v", load, outside)
	} else if !slices.ContainsFunc(load[0].Notes, func(n string) bool { return strings.HasPrefix(n, "/usr/bin/nvidia-persistenced also held the GPU") }) {
		t.Errorf("the daemon is not said: %v", load[0].Notes)
	}
}

// NVIDIA's daemon holds every GPU of an idle node. Where load makes it a
// finding of its own, the load is judged as without it: not joined to the
// daemon, low where only an allowed monitor was seen, and none when it is short.
func TestSlurmDaemonIsNotJoinedToLoad(t *testing.T) {
	for name, c := range map[string]struct {
		minutes int
		monitor bool
		load    []string // severity of the findings with the load
	}{
		"monitor":       {15, true, []string{"low"}},
		"no monitor":    {15, false, []string{"medium"}},
		"a short check": {3, true, nil},
	} {
		ds := slurmRounds{n: 400, step: time.Minute,
			util: func(i int) float64 {
				if i >= 300 && i < 300+c.minutes {
					return 80
				}
				return 0
			}}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
		sameNumbers(ds)
		if c.monitor {
			ds.AddTelemetry("mon.jsonl", allowedMonitor(400))
		}
		persistenced(ds, 400)
		heartbeats(ds, 400)
		cfg := DefaultConfig()
		cfg.HostAllow = []string{"/usr/bin/mon"}
		var load []string
		for _, f := range findings(Analyze(ds, cfg), IDOutsideJob) {
			gpu, host := false, false
			for _, e := range f.Evidence {
				gpu = gpu || e.Layer == GPU
				host = host || e.Layer == Host
			}
			switch {
			case gpu && host:
				t.Error(name, "joined:", f.Severity, f.Evidence)
			case gpu:
				load = append(load, string(f.Severity))
			}
		}
		if !slices.Equal(load, c.load) {
			t.Errorf("%s: %v, want %v", name, load, c.load)
		}
	}
}

// For the two rounds after a job ended the daemon is left out, and there too
// it does not keep load that only an allowed monitor saw from being low.
func TestSlurmLingeringDaemonDoesNotBlockAllowed(t *testing.T) {
	ds := slurmRounds{n: 400, step: time.Minute,
		util: func(i int) float64 {
			if i < 75 {
				return 80
			}
			return 0
		}}.dataset(t, []string{"6 a n1 1 2026-03-01T11:00:00", "8 b n2 1"})
	sameNumbers(ds)
	ds.AddTelemetry("mon.jsonl", allowedMonitor(400))
	persistenced(ds, 400)
	heartbeats(ds, 400)
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"/usr/bin/mon"}
	load := 0
	for _, f := range findings(Analyze(ds, cfg), IDOutsideJob) {
		if f.Entities.Process == "" {
			load++
			if f.Severity != "low" {
				t.Error(f.Severity, f.Evidence, f.Notes)
			}
		}
	}
	if load != 1 {
		t.Error("findings for the load:", load)
	}
}

// A pod on several GPUs lists them all.
func TestPodFindingListsItsGPUs(t *testing.T) {
	ds := NewDataset()
	var recs []telemetry.Record
	for i := range 30 {
		at := useStart.Add(time.Duration(i) * time.Minute)
		none, busy := 0, 80.0
		recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypePod, Source: telemetry.SourceKube,
			Time: at, Node: "n1", Namespace: "x", Pod: "other", PodUID: "u", GPURequest: &none})
		for _, gpu := range []string{"10", "9", "2"} {
			recs = append(recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM,
				Time: at, Node: "n1", Namespace: "x", Pod: "p", GPU: gpu, GPUUtilPercent: &busy})
		}
	}
	ds.AddTelemetry("t.jsonl", recs)
	fs := findings(Analyze(ds, DefaultConfig()), IDOutsideJob)
	if len(fs) != 1 || fs[0].Entities.GPU != "2,9,10" {
		t.Errorf("%+v", fs)
	}
}

// A collection interval as long as the shortest load XLR-001 reports is not a
// missing value.
func TestSlurmLongIntervalIsNotABlank(t *testing.T) {
	ds := slurmRounds{n: 20, step: 15 * time.Minute, util: func(int) float64 { return 0 }}.dataset(t, []string{"8 b n2 1"})
	rep := Analyze(ds, DefaultConfig())
	if got := fmt.Sprintf("%+v", rep.Rules); strings.Contains(got, "was not judged where the utilization") {
		t.Error(got)
	}
}
