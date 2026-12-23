// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"
)

// A match on a Slurm node is put on a job only when every matching record lies
// inside that one job. Otherwise another tenant would be blamed for it. A
// process also says by its cgroup which job it is in.
func TestListMatchIsOnlyAttributedToAJobThatHoldsAllOfIt(t *testing.T) {
	type job struct {
		id, account string
		from, to    int
	}
	one := []job{{"1", "a", 10, 40}}
	for name, c := range map[string]struct {
		from, to int // ticks of the matching records
		jobs     []job
		flow     string // the job named for flow records, "" for none
		process  string // and for processes in the cgroup of job 1
	}{
		"inside":          {20, 30, one, "1", "1"},
		"within the skew": {10, 40, one, "1", "1"},
		"before it":       {0, 20, one, "", ""},
		"after it":        {30, 60, one, "", ""},
		"two in a row":    {20, 60, []job{{"1", "a", 10, 40}, {"2", "b", 45, 90}}, "", ""},
		"two at once":     {20, 30, []job{{"1", "a", 10, 40}, {"2", "b", 10, 40}}, "", "1"},
		"no job":          {60, 70, one, "", ""},
	} {
		for kind, want := range map[string]string{"flow": c.flow, "process": c.process} {
			t.Run(name+" "+kind, func(t *testing.T) {
				w := &world{}
				if kind == "process" {
					w.proc(c.from, c.to, "s1", "", "", "listedminer")
					inJob(w, "1", "", "")
				} else {
					for i := c.from; i <= c.to; i += 10 {
						w.flow(i, "s1", "", "", 100, nil)
					}
				}
				for _, j := range c.jobs {
					w.job(j.id, j.account, "s1", j.from, j.to)
				}
				w.span(0, 90)
				f := minerFinding(t, withLists(t, w.ds(t), miningLists))
				account := map[string]string{"1": "a"}[want]
				if f.Entities.Job != want || f.Entities.Tenant != account {
					t.Errorf("job %q tenant %q, want %q", f.Entities.Job, f.Entities.Tenant, want)
				}
				if n := strings.Join(f.Notes, "; "); (want != "") != (n == "") || (want == "" && !strings.Contains(n, unnamedNote)) {
					t.Errorf("notes %q", n)
				}
			})
		}
	}
}

// After the end of the stated period, nothing says the job was still running.
func TestRunningJobIsNamedOnlyUpToTheEndOfTheFile(t *testing.T) {
	for to, want := range map[int]string{30: "1", 200: ""} {
		w := &world{}
		for i := 20; i <= to; i += 10 {
			w.flow(i, "s1", "", "", 100, nil)
		}
		w.job("1", "a", "s1", 0, -1)
		w.job("2", "b", "s2", 0, 60)
		w.span(0, 60)
		if f := minerFinding(t, withLists(t, w.ds(t), miningLists)); f.Entities.Job != want {
			t.Errorf("records to %d: job %q, want %q", to, f.Entities.Job, want)
		}
	}
}

// A flow record that runs on after the job ends may hold what came next.
func TestLongFlowRecordPastTheJobIsNotAttributed(t *testing.T) {
	w := &world{}
	w.flow(30, "s1", "", "", 100, func(f *Flow) { f.DurationSeconds = 3600 })
	w.job("1", "a", "s1", 10, 40)
	w.span(0, 120)
	if f := minerFinding(t, withLists(t, w.ds(t), miningLists)); f.Entities.Job != "" || f.Entities.Tenant != "" {
		t.Errorf("%+v", f.Entities)
	}
}

// A running job is known to run only up to the last time in its own file. A
// later file that does not list it says nothing about it.
func TestRunningJobStopsAtTheHorizonOfItsOwnFile(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, -1)
	w.job("2", "b", "s2", 0, 60)
	d := w.ds(t)
	later := &world{}
	later.job("3", "b", "s2", 30, 480)
	text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
	if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: 8h\n  tenants: {a: 1}\n")
	// Job 1 is known for one hour of the eight, not for all of them.
	if fs := findings(Analyze(d, cfg), IDOverShare); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

// Each sacct file has its own stated period. Two that meet cover the window,
// two with a hole between them do not.
func TestSacctFilesWithAHoleDoNotCoverTheWindow(t *testing.T) {
	for meets, want := range map[int]string{60: StatusEvaluated, 61: StatusEvaluated, 120: StatusDegraded} {
		w := &world{}
		w.job("1", "b", "s1", 0, 60)
		w.span(0, 60)
		d := w.ds(t)
		later := &world{}
		later.job("2", "b", "s1", meets, 480)
		text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
		if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := d.StateSacctSpan(Window{at(meets), at(480)}); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, "gpuShares:\n  window: 8h\n  tenants: {a: 1}\n")
		if st, _ := ruleStatus(Analyze(d, cfg), IDOverShare); st.Status != want {
			t.Errorf("second period from %d: %+v", meets, st)
		}
	}
}

// Flow records say the same about their owner whether their regularity or a
// pool list made them a finding, so both are named on the same proof.
func TestRegularFlowsOfANodeAreNamedLikeListedOnes(t *testing.T) {
	for name, c := range map[string]struct {
		jobs       int // jobs that hold s1 during the flows
		pods, span bool
		want       string
	}{
		"one job":           {1, false, true, "1"},
		"two jobs":          {2, false, true, ""},
		"no stated period":  {1, false, false, ""},
		"the node has pods": {1, true, true, ""},
	} {
		w := &world{}
		for i := 20; i < 32; i++ {
			w.flow(i, "s1", "", "", 100, nil)
		}
		w.job("1", "a", "s1", 10, 40)
		if c.jobs == 2 {
			w.job("2", "b", "s1", 10, 40)
		}
		if c.pods {
			w.pod(20, 31, "s1", "ns", "p", 1)
		}
		if c.span {
			w.span(0, 90)
		}
		cfg := DefaultConfig()
		for kind, rep := range map[string]Report{"without lists": Analyze(w.ds(t), cfg), "with lists": withLists(t, w.ds(t), miningLists)} {
			f := minerFinding(t, rep)
			account := map[string]string{"1": "a"}[c.want]
			if f.Entities.Job != c.want || f.Entities.Tenant != account {
				t.Errorf("%s, %s: job %q tenant %q, want %q", name, kind, f.Entities.Job, f.Entities.Tenant, c.want)
			}
			if n := strings.Join(f.Notes, "; "); (c.want == "") != strings.Contains(n, unnamedNote) {
				t.Errorf("%s, %s: notes %q", name, kind, n)
			}
		}
	}
}

// A list match that runs on past the job joins the finding of the regular
// flows. The finding as a whole no longer lies in one job, so it keeps its
// evidence and its severity and names nobody.
func TestListMatchBeyondTheJobLeavesTheFindingUnnamed(t *testing.T) {
	w := &world{}
	for i := 20; i < 32; i++ {
		w.flow(i, "s1", "", "", 100, nil)
	}
	for _, i := range []int{31, 33, 50, 60} {
		w.flow(i, "s1", "", "", 100, func(f *Flow) { f.Peer = "pool.example.com" })
	}
	w.job("1", "a", "s1", 10, 40)
	w.job("2", "b", "s1", 45, 90)
	w.span(0, 90)
	before := minerFinding(t, Analyze(w.ds(t), DefaultConfig()))
	after := minerFinding(t, withLists(t, w.ds(t), "pools: [pool.example.com]\n"))
	if before.Entities.Job != "1" || after.Entities.Job != "" || after.Entities.Tenant != "" {
		t.Errorf("before %+v, after %+v", before.Entities, after.Entities)
	}
	if after.Severity.Rank() < before.Severity.Rank() || len(after.Evidence) <= len(before.Evidence) {
		t.Errorf("%+v", after)
	}
}

// The window of regular flows ends where the last one starts, but each record
// runs on for its duration. Whose flows they are is judged to the end of the
// longest, or bytes of the next tenant's job are put on the one before.
func TestRegularFlowsAreOwnedToTheEndOfTheirRecords(t *testing.T) {
	const past = 20 * 60 // seconds: from any tick used here into job 2
	lasting := func(s float64) func(*Flow) { return func(f *Flow) { f.DurationSeconds = s } }
	for name, c := range map[string]struct {
		records func(w *world)
		want    string
	}{
		"no duration":           {func(*world) {}, "1"},
		"all end inside":        {func(w *world) { w.flows[11].DurationSeconds = 5 * 60 }, "1"},
		"the last reaches past": {func(w *world) { w.flows[11].DurationSeconds = past }, ""},
		"one in the middle":     {func(w *world) { w.flows[5].DurationSeconds = past + 6*60 }, ""},
		"a duplicate of the last second": {func(w *world) {
			w.flow(31, "s1", "", "", 100, lasting(past))
		}, ""},
		"a duplicate of an earlier second": {func(w *world) {
			w.flow(25, "s1", "", "", 100, lasting(past+6*60))
		}, ""},
		"the other of two peers": {func(w *world) {
			for i := 20; i < 32; i++ {
				w.flow(i, "s1", "", "", 100, func(f *Flow) {
					f.Peer = "203.0.113.200"
					if i == 20 {
						f.DurationSeconds = past + 11*60
					}
				})
			}
		}, ""},
	} {
		w := &world{}
		for i := 20; i < 32; i++ {
			w.flow(i, "s1", "", "", 100, nil)
		}
		c.records(w)
		w.job("1", "a", "s1", 10, 40)
		w.job("2", "b", "s1", 45, 90)
		w.span(0, 90)
		for kind, rep := range map[string]Report{"without lists": Analyze(w.ds(t), DefaultConfig()), "with lists": withLists(t, w.ds(t), miningLists)} {
			f := minerFinding(t, rep)
			account := map[string]string{"1": "a"}[c.want]
			if f.Entities.Job != c.want || f.Entities.Tenant != account {
				t.Errorf("%s, %s: job %q tenant %q, want %q", name, kind, f.Entities.Job, f.Entities.Tenant, c.want)
			}
			// What is shown does not change with the durations.
			if kind == "without lists" && (!f.Window.Start.Equal(at(20)) || !f.Window.End.Equal(at(31)) || f.DetectableAt.After(at(31))) {
				t.Errorf("%s: window %v, detectable %v", name, f.Window, f.DetectableAt)
			}
		}
	}
}
