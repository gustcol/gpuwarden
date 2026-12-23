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

// After the last time in the file, nothing says the job was still running. A
// process in its cgroup is its own, whenever it was seen.
func TestRunningJobIsNamedOnlyUpToTheEndOfTheFile(t *testing.T) {
	for to, want := range map[int]string{30: "1", 200: ""} {
		w := &world{}
		for i := 20; i <= to; i += 10 {
			w.flow(i, "s1", "", "", 100, nil)
		}
		w.job("1", "a", "s1", 0, -1)
		w.job("2", "b", "s2", 0, 60)
		w.span(0, 240)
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
