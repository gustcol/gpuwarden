// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"
)

// A match on a Slurm node is put on a job only when every matching record lies
// inside that one job. Otherwise another tenant would be blamed for it.
func TestListMatchIsOnlyAttributedToAJobThatHoldsAllOfIt(t *testing.T) {
	type job struct {
		id, account string
		from, to    int
	}
	for name, c := range map[string]struct {
		from, to int // ticks of the matching records
		jobs     []job
		want     string // the job named, "" for none
		why      string
	}{
		"inside":          {20, 30, []job{{"1", "a", 10, 40}}, "1", ""},
		"within the skew": {10, 40, []job{{"1", "a", 10, 40}}, "1", ""},
		"before it":       {0, 20, []job{{"1", "a", 10, 40}}, "", "do not all fall inside one job"},
		"after it":        {30, 60, []job{{"1", "a", 10, 40}}, "", "do not all fall inside one job"},
		"two in a row":    {20, 60, []job{{"1", "a", 10, 40}, {"2", "b", 45, 90}}, "", "do not all fall inside one job"},
		"two at once":     {20, 30, []job{{"1", "a", 10, 40}, {"2", "b", 10, 40}}, "", "do not all fall inside one job"},
		"no job":          {60, 70, []job{{"1", "a", 10, 40}}, "", "no Slurm job in the sacct file"},
	} {
		for _, kind := range []string{"process", "flow"} {
			t.Run(name+" "+kind, func(t *testing.T) {
				w := &world{}
				if kind == "process" {
					w.proc(c.from, c.to, "s1", "", "", "listedminer")
				} else {
					for i := c.from; i <= c.to; i += 10 {
						w.flow(i, "s1", "", "", 100, nil)
					}
				}
				for _, j := range c.jobs {
					w.job(j.id, j.account, "s1", j.from, j.to)
				}
				f := minerFinding(t, withLists(t, w.ds(t), miningLists))
				account := map[string]string{"1": "a"}[c.want]
				if f.Entities.Job != c.want || f.Entities.Tenant != account {
					t.Errorf("job %q tenant %q, want %q", f.Entities.Job, f.Entities.Tenant, c.want)
				}
				if n := strings.Join(f.Notes, "; "); (c.why == "") != (n == "") || !strings.Contains(n, c.why) {
					t.Errorf("notes %q", n)
				}
			})
		}
	}
}

// After the last time in the file, nothing says the job was still running.
func TestRunningJobIsNamedOnlyUpToTheEndOfTheFile(t *testing.T) {
	for to, want := range map[int]string{30: "1", 200: ""} {
		w := &world{}
		w.proc(20, to, "s1", "", "", "listedminer")
		w.job("1", "a", "s1", 0, -1)
		w.job("2", "b", "s2", 0, 60)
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

// Two sacct files with a hole between them do not cover the window.
func TestSacctFilesWithAHoleDoNotCoverTheWindow(t *testing.T) {
	w := &world{}
	w.job("1", "b", "s1", 0, 60)
	d := w.ds(t)
	later := &world{}
	later.job("2", "b", "s1", 420, 480)
	text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
	if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: 8h\n  tenants: {a: 1}\n")
	if st, _ := ruleStatus(Analyze(d, cfg), IDOverShare); st.Status != StatusDegraded {
		t.Errorf("%+v", st)
	}
}
