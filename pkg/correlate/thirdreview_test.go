// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const restsOnStatement = "rests on your statement"

func schedulerNotes(rep Report) string {
	for _, l := range rep.Layers {
		if l.Layer == Scheduler {
			return strings.Join(l.Notes, "; ")
		}
	}
	return ""
}

// sacctRun is one row: job id, account, state, start and end tick (-1 for
// none) on a node.
func sacctRun(w *world, id, account, state, node string, from, to int) {
	tick := func(n int) string {
		if n < 0 {
			return "Unknown"
		}
		return at(n).Format(sacctTime)
	}
	if from < 0 {
		node = "None assigned"
	}
	w.sacct = append(w.sacct, fmt.Sprintf("%s|alice|%s|gpu|%s|%s|%s|%s|gres/gpu=2", id, account, state, tick(from), tick(to), node))
}

// Without -D a job ID has one row, except while a job is resized. So a
// requeued job with one row and no job with two runs leaves the export
// unproven: an earlier run may be missing.
func TestWithoutProofOfDuplicatesNothingRestsOnSacctAlone(t *testing.T) {
	const day = 24 * 60
	for name, c := range map[string]struct {
		extra   func(*world)
		suspect bool
	}{
		"one row for the requeued job": {func(*world) {}, true},
		"a resized job has two rows": {func(w *world) {
			sacctRun(w, "5", "b", "RESIZING", "s2", 0, 10)
			sacctRun(w, "5", "b", "COMPLETED", "s2", 10, 20)
		}, true},
		"two users share a number": {func(w *world) {
			sacctRun(w, "5", "b", "COMPLETED", "s2", 0, 10)
			sacctRun(w, "5", "c", "COMPLETED", "s3", 20, 30)
		}, true},
		"another job has two runs": {func(w *world) {
			sacctRun(w, "5", "b", "FAILED", "s2", 0, 10)
			sacctRun(w, "5", "b", "COMPLETED", "s2", 20, 30)
		}, false},
	} {
		w := &world{}
		sacctRun(w, "1", "a", "COMPLETED", "s1", 0, 100)
		sacctRun(w, "7", "a", "REQUEUED", "s1", -1, -1)
		c.extra(w)
		w.flow(50, "s1", "", "", 100, nil)
		w.span(0, day)
		d := w.ds(t)
		if got := d.HiddenRuns() != ""; got != c.suspect {
			t.Errorf("%s: warning %q", name, d.HiddenRuns())
		}
		_, st := shareRun(t, w, dayShares)
		if got := st.Status == StatusDegraded && strings.Contains(st.Reason, "-D"); got != c.suspect {
			t.Errorf("%s: share %+v", name, st)
		}
		f := listedRun(t, w)
		if got := f.Entities.Job == ""; got != c.suspect {
			t.Errorf("%s: %+v %q", name, f.Entities, f.Notes)
		}
		rep := withLists(t, w.ds(t), dayShares)
		if strings.Contains(schedulerNotes(rep), restsOnStatement) {
			t.Errorf("%s: the file does give a hint: %s", name, schedulerNotes(rep))
		}
	}
}

// A file that says nothing either way is taken on the operator's word, and the
// report says so.
func TestReportSaysWhatRestsOnTheStatement(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, 60)
	if n := schedulerNotes(run(t, w.ds(t))); strings.Contains(n, restsOnStatement) {
		t.Errorf("without a period: %s", n)
	}
	w.span(0, 60)
	rep := run(t, w.ds(t))
	if n := schedulerNotes(rep); !strings.Contains(n, restsOnStatement) || !strings.Contains(n, "-D") {
		t.Errorf("%q", n)
	}
}

// A job that is gone and still shown as running accuses its tenant. What rests
// on such a row says so.
func TestWhatRestsOnARunningJobSaysSo(t *testing.T) {
	const day = 24 * 60
	const since = "shown as running since 2026-03-01T00:00:00Z"
	w := &world{}
	w.job("1", "a", "s1", 0, -1)
	w.flow(50, "s1", "", "", 100, nil)
	w.span(0, day)
	fs, _ := shareRun(t, w, "gpuShares:\n  tenants: {a: 1}\n")
	if len(fs) != 1 || !strings.Contains(reasons(fs[0]), "48.0 GPU-hours of this rest on 1 job(s) "+since) {
		t.Errorf("share: %+v", fs)
	}
	f := listedRun(t, w)
	if n := strings.Join(f.Notes, "; "); f.Entities.Job != "1" || !strings.Contains(n, since) || !strings.Contains(n, "runawayjobs") {
		t.Errorf("name: %+v %q", f.Entities, f.Notes)
	}
	// A process in the cgroup of the job shows that it is there.
	w = &world{}
	w.job("1", "a", "s1", 0, -1)
	w.proc(10, 30, "s1", "", "", "listedminer")
	inJob(w, "1", "", "")
	w.span(0, day)
	if f := listedRun(t, w); f.Entities.Job != "1" || strings.Contains(strings.Join(f.Notes, "; "), "running since") {
		t.Errorf("process: %+v %q", f.Entities, f.Notes)
	}
}

// Runs of one job ID that do not overlap are a requeue, however many there are.
func TestManyRequeuesAreNoContradiction(t *testing.T) {
	const runs = 200
	w := &world{}
	for i := range runs {
		w.job("1", "a", "s1", 10*i, 10*i+9)
	}
	w.span(0, 10*runs)
	d := w.ds(t)
	for _, j := range d.merged() {
		if j.Conflict {
			t.Fatal("a requeued job is marked as contradicting itself")
		}
	}
	fs, _ := shareRun(t, w, "gpuShares:\n  tenants: {a: 0.1}\n")
	if len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
	w.job("2", "b", "s2", 0, 10*runs)
	w.flow(15, "s1", "", "", 1<<30, func(f *Flow) { f.PeerScope, f.Peer, f.PeerNode = ScopeCluster, "10.0.0.2", "s2" })
	if fs := findings(run(t, w.ds(t)), IDCrossTenant); len(fs) != 1 {
		t.Errorf("XLR-004: %+v", fs)
	}
}

func TestMergingManyRunsIsNotQuadratic(t *testing.T) {
	const n = 20000
	jobs := make([]Job, 0, n)
	for i := range n {
		start := at(0).Add(time.Duration((i*7919)%n) * time.Minute)
		jobs = append(jobs, Job{ID: "1", Tenant: "a", Nodes: []string{"s1"}, Start: start, End: start.Add(time.Minute)})
	}
	out, steps := mergeCounted(jobs)
	if len(out) != n || out[0].Conflict || steps > 20*n {
		t.Errorf("%d runs, conflict %v, %d steps", len(out), out[0].Conflict, steps)
	}
	// Two that overlap among them are still found.
	jobs = append(jobs, Job{ID: "1", Tenant: "b", Nodes: []string{"s2"}, Start: at(5), End: at(8)})
	if out, _ := mergeCounted(jobs); !out[0].Conflict {
		t.Error("an overlap was missed")
	}
}

// A pod that only flow records show is on the node all the same.
func TestPodSeenOnlyInFlowsStopsTheNaming(t *testing.T) {
	w := &world{}
	w.flow(20, "s1", "", "", 100, nil)
	w.flow(20, "s1", "x", "p", 100, func(f *Flow) { f.Peer = "198.51.100.1" })
	w.job("1", "a", "s1", 0, 60)
	w.span(0, 60)
	f := listedRun(t, w)
	if f.Entities.Job != "" || !strings.Contains(strings.Join(f.Notes, "; "), "host network") {
		t.Errorf("%+v %q", f.Entities, f.Notes)
	}
}

// A period that ends before the records covers none of them, not even a single
// instant.
func TestPeriodThatEndsBeforeTheRecordsCoversNothing(t *testing.T) {
	w := &world{}
	w.flow(500, "s1", "", "", 100, nil)
	w.job("1", "a", "s1", 0, 600)
	w.span(0, 60)
	f := listedRun(t, w)
	if f.Entities.Job != "" || !strings.Contains(strings.Join(f.Notes, "; "), "does not cover") {
		t.Errorf("%+v %q", f.Entities, f.Notes)
	}
}

// Processes in two jobs and flow records name no one, and the note says why.
func TestProcessesInSeveralJobsWithFlows(t *testing.T) {
	w := &world{}
	w.proc(10, 20, "s1", "", "", "listedminer")
	inJob(w, "1", "", "")
	first := len(w.recs)
	w.proc(21, 30, "s1", "", "", "listedminer")
	for i := first; i < len(w.recs); i++ {
		w.recs[i].SlurmJob = "2"
	}
	w.flow(20, "s1", "", "", 100, nil)
	w.job("1", "a", "s1", 0, 60)
	w.job("2", "a", "s1", 0, 60)
	w.span(0, 90)
	f := listedRun(t, w)
	if n := strings.Join(f.Notes, "; "); f.Entities.Job != "" || f.Entities.Tenant != "" || !strings.Contains(n, "different jobs") {
		t.Errorf("%+v %q", f.Entities, f.Notes)
	}
}

// One round far from the rest of another node does not move the window, and
// is used when there is nothing else.
func TestLoneRoundDoesNotMoveTheWindow(t *testing.T) {
	const body = "gpuShares:\n  window: 4h\n  tenants: {a: 100}\n"
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	w.pod(900, 900, "n2", "a", "q", 1)
	_, st := shareRun(t, w, body)
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "judged the window from 2026-03-01T00:01:00Z to 2026-03-01T04:01:00Z") {
		t.Errorf("%q", n)
	}
	w = &world{}
	w.pod(900, 900, "n2", "a", "q", 1)
	_, st = shareRun(t, w, body)
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "to 2026-03-01T15:00:00Z") {
		t.Errorf("alone: %q %q", n, st.Reason)
	}
}

// The warning and the proof look at the same rows: one user, account and
// cluster, no resized job, and times that can be read.
func TestDuplicatesHint(t *testing.T) {
	const head = "JobID|Cluster|User|Account|State|Start|End|NodeList|Restarts"
	row := func(id, cluster, user, account, state, start string, restarts int) string {
		return fmt.Sprintf("%s|%s|%s|%s|%s|%s|Unknown|s1|%d", id, cluster, user, account, state, start, restarts)
	}
	const t1, t2 = "2026-03-01T01:00:00", "2026-03-01T02:00:00"
	requeued := row("7", "x", "u", "a", "RUNNING", t2, 1)
	pair := func(c1, u1, a1, s1, c2, u2, a2, s2 string) []string {
		return []string{row("5", c1, u1, a1, "FAILED", s1, 0), row("5", c2, u2, a2, "FAILED", s2, 0)}
	}
	for name, c := range map[string]struct {
		rows []string
		warn bool
	}{
		"its own second run":          {[]string{row("7", "x", "u", "a", "FAILED", t1, 0)}, false},
		"another job's two runs":      {pair("x", "u", "a", t1, "x", "u", "a", t2), false},
		"a resized row of its own":    {[]string{row("7", "x", "u", "a", "RESIZING", t1, 1)}, true},
		"its number, another user":    {[]string{row("7", "x", "v", "a", "FAILED", t1, 0)}, true},
		"its number, another account": {[]string{row("7", "x", "u", "b", "FAILED", t1, 0)}, true},
		"two clusters":                {pair("x", "u", "a", t1, "y", "u", "a", t2), true},
		"no user":                     {pair("x", "", "a", t1, "x", "", "a", t2), true},
		"no account":                  {pair("x", "u", "", t1, "x", "u", "", t2), true},
		"an end that cannot be read": {[]string{
			row("5", "x", "u", "a", "FAILED", t1, 0),
			strings.Replace(row("5", "x", "u", "a", "FAILED", t2, 0), "Unknown", "soon", 1),
		}, true},
	} {
		d := NewDataset()
		text := head + "\n" + strings.Join(append(c.rows, requeued), "\n") + "\n"
		if err := d.AddSacct("sacct.txt", text, time.UTC); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := d.HiddenRuns() != ""; got != c.warn {
			t.Errorf("%s: %q", name, d.HiddenRuns())
		}
	}
}

// -D is an option of one run of sacct, so what one file shows says nothing
// about another.
func TestProofOfDuplicatesIsPerFile(t *testing.T) {
	const head = "JobID|User|Account|State|Start|End|NodeList\n"
	d := NewDataset()
	for name, rows := range map[string]string{
		"proven.txt":  "5|u|a|FAILED|2026-03-01T01:00:00|Unknown|s1\n5|u|a|FAILED|2026-03-01T02:00:00|Unknown|s1\n",
		"suspect.txt": "7|u|a|REQUEUED|2026-03-01T01:00:00|Unknown|s2\n",
	} {
		if err := d.AddSacct(name, head+rows, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := d.StateSacctSpan(Window{at(0), at(600)}); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, dayShares)
	st, _ := ruleStatus(Analyze(d, cfg), IDOverShare)
	if !strings.Contains(st.Reason, "run with -D") {
		t.Errorf("%+v", st)
	}
}
