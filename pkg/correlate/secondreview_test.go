// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"
)

const dayShares = "gpuShares:\n  window: 24h\n  tenants: {a: 1000, b: 1000}\n"

// Without -D sacct prints only the latest record of a job ID, so the runs
// before a requeue are missing. A row that says it was requeued and stands
// alone shows that.
func TestRequeuedJobWithOneRowIsPointedOut(t *testing.T) {
	const head = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES"
	run := func(state, from, to, node string) string {
		return "7|u|a|gpu|" + state + "|" + from + "|" + to + "|" + node + "|gres/gpu=100"
	}
	pending := run("PENDING", "Unknown", "Unknown", "None assigned")
	done := run("COMPLETED", "2026-03-01T12:05:00", "2026-03-01T23:49:00", "s1")
	for name, c := range map[string]struct {
		text string
		want bool
	}{
		"restarts, never started": {head + "|Restarts\n" + pending + "|1\n", true},
		"restarts, ran":           {head + "|Restarts\n" + done + "|2\n", true},
		"state requeued":          {head + "\n" + run("REQUEUED", "Unknown", "Unknown", "None assigned") + "\n", true},
		"both runs listed":        {head + "|Restarts\n" + done + "|1\n" + pending + "|1\n", false},
		"never requeued":          {head + "|Restarts\n" + done + "|0\n", false},
		"no such column":          {head + "\n" + done + "\n", false},
	} {
		d := NewDataset()
		if err := d.AddSacct("sacct.txt", c.text, time.UTC); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		note := d.HiddenRuns()
		if got := note != ""; got != c.want {
			t.Errorf("%s: %q", name, note)
		}
		if c.want && (!strings.Contains(note, "job 7") || !strings.Contains(note, "-D")) {
			t.Errorf("%s: %q", name, note)
		}
	}
}

// One tolerance covers all the holes together, not one for each.
func TestSmallHolesAddUp(t *testing.T) {
	const day = 24 * 60
	for gap, want := range map[int]string{4: StatusEvaluated, 10: StatusDegraded} {
		w := &world{}
		w.job("1", "a", "s1", 0, day)
		// Three holes of gap minutes; the tolerance is 14.4 minutes.
		w.span(0, 300)
		w.span(300+gap, 600)
		w.span(600+gap, 900)
		w.span(900+gap, day)
		if _, st := shareRun(t, w, dayShares); st.Status != want {
			t.Errorf("holes of %d min: %+v", gap, st)
		}
	}
}

// The file was saved at or after E and is complete up to E, so a job it shows
// as running ran up to E.
func TestRunningJobCountsUpToTheStatedEnd(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", 0, -1)
	w.span(0, day)
	fs, st := shareRun(t, w, "gpuShares:\n  tenants: {a: 1}\n")
	if len(fs) != 1 || !strings.Contains(reasons(fs[0]), "48.0 GPU-hours") {
		t.Fatalf("%+v %+v", fs, st)
	}
	if _, st := shareRun(t, w, dayShares); st.Status != StatusEvaluated {
		t.Errorf("%+v", st)
	}
}

// A nightly export: -E at midnight, run five minutes later.
func TestNightlyExportsAreJudged(t *testing.T) {
	const day, saved = 24 * 60, 24*60 + 5
	r := rand.New(rand.NewPCG(1, 2))
	bad := 0
	for range 40 {
		w := &world{}
		for i := range 10 * 3 { // the day before, the day, and waiting jobs
			from := r.IntN(2*day) - day
			to := from + 10 + r.IntN(8*60)
			if to < 0 {
				continue
			}
			if to > saved {
				to = -1
			}
			if from < day {
				w.job(strconv.Itoa(i+1), "a", "s1", from, to)
			}
		}
		w.span(0, day)
		if _, st := shareRun(t, w, dayShares); st.Status != StatusEvaluated {
			bad++
		}
	}
	if bad != 0 {
		t.Errorf("%d of 40 nights not judged", bad)
	}
}

func TestShareReportsTheJudgedWindow(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, 60)
	w.span(0, 24*60)
	_, st := shareRun(t, w, dayShares)
	want := "judged the window from 2026-03-01T00:00:00Z to 2026-03-02T00:00:00Z"
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, want) {
		t.Errorf("notes %q", n)
	}
}

// A flow record without a pod from a node that nothing else names: something
// ran there, and no input says what it was given.
func TestFlowsFromAnUnknownNodeAreAGap(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", 0, day)
	w.span(0, day)
	w.flow(60, "s1", "", "", 100, nil)
	if _, st := shareRun(t, w, dayShares); st.Status != StatusEvaluated {
		t.Fatalf("a node of a job: %+v", st)
	}
	w.flow(60, "x9", "", "", 100, nil)
	_, st := shareRun(t, w, dayShares)
	if st.Status != StatusDegraded || !strings.Contains(st.Reason, "x9") {
		t.Errorf("unknown node: %+v", st)
	}
	rep := shareReport(t, w.ds(t), dayShares, "x9")
	if st, _ := ruleStatus(rep, IDOverShare); st.Status != StatusEvaluated {
		t.Errorf("declared: %+v", st)
	}
}

func listedRun(t *testing.T, w *world) Finding {
	t.Helper()
	return minerFinding(t, withLists(t, w.ds(t), miningLists))
}

func TestProcessesInDifferentJobs(t *testing.T) {
	for name, c := range map[string]struct {
		account, tenant string
	}{
		"one tenant":  {"a", "a"},
		"two tenants": {"b", ""},
	} {
		w := &world{}
		w.proc(10, 20, "s1", "", "", "listedminer")
		inJob(w, "1", "", "")
		first := len(w.recs)
		w.proc(21, 30, "s1", "", "", "listedminer")
		for i := first; i < len(w.recs); i++ {
			w.recs[i].SlurmJob = "2"
		}
		w.job("1", "a", "s1", 0, 60)
		w.job("2", c.account, "s1", 0, 60)
		w.span(0, 90)
		f := listedRun(t, w)
		if f.Entities.Job != "" || f.Entities.Tenant != c.tenant {
			t.Errorf("%s: job %q tenant %q", name, f.Entities.Job, f.Entities.Tenant)
		}
		if n := strings.Join(f.Notes, "; "); !strings.Contains(n, "different jobs") {
			t.Errorf("%s: notes %q", name, n)
		}
	}
}

// The process says job 1, and the flow records go on into job 2.
func TestProcessesAndFlowsOfDifferentJobs(t *testing.T) {
	w := &world{}
	w.proc(10, 60, "s1", "", "", "listedminer")
	inJob(w, "1", "", "")
	for i := 50; i <= 120; i += 10 {
		w.flow(i, "s1", "", "", 100, nil)
	}
	w.job("1", "a", "s1", 0, 60)
	w.job("2", "b", "s1", 70, 200)
	w.span(0, 240)
	if f := listedRun(t, w); f.Entities.Job != "" || f.Entities.Tenant != "" || len(f.Evidence) < 2 {
		t.Errorf("%+v", f)
	}
}

// A pod seen only in flow records holds what nobody states.
func TestPodsKnownOnlyFromFlowsAreAGap(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", 0, day)
	w.span(0, day)
	w.flow(60, "s1", "a", "p", 100, nil)
	if _, st := shareRun(t, w, dayShares); st.Status != StatusDegraded || !strings.Contains(st.Reason, "without a pod inventory") {
		t.Errorf("%+v", st)
	}
}

// Sacct rows of one job that contradict each other leave its tenant unjudged.
func TestConflictingSacctRowsAreNotWithinTheShare(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", 0, day)
	w.job("1", "a", "s1", 10, day)
	w.span(0, day)
	_, st := shareRun(t, w, dayShares)
	if st.Status != StatusDegraded || !strings.Contains(st.Reason, "contradict") {
		t.Errorf("%+v", st)
	}
}

// Nothing after the stated end is counted, also when other records move the
// window past it.
func TestNothingAfterTheStatedEndIsCounted(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", day-60, day+600)
	w.pod(day, day+120, "n1", "c", "q", 0)
	w.span(0, day)
	fs, _ := shareRun(t, w, "gpuShares:\n  tenants: {a: 0.01}\n")
	if len(fs) != 1 || !strings.Contains(reasons(fs[0]), " 2.0 GPU-hours") {
		t.Errorf("%+v", fs)
	}
}

// listpids says which job a PID belonged to when it was run, not when the
// process was seen. It names no one by itself.
func TestJobKnownOnlyFromListPidsIsNotNamed(t *testing.T) {
	w := &world{}
	w.proc(10, 30, "s1", "", "", "listedminer")
	w.job("1", "a", "s1", 0, 60)
	w.span(0, 90)
	d := w.ds(t)
	if err := d.AddListPids("s1", "pids.txt", "PID JOBID STEPID LOCALID GLOBALID\n4011 1 0 0 0\n"); err != nil {
		t.Fatal(err)
	}
	f := minerFinding(t, withLists(t, d, miningLists))
	if f.Entities.Job != "" || f.Entities.Tenant != "" || !strings.Contains(strings.Join(f.Notes, "; "), "job cgroup") {
		t.Errorf("%+v %q", f.Entities, f.Notes)
	}
}

// Names are cut to a few. Interpreters must not push the others out.
func TestCutNamesKeepTheOnesThatAreNoInterpreter(t *testing.T) {
	const names = "processes:\n  - python3\n  - perl\n  - bash\n  - xmrig\n"
	w := &world{}
	for _, comm := range []string{"python3", "perl", "bash", "xmrig"} {
		w.proc(0, 20, "n1", "a", "p", comm)
	}
	rep := withLists(t, w.ds(t), names)
	var all []string
	for _, f := range rep.Findings {
		all = append(all, f.Entities.Process, reasons(f))
	}
	if !strings.Contains(strings.Join(all, " "), "xmrig") {
		t.Errorf("%q", all)
	}
}
