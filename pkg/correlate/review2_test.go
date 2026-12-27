// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Regression tests for the second review round.

// ---- XLR-003: records longer than the window ----

// Two two-hour records of 6 GiB each are 3 GiB an hour each, and 6 GiB an
// hour where they overlap. Averaging each into one window at its start time
// never saw the two together.
func TestOverlappingLongFlowRecordsAddUp(t *testing.T) {
	w := longBase(300)
	for i := 0; i <= 300; i += 7 {
		w.flow(i, "n1", "team-a", "train", int64(1000+i), func(f *Flow) { f.Peer = fmt.Sprintf("192.0.2.%d", i%250) })
	}
	long := func(f *Flow) { f.Peer, f.DurationSeconds = "203.0.113.9", 7200 }
	w.flow(0, "n1", "team-a", "train", 6<<30, long)
	none(t, run(t, w.ds(t)), IDOutflow) // one alone stays under the limit
	w.flow(70, "n1", "team-a", "train", 6<<30, long)
	f := one(t, run(t, w.ds(t)), IDOutflow)
	// The overlap is from minute 70 to 120, at 6 GiB an hour. A window of
	// an hour holds 5 GiB when 40 of its minutes lie in the overlap: the
	// windows that end between minute 110 and 140.
	if f.Window.Start.Before(at(50)) || f.Window.End.After(at(141)) || f.DetectableAt.Before(at(110)) || f.DetectableAt.After(at(121)) {
		t.Errorf("window %+v detectable %s", f.Window, f.DetectableAt)
	}
	if !strings.Contains(f.Evidence[0].Reason, "spread evenly") {
		t.Errorf("reason %q", f.Evidence[0].Reason)
	}
	// A long record on top of short ones counts with them.
	w = longBase(300)
	w.flow(0, "n1", "team-a", "train", 6<<30, long) // 3 GiB an hour
	for i := 30; i < 60; i++ {
		w.flow(i, "n1", "team-a", "train", 100<<20, nil) // 3 GiB in half an hour
	}
	one(t, run(t, w.ds(t)), IDOutflow)
}

// A daily total above the limit whose average is below it may hide a burst.
// That is not a finding (it would be a false alarm for every daily export)
// and not a clean result either.
func TestLongRecordAboveTheLimitIsUnjudged(t *testing.T) {
	w := base()
	w.flow(0, "n1", "team-a", "train", 6<<30, func(f *Flow) { f.DurationSeconds = 86400 })
	rep := run(t, w.ds(t))
	if fs := findings(rep, IDOutflow); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	if s := status(rep, IDOutflow); s.Status != StatusDegraded || !strings.Contains(s.Reason, "burst") {
		t.Errorf("%+v", s)
	}
	// Below the limit in total: nothing to say.
	w = base()
	w.flow(0, "n1", "team-a", "train", 4<<30, func(f *Flow) { f.DurationSeconds = 86400 })
	if s := status(run(t, w.ds(t)), IDOutflow); s.Status != StatusEvaluated {
		t.Errorf("%+v", s)
	}
}

// ---- XLR-002: late processes that change their name ----

func TestRenamingLateProcessReachesTheSpan(t *testing.T) {
	w := base()
	for i := 40; i < 100; i++ {
		r := w.rec(i, "n1", telemetry.TypeGPUProcess, telemetry.SourceProc)
		pid := 900 + i
		r.Namespace, r.Pod, r.PID, r.Comm, r.Exe = "team-a", "train", &pid, fmt.Sprintf("w%d", i), fmt.Sprintf("/tmp/w%d", i)
		r.Devices = []string{"/dev/nvidia0"}
		w.recs = append(w.recs, r)
	}
	f := one(t, run(t, w.ds(t)), IDHiddenMiner)
	if layers(f) != "host" || !strings.Contains(f.Evidence[0].Reason, "60 names") || !f.DetectableAt.Equal(at(54)) {
		t.Errorf("%s %q %s", layers(f), f.Evidence[0].Reason, f.DetectableAt)
	}
	// A tool run for a few minutes now and then is still not a signal.
	w = base()
	for _, from := range []int{30, 70, 110} {
		w.proc(from, from+3, "n1", "team-a", "train", "nvidia-smi")
	}
	none(t, run(t, w.ds(t)), IDHiddenMiner)
}

// ---- XLR-004: flows that cannot be attributed ----

func TestSharedEndIsUnjudged(t *testing.T) {
	w := base()
	w.job("1", "a1", "s1", 0, 100)
	w.job("2", "a2", "s2", 0, 100)
	w.job("3", "a1", "s2", 0, 100)
	for i := 0; i < 60; i++ {
		w.flow(i, "s1", "", "", 1<<20, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "s2" })
	}
	rep := run(t, w.ds(t))
	if s := status(rep, IDCrossTenant); s.Status != StatusDegraded || !strings.Contains(s.Reason, "60 cluster flows") || len(findings(rep, IDCrossTenant)) != 0 {
		t.Errorf("%+v", s)
	}
}

// ---- sacct: JobName and conflicting rows ----

func TestSacctFormatHasNoJobName(t *testing.T) {
	if strings.Contains(strings.ToLower(SacctFormat), "jobname") {
		t.Errorf("SacctFormat asks for JobName: %s", SacctFormat)
	}
}

// A file with a JobName column still loads, but a name can hold a line
// break that forges a row, so the scheduler layer is degraded.
func TestSacctWithJobNameDegradesTheLayer(t *testing.T) {
	w := base()
	d := w.ds(t)
	text := "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES|JobName\n1|u|a|gpu|RUNNING|2026-03-01T00:00:00|Unknown|s9|gres/gpu=1|x\n"
	if err := d.AddSacct("sacct.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	rep := run(t, d)
	if st := layerStatus(rep, Scheduler); len(d.Jobs) != 1 || st.Status != LayerDegraded || !strings.Contains(st.Reason, "JobName") {
		t.Errorf("jobs %d, %+v", len(d.Jobs), st)
	}
	if !rep.Incomplete() {
		t.Error("the report must be incomplete")
	}
	// Without the column: present.
	d = w.ds(t)
	if err := d.AddSacct("sacct.txt", strings.Replace(strings.Replace(text, "|JobName", "", 1), "|x\n", "\n", 1), time.UTC); err != nil {
		t.Fatal(err)
	}
	if st := d.Status(Scheduler); st.Status != LayerPresent {
		t.Errorf("%+v", st)
	}
}

const sacctHead = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n"

func sacctRow(id, account, start, end, nodes string) string {
	return fmt.Sprintf("%s|u|%s|gpu|RUNNING|%s|%s|%s|gres/gpu=1\n", id, account, start, end, nodes)
}

// Two rows for one JobID that contradict each other: neither is trusted, so
// GPU use that one of them would cover is not judged.
func TestConflictingRowsForOneJobAreUnjudged(t *testing.T) {
	w := base()
	w.proc(10, 30, "s1", "", "", "python3")
	d := w.ds(t)
	text := sacctHead + sacctRow("1", "a", "2026-03-01T00:00:00", "Unknown", "s9") + sacctRow("1", "a", "2026-03-01T00:00:00", "Unknown", "s1")
	if err := d.AddSacct("sacct.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	rep := run(t, d)
	if fs := findings(rep, IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	if s := status(rep, IDOutsideJob); s.Status != StatusDegraded || !strings.Contains(s.Reason, "contradict") {
		t.Errorf("%+v", s)
	}
	if st := layerStatus(rep, Scheduler); !strings.Contains(strings.Join(st.Notes, " "), "1 job id") {
		t.Errorf("%+v", st)
	}
}

// Steps, a requeued job, the same row twice and a later snapshot of a
// running job are ordinary sacct output, not a conflict.
func TestOrdinarySacctRepeatsAreNotConflicts(t *testing.T) {
	w := base()
	w.proc(10, 30, "s1", "", "", "python3")  // first run
	w.proc(50, 55, "s1", "", "", "python3")  // between the runs: outside a job
	w.proc(70, 100, "s1", "", "", "python3") // after the requeue
	w.proc(10, 100, "s2", "", "", "python3") // job 2, seen in two snapshots
	d := w.ds(t)
	a := sacctHead +
		sacctRow("1", "a", "2026-03-01T00:05:00", "2026-03-01T00:40:00", "s1") + // run 1
		sacctRow("1.batch", "a", "2026-03-01T00:05:00", "2026-03-01T00:40:00", "s1") +
		sacctRow("1.0", "a", "2026-03-01T00:06:00", "2026-03-01T00:39:00", "s1") +
		sacctRow("1", "a", "2026-03-01T01:05:00", "Unknown", "s1") + // requeued
		sacctRow("2", "a", "2026-03-01T00:05:00", "Unknown", "s2")
	b := sacctHead +
		sacctRow("1", "a", "2026-03-01T00:05:00", "2026-03-01T00:40:00", "s1") + // the same row again
		sacctRow("2", "a", "2026-03-01T00:05:00", "2026-03-01T01:45:00", "s2") // the job has ended since
	for i, text := range []string{a, b} {
		if err := d.AddSacct(fmt.Sprintf("sacct%d.txt", i), text, time.UTC); err != nil {
			t.Fatal(err)
		}
	}
	rep := run(t, d)
	if s := status(rep, IDOutsideJob); strings.Contains(s.Reason, "contradict") {
		t.Errorf("%+v", s)
	}
	f := one(t, rep, IDOutsideJob)
	if f.Entities.Node != "s1" || !f.Window.Start.Equal(at(50)) || !f.Window.End.Equal(at(55)) {
		t.Errorf("%+v %+v", f.Entities, f.Window)
	}
	if st := layerStatus(rep, Scheduler); st.Status != LayerPresent || len(st.Notes) != 0 {
		t.Errorf("%+v", st)
	}
}

// ---- nodes a layer cannot apply to ----

// Slurm nodes have no pod inventory, so the silence check cannot run on
// them. Only the operator can say that this is by design; the absence of
// records is never taken as proof.
func TestDeclaredSlurmNodesAreNotApplicableNotMissing(t *testing.T) {
	build := func() *world {
		w := base()
		w.job("1", "a", "s1", 0, 200)
		w.proc(1, 120, "s1", "", "", "python3")
		for i := range w.recs {
			if r := &w.recs[i]; r.Node == "s1" && r.Type == telemetry.TypeGPUProcess {
				r.SlurmJob, r.GPUMinors = "1", []int{0}
			}
		}
		for i := 0; i <= 120; i += 9 {
			w.flow(i, "s1", "", "", int64(50+i), func(f *Flow) { f.Peer = fmt.Sprintf("192.0.2.%d", i) })
		}
		return w
	}
	rep := run(t, build().ds(t))
	if s := status(rep, IDTelemetry); s.Status != StatusDegraded || !strings.Contains(s.Reason, "no pod inventory") || !rep.Incomplete() {
		t.Errorf("not declared: %+v", s)
	}
	cfg := DefaultConfig()
	cfg.SlurmNodes = []string{"s1", "s7"}
	rep = Analyze(build().ds(t), cfg)
	s := status(rep, IDTelemetry)
	if s.Status != StatusEvaluated || len(s.NotApplicable) != 1 || !strings.Contains(s.NotApplicable[0], "s1") || strings.Contains(s.NotApplicable[0], "s7") {
		t.Errorf("declared: %+v", s)
	}
	if rep.Incomplete() {
		t.Errorf("declared: the report should be complete: %+v", rep.Rules)
	}
	// Declaring a node does not switch the check off where it can run: a
	// node with a pod inventory is checked whatever it is called.
	w := build()
	w.pod(0, 120, "n2", "team-b", "other", 1)
	for i := 0; i <= 120; i++ {
		w.flow(i, "n1", "team-a", "train", 1<<20, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "n2" })
	}
	w.silent("n1", 40, 70)
	cfg.SlurmNodes = []string{"s1", "n1"}
	rep = Analyze(w.ds(t), cfg)
	if f := one(t, rep, IDTelemetry); f.Entities.Node != "n1" || f.Severity != anomaly.High {
		t.Errorf("%+v", f)
	}
	// An undeclared node without inventory still degrades the rule.
	cfg.SlurmNodes = []string{"s7"}
	if s := status(Analyze(build().ds(t), cfg), IDTelemetry); s.Status != StatusDegraded {
		t.Errorf("other node declared: %+v", s)
	}
}
