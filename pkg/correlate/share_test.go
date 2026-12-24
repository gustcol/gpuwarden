// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
)

const share2 = "gpuShares:\n  window: 4h\n  tenants: {a: 2}\n"

func ruleStatus(rep Report, id string) (RuleStatus, bool) {
	for _, r := range rep.Rules {
		if r.ID == id {
			return r, true
		}
	}
	return RuleStatus{}, false
}

// shareRun runs the share rule and returns its findings and status.
func shareRun(t *testing.T, w *world, body string) ([]Finding, RuleStatus) {
	t.Helper()
	rep := withLists(t, w.ds(t), body)
	st, ok := ruleStatus(rep, IDOverShare)
	if !ok {
		t.Fatal("no XLR-006")
	}
	return findings(rep, IDOverShare), st
}

// ticks 0 to 240 are four hours.
func TestOverAndJustUnderTheShare(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 2)
	w.pod(0, 240, "n1", "b", "q", 1)
	fs, st := shareRun(t, w, share2)
	if len(fs) != 0 || st.Status != StatusEvaluated {
		t.Fatalf("exactly at the share: %+v %+v", fs, st)
	}
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "no agreed share") || !strings.Contains(n, "(b)") {
		t.Errorf("notes %q", n)
	}
	w.pod(200, 240, "n1", "a", "extra", 1)
	fs, _ = shareRun(t, w, share2)
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	f := fs[0]
	if f.Severity != anomaly.Low || f.Entities.Tenant != "a" || f.Entities.Namespace != "a" || f.Entities.Pod != "" || f.Scenario != "waste" {
		t.Errorf("%+v", f)
	}
	want := "tenant a was allocated 8.7 GPU-hours between 2026-03-01T00:01:00Z and 2026-03-01T04:01:00Z, an average of 2.17 GPUs over 4h0m0s; the agreed share is 2"
	if reasons(f) != "scheduler: "+want {
		t.Errorf("%s", reasons(f))
	}
	if n := strings.Join(f.Notes, "; "); !strings.Contains(n, "not a sign of an attack") || strings.Contains(n, "lower bound") {
		t.Errorf("notes %q", n)
	}
}

func TestShareWithAGapIsNotJudged(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 2)
	w.pod(180, 240, "n1", "a", "p", 2)
	fs, st := shareRun(t, w, share2)
	if len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "are not judged (a)") || !strings.Contains(st.Reason, "n1") {
		t.Errorf("%+v %+v", fs, st)
	}
	// What is seen is already over: a gap cannot take it back.
	w.pod(0, 60, "n1", "a", "big", 8)
	fs, _ = shareRun(t, w, share2)
	if len(fs) != 1 || !strings.Contains(strings.Join(fs[0].Notes, " "), "lower bound") {
		t.Errorf("%+v", fs)
	}
}

func TestShareWithARecordingShorterThanTheWindow(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 2)
	fs, st := shareRun(t, w, share2)
	if len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "not judged") {
		t.Errorf("%+v %+v", fs, st)
	}
}

func TestOnlyTheLastWindowCounts(t *testing.T) {
	w := &world{}
	w.pod(0, 120, "n1", "a", "old", 8)
	w.pod(121, 600, "n1", "a", "p", 1)
	if fs, st := shareRun(t, w, share2); len(fs) != 0 || st.Status != StatusEvaluated {
		t.Errorf("%+v %+v", fs, st)
	}
}

func TestShareFromSlurmJobs(t *testing.T) {
	w := &world{}
	// job() gives 2 GPUs per job. Two jobs on one node for four hours.
	w.job("1", "a", "s1", 0, 240)
	w.job("2", "a", "s2", 60, 240)
	fs, st := shareRun(t, w, share2)
	if len(fs) != 1 || st.Status != StatusEvaluated || fs[0].Entities.Namespace != "" {
		t.Fatalf("%+v %+v", fs, st)
	}
	if !strings.Contains(reasons(fs[0]), "14.0 GPU-hours") {
		t.Errorf("%s", reasons(fs[0]))
	}
	// Jobs that start late in the window do not show that the file covers it.
	w = &world{}
	w.job("1", "a", "s1", 120, 240)
	if _, st = shareRun(t, w, share2); st.Status != StatusDegraded || !strings.Contains(st.Reason, "not judged") {
		t.Errorf("%+v", st)
	}
}

// A running job counts up to the last time the sacct file itself shows: what
// happened after the file was saved is not known.
func TestRunningJobCountsUpToTheSacctHorizon(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, -1)
	w.job("2", "b", "s2", 0, 240)
	w.pod(0, 480, "n1", "c", "p", 1)
	fs, st := shareRun(t, w, "gpuShares:\n  window: 8h\n  tenants: {a: 1.5}\n")
	if len(fs) != 0 || st.Status != StatusDegraded {
		t.Errorf("%+v %+v", fs, st)
	}
}

func TestShareTenantWithoutRecords(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "b", "p", 1)
	_, st := shareRun(t, w, share2)
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "no job or pod of 1 tenant(s) with an agreed share (a)") {
		t.Errorf("%q", n)
	}
}

func TestShareIsNotJudgedWhenGPUCountsAreUnknown(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	for i := range w.recs {
		w.recs[i].UnresolvedClaims = 1
	}
	if _, st := shareRun(t, w, share2); st.Status != StatusDegraded || !strings.Contains(st.Reason, "DRA") {
		t.Errorf("%+v", st)
	}
}

// Repeating an input file must not count the same allocation twice.
func TestShareDoesNotCountRepeatedRecords(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 2)
	w.job("1", "b", "s1", 0, 240)
	d := w.ds(t)
	d.AddTelemetry("again.jsonl", w.recs)
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: 4h\n  tenants: {a: 2, b: 2}\n")
	if fs := findings(Analyze(d, cfg), IDOverShare); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

func TestShareRuleNeedsTheSchedulerAndAShareList(t *testing.T) {
	w := &world{}
	w.proc(0, 10, "n1", "a", "p", "x")
	rep := withLists(t, w.ds(t, Scheduler), share2)
	if st, _ := ruleStatus(rep, IDOverShare); st.Status != StatusNotEvaluated {
		t.Errorf("%+v", st)
	}
	if _, ok := ruleStatus(withLists(t, w.ds(t), miningLists), IDOverShare); ok {
		t.Error("XLR-006 without shares")
	}
	if _, ok := ruleStatus(run(t, w.ds(t)), IDOverShare); ok {
		t.Error("XLR-006 without lists")
	}
}

// Four hours at a share of 2 and a margin of 50% is 12 GPU-hours, to the
// minute: a tick of the world is one minute.
func TestShareMarginExactBoundary(t *testing.T) {
	const lists = "gpuShares:\n  window: 4h\n  tenants: {a: 2}\n  marginPercent: 50\n"
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 3)
	fs, st := shareRun(t, w, lists)
	if len(fs) != 0 || st.Status != StatusEvaluated {
		t.Fatalf("exactly at the margin: %+v %+v", fs, st)
	}
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "within the accepted margin, so they are not reported (a: 3.00 against a share of 2)") {
		t.Errorf("notes %q", n)
	}
	// Without the margin the same records are over.
	if fs, _ = shareRun(t, w, share2); len(fs) != 1 || strings.Contains(reasons(fs[0]), "margin") {
		t.Fatalf("no margin stated: %+v", fs)
	}
	// One GPU for one minute more is over.
	w.pod(239, 240, "n1", "a", "extra", 1)
	fs, _ = shareRun(t, w, lists)
	if len(fs) != 1 || !strings.HasSuffix(reasons(fs[0]), "the agreed share is 2; the accepted margin is 50%, so an average up to 3 GPUs is not reported") {
		t.Fatalf("over the margin: %+v", fs)
	}
}

// A margin of 10% on a share of 10 is 11, which floats only reach nearly.
func TestShareMarginRoundNumbers(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 11)
	if fs, _ := shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {a: 10}\n  marginPercent: 10\n"); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

func TestShareMarginPerTenant(t *testing.T) {
	const lists = "gpuShares:\n  window: 4h\n  tenants: {a: 2, b: 2}\n  marginPercent: 50\n  tenantMarginPercent: {b: 0}\n"
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 3)
	w.pod(0, 240, "n1", "b", "q", 3)
	for _, ns := range []string{"c", "d", "e", "f"} {
		w.pod(0, 240, "n1", ns, "p", 1)
	}
	fs, st := shareRun(t, w, lists)
	if len(fs) != 1 || fs[0].Entities.Tenant != "b" || !strings.Contains(reasons(fs[0]), "margin is 0%") {
		t.Fatalf("%+v", fs)
	}
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "no agreed share (c, d, e, f)") {
		t.Errorf("notes %q", n)
	}
}

// A margin does not let a record gap pass as a clean result.
func TestShareMarginWithAGapIsNotJudged(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 2)
	w.pod(180, 240, "n1", "a", "p", 2)
	fs, st := shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {a: 2}\n  marginPercent: 10\n")
	if len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "share or margin in what was read are not judged (a)") {
		t.Errorf("%+v %+v", fs, st)
	}
}
