// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

// XLR-003 and XLR-004 name a job from its sacct row alone. When the row shows
// it as running, the finding says so.
func TestFlowNameThatRestsOnARunningJobSaysSo(t *testing.T) {
	const since = "shown as running since 2026-03-01T00:00:00Z"
	w := &world{}
	w.flow(20, "s1", "", "", 8<<30, nil)
	sendAcross(w, 20, 60)
	w.job("1", "a", "s1", 0, -1)
	w.job("2", "b", "s2", 0, 120)
	w.span(0, 120)
	rep := run(t, w.ds(t))
	for _, id := range []string{IDOutflow, IDCrossTenant} {
		f := theFinding(t, rep, id)
		if n := strings.Join(f.Notes, "; "); f.Entities.Job != "1" || !strings.Contains(n, since) || !strings.Contains(n, "runawayjobs") {
			t.Errorf("%s: %+v %q", id, f.Entities, n)
		}
	}
}

// Two tenants share the node for the whole flow. It was one of them, so
// neither both nor either is put down as the tenant.
func TestCrossTenantSharedEndSaysOneOf(t *testing.T) {
	w := &world{}
	sendAcross(w, 20, 60)
	w.jobs([]onNode{{"1", "a", "s1", 0, 60}, {"3", "c", "s1", 0, 60}, {"2", "b", "s2", 0, 60}})
	w.span(0, 60)
	f := theFinding(t, run(t, w.ds(t)), IDCrossTenant)
	if f.Entities.Tenant != "" || f.Entities.Job != "" || f.Entities.PeerTenant != "b" || f.Entities.PeerJob != "2" {
		t.Errorf("%+v", f.Entities)
	}
	if got := f.Evidence[0].Reason; got != "1, 3 belongs to one of tenant a, c and 2 to tenant b" {
		t.Errorf("%q", got)
	}
}

// A requeued job with one row and no sign of -D: that no job held the node is
// not evidence, and the run does not end clean.
func TestMissingDuplicatesWithholdsTheMissingJob(t *testing.T) {
	w := &world{}
	w.flow(20, "s1", "", "", 8<<30, nil)
	sacctRun(w, "7", "a", "REQUEUED", "s2", -1, -1)
	w.job("1", "a", "s2", 0, 60)
	w.span(0, 60)
	rep := run(t, w.ds(t))
	f := theFinding(t, rep, IDOutflow)
	if st, _ := ruleStatus(rep, IDOutflow); schedulerCounted(f) || !strings.Contains(st.Reason, "-D") {
		t.Errorf("%s %+v %q", layers(f), st, f.Notes)
	}
}

// The first process is seen before the stated period and gives the weaker
// reason. A later one inside it gives the stronger, which replaces it.
func TestStrongerReasonReplacesTheWeaker(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "x", "p", 0)
	w.proc(10, 50, "n1", "", "", "python3")
	w.job("1", "a", "s2", 0, 60)
	w.span(30, 60)
	f := theFinding(t, run(t, w.ds(t)), IDOutsideJob)
	if !strings.Contains(reasons(f), "no Slurm job in the sacct file holds n1") || strings.Contains(strings.Join(f.Notes, "; "), notCounted) {
		t.Errorf("%s %q", reasons(f), f.Notes)
	}
}
