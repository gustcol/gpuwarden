// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"
)

// Missing or odd records must never read as "within the share", and must never
// take away a tenant that is over it.

// notJudged asserts that the tenant has no finding and is named as not judged.
func notJudged(t *testing.T, rep Report, tenant, why string) {
	t.Helper()
	st, _ := ruleStatus(rep, IDOverShare)
	if fs := findings(rep, IDOverShare); len(fs) != 0 || st.Status != StatusDegraded ||
		!strings.Contains(st.Reason, "are not judged ("+tenant+")") || !strings.Contains(st.Reason, why) {
		t.Errorf("findings %+v\nstatus %+v", fs, st)
	}
}

func shareReport(t *testing.T, d *Dataset, body string, slurm ...string) Report {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Lists, cfg.SlurmNodes = opLists(t, body), slurm
	return Analyze(d, cfg)
}

// A mostly silent agent has a long interval. That must not widen what counts
// as covered.
func TestAMostlySilentNodeDoesNotCoverTheWindow(t *testing.T) {
	for name, ticks := range map[string][]int{
		"one round":        {0},
		"two rounds":       {0, 240},
		"hourly":           {0, 60, 120, 180, 240},
		"every 50 minutes": {0, 50, 100, 150, 200, 240},
	} {
		t.Run(name, func(t *testing.T) {
			w := &world{}
			w.pod(0, 240, "n0", "z", "p", 1) // sets the window
			for _, i := range ticks {
				w.pod(i, i, "n1", "a", "p", 1)
			}
			notJudged(t, shareReport(t, w.ds(t), share2), "a", "n1")
		})
	}
}

func TestAStrayTimeDoesNotMoveTheWindow(t *testing.T) {
	over := func() *world {
		w := &world{}
		w.pod(0, 240, "n1", "a", "p", 3)
		return w
	}
	for name, stray := range map[string]func(w *world){
		"a round 12 hours ahead on the same node": func(w *world) { w.pod(960, 960, "n1", "a", "p", 1) },
		"a round days ahead on the same node":     func(w *world) { w.pod(9000, 9000, "n1", "a", "p", 1) },
		"a node days ahead":                       func(w *world) { w.pod(9000, 9100, "n2", "c", "p", 1) },
		"a sacct row days ahead":                  func(w *world) { w.job("9", "c", "s9", 9000, 9100) },
		"a sacct end days ahead":                  func(w *world) { w.job("9", "c", "s9", 100, 9000) },
	} {
		t.Run(name, func(t *testing.T) {
			w := over()
			stray(w)
			rep := shareReport(t, w.ds(t), share2, "s9")
			var found bool
			for _, f := range findings(rep, IDOverShare) {
				found = found || f.Entities.Tenant == "a"
			}
			if !found {
				t.Errorf("tenant a is over and has no finding: %+v %s", rep.Findings, ruleNotes(rep, IDOverShare))
			}
			// The same records with a share that is not reached.
			rep = shareReport(t, w.ds(t), "gpuShares:\n  window: 4h\n  tenants: {a: 100}\n", "s9")
			st, _ := ruleStatus(rep, IDOverShare)
			if st.Status != StatusDegraded || !strings.Contains(st.Reason, "not judged (a)") {
				t.Errorf("%+v", st)
			}
			if n := ruleNotes(rep, IDOverShare) + st.Reason; !strings.Contains(n, "far from the rest") {
				t.Errorf("nothing says a time was ignored: %s", n)
			}
		})
	}
}

// A sacct file of a quiet cluster may hold one long job and nothing else.
func TestALongJobIsStillCounted(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, 3000)
	w.job("2", "b", "s2", 0, 10)
	fs := findings(shareReport(t, w.ds(t), "gpuShares:\n  window: 24h\n  tenants: {a: 1}\n"), IDOverShare)
	if len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}

// A Slurm job on a node does not show that no pod runs there.
func TestNodeWithoutInventoryNeedsToBeDeclared(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n0", "z", "p", 1)
	for _, node := range []string{"s1", "s2", "s3", "s4"} {
		w.proc(0, 240, node, "", "", "python3")
	}
	w.job("1", "a", "s1", 0, 240)
	w.job("2", "z2", "s[2-4]", 0, 240)
	w.span(0, 240)
	rep := shareReport(t, w.ds(t), "gpuShares:\n  window: 4h\n  tenants: {a: 8}\n")
	notJudged(t, rep, "a", "4 node(s) have no pod inventory and are not declared as Slurm nodes (s1, s2, s3, ...)")
	st, _ := ruleStatus(rep, IDOverShare)
	if strings.Count(st.Reason, "--slurm-nodes") != 1 {
		t.Errorf("%s", st.Reason)
	}
	rep = shareReport(t, w.ds(t), "gpuShares:\n  window: 4h\n  tenants: {a: 8}\n", "s1", "s2", "s3", "s4")
	if st, _ := ruleStatus(rep, IDOverShare); st.Status != StatusEvaluated {
		t.Errorf("declared: %+v", st)
	}
	// Over the share, the finding stands whether or not they are declared.
	if fs := findings(shareReport(t, w.ds(t), "gpuShares:\n  window: 4h\n  tenants: {a: 1}\n"), IDOverShare); len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}

func TestJobsWithoutATenantAreAGap(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, 240)
	w.job("2", "", "s2", 0, 240)
	d := NewDataset()
	row := func(s string) string { return strings.Replace(s, "|alice|", "||", 1) }
	text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + w.sacct[0] + "\n" + row(w.sacct[1]) + "\n"
	if err := d.AddSacct("sacct.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	notJudged(t, shareReport(t, d, "gpuShares:\n  window: 4h\n  tenants: {a: 8}\n"), "a", "1 job(s) with GPUs have no account and no user")
	if fs := findings(shareReport(t, d, "gpuShares:\n  window: 4h\n  tenants: {a: 1}\n"), IDOverShare); len(fs) != 1 {
		t.Errorf("over: %+v", fs)
	}
}
