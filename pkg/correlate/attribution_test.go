// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

// A rule names a Slurm job and its tenant only when every record the finding
// rests on lies inside that one job. A wrong name blames a tenant for
// another's work. The finding itself always stays.

type onNode struct {
	id, account, node string
	from, to          int // to < 0: still running
}

func (w *world) jobs(js []onNode) {
	for _, j := range js {
		w.job(j.id, j.account, j.node, j.from, j.to)
	}
}

func theFinding(t *testing.T, rep Report, id string) Finding {
	t.Helper()
	fs := findings(rep, id)
	if len(fs) != 1 {
		t.Fatalf("%d %s findings: %+v", len(fs), id, fs)
	}
	return fs[0]
}

const unnamed = "so no job or tenant is named"

func TestOutflowIsOnlyAttributedToAJobThatHoldsAllOfIt(t *testing.T) {
	one := []onNode{{"1", "a", "s1", 10, 40}}
	for name, c := range map[string]struct {
		from, to int // ticks of the flow records, one every ten
		jobs     []onNode
		want     string // the job named, "" for none
		stated   int    // the end of the stated period, if not 120
	}{
		"inside":       {10, 30, one, "1", 0},
		"before it":    {0, 20, one, "", 0},
		"after it":     {30, 60, one, "", 0},
		"across it":    {0, 60, one, "", 0},
		"two in a row": {20, 60, []onNode{{"1", "a", "s1", 10, 40}, {"2", "b", "s1", 45, 90}}, "", 0},
		"two at once":  {10, 30, []onNode{{"1", "a", "s1", 10, 40}, {"2", "b", "s1", 10, 40}}, "", 0},
		// One id on two nodes for two tenants: the rows contradict each other.
		"conflicting":                   {10, 30, []onNode{{"1", "a", "s1", 10, 40}, {"1", "b", "s2", 10, 40}}, "", 0},
		"running, past the stated end":  {20, 60, []onNode{{"1", "a", "s1", 0, -1}}, "", 40},
		"running, up to the stated end": {20, 60, []onNode{{"1", "a", "s1", 0, -1}}, "1", 0},
		"a later record runs past it":   {10, 50, one, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			w := &world{}
			for i := c.from; i <= c.to; i += 10 {
				w.flow(i, "s1", "", "", 3<<30, nil)
			}
			w.jobs(c.jobs)
			if c.stated == 0 {
				c.stated = 120
			}
			w.span(0, c.stated)
			f := theFinding(t, run(t, w.ds(t)), IDOutflow)
			account := map[string]string{"1": "a"}[c.want]
			if f.Entities.Job != c.want || f.Entities.Tenant != account {
				t.Errorf("job %q tenant %q, want %q", f.Entities.Job, f.Entities.Tenant, c.want)
			}
			if n := strings.Join(f.Notes, "; "); (c.want != "") != (n == "" || strings.Contains(n, "shown as running")) || (c.want == "" && !strings.Contains(n, unnamed)) {
				t.Errorf("notes %q", n)
			}
		})
	}
}

// The episode ends where its last record starts. The record itself may run on.
func TestOutflowRecordPastTheJobIsNotAttributed(t *testing.T) {
	w := &world{}
	w.flow(30, "s1", "", "", 8<<30, func(f *Flow) { f.DurationSeconds = 3000 })
	w.job("1", "a", "s1", 10, 40)
	w.span(0, 120)
	f := theFinding(t, run(t, w.ds(t)), IDOutflow)
	if f.Entities.Job != "" || f.Entities.Tenant != "" {
		t.Errorf("%+v", f.Entities)
	}
}

func TestOutflowIsNotAttributedWhenSacctRowsAreMissing(t *testing.T) {
	w := &world{}
	w.flow(20, "s1", "", "", 8<<30, nil)
	w.job("1", "a", "s1", 10, 40)
	w.span(0, 120)
	w.sacct = append(w.sacct, "broken|row")
	f := theFinding(t, run(t, w.ds(t)), IDOutflow)
	if f.Entities.Job != "" || !strings.Contains(strings.Join(f.Notes, "; "), "could not be read") {
		t.Errorf("%+v %q", f.Entities, f.Notes)
	}
}

// XLR-004 names the job at the start of a flow record. A record that runs past
// that job, or into another one, may not be its traffic.
func TestCrossTenantNamesOnlyJobsThatHoldTheWholeRecord(t *testing.T) {
	peer := onNode{"2", "b", "s2", 0, 120}
	for name, c := range map[string]struct {
		at      int
		seconds float64
		jobs    []onNode
		loose   bool // the sending end cannot be named
	}{
		"inside":                       {20, 60, []onNode{{"1", "a", "s1", 10, 40}}, false},
		"runs past the job":            {30, 3000, []onNode{{"1", "a", "s1", 10, 40}}, true},
		"into the next job":            {30, 3000, []onNode{{"1", "a", "s1", 10, 40}, {"3", "c", "s1", 45, 90}}, true},
		"another job starts during it": {20, 600, []onNode{{"1", "a", "s1", 10, 40}, {"3", "c", "s1", 25, 90}}, true},
		"running, past the stated end": {130, 60, []onNode{{"1", "a", "s1", 0, -1}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := &world{}
			jobs := append(c.jobs, peer)
			if c.at > 100 {
				jobs = []onNode{c.jobs[0], {"2", "b", "s2", 0, -1}}
				jobs = append(jobs, onNode{"9", "z", "s9", 0, 100})
			}
			w.flow(c.at, "s1", "", "", 1<<20, func(f *Flow) {
				f.PeerScope, f.Peer, f.PeerNode, f.DurationSeconds = ScopeCluster, "10.0.0.2", "s2", c.seconds
			})
			w.jobs(jobs)
			if c.at > 100 {
				w.span(0, 100)
			} else {
				w.span(0, 200)
			}
			f := theFinding(t, run(t, w.ds(t)), IDCrossTenant)
			want := "1 belongs to tenant a and 2 to tenant b"
			if c.loose {
				want = "the job behind the flows of s1 cannot be told and 2 belongs to tenant b"
			}
			if c.at > 100 { // the peer's job runs on too
				want = "the job behind the flows of s1 cannot be told and the job behind the flows of s2 cannot be told"
			}
			if got := f.Evidence[0].Reason; got != want {
				t.Errorf("reason %q, want %q", got, want)
			}
			e := f.Entities
			text := reasons(f) + strings.Join(f.Notes, "; ")
			if !c.loose {
				if e.Tenant != "a" || e.Job != "1" || e.PeerTenant != "b" || e.PeerJob != "2" || strings.Contains(text, unnamed) {
					t.Errorf("%+v\n%s", e, text)
				}
				return
			}
			if e.Tenant != "" || e.Job != "" || !strings.Contains(text, unnamed) || strings.Contains(text, "tenant a") {
				t.Errorf("%+v\n%s", e, text)
			}
		})
	}
}

// Both rules name a job from sacct alone, so both need its stated period and a
// node without pods.
func TestOutflowAndCrossTenantNeedTheSacctSpan(t *testing.T) {
	for name, c := range map[string]struct {
		stated, pods bool
		why          string
	}{
		"stated":     {true, false, ""},
		"not stated": {false, false, "--sacct-span"},
		"with pods":  {true, true, "host network"},
	} {
		w := &world{}
		w.flow(20, "s1", "", "", 8<<30, nil)
		w.flow(20, "s1", "", "", 1<<20, func(f *Flow) { f.PeerScope, f.Peer, f.PeerNode = ScopeCluster, "10.0.0.2", "s2" })
		w.job("1", "a", "s1", 0, 60)
		w.job("2", "b", "s2", 0, 60)
		if c.stated {
			w.span(0, 60)
		}
		if c.pods {
			w.pod(0, 60, "s1", "c", "p", 0)
		}
		rep := run(t, w.ds(t))
		for _, id := range []string{IDOutflow, IDCrossTenant} {
			f := theFinding(t, rep, id)
			notes := strings.Join(f.Notes, "; ")
			if (f.Entities.Job == "1") != (c.why == "") || !strings.Contains(notes, c.why) {
				t.Errorf("%s %s: %+v %q", name, id, f.Entities, notes)
			}
		}
	}
}

func sendAcross(w *world, tick int, seconds float64) {
	w.flow(tick, "s1", "", "", 1<<20, func(f *Flow) {
		f.PeerScope, f.Peer, f.PeerNode, f.DurationSeconds = ScopeCluster, "10.0.0.2", "s2", seconds
	})
}

func checkNoEnds(t *testing.T, name string, f Finding) {
	t.Helper()
	e := f.Entities
	if e.Tenant != "" || e.Job != "" || !strings.Contains(strings.Join(f.Notes, "; "), unnamed) {
		t.Errorf("%s: %+v %q", name, e, f.Notes)
	}
}

// Jobs of two tenants hold the node when the record starts, and it runs on
// into the job of a third. Neither of the two may be named.
func TestCrossTenantNamesNoOneWhenAThirdJobFollowsTwo(t *testing.T) {
	w := &world{}
	sendAcross(w, 20, 3000)
	w.jobs([]onNode{{"1", "a", "s1", 10, 40}, {"3", "c", "s1", 10, 40}, {"4", "d", "s1", 45, 90}, {"2", "b", "s2", 0, 120}})
	w.span(0, 120)
	f := theFinding(t, run(t, w.ds(t)), IDCrossTenant)
	checkNoEnds(t, "third job", f)
	if strings.Contains(reasons(f), "a, c") {
		t.Errorf("%s", reasons(f))
	}
}

func TestCrossTenantLaterRecordRunsPastTheJob(t *testing.T) {
	w := &world{}
	sendAcross(w, 20, 60)
	sendAcross(w, 30, 3000)
	w.jobs([]onNode{{"1", "a", "s1", 10, 40}, {"2", "b", "s2", 0, 120}})
	w.span(0, 120)
	checkNoEnds(t, "later record", theFinding(t, run(t, w.ds(t)), IDCrossTenant))
}

func TestCrossTenantIsNotNamedWhenSacctRowsAreMissing(t *testing.T) {
	w := &world{}
	sendAcross(w, 20, 60)
	w.jobs([]onNode{{"1", "a", "s1", 10, 40}, {"2", "b", "s2", 0, 120}})
	w.span(0, 120)
	w.sacct = append(w.sacct, "broken|row")
	checkNoEnds(t, "skipped row", theFinding(t, run(t, w.ds(t)), IDCrossTenant))
}

func TestReasonForBothEndsIsSaidOnce(t *testing.T) {
	w := &world{}
	sendAcross(w, 20, 60)
	w.jobs([]onNode{{"1", "a", "s1", 10, 40}, {"2", "b", "s2", 0, 120}})
	f := theFinding(t, run(t, w.ds(t)), IDCrossTenant)
	seen := map[string]bool{}
	for _, n := range f.Notes {
		if seen[n] {
			t.Errorf("twice: %q", n)
		}
		seen[n] = true
	}
}
