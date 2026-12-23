// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// span states the period the sacct file was asked for, as sacct -S and -E.
func (w *world) span(from, to int) { w.spans = append(w.spans, Window{at(from), at(to)}) }

func inJob(w *world, id, cgroup, uid string) {
	for i := range w.recs {
		if r := &w.recs[i]; r.Type == telemetry.TypeGPUProcess {
			r.SlurmJob, r.PodUID = id, uid
			if cgroup != "" {
				r.Cgroup = cgroup
			}
		}
	}
}

// A process is put on a job only when its own cgroup says it is that job.
func TestListedProcessIsNamedOnlyForItsOwnJob(t *testing.T) {
	for name, c := range map[string]struct {
		slurmJob, cgroup, uid, want string
	}{
		"its own cgroup":         {"42", "", "", "42"},
		"another job's cgroup":   {"77", "", "", ""},
		"no job cgroup":          {"", "", "", ""},
		"a pod the list lacks":   {"", "kubepods", "0000-not-listed", ""},
		"a pod cgroup and a job": {"42", "kubepods", "", ""},
	} {
		for _, withFlow := range []bool{false, true} {
			t.Run(fmt.Sprint(name, " flow=", withFlow), func(t *testing.T) {
				w := &world{}
				w.proc(20, 30, "s1", "", "", "listedminer")
				inJob(w, c.slurmJob, c.cgroup, c.uid)
				if withFlow {
					w.flow(20, "s1", "", "", 100, nil)
				}
				w.job("42", "b", "s1", 0, 60)
				w.span(0, 60)
				f := minerFinding(t, withLists(t, w.ds(t), miningLists))
				account := map[string]string{"42": "b"}[c.want]
				if f.Entities.Job != c.want || f.Entities.Tenant != account {
					t.Errorf("job %q tenant %q, want %q (%q)", f.Entities.Job, f.Entities.Tenant, c.want, f.Notes)
				}
				if n := strings.Join(f.Notes, "; "); c.want == "" && !strings.Contains(n, unnamedNote) {
					t.Errorf("notes %q", n)
				}
			})
		}
	}
}

const unnamedNote = "so no job or tenant is named"

func TestListedFlowIsNotNamedOnANodeThatRunsPods(t *testing.T) {
	w := &world{}
	w.flow(20, "s1", "", "", 100, nil)
	w.pod(0, 60, "s1", "c", "p", 0)
	w.job("42", "b", "s1", 0, 60)
	w.span(0, 60)
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if f.Entities.Job != "" || f.Entities.Tenant != "" || !strings.Contains(strings.Join(f.Notes, "; "), "host network") {
		t.Errorf("%+v %q", f.Entities, f.Notes)
	}
}

// Without the period, a job that held the node may be missing from the file.
func TestNoJobIsNamedFromSacctAloneWithoutItsSpan(t *testing.T) {
	for name, c := range map[string]struct {
		spans [][2]int
		want  string
	}{
		"stated":          {[][2]int{{0, 60}}, "42"},
		"not stated":      {nil, ""},
		"starts too late": {[][2]int{{25, 60}}, ""},
	} {
		w := &world{}
		w.flow(20, "s1", "", "", 100, nil)
		w.job("42", "b", "s1", 0, 60)
		for _, s := range c.spans {
			w.span(s[0], s[1])
		}
		f := minerFinding(t, withLists(t, w.ds(t), miningLists))
		if f.Entities.Job != c.want {
			t.Errorf("%s: job %q, want %q", name, f.Entities.Job, c.want)
		}
		if c.spans == nil && !strings.Contains(strings.Join(f.Notes, "; "), "--sacct-span") {
			t.Errorf("%s: %q", name, f.Notes)
		}
	}
}

func TestShareFromSacctNeedsItsSpan(t *testing.T) {
	const body = "gpuShares:\n  window: 4h\n  tenants: {a: 100, b: 100}\n"
	w := &world{}
	w.job("1", "b", "s1", 0, 240)
	fs, st := shareRun(t, w, body)
	if len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "--sacct-span") {
		t.Errorf("no span: %+v %+v", fs, st)
	}
	w.span(0, 240)
	if _, st = shareRun(t, w, body); st.Status != StatusEvaluated {
		t.Errorf("stated: %+v", st)
	}
	// Over the share is over it, stated or not.
	w.spans = nil
	if fs, _ = shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {b: 1}\n"); len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}

func TestSacctSpanMustFitTheFile(t *testing.T) {
	w := &world{}
	w.job("1", "b", "s1", 0, 240)
	d := w.ds(t)
	// A job may end after E: the export ran later than E.
	if err := d.StateSacctSpan(Window{at(0), at(239)}); err != nil {
		t.Error(err)
	}
	if err := d.StateSacctSpan(Window{at(240), at(0)}); err == nil {
		t.Error("an end before the start was taken")
	}
	if err := d.StateSacctSpan(Window{at(100), at(240)}); err != nil {
		t.Error(err)
	}
}

func TestContradictingGPURequestsAreNotJudged(t *testing.T) {
	const body = "gpuShares:\n  window: 4h\n  tenants: {a: 4}\n"
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 8)
	w.pod(0, 240, "n1", "a", "p", 0)
	fs, st := shareRun(t, w, body)
	if len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "8 and 0") {
		t.Errorf("%+v %+v", fs, st)
	}
	w.pod(0, 240, "n1", "a", "q", 8)
	fs, _ = shareRun(t, w, body)
	if len(fs) != 1 || !strings.Contains(strings.Join(fs[0].Notes, "; "), "8 and 0 GPUs in one round; 0 is counted") {
		t.Errorf("%+v", fs)
	}
}

func TestNodeSeenOnlyInFlowsIsAGap(t *testing.T) {
	const body = "gpuShares:\n  window: 4h\n  tenants: {a: 4}\n"
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	w.flow(100, "n9", "a", "elsewhere", 100, nil)
	_, st := shareRun(t, w, body)
	if st.Status != StatusDegraded || !strings.Contains(st.Reason, "n9") {
		t.Errorf("source: %+v", st)
	}
	w.flows = nil
	w.flow(100, "n1", "a", "p", 100, func(f *Flow) {
		f.PeerScope, f.Peer, f.PeerNode, f.PeerNamespace, f.PeerPod = ScopeCluster, "10.0.0.9", "n8", "a", "server"
	})
	if _, st = shareRun(t, w, body); st.Status != StatusDegraded || !strings.Contains(st.Reason, "n8") {
		t.Errorf("peer: %+v", st)
	}
}

// Names come from the tenant. Many different ones must not make the rule scan
// its own list for each record, or fill the report.
func TestManyProcessNamesCostOneLookupEach(t *testing.T) {
	var u uniq
	const n = 100000
	for i := range n {
		u.add(fmt.Sprint("name", i))
		u.add(fmt.Sprint("name", i))
	}
	if u.n != n || len(u.first) > shownMax || u.lookups != 2*n {
		t.Errorf("n %d shown %d lookups %d", u.n, len(u.first), u.lookups)
	}
	w := &world{}
	for i := range 50 {
		w.proc(i, i, "n1", "a", "p", "listedminer")
		w.recs[len(w.recs)-1].Comm, w.recs[len(w.recs)-1].Exe = fmt.Sprint("x", i), "/opt/listedminer"
	}
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if r := reasons(f); !strings.Contains(r, "under 50 names") || len(r) > 500 {
		t.Errorf("%d %s", len(r), r)
	}
}

func TestManyListedPeersAreSummedUp(t *testing.T) {
	w := &world{}
	for i := range 200 {
		w.flow(0, "n1", "a", "p", 100, func(f *Flow) { f.Peer, f.PeerPort = fmt.Sprintf("198.51.100.%d", i), 3333 })
	}
	f := minerFinding(t, withLists(t, w.ds(t), "pools: [198.51.100.0/24]\n"))
	if len(f.Evidence) > shownPeers+1 || !strings.Contains(reasons(f), "190 further endpoint(s)") {
		t.Errorf("%d evidence items: %s", len(f.Evidence), reasons(f))
	}
	var records int
	for _, e := range f.Evidence {
		records += e.Records
	}
	if records != 200 {
		t.Errorf("%d records", records)
	}
}
