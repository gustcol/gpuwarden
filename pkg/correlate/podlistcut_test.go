// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/rdma"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A cut round does not show that a pod it lacks is not there; a whole round
// next to it says what the pod is.
func TestCutRoundProvesNoAbsence(t *testing.T) {
	at := func(m int) time.Time { return time.Date(2026, 3, 1, 12, m, 0, 0, time.UTC) }
	k := wkey{"n1", "t", "far"}
	mk := func(m int, cut bool, pods ...wkey) *round {
		r := &round{T: at(m), Cut: cut, Pods: map[wkey]Ref{}, PodUID: map[wkey]string{}}
		for _, p := range pods {
			r.Pods[p], r.PodUID[p] = Ref{}, "u"
		}
		return r
	}
	other := wkey{"n1", "a", "seen"}
	job := &Job{ID: "t/far", UID: "u", GPUs: 1}
	index := func(rounds ...*round) *index {
		n := &nodeIdx{Rounds: rounds, byTime: map[int64]*round{}, PodRounds: len(rounds)}
		for _, r := range rounds {
			n.byTime[r.T.Unix()] = r
		}
		return &index{ds: &Dataset{States: []TRec{}}, nodes: map[string]*nodeIdx{"n1": n}, names: []string{"n1"}, pods: map[wkey][]*Job{k: {job}}}
	}
	ix := index(mk(0, false, other, k), mk(1, true, other), mk(2, true, other))
	if ix.inventoryAt("n1", at(1)) || !ix.inventoryAt("n1", at(0)) {
		t.Error("a cut round counts as an inventory")
	}
	if ix.nearPod(k, at(2)) != job {
		t.Error("the whole round before does not count")
	}
	if ix.nearPod(wkey{"n1", "t", "nobody"}, at(1)) != nil {
		t.Error("a pod no round lists")
	}
	if notes := ix.cutNotes(); len(notes) != 1 {
		t.Errorf("%q", notes)
	}
	all := index(mk(0, true, other), mk(1, true, other))
	if all.inventoryAt("n1", at(0)) || all.nearPod(k, at(0)) != nil || len(all.cutNotes()) != 1 {
		t.Error("all rounds cut")
	}
	// The mark comes from the source_state record.
	marked := index(mk(0, false, other))
	marked.ds.States = []TRec{{Record: telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceKube, Node: "n1", Time: at(0), PodListCut: true}}}
	marked.markCut()
	if !marked.nodes["n1"].Rounds[0].Cut {
		t.Error("not marked")
	}
}

// cutCase is a recording of node n1. Pod a/a is on every pod list, asks for a
// GPU and uses it. Pod b/b uses a GPU from tick from on. It sends much data out
// and holds an RDMA queue pair.
type cutCase struct {
	from   int
	cut    func(t int) bool // the pod list of the round is cut short
	failed bool             // a cut round has no pod list at all
	listed func(t int) bool // b is on the list of the round
	procs  bool             // the agent listed GPU processes
	silent bool             // b is listed, and no process of it is
	old    bool             // as from 0.4.0: a round may be partial, without podListCut
}

func (c cutCase) run(t *testing.T) Report {
	t.Helper()
	w := &world{}
	for i := 0; i <= 70; i++ {
		cut := c.cut != nil && c.cut(i)
		if cut {
			r := w.rec(i, "n1", telemetry.TypeSourceState, telemetry.SourceKube)
			r.State, r.PodListCut = telemetry.StatePartial, !c.old
			if c.failed {
				r.State = telemetry.StateError
			}
			w.recs = append(w.recs, r)
		}
		if !cut || !c.failed {
			w.pod(i, i, "n1", "a", "a", 1)
		}
		w.usage(i, i, "n1", "a", "a", flat(90))
		if c.procs {
			w.proc(i, i, "n1", "a", "a", "train")
		}
		if i < c.from {
			continue
		}
		listed := c.listed != nil && c.listed(i)
		if listed {
			w.pod(i, i, "n1", "b", "b", 1)
		}
		w.usage(i, i, "n1", "b", "b", flat(90))
		if c.procs && !c.silent {
			w.proc(i, i, "n1", "b", "b", "python3")
			p := &w.recs[len(w.recs)-1]
			p.PodUID = "uid-b-b"
			// In a cut round the agent has only the UID from the cgroup.
			if cut && !listed {
				p.Namespace, p.Pod = "", ""
			}
		}
		if i >= 30 {
			w.flow(i, "n1", "b", "b", 1<<30, func(f *Flow) { f.Peer = "203.0.113.60" })
		}
	}
	d := w.ds(t)
	var qps []events.Event
	for i := max(c.from, 30); i <= 70; i++ {
		pid := 77
		qps = append(qps, events.Event{SchemaVersion: "1", Time: at(i), Node: "n1", PodUID: "uid-b-b",
			RDMAResource: &events.RDMAResource{Device: "mlx5_0", Port: 1, Type: "qp", ID: "4", PID: &pid, Comm: "python3", Cgroup: rdma.CgroupPod}})
	}
	d.AddRDMA("rdma.jsonl", qps)
	return run(t, d)
}

func always(int) bool       { return true }
func from10(t int) bool     { return t >= 10 }
func everyOther(t int) bool { return t%2 == 1 }

var onList = []string{IDOutsideJob, IDOutflow, IDTelemetry, IDRDMAOrphan}

// about are the findings of the rules that read the pod list, on b/b or on its
// processes.
func about(rep Report) (out []string) {
	for _, f := range rep.Findings {
		if slices.Contains(onList, f.ID) && f.Entities.Pod != "a" {
			if f.ID == IDOutflow && !strings.Contains(fmt.Sprint(f.Evidence), "has no pod") {
				continue // the transfer is a finding also for a known pod
			}
			out = append(out, f.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func cutNote(t *testing.T, name string, rep Report, want bool) {
	t.Helper()
	for _, id := range onList {
		r := status(rep, id)
		said := strings.Contains(r.Reason, "the pod list of n1 was cut short or could not be read in ") &&
			strings.Contains(r.Reason, " round(s) from 2026-03-01T00:")
		if said != want || want && (r.Status != StatusDegraded || !rep.Incomplete()) {
			t.Errorf("%s: %s is %s %q", name, id, r.Status, r.Reason)
		}
	}
}

// A healthy pod that a cut list never reached is not said to be absent.
func TestCutListGivesNoAbsenceFinding(t *testing.T) {
	for name, c := range map[string]cutCase{
		"all rounds cut":                       {cut: always},
		"all rounds cut, processes":            {cut: always, procs: true},
		"starts during the cut":                {from: 15, cut: from10},
		"starts during the cut, processes":     {from: 15, cut: from10, procs: true},
		"the list fails every time":            {cut: always, failed: true},
		"the list fails every time, processes": {cut: always, failed: true, procs: true},
	} {
		rep := c.run(t)
		if got := about(rep); len(got) != 0 {
			t.Errorf("%s: %v", name, got)
		}
		// With no pod list in the whole recording the rules say that the
		// scheduler layer is empty.
		if !c.failed {
			cutNote(t, name, rep, true)
		} else if !rep.Incomplete() || !strings.Contains(status(rep, IDOutsideJob).Reason, "scheduler is empty") {
			t.Errorf("%s: %q", name, status(rep, IDOutsideJob).Reason)
		}
		said := strings.Contains(status(rep, IDTelemetry).Reason, "1 pod(s) that a cut pod list did not have was not compared with the processes: b/b")
		if said != c.procs {
			t.Errorf("%s: %q", name, status(rep, IDTelemetry).Reason)
		}
	}
}

// A whole round says what a pod is.
func TestCutListWithAWholeRound(t *testing.T) {
	for name, c := range map[string]cutCase{
		"listed before the cut":            {cut: from10, listed: func(t int) bool { return t < 10 }},
		"listed before the cut, processes": {cut: from10, listed: func(t int) bool { return t < 10 }, procs: true},
		"listed after the cut":             {cut: func(t int) bool { return t < 60 }, listed: func(t int) bool { return t >= 60 }},
		"listed after the cut, processes":  {cut: func(t int) bool { return t < 60 }, listed: func(t int) bool { return t >= 60 }, procs: true},
	} {
		rep := c.run(t)
		if got := about(rep); slices.Contains(got, IDTelemetry) || slices.Contains(got, IDOutsideJob) {
			t.Errorf("%s: %v", name, got)
		}
		if r := status(rep, IDTelemetry).Reason; strings.Contains(r, "was not compared") {
			t.Errorf("%s: %q", name, r)
		}
	}
}

// What a whole round shows stays a finding.
func TestCutListHidesNoFinding(t *testing.T) {
	rep := cutCase{cut: everyOther, procs: true}.run(t)
	for _, id := range []string{IDOutsideJob, IDOutflow, IDRDMAOrphan} {
		if !slices.Contains(about(rep), id) {
			t.Errorf("no %s for a pod that is not there: %v", id, about(rep))
		}
	}
	// A pod that is listed and has no process while others have.
	for name, c := range map[string]cutCase{
		"every round whole": {listed: always, procs: true, silent: true},
		"every other cut":   {cut: everyOther, listed: func(t int) bool { return t%2 == 0 }, procs: true, silent: true},
	} {
		if got := about(c.run(t)); !slices.Contains(got, IDTelemetry) {
			t.Errorf("%s: no %s: %v", name, IDTelemetry, got)
		}
	}
}

// With every round cut, GPU use without a request is not clean, and the run
// says how much was not judged. anomaly names the pods.
func TestEveryRoundCutIsNotClean(t *testing.T) {
	c := cutCase{cut: always}
	rep := c.run(t)
	if r := status(rep, IDOutsideJob); !rep.Incomplete() || r.Status != StatusDegraded ||
		!strings.Contains(r.Reason, "record(s) from rounds in which the pod inventory was not read were not judged") {
		t.Errorf("%s %q", r.Status, r.Reason)
	}
	w := &world{}
	w.usage(0, 5, "n1", "b", "b", flat(90))
	for i := 0; i <= 5; i++ {
		w.pod(i, i, "n1", "a", "a", 1)
		r := w.rec(i, "n1", telemetry.TypeSourceState, telemetry.SourceKube)
		r.State, r.PodListCut = telemetry.StatePartial, true
		w.recs = append(w.recs, r)
	}
	notes := anomaly.Unjudged(w.recs)
	if len(notes) != 1 || !strings.Contains(notes[0], "these 1 pod(s) were not on it: b/b") {
		t.Errorf("%q", notes)
	}
}

// A recording without podListCut is judged as before.
func TestRecordingWithoutPodListCut(t *testing.T) {
	for name, c := range map[string]cutCase{
		"0.4.0":                      {},
		"partial from a large claim": {cut: always, old: true},
	} {
		rep := c.run(t)
		if got := about(rep); !slices.Equal(got, []string{IDOutsideJob, IDOutflow, IDRDMAOrphan}) {
			t.Errorf("%s: %v", name, got)
		}
		cutNote(t, name, rep, false)
	}
}

// The pods a and b, both with a request, share one GPU, and the exporter names
// one of them. A cut list does not give the sum of the requests.
func TestCutListOnASharedGPU(t *testing.T) {
	for name, c := range map[string]struct {
		from   int // first cut round
		listed string
		named  string
	}{
		"all cut, a listed, b named":  {0, "a", "b"},
		"cut, a listed, a named":      {10, "a", "a"},
		"cut, none listed, b named":   {10, "", "b"},
		"all cut, a listed, a named":  {0, "a", "a"},
		"all cut, both listed, named": {0, "ab", "b"},
	} {
		w := &world{}
		for i := 0; i <= 40; i++ {
			for _, p := range []string{"a", "b"} {
				if i < c.from || strings.Contains(c.listed, p) {
					w.pod(i, i, "n1", p, p, 1)
				}
				w.proc(i, i, "n1", p, p, "train-"+p)
				r := &w.recs[len(w.recs)-1]
				r.PodUID, r.PID = "uid-"+p+"-"+p, new(int)
				*r.PID = int(p[0])
				// Without the list the agent has only the UID.
				if i >= c.from && !strings.Contains(c.listed, p) {
					r.Namespace, r.Pod = "", ""
				}
			}
			if i >= c.from {
				if c.listed == "" {
					w.pod(i, i, "n1", "x", "x", 0)
				}
				s := w.rec(i, "n1", telemetry.TypeSourceState, telemetry.SourceKube)
				s.State, s.PodListCut = telemetry.StatePartial, true
				w.recs = append(w.recs, s)
			}
			w.usage(i, i, "n1", c.named, c.named, flat(90))
		}
		if fs := findings(run(t, w.ds(t)), IDTelemetry); len(fs) != 0 {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

// A pod that ends while the list is cut is not said to be missing from it.
func TestCutListRDMAOfAPodThatEnds(t *testing.T) {
	w := &world{}
	w.pod(0, 40, "n1", "a", "a", 1)
	w.pod(0, 20, "n1", "b", "b", 1)
	for _, i := range []int{21, 22} {
		s := w.rec(i, "n1", telemetry.TypeSourceState, telemetry.SourceKube)
		s.State, s.PodListCut = telemetry.StatePartial, true
		w.recs = append(w.recs, s)
	}
	for _, at22 := range []time.Time{at(22), at(22).Add(10 * time.Second), at(23).Add(-10 * time.Second)} {
		pid := 77
		d := w.ds(t)
		d.AddRDMA("rdma.jsonl", []events.Event{{SchemaVersion: "1", Time: at22, Node: "n1", PodUID: "uid-b-b",
			RDMAResource: &events.RDMAResource{Device: "mlx5_0", Port: 1, Type: "qp", ID: "4", PID: &pid, Comm: "python3", Cgroup: rdma.CgroupPod}}})
		rep := run(t, d)
		if fs := findings(rep, IDRDMAOrphan); len(fs) != 0 {
			t.Errorf("%v: %+v", at22, fs)
		}
		if r := status(rep, IDRDMAOrphan).Reason; !strings.Contains(r, "1 resource record(s) of unlisted pods") {
			t.Errorf("%v: %q", at22, r)
		}
	}
}

// A pod that waits on a shared GPU is not taken for a gap because a cut list
// lacks the pod it shares it with.
func TestCutListIdleOnASharedGPU(t *testing.T) {
	w := &world{}
	for i := 0; i <= 120; i++ {
		w.pod(i, i, "n1", "team-a", "a", 1)
		if i < 10 {
			w.pod(i, i, "n1", "team-b", "b", 1)
		} else {
			s := w.rec(i, "n1", telemetry.TypeSourceState, telemetry.SourceKube)
			s.State, s.PodListCut = telemetry.StatePartial, true
			w.recs = append(w.recs, s)
		}
	}
	w.usage(0, 120, "n1", "team-b", "b", flat(90))
	w.proc(0, 120, "n1", "team-b", "b", "python3")
	s := status(run(t, w.ds(t)), IDHiddenMiner)
	said := strings.Join(s.Notes, " ")
	if !strings.Contains(said, "1 pod(s) on a shared GPU have 30m0s or more without a utilization value of their own") ||
		!strings.Contains(said, "team-a/a") || strings.Contains(s.Reason, "without a utilization value") {
		t.Errorf("%+v", s)
	}
}
