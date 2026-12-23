// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
)

// An interpreter runs ordinary training too, so its name adds nothing to the
// severity of flat GPU use.
func TestListedInterpreterDoesNotRaiseFlatUse(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.usage(0, 60, "n1", "a", "p", flat(97))
	w.proc(0, 60, "n1", "a", "p", "python3")
	f := minerFinding(t, withLists(t, w.ds(t), "processes: [python3]\n"))
	if f.Severity != anomaly.Low || !strings.Contains(strings.Join(f.Notes, "; "), "interpreter") {
		t.Errorf("%s %q", f.Severity, f.Notes)
	}
	w.flow(30, "n1", "a", "p", 100, nil)
	f = minerFinding(t, withLists(t, w.ds(t), "processes: [python3]\npools: [203.0.113.9]\n"))
	if f.Severity != anomaly.Medium {
		t.Errorf("with a listed pool: %s", f.Severity)
	}
}

// A list match joins a finding only when their times overlap.
func TestListMatchFarFromAFindingDoesNotRaiseIt(t *testing.T) {
	w := &world{}
	w.pod(0, 300, "n1", "a", "p", 1)
	w.usage(0, 60, "n1", "a", "p", flat(97))
	w.proc(200, 210, "n1", "a", "p", "listedminer")
	fs := findings(withLists(t, w.ds(t), miningLists), IDHiddenMiner)
	if len(fs) != 2 || fs[0].Severity != anomaly.Low || fs[1].Severity != anomaly.Low {
		t.Errorf("%+v", fs)
	}
}

func TestFlowIsNotNamedWithBrokenOrContradictingRows(t *testing.T) {
	for name, c := range map[string]struct{ extra, why string }{
		"a row that cannot be read": {"broken|row", "could not be read"},
		"contradicting rows":        {"42|alice|c|gpu|COMPLETED|2026-03-01T00:00:00|2026-03-01T01:00:00|s9|gres/gpu=2", "do not all fall inside one job"},
	} {
		w := &world{}
		w.flow(20, "s1", "", "", 100, nil)
		w.job("42", "b", "s1", 0, 60)
		w.sacct = append(w.sacct, c.extra)
		w.span(0, 60)
		f := minerFinding(t, withLists(t, w.ds(t), miningLists))
		if f.Entities.Job != "" || f.Entities.Tenant != "" || !strings.Contains(strings.Join(f.Notes, "; "), c.why) {
			t.Errorf("%s: %+v %q", name, f.Entities, f.Notes)
		}
	}
}

func TestShareDoubts(t *testing.T) {
	const body = "gpuShares:\n  window: 4h\n  tenants: {a: 100}\n"
	// A pod record without a GPU request.
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	for i := range w.recs {
		w.recs[i].GPURequest = nil
	}
	_, st := shareRun(t, w, body)
	if st.Status != StatusDegraded || !strings.Contains(st.Reason, "has no GPU request") {
		t.Errorf("no request: %+v", st)
	}
	// Without a stated period a running job is known only up to the last
	// time in its file.
	w = &world{}
	w.job("1", "a", "s1", 0, -1)
	w.job("2", "b", "s2", 0, 120)
	w.pod(0, 240, "n1", "c", "q", 0)
	if _, st = shareRun(t, w, body); st.Status != StatusDegraded || !strings.Contains(st.Reason, "known to run only up to") {
		t.Errorf("running: %+v", st)
	}
	// A declared Slurm node says nothing without sacct output.
	w = &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	w.proc(0, 240, "s1", "", "", "python3")
	cfg := DefaultConfig()
	cfg.Lists, cfg.SlurmNodes = opLists(t, body), []string{"s1"}
	if st, _ := ruleStatus(Analyze(w.ds(t), cfg), IDOverShare); !strings.Contains(st.Reason, "s1 is a Slurm node and there is no sacct output") {
		t.Errorf("no sacct: %+v", st)
	}
}

func TestPodsOfANamespaceAndJobsOfAnAccountAreSaidToBeAdded(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	w.job("1", "a", "s1", 0, 240)
	w.span(0, 240)
	const note = "namespace a and Slurm account a"
	fs, _ := shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {a: 1}\n")
	if len(fs) != 1 || !strings.Contains(strings.Join(fs[0].Notes, "; "), note) {
		t.Errorf("over: %+v", fs)
	}
	_, st := shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {a: 100}\n")
	if !strings.Contains(strings.Join(st.Notes, "; "), note) {
		t.Errorf("within: %+v", st)
	}
}

// gpuSeconds is what is counted for tenant a in the window of the list.
func gpuSeconds(t *testing.T, w *world, window string) (float64, []string) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: "+window+"\n  tenants: {a: 1}\n")
	ix := newIndex(w.ds(t), cfg, func(Layer) bool { return true })
	reqs, claims := ix.podRequests()
	a := ix.allocated(ix.recordEnd().at, ix.sacctSeen(), reqs, claims)
	return a.get("a").gpuSeconds, a.gaps
}

func TestPodTimeIsCountedCarefully(t *testing.T) {
	const minute = 60.0
	// Rounds 0 to 10 and 14 to 20: a pause short enough to be bridged.
	w := &world{}
	w.pod(0, 10, "n1", "a", "p", 1)
	w.pod(14, 20, "n1", "a", "p", 1)
	if got, _ := gpuSeconds(t, w, "4h"); got != 21*minute {
		t.Errorf("same pod over a short pause: %v", got)
	}
	// Another UID after the pause: the first pod counts one interval only.
	for i := range w.recs {
		if w.recs[i].Time.After(at(12)) {
			w.recs[i].PodUID = "another"
		}
	}
	if got, _ := gpuSeconds(t, w, "4h"); got != 18*minute {
		t.Errorf("another pod of the name: %v", got)
	}
	// A long pause is not bridged.
	w = &world{}
	w.pod(0, 10, "n1", "a", "p", 1)
	w.pod(100, 110, "n1", "a", "p", 1)
	if got, _ := gpuSeconds(t, w, "4h"); got != 22*minute {
		t.Errorf("a long pause: %v", got)
	}
}

// A node may miss at most a twentieth of the window.
func TestShareCoverageToleranceIsCapped(t *testing.T) {
	for last, short := range map[int]bool{236: true, 238: false} {
		w := &world{}
		w.pod(0, 240, "n1", "a", "p", 1)
		w.pod(181, last, "n2", "b", "q", 1)
		_, gaps := gpuSeconds(t, w, "1h")
		if (len(gaps) > 0) != short {
			t.Errorf("rounds to %d: %q", last, gaps)
		}
	}
}

func TestEndOfTheRecordsIsNotMovedByOddTimes(t *testing.T) {
	end := func(w *world) recordEnd {
		return newIndex(w.ds(t), DefaultConfig(), func(Layer) bool { return true }).recordEnd()
	}
	// A lone round long after the others on its node.
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.pod(500, 500, "n1", "a", "p", 1)
	if e := end(w); !e.at.Equal(at(61)) || e.ignored != 1 {
		t.Errorf("lone round: %+v", e)
	}
	// One sacct time days later holds fewer times than the rest.
	w = &world{}
	w.pod(0, 60, "n1", "a", "p", 1)
	w.job("1", "b", "s1", 5000, -1)
	if e := end(w); !e.at.Equal(at(61)) || e.ignored != 1 {
		t.Errorf("few late times: %+v", e)
	}
	// Many times days later are the recording, and the few early ones are not.
	w = &world{}
	w.pod(0, 2, "n1", "a", "p", 1)
	for i := range 10 {
		w.job(fmt.Sprint(100+i), "b", "s1", 5000+i, 5100+i)
	}
	if e := end(w); !e.at.Equal(at(5109)) {
		t.Errorf("majority: %s %d", e.at.Sub(t0), e.ignored)
	}
}
