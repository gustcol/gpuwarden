// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Records as the agent writes them when the exporter gave 0 for pods it had
// not measured: no values, and zeroUnknown. No rule takes them as idle pods.
func TestUnmeasuredUsageIsNotJudged(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "team-a", "a", 1)
	w.pod(0, 60, "n1", "team-b", "b", 1)
	w.pod(0, 60, "n1", "team-c", "c", 0)
	for _, p := range []string{"a", "b", "c"} {
		w.usage(0, 60, "n1", "team-"+p, p, flat(0))
		w.proc(0, 60, "n1", "team-"+p, p, "python3")
	}
	for i := range w.recs {
		if r := &w.recs[i]; r.Type == telemetry.TypeGPUUsage {
			r.FBUsedMiB, r.GPUUtilPercent, r.ZeroUnknown = nil, nil, true
		}
	}
	ds := w.ds(t)
	rep := run(t, ds)
	for id, want := range map[string]string{
		IDOutsideJob:  "1 pod(s) have GPU usage values that are unknown",
		IDHiddenMiner: "3 pod(s) have GPU usage values that are unknown",
		IDTelemetry:   "3 pod(s) have GPU usage values that are unknown",
	} {
		s := status(rep, id)
		notes := strings.Join(s.Notes, " ")
		if !strings.Contains(notes, want) || !strings.Contains(notes, "not a full check") || strings.Contains(s.Reason, "unknown") ||
			strings.Contains(s.Reason, "utilization value") {
			t.Errorf("%s: %+v, want the note %q", id, s, want)
		}
		if n := strings.Count(notes+" "+s.Reason, "team-c/c"); n != 1 {
			t.Errorf("%s names team-c/c %d times: %+v", id, n, s)
		}
	}

	// A pod that talks to a listed pool is not waved through.
	w.flow(30, "n1", "team-c", "c", 2000, func(f *Flow) { f.BytesIn = 900 }) // the default peer is listed
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, miningLists)
	rep = Analyze(w.ds(t), cfg)
	for _, id := range []string{IDOutsideJob, IDHiddenMiner, IDTelemetry} {
		s := status(rep, id)
		if s.Status != StatusDegraded || !strings.Contains(s.Reason, "talk to a listed pool") {
			t.Errorf("%s with a listed pool: %+v", id, s)
		}
		if n := strings.Count(strings.Join(s.Notes, " ")+" "+s.Reason, "team-c/c"); n != 1 {
			t.Errorf("%s names team-c/c %d times: %+v", id, n, s)
		}
	}
}

// The exporter named one of two pods of a GPU: the evidence of a finding on its
// load names the other.
func TestLoadOnASharedGPUNamesTheOthers(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "team-a", "busy", 1)
	w.pod(0, 60, "n1", "team-b", "named", 0)
	w.usage(0, 60, "n1", "team-b", "named", flat(95))
	w.proc(0, 60, "n1", "team-a", "busy", "python3")
	w.proc(0, 60, "n1", "team-b", "named", "python3")
	found := findings(run(t, w.ds(t)), IDOutsideJob)
	if len(found) != 1 {
		t.Fatalf("findings %+v", found)
	}
	var said []string
	for _, e := range found[0].Evidence {
		if e.Layer == GPU {
			said = append(said, e.Reason)
		}
	}
	if got := strings.Join(said, " "); !strings.Contains(got, "held the same GPU in that time: team-a/busy.") || !strings.Contains(got, "is no sign against a pod") {
		t.Errorf("evidence %q", got)
	}
}

// A few marked rounds among measured ones hide nothing: a listed pool does not
// turn the rules degraded for them.
func TestAFewUnmeasuredRoundsAreANote(t *testing.T) {
	first := func(n int) func(int) bool { return func(i int) bool { return i < n } }
	for name, c := range map[string]struct {
		marked func(int) bool
		want   bool
	}{
		"one round":        {first(1), false},
		"20 rounds":        {first(20), false},
		"45 rounds":        {first(45), true},
		"pauses every 25m": {func(i int) bool { return i%26 != 25 }, true},
	} {
		w := &world{}
		w.pod(0, 120, "n1", "team-c", "c", 1)
		w.usage(0, 120, "n1", "team-c", "c", flat(20))
		w.proc(0, 120, "n1", "team-c", "c", "python3")
		n := 0
		for i := range w.recs {
			if r := &w.recs[i]; r.Type == telemetry.TypeGPUUsage {
				if c.marked(n) {
					r.FBUsedMiB, r.GPUUtilPercent, r.ZeroUnknown = nil, nil, true
				}
				n++
			}
		}
		w.flow(30, "n1", "team-c", "c", 2000, func(f *Flow) { f.BytesIn = 900 })
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, miningLists)
		rep := Analyze(w.ds(t), cfg)
		for _, id := range []string{IDHiddenMiner, IDTelemetry} {
			s := status(rep, id)
			if got := strings.Contains(s.Reason, "unknown GPU usage"); got != c.want {
				t.Errorf("%s, %s: degraded %v, want %v: %+v", id, name, got, c.want, s)
			}
		}
	}
}

// XLR-003 counts an idle GPU during a transfer. A pod whose usage was not
// measured gets no step for it, and the finding says why.
func TestOutflowOfAnUnmeasuredPodSaysSo(t *testing.T) {
	for _, marked := range []bool{false, true} {
		w := &world{}
		w.pod(0, 120, "n1", "team-a", "a", 1)
		w.usage(0, 120, "n1", "team-a", "a", flat(0))
		w.proc(0, 120, "n1", "team-a", "a", "python3")
		if marked {
			for i := range w.recs {
				if r := &w.recs[i]; r.Type == telemetry.TypeGPUUsage {
					r.FBUsedMiB, r.GPUUtilPercent, r.ZeroUnknown = nil, nil, true
				}
			}
		}
		for i := 40; i < 60; i++ {
			w.flow(i, "n1", "team-a", "a", 2<<30, func(f *Flow) { f.BytesIn = 900 })
		}
		found := findings(run(t, w.ds(t)), IDOutflow)
		if len(found) != 1 {
			t.Fatalf("marked %v: %+v", marked, found)
		}
		idle := slices.ContainsFunc(found[0].Evidence, func(e Evidence) bool { return e.Layer == GPU })
		said := strings.Contains(strings.Join(found[0].Notes, " "), "an idle GPU could not count")
		if idle == marked || said != marked {
			t.Errorf("marked %v: idle evidence %v, note %v", marked, idle, said)
		}
	}
}
