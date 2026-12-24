// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"slices"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func TestAssess(t *testing.T) {
	cfg := DefaultConfig()
	one, pid, fb := 1, 7, 100.0
	var full []telemetry.Record
	for i := 0; i <= cfg.MinSamples; i++ {
		at := time.Unix(int64(1000+15*i), 0).UTC()
		full = append(full,
			telemetry.Record{Type: telemetry.TypePod, Time: at, Node: "n", Namespace: "a", Pod: "p", GPURequest: &one},
			telemetry.Record{Type: telemetry.TypeGPUUsage, Time: at, Node: "n", Namespace: "a", Pod: "p", FBUsedMiB: &fb},
			telemetry.Record{Type: telemetry.TypeGPUProcess, Time: at, Node: "n", Namespace: "a", Pod: "p", PID: &pid})
	}
	c := Assess(full, cfg)
	// Too short for ANM-008, and no gpu_xid records for ANM-009.
	if !slices.Equal(c.NotEvaluated, []string{IDIdle, IDXid}) || len(c.Partial) != 0 || len(c.Evaluated) != 7 {
		t.Errorf("full data: %+v", c)
	}

	without := func(kind string) []telemetry.Record {
		return slices.DeleteFunc(slices.Clone(full), func(r telemetry.Record) bool { return r.Type == kind })
	}
	c = Assess(without(telemetry.TypeGPUUsage), cfg)
	for _, id := range []string{IDUsageNoRequest, IDSpike, IDRise, IDOtherNode} {
		if !slices.Contains(c.NotEvaluated, id) {
			t.Errorf("no usage: %s not listed: %+v", id, c)
		}
	}
	c = Assess(without(telemetry.TypePod), cfg)
	for _, id := range []string{IDUsageNoRequest, IDProcessNoRequest, IDOtherNode, IDUnresolvedClaims} {
		if !slices.Contains(c.NotEvaluated, id) {
			t.Errorf("no inventory: %s not listed: %+v", id, c)
		}
	}
	// A node with a GPU pod and no usage records: the DCGM source is down there.
	silent := append(slices.Clone(full), telemetry.Record{Type: telemetry.TypePod, Time: time.Unix(1000, 0), Node: "m", Namespace: "a", Pod: "q", GPURequest: &one})
	if c = Assess(silent, cfg); !slices.Contains(c.Partial, IDUsageNoRequest) {
		t.Errorf("silent node: %+v", c)
	}
}

// rounds builds a recording of one node with one GPU pod, one record of each
// kind per round. keep drops records, to stop a source partway.
func rounds(node string, n int, keep func(round int, typ string) bool) []telemetry.Record {
	one, pid, fb := 1, 7, 2000.0
	var out []telemetry.Record
	for i := range n {
		at := time.Unix(int64(100000+15*i), 0).UTC()
		for _, r := range []telemetry.Record{
			{Type: telemetry.TypePod, Time: at, Node: node, Namespace: "a", Pod: "p", GPURequest: &one},
			{Type: telemetry.TypeGPUUsage, Time: at, Node: node, Namespace: "a", Pod: "p", FBUsedMiB: &fb},
			{Type: telemetry.TypeGPUProcess, Time: at, Node: node, Namespace: "a", Pod: "p", PID: &pid},
		} {
			if keep == nil || keep(i, r.Type) {
				out = append(out, r)
			}
		}
	}
	return out
}

// assessBase is Assess without ANM-008 and ANM-009, whose inputs rounds does
// not write. They have tests of their own.
func assessBase(recs []telemetry.Record, cfg Config) Coverage {
	c := Assess(recs, cfg)
	other := func(id string) bool { return id == IDIdle || id == IDXid }
	c.Evaluated = slices.DeleteFunc(c.Evaluated, other)
	c.Partial = slices.DeleteFunc(c.Partial, other)
	c.NotEvaluated = slices.DeleteFunc(c.NotEvaluated, other)
	return c
}

func TestAssessSourceThatStopsPartway(t *testing.T) {
	cfg := DefaultConfig()
	const n = 200
	stop := func(typ string, from, to int) []telemetry.Record {
		return rounds("n", n, func(i int, k string) bool { return k != typ || i < from || i >= to })
	}
	usageRules := []string{IDUsageNoRequest, IDSpike, IDRise, IDOtherNode}
	procRules := []string{IDProcessNoRequest, IDUnknownHolder}

	c := assessBase(stop(telemetry.TypeGPUUsage, 100, n), cfg)
	for _, id := range usageRules {
		if !slices.Contains(c.Partial, id) {
			t.Errorf("DCGM stopped: %s not partial: %+v", id, c)
		}
	}
	c = assessBase(stop(telemetry.TypeGPUProcess, 100, n), cfg)
	for _, id := range procRules {
		if !slices.Contains(c.Partial, id) {
			t.Errorf("process records stopped: %s not partial: %+v", id, c)
		}
	}
	// A whole node goes quiet while another goes on.
	both := append(rounds("n", n, nil), rounds("m", 100, nil)...)
	if c = assessBase(both, cfg); len(c.Partial) != 7 {
		t.Errorf("a node stopped: %+v", c)
	}
	// Tolerated: a pod starting up, a short hiccup, at either end.
	for name, recs := range map[string][]telemetry.Record{
		"startup": stop(telemetry.TypeGPUUsage, 0, GapRounds),
		"hiccup":  stop(telemetry.TypeGPUUsage, 100, 100+GapRounds),
		"process": stop(telemetry.TypeGPUProcess, 100, 100+GapRounds),
		"tail":    stop(telemetry.TypeGPUUsage, n-GapRounds, n),
		"nodes":   append(rounds("n", n, nil), rounds("m", n-GapRounds, nil)...),
	} {
		if c = assessBase(recs, cfg); len(c.Partial)+len(c.NotEvaluated) != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

func TestAssessSparseSource(t *testing.T) {
	cfg := DefaultConfig()
	const n = 200
	for name, c := range map[string]struct {
		typ  string
		id   string
		keep func(int) bool
	}{
		// Never more than four in a row, but most rounds are missing.
		"usage one in five":     {telemetry.TypeGPUUsage, IDUsageNoRequest, func(i int) bool { return i%5 == 0 }},
		"process one in five":   {telemetry.TypeGPUProcess, IDProcessNoRequest, func(i int) bool { return i%5 == 0 }},
		"inventory one in five": {telemetry.TypePod, IDUsageNoRequest, func(i int) bool { return i%5 == 0 }},
	} {
		got := assessBase(rounds("n", n, func(i int, k string) bool { return k != c.typ || c.keep(i) }), cfg)
		if !slices.Contains(got.Partial, c.id) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// Under the share limit: one round in twenty.
	for _, typ := range []string{telemetry.TypeGPUUsage, telemetry.TypeGPUProcess, telemetry.TypePod} {
		got := assessBase(rounds("n", n, func(i int, k string) bool { return k != typ || i%20 != 7 }), cfg)
		if len(got.Partial)+len(got.NotEvaluated) != 0 {
			t.Errorf("%s one in twenty: %+v", typ, got)
		}
	}
}

func TestAssessTolerances(t *testing.T) {
	cfg := DefaultConfig()
	const n = 200
	without := func(typ string, from, to int) []telemetry.Record {
		return rounds("n", n, func(i int, k string) bool { return k != typ || i < from || i >= to })
	}
	// A pod that starts in the middle: six rounds with no usage or process.
	late := rounds("n", n, func(i int, k string) bool {
		return i >= 106 || (i < 50) || (i >= 100 && k == telemetry.TypePod)
	})
	// Between the two pods the node only has a CPU pod.
	zero := 0
	for i := 50; i < 100; i++ {
		late = append(late, telemetry.Record{Type: telemetry.TypePod, Time: time.Unix(int64(100000+15*i), 0).UTC(), Node: "n", Namespace: "a", Pod: "web", GPURequest: &zero})
	}
	for name, recs := range map[string][]telemetry.Record{
		"pod start":          late,
		"recording start":    without(telemetry.TypeGPUUsage, 0, StartRounds),
		"inventory hiccup":   without(telemetry.TypePod, 100, 100+GapRounds),
		"clocks two minutes": append(rounds("n", n, nil), rounds("m", n-8, nil)...),
		"fetched later":      append(rounds("n", n, nil), rounds("m", n-19, nil)...), // under five minutes
	} {
		if c := assessBase(recs, cfg); len(c.Partial)+len(c.NotEvaluated) != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
	if c := assessBase(without(telemetry.TypePod, 100, 130), cfg); !slices.Contains(c.Partial, IDUsageNoRequest) {
		t.Errorf("inventory lost: %+v", c)
	}
	if c := assessBase(append(rounds("n", n, nil), rounds("m", n-22, nil)...), cfg); len(c.Partial) != 7 {
		t.Errorf("node silent for over five minutes: %+v", c)
	}
}

// Processes the agent could not read leave the process rules short of data,
// however much else it listed. Nothing is found because of it.
func TestAssessUnreadableProcesses(t *testing.T) {
	cfg := DefaultConfig()
	recs := rounds("n", 20, func(int, string) bool { return true })
	state := telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceProc, Time: recs[0].Time, Node: "n",
		State: telemetry.StateError, UnreadableProcesses: 14}
	before, c := Analyze(recs, cfg), Assess(append(slices.Clone(recs), state), cfg)
	for _, id := range []string{IDProcessNoRequest, IDUnknownHolder, IDUnresolvedClaims} {
		if !slices.Contains(c.Partial, id) || slices.Contains(c.Evaluated, id) {
			t.Errorf("%s: %+v", id, c)
		}
	}
	if !slices.Contains(c.Evaluated, IDUsageNoRequest) {
		t.Errorf("usage rules do not read the host view: %+v", c)
	}
	if after := Analyze(append(slices.Clone(recs), state), cfg); len(after) != len(before) {
		t.Errorf("findings changed: %+v", after)
	}
	// State records alone are no process view.
	c = Assess([]telemetry.Record{state}, cfg)
	if len(c.Evaluated)+len(c.Partial) != 0 {
		t.Errorf("state only: %+v", c)
	}
}

// State records are not a node reporting: one that sends only those has
// stopped.
func TestAssessStatesDoNotHideAStoppedNode(t *testing.T) {
	cfg := DefaultConfig()
	recs := rounds("a", 200, func(int, string) bool { return true })
	recs = append(recs, rounds("b", 100, func(int, string) bool { return true })...)
	want := Assess(recs, cfg)
	if !slices.Contains(want.Partial, IDUsageNoRequest) {
		t.Fatalf("b stopped: %+v", want)
	}
	for i := 100; i < 200; i++ {
		recs = append(recs, telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceProc,
			Time: time.Unix(int64(100000+15*i), 0).UTC(), Node: "b", State: telemetry.StateOK})
	}
	got := Assess(recs, cfg)
	for _, id := range []string{IDUsageNoRequest, IDSpike, IDRise, IDOtherNode} {
		if !slices.Contains(got.Partial, id) {
			t.Errorf("%s: %+v", id, got)
		}
	}
}
