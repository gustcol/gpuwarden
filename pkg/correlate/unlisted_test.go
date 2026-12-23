// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// That a sacct file holds no job for a node says nothing unless the file is
// known to list every job of that time.

const notCounted = "not counted as evidence"

func schedulerCounted(f Finding) bool { return strings.Contains(layers(f), string(Scheduler)) }

func checkAbsence(t *testing.T, name string, f Finding, stated bool) {
	t.Helper()
	notes := strings.Join(f.Notes, "; ")
	if schedulerCounted(f) != stated || strings.Contains(notes, notCounted) == stated {
		t.Errorf("%s, stated %v: layers %s, notes %q", name, stated, layers(f), notes)
	}
}

func TestNoJobIsEvidenceOnlyInAStatedPeriod(t *testing.T) {
	for name, c := range map[string]struct {
		id    string
		build func(*world)
	}{
		"process, no job": {IDOutsideJob, func(w *world) {
			w.proc(10, 40, "s1", "", "", "python3")
			w.job("1", "a", "s2", 0, 60)
		}},
		"outflow, no job": {IDOutflow, func(w *world) {
			w.flow(20, "s1", "", "", 8<<30, nil)
			w.job("1", "a", "s2", 0, 60)
		}},
		"only jobs without a GPU": {IDOutsideJob, func(w *world) {
			w.proc(10, 40, "s1", "", "", "python3")
			w.job("1", "a", "s1", 0, 60)
			w.sacct[0] = strings.Replace(w.sacct[0], "gres/gpu=2,", "", 1)
			w.job("2", "a", "s2", 0, 60) // the file does give GPU counts
		}},
	} {
		for _, stated := range []bool{true, false} {
			w := &world{}
			c.build(w)
			if stated {
				w.span(0, 60)
			}
			checkAbsence(t, name, theFinding(t, run(t, w.ds(t)), c.id), stated)
		}
		// A period that ends before the records does not cover them.
		w := &world{}
		c.build(w)
		w.span(0, 5)
		checkAbsence(t, name+", short period", theFinding(t, run(t, w.ds(t)), c.id), false)
	}
}

// The pod inventory of a node is evidence of its own: it lists no pod.
func TestInventoryStaysEvidenceWithoutAPeriod(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 0)
	w.proc(10, 40, "n1", "", "", "python3")
	w.job("1", "a", "s2", 0, 60)
	f := theFinding(t, run(t, w.ds(t)), IDOutsideJob)
	if !schedulerCounted(f) || strings.Contains(reasons(f), "no Slurm job") || !strings.Contains(strings.Join(f.Notes, "; "), notCounted) {
		t.Errorf("%s %q", reasons(f), f.Notes)
	}
}

// The same with scontrol input, for GPU use that no job was given.
func TestGPUOutsideTheJobsNeedsAStatedPeriod(t *testing.T) {
	var recs []telemetry.Record
	for i := range 5 {
		u := 90.0
		recs = append(recs, telemetry.Record{
			SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: "dcgm", Time: mid.Add(time.Duration(i) * time.Minute),
			Node: "n1", GPU: "1", GPUUtilPercent: &u,
		})
	}
	c := twoJobs()
	c.sacct, c.records, c.recs = c.sacct[:1], c.records[:1], recs
	for _, unstated := range []bool{false, true} {
		c.unstated = unstated
		fs, _ := c.run(t)
		if len(fs) != 1 {
			t.Fatalf("unstated %v: %+v", unstated, fs)
		}
		checkAbsence(t, "usage on a GPU no job holds", fs[0], !unstated)
		if _, st := c.run(t); strings.Contains(st.Reason, "--sacct-span") != unstated {
			t.Errorf("unstated %v: %+v", unstated, st)
		}
	}
}

// Evidence held back for lack of a stated period leaves the rule degraded, so
// that the run does not end clean.
func TestWithheldEvidenceDegradesTheRule(t *testing.T) {
	for name, c := range map[string]struct {
		id    string
		build func(*world)
	}{
		"process, no job": {IDOutsideJob, func(w *world) {
			w.proc(10, 40, "s1", "", "", "python3")
			w.job("1", "a", "s2", 0, 60)
		}},
		"outflow, no job": {IDOutflow, func(w *world) {
			w.flow(20, "s1", "", "", 8<<30, nil)
			w.job("1", "a", "s2", 0, 60)
		}},
	} {
		for _, stated := range []bool{true, false} {
			w := &world{}
			c.build(w)
			if stated {
				w.span(0, 60)
			}
			rep := run(t, w.ds(t))
			st, _ := ruleStatus(rep, c.id)
			if got := strings.Contains(st.Reason, "--sacct-span"); got == stated || !stated && (st.Status != StatusDegraded || !rep.Incomplete()) {
				t.Errorf("%s, stated %v: %+v", name, stated, st)
			}
		}
	}
}

// A process in no job cgroup is outside every job, whatever the sacct file
// leaves out.
func TestProcessOutsideEveryJobIsEvidenceWithoutAPeriod(t *testing.T) {
	c := twoJobs()
	c.sacct, c.records, c.unstated = c.sacct[:1], c.records[:1], true
	c.recs = append(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "", 9, 1, mid)...)
	fs, _ := c.run(t)
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	checkAbsence(t, "outside every job cgroup", fs[0], true)
}

// scheduler is the scheduler evidence of a finding, or nil.
func scheduler(f Finding) *Evidence {
	for i := range f.Evidence {
		if f.Evidence[i].Layer == Scheduler {
			return &f.Evidence[i]
		}
	}
	return nil
}

// A use that starts before the stated period and goes on inside it has the
// evidence of the part inside, whatever order the records come in.
func TestUseThatStartsBeforeTheStatedPeriod(t *testing.T) {
	var recs []telemetry.Record
	for i := range 10 {
		u := 90.0
		recs = append(recs, telemetry.Record{
			SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: "dcgm", Time: mid.Add(time.Duration(i) * time.Minute),
			Node: "n1", GPU: "1", GPUUtilPercent: &u,
		})
	}
	c := twoJobs()
	c.sacct, c.records, c.recs = c.sacct[:1], c.records[:1], recs
	c.span = &Window{mid.Add(5 * time.Minute), mid.Add(time.Hour)}
	var first Finding
	for seed := range int64(20) {
		if seed > 0 {
			rand.New(rand.NewSource(seed)).Shuffle(len(c.recs), func(i, j int) { c.recs[i], c.recs[j] = c.recs[j], c.recs[i] })
		}
		fs, _ := c.run(t)
		if len(fs) != 1 {
			t.Fatalf("seed %d: %+v", seed, fs)
		}
		f := fs[0]
		s := scheduler(f)
		if s == nil || f.Severity != anomaly.Medium || strings.Contains(strings.Join(f.Notes, "; "), notCounted) {
			t.Fatalf("seed %d: %s %s %q", seed, f.Severity, layers(f), f.Notes)
		}
		if seed == 0 {
			first = f
			continue
		}
		if w := scheduler(first); f.Severity != first.Severity || s.Reason != w.Reason || !slices.Equal(s.Refs, w.Refs) {
			t.Fatalf("seed %d: %+v, first %+v", seed, s, w)
		}
	}
}

// The same without scontrol input.
func TestProcessThatStartsBeforeTheStatedPeriod(t *testing.T) {
	w := &world{}
	w.proc(10, 40, "s1", "", "", "python3")
	w.job("1", "a", "s2", 0, 60)
	w.span(30, 60)
	var refs []string
	for seed := range int64(20) {
		if seed > 0 {
			rand.New(rand.NewSource(seed)).Shuffle(len(w.recs), func(i, j int) { w.recs[i], w.recs[j] = w.recs[j], w.recs[i] })
		}
		f := theFinding(t, run(t, w.ds(t)), IDOutsideJob)
		s := scheduler(f)
		if s == nil || f.Severity != anomaly.Medium || strings.Contains(strings.Join(f.Notes, "; "), notCounted) {
			t.Fatalf("seed %d: %s %q", seed, layers(f), f.Notes)
		}
		if seed == 0 {
			refs = s.Refs
		} else if !slices.Equal(s.Refs, refs) {
			t.Fatalf("seed %d: %q, first %q", seed, s.Refs, refs)
		}
	}
}
