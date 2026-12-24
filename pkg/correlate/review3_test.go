// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Regression tests for the third review round.

// A short burst followed by a long record peaks in the window that still
// holds the burst, just before it leaves. That edge has to be looked at.
func TestShortBurstBeforeALongRecordIsSeen(t *testing.T) {
	w := longBase(300)
	w.flow(0, "n1", "team-a", "train", 3<<30, nil) // 3 GiB at once
	// 6 GiB over two hours from minute 5: 2.75 GiB of it by minute 60.
	w.flow(5, "n1", "team-a", "train", 6<<30, func(f *Flow) { f.DurationSeconds = 7200 })
	f := one(t, run(t, w.ds(t)), IDOutflow)
	if !f.DetectableAt.Equal(at(60)) || !strings.Contains(f.Evidence[0].Reason, "5.8 GiB") {
		t.Errorf("detectable %s, %q", f.DetectableAt, f.Evidence[0].Reason)
	}
}

// With a collection interval of 20 minutes, three rounds do not fit into a
// window of 30 minutes. The window has to grow with the interval, or the
// late process check could never fire on such a node.
func TestLateProcessCheckWorksWithALongInterval(t *testing.T) {
	w := &world{}
	add := func(i int, comm string) {
		r := w.rec(i*20, "n1", telemetry.TypeGPUProcess, telemetry.SourceProc)
		pid := 7
		r.Namespace, r.Pod, r.PID, r.Comm, r.Devices = "team-a", "train", &pid, comm, []string{"/dev/nvidia0"}
		w.recs = append(w.recs, r)
	}
	for i := 0; i <= 30; i++ {
		w.pod(i*20, i*20, "n1", "team-a", "train", 1)
		w.usage(i*20, i*20, "n1", "team-a", "train", bumpy)
		add(i, "python3")
		if i >= 10 && i < 16 {
			add(i, "helper")
		}
		w.flow(i*20, "n1", "team-a", "train", int64(1000+i), func(f *Flow) { f.Peer = fmt.Sprintf("192.0.2.%d", i) })
	}
	f := one(t, run(t, w.ds(t)), IDHiddenMiner)
	if layers(f) != "host" || f.Entities.Process != "helper" || !f.DetectableAt.Equal(at(12*20)) {
		t.Errorf("%s %+v %s", layers(f), f.Entities, f.DetectableAt)
	}
}

// Many rows under one JobID must cost about as much as the same number of
// rows under different ids. Runs that do not overlap are requeues, however
// many; one overlap marks them all.
func TestManyRowsForOneJobIDStayCheap(t *testing.T) {
	const n = 200_000
	jobs := make([]Job, n)
	for i := range jobs {
		start := t0.Add(time.Duration(i) * time.Hour)
		jobs[i] = Job{Kind: "slurm", ID: "7", Tenant: "a", Nodes: []string{"s1"}, GPUs: 1, Start: start, End: start.Add(time.Minute)}
	}
	for _, overlap := range []bool{false, true} {
		if overlap {
			jobs = append(jobs, Job{Kind: "slurm", ID: "7", Tenant: "b", Nodes: []string{"s2"}, GPUs: 1, Start: t0, End: t0.Add(time.Hour)})
		}
		var out []*Job
		costtest.Within(t, fmt.Sprintf("overlap %v", overlap), 3*time.Second, func() { out = mergeJobs(jobs) })
		if len(out) != len(jobs) {
			t.Fatalf("%d jobs, want %d", len(out), len(jobs))
		}
		for _, j := range out {
			if j.Conflict != overlap {
				t.Fatalf("overlap %v: conflict %v", overlap, j.Conflict)
			}
		}
	}
}
