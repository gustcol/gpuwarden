// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// What ends a stretch of load that may be added up with others, and how its
// samples are counted. A stretch here needs 3 samples, and the sum 5 minutes.
func TestAddUpStretches(t *testing.T) {
	at := func(m int) time.Time { return useStart.Add(time.Duration(m) * time.Minute) }
	for _, c := range []struct {
		name    string
		minutes []int
		breaks  []int
		want    int // records kept
	}{
		{"one stretch of five", []int{0, 1, 2, 3, 4}, nil, 5},
		{"a job round between two pieces", []int{0, 1, 3, 4, 5}, []int{2}, 0},
		{"the same without the job round", []int{0, 1, 3, 4, 5}, nil, 5},
		{"more than an hour apart", []int{0, 1, 65, 66, 67}, nil, 0},
		{"two records in each second", []int{0, 0, 1, 1, 2, 2}, nil, 0},
	} {
		var rs []*TRec
		var times, breaks []time.Time
		for _, m := range c.minutes {
			rs = append(rs, &TRec{Record: telemetry.Record{Time: at(m)}})
		}
		for m := range 80 {
			times = append(times, at(m))
		}
		for _, m := range c.breaks {
			breaks = append(breaks, at(m))
		}
		cfg := DefaultConfig()
		cfg.MinRounds = 3
		ix := &index{cfg: cfg, added: map[*TRec]bool{}}
		keep := map[*TRec]bool{}
		ix.addUp(&gpuSeries{at: times, local: localRounds(times, 3)}, rs, 5*time.Minute, breaks, keep)
		if len(keep) != c.want {
			t.Errorf("%s: %d kept, want %d", c.name, len(keep), c.want)
		}
	}
}

// Load of a Slurm node that only adds up within an hour has lasted too.
func TestLastingLoadAddsUp(t *testing.T) {
	ds := slurmRounds{n: 40, step: time.Minute, util: func(i int) float64 {
		if i >= 10 && i < 13 || i >= 30 && i < 33 {
			return 95
		}
		return 0
	}}.dataset(t, pastJob)
	ix := newIndex(ds, DefaultConfig(), func(Layer) bool { return true })
	if got := len(ix.lastingLoad()); got != 6 {
		t.Errorf("%d samples", got)
	}
}

// A daemon that is left out while the exporter gave nothing says whose load
// was not checked.
func TestSlurmExporterDownIsSaid(t *testing.T) {
	ds := slurmRounds{n: 90, step: time.Minute, util: func(int) float64 { return 0 }}.dataset(t, pastJob)
	sameNumbers(ds)
	heartbeats(ds, 90)
	persistenced(ds, 90)
	var kept []TRec
	for _, r := range ds.Telemetry {
		if r.Type != telemetry.TypeGPUUsage || r.Time.Before(useStart.Add(80*time.Minute)) {
			kept = append(kept, r)
		}
	}
	ds.Telemetry = kept
	for i := 80; i < 90; i++ {
		ds.Beats[i].Heartbeat.Sources = map[string]string{telemetry.SourceDCGM: telemetry.StateError}
	}
	rep := Analyze(ds, DefaultConfig())
	if notes := strings.Join(status(rep, IDOutsideJob).Notes, "\n"); len(findings(rep, IDOutsideJob)) != 0 || !strings.Contains(notes, "no usage was recorded for GPU 2") {
		t.Errorf("%+v", status(rep, IDOutsideJob))
	}
}

// A short hole in the values is only a note while every process could be read.
func TestSlurmBlankWithUnreadProcesses(t *testing.T) {
	for _, unread := range []bool{false, true} {
		blank := func(i int) bool { return i >= 30 && i < 36 }
		ds := slurmRounds{n: 60, step: time.Minute, util: func(int) float64 { return 0 },
			blind: func(i int) bool { return unread && blank(i) }}.dataset(t, pastJob)
		for i := range ds.Telemetry {
			if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage && !r.Time.Before(useStart.Add(30*time.Minute)) && r.Time.Before(useStart.Add(36*time.Minute)) {
				r.GPUUtilPercent = nil
			}
		}
		r := status(Analyze(ds, DefaultConfig()), IDOutsideJob)
		if got := strings.Contains(r.Reason, "use outside a job was not judged where the utilization value is missing"); got != unread {
			t.Errorf("unread %v: %+v", unread, r)
		}
	}
}

// Memory is said only for a GPU with no load that no GPU job holds.
func TestSlurmHeldMemoryOnlyWhenIdle(t *testing.T) {
	for _, c := range []struct {
		name string
		util float64
		job  string
		want bool
	}{
		{"idle", 0, pastJob[0], true},
		{"with load", 95, pastJob[0], false},
		{"beside a GPU job", 0, "7 a n1 1", false},
	} {
		ds := slurmRounds{n: 10, step: time.Minute, util: func(int) float64 { return c.util }}.dataset(t, []string{c.job})
		sameNumbers(ds)
		heartbeats(ds, 10)
		persistenced(ds, 10)
		for i := range ds.Telemetry {
			if r := &ds.Telemetry[i]; r.Type == telemetry.TypeGPUUsage {
				v := 9000.0
				r.FBUsedMiB = &v
			}
		}
		ix := newIndex(ds, DefaultConfig(), func(Layer) bool { return true })
		if got := ix.heldMemory(ix.daemons()); (got != "") != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}
