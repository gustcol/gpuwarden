// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

// A nightly export with -S and -E at midnight, run a few minutes later, holds
// jobs that ran on past either midnight. It is judged from S to E.
func TestNightlyExportIsJudgedUpToItsEnd(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", -120, 120)       // crosses S
	w.job("2", "a", "s1", 600, 900)        // inside
	w.job("3", "a", "s1", day-240, day+30) // crosses E
	w.span(0, day)
	fs, st := shareRun(t, w, "gpuShares:\n  tenants: {a: 1}\n")
	if len(fs) != 0 || st.Status != StatusEvaluated {
		t.Fatalf("within: %+v %+v", fs, st)
	}
	// 2 h, 5 h and 4 h of 2 GPUs each, nothing outside the day.
	fs, _ = shareRun(t, w, "gpuShares:\n  tenants: {a: 0.5}\n")
	if len(fs) != 1 || !strings.Contains(reasons(fs[0]), "22.0 GPU-hours between 2026-03-01T00:00:00Z and 2026-03-02T00:00:00Z") {
		t.Errorf("over: %+v", fs)
	}
}

// Nothing need happen near E for the export to reach it.
func TestQuietEndOfTheStatedPeriodIsCovered(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 600, 900)
	w.span(0, 24*60)
	if _, st := shareRun(t, w, "gpuShares:\n  tenants: {a: 1}\n"); st.Status != StatusEvaluated {
		t.Errorf("%+v", st)
	}
}

// sacct -E selects on the time a job became eligible, so a job that waited in
// the queue may start after E. It is pointed out, not refused, and nothing of
// it counts.
func TestJobThatStartsAfterTheStatedEnd(t *testing.T) {
	const day = 24 * 60
	w := &world{}
	w.job("1", "a", "s1", 0, day)
	w.job("7", "a", "s2", day+2, day+60)
	d := w.ds(t)
	end := Window{at(0), at(day)}
	if err := d.StateSacctSpan(end); err != nil {
		t.Fatal(err)
	}
	note := d.LateStart(end)
	for _, want := range []string{"job 7", "2026-03-02T00:02:00Z", "2026-03-02T00:00:00Z", "eligible"} {
		if !strings.Contains(note, want) {
			t.Errorf("%q lacks %q", note, want)
		}
	}
	w.span(0, day)
	fs, _ := shareRun(t, w, "gpuShares:\n  tenants: {a: 1}\n")
	if len(fs) != 1 || !strings.Contains(reasons(fs[0]), "48.0 GPU-hours") {
		t.Errorf("%+v", fs)
	}
	if n := d.LateStart(Window{at(0), at(day + 2)}); n != "" {
		t.Errorf("%q", n)
	}
}
