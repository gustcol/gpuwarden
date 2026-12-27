// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A round with a cut pod list: the listed pod "seen" uses a GPU without asking
// for one, and tenant t's pod "far" is not reached.
func cutRecords(at int, cut bool) []telemetry.Record {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC).Add(time.Duration(at) * time.Minute)
	zero, one, fb := 0, 1, 9000.0
	out := []telemetry.Record{
		{Type: telemetry.TypePod, Source: telemetry.SourceKube, Namespace: "a", Pod: "seen", PodUID: "u-seen", GPURequest: &zero},
		{Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM, Namespace: "a", Pod: "seen", FBUsedMiB: &fb, GPUUtilPercent: &fb},
		{Type: telemetry.TypeGPUUsage, Source: telemetry.SourceDCGM, Namespace: "t", Pod: "far", GPU: "1", FBUsedMiB: &fb, GPUUtilPercent: &fb},
		{Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, PodUID: "u-far", Devices: []string{"/dev/nvidia0"}},
	}
	if cut {
		out = append(out, telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceKube, State: telemetry.StatePartial, PodListCut: true})
	} else {
		// The agent names the pod of a process it finds in the list.
		out[3].Namespace, out[3].Pod = "t", "far"
		out = append(out, telemetry.Record{Type: telemetry.TypePod, Source: telemetry.SourceKube, Namespace: "t", Pod: "far", PodUID: "u-far", GPURequest: &one})
	}
	for i := range out {
		out[i].Node, out[i].Time = "n1", now
	}
	return out
}

func TestCutPodListProvesNoAbsence(t *testing.T) {
	ids := func(recs []telemetry.Record) []string {
		var out []string
		for _, f := range Analyze(recs, DefaultConfig()) {
			out = append(out, f.ID+" "+f.Namespace+"/"+f.Pod)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	// All rounds cut: the pod that was read is judged, the other one is not.
	all := append(cutRecords(0, true), cutRecords(1, true)...)
	if got := ids(all); !slices.Equal(got, []string{"ANM-001 a/seen"}) {
		t.Errorf("all cut: %v", got)
	}
	notes := Unjudged(all)
	if len(notes) != 1 || !strings.Contains(notes[0], "on n1 from 2026-03-01T12:00:00Z to 2026-03-01T12:01:00Z") ||
		!strings.Contains(notes[0], "t/far") || !strings.Contains(notes[0], "with UID u-far") {
		t.Errorf("%q", notes)
	}
	c := Assess(all, DefaultConfig())
	for _, id := range []string{IDOtherNode, IDUnknownHolder} {
		if !slices.Contains(c.Partial, id) && !slices.Contains(c.NotEvaluated, id) {
			t.Errorf("%s is not said to be partial: %+v", id, c)
		}
	}
	// A whole round before or after says what the pod is.
	for _, recs := range [][]telemetry.Record{
		append(cutRecords(0, false), cutRecords(1, true)...),
		append(cutRecords(0, true), cutRecords(1, false)...),
	} {
		if got := ids(recs); !slices.Equal(got, []string{"ANM-001 a/seen"}) || len(Unjudged(recs)) != 0 {
			t.Errorf("next to a whole round: %v, %q", got, Unjudged(recs))
		}
	}
	// A pod that a whole round does not have is still found.
	whole := cutRecords(0, true)
	whole = whole[:len(whole)-1]
	got := ids(append(whole, cutRecords(1, true)...))
	for _, want := range []string{"ANM-005 t/far", "ANM-006 /"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s in %v", want, got)
		}
	}
}
