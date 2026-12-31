// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"runtime"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// How far the host view covers is read from the records where they are. A
// copy of the states of pods that cannot be read would be as large as they
// are, and a tenant chooses how many there are.
func TestHostViewCopiesNoRecords(t *testing.T) {
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	d := NewDataset()
	for range 20000 {
		d.addRecord(TRec{Record: telemetry.Record{Type: telemetry.TypeSourceState, Source: telemetry.SourceProc,
			State: telemetry.StatePartial, Time: at, Node: "n1", Namespace: "team", Pod: "a", UnreadableProcesses: 2}})
		d.addRecord(TRec{Record: telemetry.Record{Type: telemetry.TypeGPUProcess, Time: at, Node: "n2"}})
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	view := d.hostView()
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
		t.Errorf("%d bytes for the view", n)
	}
	if g := view.Gaps(); g.Rounds != 1 || g.MaxUnreadable != 2 || len(g.Pods) != 1 || view.NoStateNote() == "" {
		t.Errorf("gaps %+v, note %q", g, view.NoStateNote())
	}
}
