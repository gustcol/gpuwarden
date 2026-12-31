// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import "testing"

// The heartbeats that cannot be read come last, and are counted for XLR-040.
func TestAdoptCountsUnreadableHeartbeats(t *testing.T) {
	d := NewDataset()
	d.Adopt([]string{"a"}, make([]TRec, 5), [Parts]int{1, 1, 1, 2}, 0)
	if d.badBeats != 2 || len(d.Telemetry) != 1 || len(d.States) != 1 || len(d.Beats) != 1 {
		t.Errorf("%d bad heartbeats, %d, %d, %d records", d.badBeats, len(d.Telemetry), len(d.States), len(d.Beats))
	}
}
