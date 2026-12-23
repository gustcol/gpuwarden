// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
)

// The network layer may be sampled or converted only in part. Every rule
// that reads it has to say so, and nothing else changes.
func TestFlowSamplingAndPartialDegrade(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	cases := []struct {
		name     string
		sampling *int64
		partial  bool
		want     string // part of the reason; "" means no note about the flows
	}{
		{"not stated", nil, false, ""},
		{"every packet", n(1), false, ""},
		{"sampled", n(50), false, "sampled (up to 1 in 50)"},
		{"unknown", n(0), false, "do not say whether they were sampled"},
		{"partial", n(1), true, "could not be used"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := &world{}
			w.pod(0, 120, "gpu-node-0", "tenant-a", "train-0", 2)
			w.usage(0, 120, "gpu-node-0", "tenant-a", "train-0", bumpy)
			w.proc(0, 120, "gpu-node-0", "tenant-a", "train-0", "python")
			for i := 0; i < 120; i += 10 {
				w.flow(i, "gpu-node-0", "tenant-a", "train-0", 2<<30, func(f *Flow) {
					f.Sampling, f.Partial = c.sampling, c.partial
				})
			}
			rep := run(t, w.ds(t))
			for _, id := range []string{IDHiddenMiner, IDOutflow, IDCrossTenant, IDTelemetry} {
				st := status(rep, id)
				has := strings.Contains(st.Reason, "flow record(s)")
				if c.want == "" && has {
					t.Errorf("%s: unexpected note: %s", id, st.Reason)
				}
				if c.want != "" && (st.Status != StatusDegraded || !strings.Contains(st.Reason, c.want)) {
					t.Errorf("%s: status %s, reason %q, want %q", id, st.Status, st.Reason, c.want)
				}
			}
			if s := status(rep, IDOutsideJob); strings.Contains(s.Reason, "flow record(s)") {
				t.Errorf("XLR-001 does not read the network layer: %s", s.Reason)
			}
			// What was seen is still reported: sampled bytes are a lower bound.
			if len(findings(rep, IDOutflow)) == 0 {
				t.Error("no XLR-003 finding")
			}
		})
	}
}

func TestReadFlowsSamplingRange(t *testing.T) {
	line := `{"schemaVersion":"1","type":"flow","time":"2026-03-02T06:00:00Z","node":"n","peerScope":"external","bytesOut":1,"bytesIn":0,"sampling":`
	for _, ok := range []string{"0", "1", "400"} {
		fs, err := ReadFlows(strings.NewReader(line+ok+"}\n"), 0)
		if err != nil || fs[0].Sampling == nil {
			t.Errorf("sampling %s: %v", ok, err)
		}
	}
	for _, bad := range []string{"-1", "1.5", "4294967296"} {
		if _, err := ReadFlows(strings.NewReader(line+bad+"}\n"), 0); err == nil {
			t.Errorf("sampling %s was accepted", bad)
		}
	}
}
