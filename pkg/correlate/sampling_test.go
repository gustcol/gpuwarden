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

// A sampled record holds about one byte in N of what was sent, so the limit
// for a "small" flow of XLR-002 has to allow for that.
func TestBeaconSizeOfSampledFlows(t *testing.T) {
	n := func(v int64) *int64 { return &v }
	beacons := func(bytes int64, sampling *int64) int {
		w := &world{}
		for i := range 30 {
			w.flow(i, "gpu-node-0", "tenant-a", "train-0", bytes, func(f *Flow) { f.Sampling = sampling })
		}
		return len(findings(run(t, w.ds(t)), IDHiddenMiner))
	}
	const small, big = 4 << 10, 600 << 10
	for _, c := range []struct {
		name     string
		bytes    int64
		sampling *int64
		found    int
	}{
		{"not stated", big, nil, 1}, {"every packet", big, n(1), 1}, {"unknown", big, n(0), 1},
		{"sampled, large before sampling", big, n(50), 0}, {"sampled, small", small, n(50), 1},
		{"huge interval", 1 << 50, n(1 << 30), 0},
	} {
		if got := beacons(c.bytes, c.sampling); got != c.found {
			t.Errorf("%s: %d findings, want %d", c.name, got, c.found)
		}
	}
}
