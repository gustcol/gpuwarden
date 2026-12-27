// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
)

func dump(t *testing.T, o Output) string {
	t.Helper()
	b, err := json.Marshal(struct {
		T any
		F any
		S string
		L Labels
	}{o.Telemetry, o.Flows, o.Sacct, o.Labels})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestGenerateIsDeterministic(t *testing.T) {
	t.Parallel()
	a, err := Generate(Options{Name: "s2-obvious", Seed: 3})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Generate(Options{Name: "s2-obvious", Seed: 3})
	c, _ := Generate(Options{Name: "s2-obvious", Seed: 4})
	if dump(t, a) != dump(t, b) {
		t.Error("the same seed gave two different recordings")
	}
	if dump(t, a) == dump(t, c) {
		t.Error("two seeds gave the same recording")
	}
}

// Every scenario must produce input the readers accept, with all four layers
// present, and labels that match its kind.
func TestEveryScenarioIsReadable(t *testing.T) {
	t.Parallel()
	for _, info := range All {
		t.Run(info.Name, func(t *testing.T) {
			t.Parallel()
			o, err := Generate(Options{Name: info.Name, Seed: 2})
			if err != nil {
				t.Fatal(err)
			}
			var tb, fb bytes.Buffer
			for _, r := range o.Telemetry {
				if err := json.NewEncoder(&tb).Encode(r); err != nil {
					t.Fatal(err)
				}
			}
			for _, f := range o.Flows {
				if err := json.NewEncoder(&fb).Encode(f); err != nil {
					t.Fatal(err)
				}
			}
			recs, err := correlate.ReadTelemetry(&tb, 0)
			if err != nil || len(recs) != len(o.Telemetry) {
				t.Fatalf("telemetry: %v, %d of %d", err, len(recs), len(o.Telemetry))
			}
			flows, err := correlate.ReadFlows(&fb, 0)
			if err != nil || len(flows) != len(o.Flows) {
				t.Fatalf("flows: %v, %d of %d", err, len(flows), len(o.Flows))
			}
			jobs, err := correlate.ReadSacct(strings.NewReader(o.Sacct), 0, time.UTC)
			if err != nil || len(jobs) != 4 && !strings.Contains(info.Name, "slurm") {
				t.Fatalf("sacct: %v, %d jobs", err, len(jobs))
			}
			ds, err := o.Dataset()
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range correlate.Layers {
				if st := ds.Status(l); st.Status != correlate.LayerPresent {
					t.Errorf("layer %s is %s", l, st.Status)
				}
			}
			l := o.Labels
			if l.Kind != info.Kind || l.GPUHours < 50 {
				t.Errorf("labels %+v", l)
			}
			if attack := info.Kind == KindAttack; attack != (l.Rule != "" && !l.Start.IsZero() && !l.End.Before(l.Start) && l.Node != "") {
				t.Errorf("attack=%v but labels are %+v", attack, l)
			}
		})
	}
}

func TestGenerateRejectsBadOptions(t *testing.T) {
	if _, err := Generate(Options{Name: "nope"}); err == nil {
		t.Error("want an error for an unknown scenario")
	}
	if _, err := Generate(Options{Name: "benign-idle", Ticks: 10}); err == nil {
		t.Error("want an error for a recording that is too short")
	}
}
