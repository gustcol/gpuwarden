// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/follow"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// The synthetic recordings, replayed by their own clock, raise findings for
// the subjects a run over the whole file reports, and no others.
func TestScenarioReplay(t *testing.T) {
	found := 0
	for _, name := range []string{"s3-obvious", "s2-obvious", "benign-training", "fault-agent-restart", "s7-obvious"} {
		o, err := scenario.Generate(scenario.Options{Name: name, Seed: 1})
		if err != nil {
			t.Fatal(err)
		}
		recs := slices.Clone(o.Telemetry)
		slices.SortStableFunc(recs, func(a, b telemetry.Record) int { return a.Time.Compare(b.Time) })
		var whole bytes.Buffer
		enc := json.NewEncoder(&whole)
		for _, r := range recs {
			if err := enc.Encode(r); err != nil {
				t.Fatal(err)
			}
		}
		subject := func(x correlate.Finding) string {
			return x.Entities.Node + " " + x.Entities.Namespace + "/" + x.Entities.Pod
		}
		want := map[string]bool{}
		for _, x := range batch(t, whole.String()) {
			want[subject(x)] = true
		}
		f := follow.New(options(), []string{"agent.jsonl"})
		got := map[string]bool{}
		var piece bytes.Buffer
		enc = json.NewEncoder(&piece)
		next := recs[0].Time.Add(time.Minute)
		tick := func() {
			f.Feed(0, piece.Bytes(), next)
			piece.Reset()
			for _, c := range f.Tick(next).Changes {
				if c.Kind == "raised" {
					got[subject(c.Finding)] = true
				}
			}
		}
		for _, r := range recs {
			for r.Time.After(next) {
				tick()
				next = next.Add(time.Minute)
			}
			if err := enc.Encode(r); err != nil {
				t.Fatal(err)
			}
		}
		for range 5 {
			tick()
			next = next.Add(time.Minute)
		}
		found += len(want)
		if !maps.Equal(got, want) {
			t.Errorf("%s: raised %q, the whole file gives %q", name, strings.Join(slices.Sorted(maps.Keys(got)), ", "), strings.Join(slices.Sorted(maps.Keys(want)), ", "))
		}
	}
	if found == 0 {
		t.Error("no scenario gave a finding")
	}
}
