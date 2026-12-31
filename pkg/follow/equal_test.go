// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package follow_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// synthetic names the recording of gpuwarden's telemetry generator, with its
// four kinds of injected anomaly.
const synthetic = "synthetic"

// When the window holds a whole recording, the last tick gives the findings of
// a run over the file, field for field: the records are kept and passed on in
// another way than a batch run reads them. FOLLOW_SEEDS=301,302 and
// FOLLOW_SCENARIOS=all widen the test.
func TestSameFindingsAsBatch(t *testing.T) {
	seeds, names := []string{"1"}, []string{"s3-obvious", "s3-slow", "s2-obvious", "fault-agent-restart", synthetic}
	if v := os.Getenv("FOLLOW_SEEDS"); v != "" {
		seeds = strings.Split(v, ",")
	}
	if os.Getenv("FOLLOW_SCENARIOS") == "all" {
		names = append(scenario.Names(), synthetic)
	}
	total := 0
	for _, name := range names {
		for _, s := range seeds {
			seed, err := strconv.Atoi(s)
			if err != nil {
				t.Fatal(err)
			}
			n, diff := replayWhole(t, name, seed)
			total += n
			if diff != "" {
				t.Errorf("%s seed %d: %s", name, seed, diff)
			}
		}
	}
	t.Logf("%d scenarios, %d seeds, %d findings compared", len(names), len(seeds), total)
	if total == 0 {
		t.Error("no finding was compared")
	}
}

func replayWhole(t *testing.T, name string, seed int) (int, string) {
	t.Helper()
	var recs []telemetry.Record
	if name == synthetic {
		opts := telemetry.SynthOptions{Seed: int64(seed)}
		for i, kind := range []string{telemetry.InjectUsageNoRequest, telemetry.InjectProcessNoRequest, telemetry.InjectSpike, telemetry.InjectOtherNode} {
			opts.Inject = append(opts.Inject, telemetry.Injection{Kind: kind, Tenant: i % 3, Tick: 900 + 100*i, Duration: 5})
		}
		recs = telemetry.Synthetic(opts)
	} else {
		o, err := scenario.Generate(scenario.Options{Name: name, Seed: int64(seed)})
		if err != nil {
			t.Fatal(err)
		}
		recs = slices.Clone(o.Telemetry)
	}
	slices.SortStableFunc(recs, func(a, b telemetry.Record) int { return a.Time.Compare(b.Time) })
	// A later heartbeat of each node, so that all its records can be judged.
	later := recs[len(recs)-1].Time.Add(time.Minute)
	nodes := map[string]bool{}
	for _, r := range recs {
		nodes[r.Node] = true
	}
	for node := range nodes {
		recs = append(recs, telemetry.Record{SchemaVersion: telemetry.SchemaVersion, Type: telemetry.TypeHeartbeat, Source: "agent", Time: later, Node: node})
	}
	var whole bytes.Buffer
	enc := json.NewEncoder(&whole)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
	want := batch(t, whole.String())
	opt := options()
	opt.Window, opt.Lateness, opt.MaxRecords = 1000*time.Hour, 0, 10_000_000
	f := resumed(t, opt)
	data := whole.Bytes()
	for len(data) > 0 {
		n := min(len(data), 1<<16+1)
		f.Feed(0, data[:n], later)
		data = data[n:]
		if len(data)%7 == 0 {
			f.Tick(later)
		}
	}
	res := f.Tick(later)
	got := findings(t, res.Report.Findings)
	if w := findings(t, want); got != w {
		return len(want), fmt.Sprintf("got\n%.1500s\nwant\n%.1500s", got, w)
	}
	return len(want), ""
}
