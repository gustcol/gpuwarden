// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"slices"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func TestAssess(t *testing.T) {
	cfg := DefaultConfig()
	one, pid, fb := 1, 7, 100.0
	var full []telemetry.Record
	for i := 0; i <= cfg.MinSamples; i++ {
		at := time.Unix(int64(1000+15*i), 0).UTC()
		full = append(full,
			telemetry.Record{Type: telemetry.TypePod, Time: at, Node: "n", Namespace: "a", Pod: "p", GPURequest: &one},
			telemetry.Record{Type: telemetry.TypeGPUUsage, Time: at, Node: "n", Namespace: "a", Pod: "p", FBUsedMiB: &fb},
			telemetry.Record{Type: telemetry.TypeGPUProcess, Time: at, Node: "n", Namespace: "a", Pod: "p", PID: &pid})
	}
	c := Assess(full, cfg)
	if len(c.NotEvaluated)+len(c.Partial) != 0 || len(c.Evaluated) != 7 {
		t.Errorf("full data: %+v", c)
	}

	without := func(kind string) []telemetry.Record {
		return slices.DeleteFunc(slices.Clone(full), func(r telemetry.Record) bool { return r.Type == kind })
	}
	c = Assess(without(telemetry.TypeGPUUsage), cfg)
	for _, id := range []string{IDUsageNoRequest, IDSpike, IDRise, IDOtherNode} {
		if !slices.Contains(c.NotEvaluated, id) {
			t.Errorf("no usage: %s not listed: %+v", id, c)
		}
	}
	c = Assess(without(telemetry.TypePod), cfg)
	for _, id := range []string{IDUsageNoRequest, IDProcessNoRequest, IDOtherNode, IDUnresolvedClaims} {
		if !slices.Contains(c.NotEvaluated, id) {
			t.Errorf("no inventory: %s not listed: %+v", id, c)
		}
	}
	// A node with a GPU pod and no usage records: the DCGM source is down there.
	silent := append(slices.Clone(full), telemetry.Record{Type: telemetry.TypePod, Time: time.Unix(1000, 0), Node: "m", Namespace: "a", Pod: "q", GPURequest: &one})
	if c = Assess(silent, cfg); !slices.Contains(c.Partial, IDUsageNoRequest) {
		t.Errorf("silent node: %+v", c)
	}
}

// rounds builds a recording of one node with one GPU pod, one record of each
// kind per round. keep drops records, to stop a source partway.
func rounds(node string, n int, keep func(round int, typ string) bool) []telemetry.Record {
	one, pid, fb := 1, 7, 2000.0
	var out []telemetry.Record
	for i := range n {
		at := time.Unix(int64(100000+15*i), 0).UTC()
		for _, r := range []telemetry.Record{
			{Type: telemetry.TypePod, Time: at, Node: node, Namespace: "a", Pod: "p", GPURequest: &one},
			{Type: telemetry.TypeGPUUsage, Time: at, Node: node, Namespace: "a", Pod: "p", FBUsedMiB: &fb},
			{Type: telemetry.TypeGPUProcess, Time: at, Node: node, Namespace: "a", Pod: "p", PID: &pid},
		} {
			if keep == nil || keep(i, r.Type) {
				out = append(out, r)
			}
		}
	}
	return out
}

func TestAssessSourceThatStopsPartway(t *testing.T) {
	cfg := DefaultConfig()
	const n = 200
	stop := func(typ string, from, to int) []telemetry.Record {
		return rounds("n", n, func(i int, k string) bool { return k != typ || i < from || i >= to })
	}
	usageRules := []string{IDUsageNoRequest, IDSpike, IDRise, IDOtherNode}
	procRules := []string{IDProcessNoRequest, IDUnknownHolder}

	c := Assess(stop(telemetry.TypeGPUUsage, 100, n), cfg)
	for _, id := range usageRules {
		if !slices.Contains(c.Partial, id) {
			t.Errorf("DCGM stopped: %s not partial: %+v", id, c)
		}
	}
	c = Assess(stop(telemetry.TypeGPUProcess, 100, n), cfg)
	for _, id := range procRules {
		if !slices.Contains(c.Partial, id) {
			t.Errorf("process records stopped: %s not partial: %+v", id, c)
		}
	}
	// A whole node goes quiet while another goes on.
	both := append(rounds("n", n, nil), rounds("m", 100, nil)...)
	if c = Assess(both, cfg); len(c.Partial) != 7 {
		t.Errorf("a node stopped: %+v", c)
	}
	// Tolerated: a pod starting up, a short hiccup, at either end.
	for name, recs := range map[string][]telemetry.Record{
		"startup": stop(telemetry.TypeGPUUsage, 0, GapRounds),
		"hiccup":  stop(telemetry.TypeGPUUsage, 100, 100+GapRounds),
		"process": stop(telemetry.TypeGPUProcess, 100, 100+GapRounds),
		"tail":    stop(telemetry.TypeGPUUsage, n-GapRounds, n),
		"nodes":   append(rounds("n", n, nil), rounds("m", n-GapRounds, nil)...),
	} {
		if c = Assess(recs, cfg); len(c.Partial)+len(c.NotEvaluated) != 0 {
			t.Errorf("%s: %+v", name, c)
		}
	}
}
