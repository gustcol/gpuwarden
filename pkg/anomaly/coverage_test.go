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
