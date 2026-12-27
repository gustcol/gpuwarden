// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"slices"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func TestAssessUnmeasuredUsage(t *testing.T) {
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	request := 1
	pod := telemetry.Record{Type: telemetry.TypePod, Time: at, Node: "n1", Namespace: "team-a", Pod: "a", GPURequest: &request}
	usage := telemetry.Record{Type: telemetry.TypeGPUUsage, Time: at, Node: "n1", Namespace: "team-a", Pod: "a", GPU: "0", ZeroUnknown: true}
	c := Assess([]telemetry.Record{pod, usage}, DefaultConfig())
	if !slices.Equal(c.UsageUnknown, []string{"team-a/a"}) {
		t.Errorf("unknown %q", c.UsageUnknown)
	}
	if !slices.Equal(c.UsageBlind, []string{"n1"}) {
		t.Errorf("blind %q", c.UsageBlind)
	}
	other := usage
	other.ZeroUnknown, other.FBUsedMiB = false, new(float64)
	if c := Assess([]telemetry.Record{pod, usage, other}, DefaultConfig()); len(c.UsageBlind) != 0 {
		t.Errorf("a node with a value is not blind: %q", c.UsageBlind)
	}
	for _, id := range []string{IDUsageNoRequest, IDOtherNode, IDUnresolvedClaims} {
		if slices.Contains(c.Evaluated, id) {
			t.Errorf("%s counts as evaluated", id)
		}
	}
}
