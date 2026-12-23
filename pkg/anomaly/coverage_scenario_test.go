// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly_test

import (
	"slices"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
)

// The recordings the correlate tool generates for ordinary days must not read
// as broken.
func TestAssessNormalRecordings(t *testing.T) {
	for _, name := range []string{"benign-idle", "benign-training", "benign-inference"} {
		o, err := scenario.Generate(scenario.Options{Name: name, Seed: 1})
		if err != nil {
			t.Fatal(err)
		}
		c := anomaly.Assess(o.Telemetry, anomaly.DefaultConfig())
		for _, id := range []string{anomaly.IDUsageNoRequest, anomaly.IDProcessNoRequest, anomaly.IDOtherNode, anomaly.IDUnknownHolder} {
			if !slices.Contains(c.Evaluated, id) {
				t.Errorf("%s: %s is not evaluated: %+v", name, id, c)
			}
		}
	}
}
