// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package evaluate

import (
	"bytes"
	"strings"
	"testing"
)

func cell(t *testing.T, res Result, variant, scenario string) Cell {
	t.Helper()
	for _, v := range res.Variants {
		if v.Name != variant {
			continue
		}
		for _, c := range v.Cells {
			if c.Scenario == scenario {
				return c
			}
		}
	}
	t.Fatalf("no cell %s / %s", variant, scenario)
	return Cell{}
}

// The scoring on a development seed: an obvious attack is an alarm, a slow
// one is a miss and is reported as one, and a variant that lacks a layer the
// rule needs says "not evaluated", not "clean".
func TestRunScoresDetectionsMissesAndAblation(t *testing.T) {
	t.Parallel()
	res, err := Run([]int64{1}, []string{"benign-idle", "fault-agent-outage", "s3-obvious", "s4-slow"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Variants) != 9 {
		t.Fatalf("%d variants, want 9", len(res.Variants))
	}
	full := res.Variants[0]
	if full.AttackRuns != 2 || full.DetectedMed != 1 || full.GPUHours < 100 {
		t.Errorf("full: %+v", full)
	}
	c := cell(t, res, "all four layers", "s3-obvious")
	if c.DetectedMed != 1 || c.Severities[0] != "high" || len(c.TTDSeconds) != 1 || c.TTDSeconds[0] > 600 {
		t.Errorf("s3-obvious: %+v", c)
	}
	if c := cell(t, res, "all four layers", "s4-slow"); c.DetectedLow != 0 || c.Severities[0] != "miss" {
		t.Errorf("s4-slow should be a miss: %+v", c)
	}
	// The agent outage is benign by label and looks like S7: it must count
	// as a false alarm, not be hidden.
	if c := cell(t, res, "all four layers", "fault-agent-outage"); c.FalseMed != 1 {
		t.Errorf("fault-agent-outage: %+v", c)
	}
	if c := cell(t, res, "without scheduler", "s3-obvious"); c.NotEvaluated != 1 || c.DetectedLow != 0 {
		t.Errorf("without scheduler: %+v", c)
	}
	for _, v := range res.Variants {
		if strings.HasSuffix(v.Name, " only") && (v.DetectedMed != 0 || v.FalseMed != 0) {
			t.Errorf("%s raised an alarm: %+v", v.Name, v)
		}
	}
	var b bytes.Buffer
	WriteText(&b, res)
	for _, want := range []string{"| s4-slow | attack | 1 | 0/1 | 0/1 | 1 miss |", "Best single layer", "| without host |"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, b.String())
		}
	}
}

func TestRunRejectsUnknownScenario(t *testing.T) {
	if _, err := Run([]int64{1}, []string{"nope"}); err == nil {
		t.Error("want an error")
	}
}
