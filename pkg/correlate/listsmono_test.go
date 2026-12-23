// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// keeps reports whether a finding made without lists is still there with them.
func keeps(before, after correlate.Finding) bool {
	e, a := before.Entities, after.Entities
	if before.ID != after.ID || e.Node != a.Node || e.Namespace != a.Namespace || e.Pod != a.Pod || e.Job != a.Job ||
		(e.Peer != "" && e.Peer != a.Peer) || (e.Process != "" && e.Process != a.Process) {
		return false
	}
	if after.Severity.Rank() < before.Severity.Rank() || after.Confidence < before.Confidence ||
		after.Window.Start.After(before.Window.Start) || after.Window.End.Before(before.Window.End) {
		return false
	}
	for _, ev := range before.Evidence {
		if !slices.ContainsFunc(after.Evidence, func(x correlate.Evidence) bool { return reflect.DeepEqual(x, ev) }) {
			return false
		}
	}
	return true
}

// A list that names much of what runs in the recordings must add to the
// report and take nothing away from it.
func TestListsOnlyAddOnEveryScenario(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "lists.yaml")
	body := "pools: [203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24, \"0.0.0.0/0:29500\"]\nprocesses: [xmrig, python3, solver, tritonserver]\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := lists.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range scenario.All {
		t.Run(info.Name, func(t *testing.T) {
			t.Parallel()
			o, err := scenario.Generate(scenario.Options{Name: info.Name, Seed: 1})
			if err != nil {
				t.Fatal(err)
			}
			ds, err := o.Dataset()
			if err != nil {
				t.Fatal(err)
			}
			cfg := correlate.DefaultConfig()
			cfg.PlatformTenants, cfg.SlurmNodes = o.Labels.PlatformTenants, o.Labels.SlurmNodes
			before := correlate.Analyze(ds, cfg)
			cfg.Lists = l
			after := correlate.Analyze(ds, cfg)
			for _, f := range before.Findings {
				if !slices.ContainsFunc(after.Findings, func(g correlate.Finding) bool { return keeps(f, g) }) {
					t.Errorf("lost or lowered: %+v", f)
				}
			}
		})
	}
}
