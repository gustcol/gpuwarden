// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// The injected miners are found. Steady honest work does not reach medium once
// its tracker is named.
func TestGPUMinerScenarios(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"s2-obvious", "list-dips", "benign-steady"} {
		for seed := int64(1); seed <= 3; seed++ {
			o, err := Generate(Options{Name: name, Seed: seed})
			if err != nil {
				t.Fatal(err)
			}
			ds, err := o.Dataset()
			if err != nil {
				t.Fatal(err)
			}
			cfg := correlate.DefaultConfig()
			cfg.PlatformTenants, cfg.SlurmNodes = o.Labels.PlatformTenants, o.Labels.SlurmNodes
			cfg.KnownPeers = o.Labels.Trackers
			if o.Lists != "" {
				p := filepath.Join(t.TempDir(), "lists.yaml")
				if err := os.WriteFile(p, []byte(o.Lists), 0o600); err != nil {
					t.Fatal(err)
				}
				if cfg.Lists, err = lists.Load(p); err != nil {
					t.Fatal(err)
				}
			}
			alarm, honest := false, 0
			for _, f := range correlate.Analyze(ds, cfg).Findings {
				if f.ID != correlate.IDHiddenMiner || f.Severity.Rank() < 2 {
					continue
				}
				if f.Entities.Pod == o.Labels.Pod && o.Labels.Pod != "" {
					alarm = true
				} else {
					honest++
				}
			}
			if honest > 0 {
				t.Errorf("%s seed %d: %d alarm(s) on honest work", name, seed, honest)
			}
			if o.Labels.Kind == KindAttack && !alarm {
				t.Errorf("%s seed %d: the miner raised no alarm", name, seed)
			}
		}
	}
}
