// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// Jobs one after another keep a GPU busy: the load is seen, stays low, and no
// single job is named for it.
func TestSlurmChain(t *testing.T) {
	t.Parallel()
	for name, tenant := range map[string]string{"benign-slurm-chain": "acct-carol", "benign-slurm-queue": ""} {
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
			flat := 0
			rep := correlate.Analyze(ds, cfg)
			// One tenant's jobs are only named in the note on flat load.
			if tenant != "" {
				flat = strings.Count(flatNote(rep), "tenant "+tenant+" on GPU ")
			}
			for _, f := range rep.Findings {
				if f.Entities.Node != "slurm-node-1" {
					continue
				}
				if f.Severity != "low" {
					t.Errorf("%s seed %d: %s %s", name, seed, f.ID, f.Severity)
				}
				for _, e := range f.Evidence {
					if e.Layer == correlate.GPU && strings.Contains(e.Reason, "flat") {
						flat++
						if f.Entities.Job != "" || f.Entities.Tenant != tenant || !strings.Contains(strings.Join(f.Notes, "\n"), "no single job is named") {
							t.Errorf("%s seed %d: job %q tenant %q notes %v", name, seed, f.Entities.Job, f.Entities.Tenant, f.Notes)
						}
					}
				}
			}
			if flat != 1 {
				t.Errorf("%s seed %d: %d flat loads, want 1", name, seed, flat)
			}
		}
	}
}

// XLR-002 judges the flat load of a Slurm job, and an alarm needs a listed
// flow of the same job next to it.
func TestSlurmLoad(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		layer correlate.Layer // taken out, "" for none
		job   int             // findings that name the job with the GPU layer
		alarm bool
	}{
		{name: "benign-slurm-steady", job: 1},
		{name: "s2-slurm", job: 1},
		{name: "list-slurm-pool", job: 1, alarm: true},
		{name: "list-slurm-pool", layer: correlate.GPU},
	}
	for _, c := range cases {
		for seed := int64(1); seed <= 3; seed++ {
			o, err := Generate(Options{Name: c.name, Seed: seed})
			if err != nil {
				t.Fatal(err)
			}
			ds, err := o.Dataset()
			if err != nil {
				t.Fatal(err)
			}
			cfg := correlate.DefaultConfig()
			cfg.PlatformTenants, cfg.SlurmNodes = o.Labels.PlatformTenants, o.Labels.SlurmNodes
			if o.Lists != "" {
				p := filepath.Join(t.TempDir(), "lists.yaml")
				if err := os.WriteFile(p, []byte(o.Lists), 0o600); err != nil {
					t.Fatal(err)
				}
				if cfg.Lists, err = lists.Load(p); err != nil {
					t.Fatal(err)
				}
			}
			if c.layer != "" {
				ds = ds.Without(c.layer)
			}
			job, alarm, beside := 0, false, false
			rep := correlate.Analyze(ds, cfg)
			// Flat load of a job alone is a note, not a finding.
			if strings.Contains(flatNote(rep), "of tenant acct-c on GPU 1 of slurm-node-1") {
				job++
			}
			for _, f := range rep.Findings {
				if f.ID != correlate.IDHiddenMiner || f.Entities.Node != "slurm-node-1" {
					continue
				}
				// The beacon's finding says which job was there, and names nobody.
				beside = beside || f.Entities.Job == "" && f.Entities.Tenant == "" &&
					strings.Contains(strings.Join(f.Notes, "\n"), "held slurm-node-1 in that period")
				alarm = alarm || f.Severity != "low"
				for _, e := range f.Evidence {
					if e.Layer == correlate.GPU && f.Entities.Tenant == "acct-c" && f.Entities.GPU == "1" &&
						strings.Contains(e.Reason, "flat") {
						job++
					}
				}
			}
			if job != c.job || alarm != c.alarm {
				t.Errorf("%s seed %d without %q: %d findings of the job and alarm %v, want %d and %v", c.name, seed, c.layer, job, alarm, c.job, c.alarm)
			}
			if c.name == "s2-slurm" && !beside {
				t.Errorf("seed %d: no finding of the node says which job was there", seed)
			}
		}
	}
}

// flatNote is the note of XLR-002 on flat load of jobs.
func flatNote(rep correlate.Report) string {
	for _, r := range rep.Rules {
		for _, n := range r.Notes {
			if r.ID == correlate.IDHiddenMiner && strings.HasPrefix(n, "GPU load stayed high and flat") {
				return n
			}
		}
	}
	return ""
}
