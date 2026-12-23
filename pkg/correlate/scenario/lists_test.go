// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// analyze runs a list scenario without and with its list file.
func analyze(t *testing.T, name string, seed int64) (without, with correlate.Report) {
	t.Helper()
	o, err := Generate(Options{Name: name, Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	ds, err := o.Dataset()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "lists.yaml")
	if err := os.WriteFile(p, []byte(o.Lists), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := correlate.DefaultConfig()
	cfg.PlatformTenants, cfg.SlurmNodes = o.Labels.PlatformTenants, o.Labels.SlurmNodes
	without = correlate.Analyze(ds, cfg)
	if cfg.Lists, err = lists.Load(p); err != nil {
		t.Fatal(err)
	}
	return without, correlate.Analyze(ds, cfg)
}

func about(rep correlate.Report, id, tenant string) (out []correlate.Finding) {
	for _, f := range rep.Findings {
		if f.ID == id && f.Entities.Tenant == tenant {
			out = append(out, f)
		}
	}
	return out
}

func fromList(fs []correlate.Finding, list string) bool {
	for _, f := range fs {
		for _, e := range f.Evidence {
			if strings.Contains(e.Reason, "operator's "+list+" list") {
				return true
			}
		}
	}
	return false
}

func TestListScenarios(t *testing.T) {
	t.Parallel()
	for _, seed := range []int64{1, 2, 3} {
		for name, list := range map[string]string{"list-pool": "pool", "list-process": "process"} {
			without, with := analyze(t, name, seed)
			before, after := about(without, correlate.IDHiddenMiner, "tenant-f"), about(with, correlate.IDHiddenMiner, "tenant-f")
			if len(before) != 0 || !fromList(after, list) {
				t.Errorf("%s seed %d: %+v then %+v", name, seed, before, after)
			}
			for _, f := range after {
				if f.Severity != anomaly.Low {
					t.Errorf("%s seed %d: one list alone rated %s", name, seed, f.Severity)
				}
			}
		}

		// The lists miss a renamed miner with an unlisted pool. The other
		// rules see it as before.
		without, with := analyze(t, "list-renamed", seed)
		fs := about(with, correlate.IDHiddenMiner, "tenant-f")
		if len(fs) == 0 || len(fs) != len(about(without, correlate.IDHiddenMiner, "tenant-f")) || fromList(fs, "pool") || fromList(fs, "process") {
			t.Errorf("list-renamed seed %d: %+v", seed, fs)
		}

		_, with = analyze(t, "share-over-under", seed)
		if len(about(with, correlate.IDOverShare, "tenant-f")) != 1 || len(about(with, correlate.IDOverShare, "tenant-g")) != 0 {
			t.Errorf("share-over-under seed %d: %+v", seed, with.Findings)
		}
		if s := status(with); s.Status != correlate.StatusEvaluated {
			t.Errorf("share-over-under seed %d: %+v", seed, s)
		}

		_, with = analyze(t, "share-gap", seed)
		if len(about(with, correlate.IDOverShare, "tenant-f")) != 1 || len(about(with, correlate.IDOverShare, "tenant-g")) != 0 {
			t.Errorf("share-gap seed %d: %+v", seed, with.Findings)
		}
		if s := status(with); s.Status != correlate.StatusDegraded || !strings.Contains(s.Reason, "not judged (tenant-g)") {
			t.Errorf("share-gap seed %d: %+v", seed, s)
		}
	}
}

func status(rep correlate.Report) correlate.RuleStatus {
	for _, r := range rep.Rules {
		if r.ID == correlate.IDOverShare {
			return r
		}
	}
	return correlate.RuleStatus{}
}
