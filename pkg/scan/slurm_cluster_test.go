// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

// A Slurm cluster in the input adds the Slurm rules to what a scan runs and
// lists, and a declared Slurm namespace reaches the rules.
func TestSlurmOnKubernetes(t *testing.T) {
	data, err := os.ReadFile("../rules/testdata/slinky/default.yaml")
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), scan.Input{Manifests: []scan.Manifest{{Name: "slinky.yaml", Data: data}}},
		scan.Options{SlurmNamespaces: []string{"slurm"}})
	if err != nil && !errors.Is(err, scan.ErrIncomplete) {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, f := range res.Findings {
		found[f.RuleID+" "+f.Object.Kind+" "+f.Object.Namespace+"/"+f.Object.Name] = true
	}
	if !found["GPW-102 Controller slurm/slurm"] || found["GPW-011 Namespace /slurm"] {
		t.Errorf("findings: %v", found)
	}
	quieted := false
	for _, q := range res.SlurmQuieted {
		quieted = quieted || q.RuleID == "GPW-011" && q.Name == "slurm"
	}
	if !quieted {
		t.Errorf("GPW-011 on namespace slurm is not listed as quieted: %+v", res.SlurmQuieted)
	}
	listed := false
	for _, r := range res.Rules {
		listed = listed || r.ID == "GPW-102"
	}
	if !listed {
		t.Error("GPW-102 is not listed")
	}
}
