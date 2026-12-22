// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The Slurm report has its own golden file. Update it with
// go test ./pkg/report -update, like the Kubernetes one.
func TestGoldenReportForSlurmBadFixtures(t *testing.T) {
	rs, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.SlurmFromDir("../../test/fixtures/slurm/bad")
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got, err := report.Marshal(report.Build(report.Input{
		Version: "test", SourceType: "dir", SourceLoc: "test/fixtures/slurm/bad",
		Platform: rules.PlatformSlurm, PlatformSource: "flag", Skips: rules.Skips(rs, opts),
		Started: at, Finished: at.Add(2 * time.Second),
		Rules: rs, Resources: len(res.Resources), Findings: rules.EvaluateWith(rs, res.Resources, opts),
	}))
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/slurm-bad.golden.json"
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("report differs from %s; run go test ./pkg/report -update if the change is intended", golden)
	}
}
