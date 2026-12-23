// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestNFSReportMatchesSchema(t *testing.T) {
	rs, err := rules.DefaultNFS()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.NFSFromDir("../../test/fixtures/nfs/bad")
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformNFS, NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data, err := report.Marshal(report.Build(report.Input{
		Version: "test", SourceType: "dir", SourceLoc: "test/fixtures/nfs/bad",
		Platform: rules.PlatformNFS, PlatformSource: "flag", Skips: rules.AllSkips(rs, res.Resources, opts),
		Started: at, Finished: at.Add(time.Second),
		Rules: rs, Resources: len(res.Resources), Findings: rules.EvaluateWith(rs, res.Resources, opts),
	}))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	var doc any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, msg := range validate(schema, schema, doc, "report") {
		t.Error(msg)
	}
}
