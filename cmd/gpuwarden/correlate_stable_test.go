// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
)

// The same input gives the same text, JSON and OCSF output, byte for byte.
func TestCorrelateOutputIsStable(t *testing.T) {
	for _, name := range scenario.Names() {
		// benign-training is where the order was seen to change.
		runs := 3
		if name == "benign-training" {
			runs = 20
		}
		out, err := scenario.Generate(scenario.Options{Name: name, Seed: 9101})
		if err != nil {
			t.Fatal(err)
		}
		cfg := correlate.DefaultConfig()
		cfg.PlatformTenants, cfg.SlurmNodes, cfg.HostAllow = out.Labels.PlatformTenants, out.Labels.SlurmNodes, out.Labels.HostAllow
		first := map[string]string{}
		for i := range runs {
			ds, err := out.Dataset()
			if err != nil {
				t.Fatal(err)
			}
			rep := correlate.Analyze(ds, cfg)
			var text, doc bytes.Buffer
			printCorrelate(&text, rep)
			if err := writeCorrelateJSON(&doc, correlateJSON{Report: rep}); err != nil {
				t.Fatal(err)
			}
			events, err := ocsf.Correlate(rep, ocsf.Run{Version: "test", At: time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)})
			if err != nil {
				t.Fatal(err)
			}
			for format, got := range map[string]string{"text": text.String(), "JSON": doc.String(), "OCSF": string(events)} {
				if i == 0 {
					first[format] = got
				} else if got != first[format] {
					a, b := firstDifference(first[format], got)
					t.Errorf("%s: %s output of run %d differs:\n%s\n%s", name, format, i+1, a, b)
					return
				}
			}
		}
	}
}

func firstDifference(a, b string) (string, string) {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	cut := func(s string) string { return s[max(0, i-300):min(len(s), i+300)] }
	return cut(a), cut(b)
}
