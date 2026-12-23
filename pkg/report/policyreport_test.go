// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// policyReports checks the output against one version of the CRD.
func policyReports(t *testing.T, r report.Report, o report.OpenReportsOptions, version string) []orDoc {
	t.Helper()
	data, err := report.PolicyReports(r, o)
	if err != nil {
		t.Fatal(err)
	}
	return readReports(t, data, "wgpolicyk8s.io/v1alpha2", map[string]map[string]any{
		"PolicyReport":        crdSchema(t, "wgpolicyk8s", "policyreports", version),
		"ClusterPolicyReport": crdSchema(t, "wgpolicyk8s", "clusterpolicyreports", version),
	})
}

func yamlDocs(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var out []map[string]any
	for {
		var d map[string]any
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatal(err)
		}
		out = append(out, d)
	}
}

// The two formats say the same things. Only the API group, the kind names and
// the top level source differ, which PolicyReport v1alpha2 does not have. So
// what the OpenReports tests prove about incomplete scans, skipped rules, size
// limits, names and cluster text holds here too.
func TestPolicyReportsSayWhatOpenReportsSay(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	gap := rules.Skips(rs, rules.Options{Platform: rules.PlatformOpenShift, NotCollected: map[string]bool{"Pod": true}})
	unread := build(t, "../../test/fixtures/good")
	unread.SkippedInputs = []report.SkippedInput{{Path: "x.yaml", Reason: "not valid YAML"}}
	large := one(sampleFinding())
	large.Findings = nil
	for i := range 2500 {
		large.Findings = append(large.Findings, sampleFinding(func(f *rules.Finding) { f.Name = fmt.Sprintf("p%05d", i) }))
	}
	evil := "on\n---\nkind: Secret\n\t\"'\u202e\x00: {}"
	hostile := one(sampleFinding(func(f *rules.Finding) {
		f.Namespace, f.AffectedNamespace = "Not A Namespace\n", "Not A Namespace\n"
		f.Name, f.Message = evil, evil+strings.Repeat("\u00e9", 100000)
	}))
	for name, c := range map[string]struct {
		r report.Report
		o report.OpenReportsOptions
	}{
		"bad":      {r: build(t, "../../test/fixtures/bad")},
		"good":     {r: build(t, "../../test/fixtures/good")},
		"narrowed": {r: build(t, "../../test/fixtures/bad"), o: report.OpenReportsOptions{Namespace: "a"}},
		"gap":      {r: report.Build(report.Input{Rules: rs, Skips: gap, Resources: 1, Platform: rules.PlatformOpenShift})},
		"nothing":  {r: report.Build(report.Input{Rules: rs})},
		"empty":    {},
		"unread":   {r: unread},
		"large":    {r: large},
		"hostile":  {r: hostile},
	} {
		t.Run(name, func(t *testing.T) {
			// v1alpha2 is what is written, v1beta1 is what that CRD stores.
			policyReports(t, c.r, c.o, "v1beta1")
			policyReports(t, c.r, c.o, "v1alpha2")
			or, err := report.OpenReports(c.r, c.o)
			if err != nil {
				t.Fatal(err)
			}
			wg, err := report.PolicyReports(c.r, c.o)
			if err != nil {
				t.Fatal(err)
			}
			want, got := yamlDocs(t, or), yamlDocs(t, wg)
			kinds := map[string]string{"Report": "PolicyReport", "ClusterReport": "ClusterPolicyReport"}
			for _, d := range want {
				d["apiVersion"], d["kind"] = "wgpolicyk8s.io/v1alpha2", kinds[d["kind"].(string)]
				delete(d, "source")
			}
			if len(got) != len(want) {
				t.Fatalf("%d objects, want %d", len(got), len(want))
			}
			for i := range want {
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Fatalf("object %d differs: %.2000v\nwant %.2000v", i, got[i], want[i])
				}
			}
		})
	}
}

// Each format only takes its own file for a file it may replace.
func TestIsPolicyReportExport(t *testing.T) {
	r := build(t, "../../test/fixtures/bad")
	data, err := report.PolicyReports(r, report.OpenReportsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	or, err := report.OpenReports(r, report.OpenReportsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.IsPolicyReportExport(data) {
		t.Fatal("our own file not recognized")
	}
	if report.IsPolicyReportExport(or) || report.IsOpenReportsExport(data) {
		t.Fatal("one format takes the other for its own")
	}
	// A narrowed scan with nothing to say about the cluster still writes an
	// object, with no result in it.
	empty, err := report.PolicyReports(report.Report{Summary: report.Summary{Resources: 1}}, report.OpenReportsOptions{Namespace: "a"})
	if err != nil || !report.IsPolicyReportExport(empty) {
		t.Fatalf("our own file with no results not recognized: %v\n%s", err, empty)
	}
	for name, other := range map[string]string{
		"nothing":          "",
		"another source":   strings.ReplaceAll(string(data), `source: "gpuwarden"`, `source: "other"`),
		"one other result": strings.Replace(string(data), `source: "gpuwarden"`, `source: "other"`, 1),
		"another name":     "apiVersion: wgpolicyk8s.io/v1alpha2\nkind: PolicyReport\nmetadata: {name: x, labels: {app.kubernetes.io/managed-by: gpuwarden}}\n",
		"unknown field":    string(data) + "extra: 1\n",
		"more YAML":        string(data) + "---\nkind: Secret\n",
		"not YAML":         string(data) + "---\n\t{",
	} {
		if report.IsPolicyReportExport([]byte(other)) {
			t.Errorf("%s: taken for our own file", name)
		}
	}
}
