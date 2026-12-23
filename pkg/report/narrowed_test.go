// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Applying a report object replaces its whole result list, so a narrowed scan
// writes only the object of its namespace. A cluster object, or the object of
// another namespace, would hold part of what a full scan found.
func TestNarrowedReportsHoldOneNamespace(t *testing.T) {
	r := build(t, "../../test/fixtures/bad")
	r.SkippedInputs = []report.SkippedInput{{Path: "x.yaml", Reason: "not valid YAML"}}
	docs := openReports(t, r, report.OpenReportsOptions{Namespace: "tenant-bad"})
	if len(docs) != 1 || docs[0].Kind != "Report" || docs[0].Metadata.Namespace != "tenant-bad" {
		t.Fatalf("objects: %d, first %s %q", len(docs), docs[0].Kind, docs[0].Metadata.Namespace)
	}
	outside := map[string]bool{}
	for _, f := range r.Findings {
		if f.Namespace != "tenant-bad" {
			outside[f.Fingerprint] = true
		}
	}
	said := map[string]string{}
	for _, res := range docs[0].Results {
		if res.Result != "fail" {
			said[res.Policy] += res.Result + ": " + res.Message
		}
	}
	want := fmt.Sprintf("skip: %d findings", len(outside))
	if !strings.HasPrefix(said["outside-namespace"], want) {
		t.Errorf("left out: %q, want %q", said["outside-namespace"], want)
	}
	// The count is of this scan. A narrowed one does not read everything.
	if !strings.Contains(said["outside-namespace"], "this scan reported") || !strings.Contains(said["outside-namespace"], "a full scan may find more") {
		t.Errorf("wording: %q", said["outside-namespace"])
	}
	// What was not judged must not disappear with the cluster object.
	if !strings.HasPrefix(said["input-files"], "error: ") {
		t.Errorf("unread files: %q", said["input-files"])
	}
	for _, s := range r.SkippedRules {
		if said[s.RuleID] == "" {
			t.Errorf("%s: skip not reported", s.RuleID)
		}
	}
	if _, err := report.OpenReports(r, report.OpenReportsOptions{Namespace: "Not A Namespace"}); err == nil {
		t.Error("a name no Report can be in was taken")
	}
}

func TestReportsSayWhichSystemNamespacesWereLeftOut(t *testing.T) {
	r := build(t, "../../test/fixtures/good")
	r.SkippedNamespaces = &report.SkippedNamespaces{Resources: 7, Namespaces: []string{"kube-system", "x"}}
	for _, c := range []struct{ narrowed, in string }{{"", ""}, {"a", "a"}} {
		o := report.OpenReportsOptions{Namespace: c.narrowed}
		for name, docs := range map[string][]orDoc{"openreports": openReports(t, r, o), "policyreport": policyReports(t, r, o, "v1alpha2")} {
			var got []string
			for _, d := range docs {
				for _, res := range d.Results {
					if res.Policy == "system-namespaces" && d.Metadata.Namespace == c.in {
						got = append(got, res.Result+": "+res.Message)
					}
				}
			}
			if len(got) != 1 || !strings.HasPrefix(got[0], "skip: 7 resources") || !strings.Contains(got[0], "kube-system, x") {
				t.Errorf("%s narrowed to %q: %q", name, c.narrowed, got)
			}
		}
	}
}

// Large results split an object by size long before the count limit does.
func TestReportsSplitByBytes(t *testing.T) {
	r := one(sampleFinding())
	r.Findings = nil
	for i := range 400 {
		r.Findings = append(r.Findings, sampleFinding(func(f *rules.Finding) {
			f.Name, f.Message = fmt.Sprintf("p%05d", i), strings.Repeat("m", 4000)
		}))
	}
	total, reports := 0, 0
	for _, d := range openReports(t, r, report.OpenReportsOptions{}) {
		if d.size > 700*1024 {
			t.Errorf("%s is %d bytes", d.Metadata.Name, d.size)
		}
		if d.Kind == "Report" {
			reports, total = reports+1, total+len(d.Results)
		}
	}
	if reports < 2 || total != 400 {
		t.Errorf("%d reports, %d results", reports, total)
	}
}
