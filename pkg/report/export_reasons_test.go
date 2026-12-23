// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// withReason is a complete scan of one object where GPW-002 has the reason.
func withReason(reason string, details ...string) report.Report {
	var skips []rules.Skip
	for _, d := range details {
		skips = append(skips, rules.Skip{RuleID: "GPW-002", Reason: reason, Detail: d,
			Partial: reason != rules.SkipNoClaim})
	}
	return report.Build(report.Input{
		Rules: []rules.Rule{{ID: "GPW-002", Severity: "high"}, {ID: "GPW-003", Severity: "high"}},
		Skips: skips, Resources: 1, Platform: rules.PlatformKubernetes,
	})
}

func TestExportsReadTheSkipReasons(t *testing.T) {
	for reason, c := range map[string]struct {
		refused bool // no DefectDojo file
		message string
	}{
		rules.SkipNoClaim:    {false, "not applicable: "},
		rules.SkipNotCovered: {true, "does not cover: "},
		rules.SkipNotJudged:  {true, "not fully judged: "},
		rules.SkipSetting:    {true, "not fully judged: "},
	} {
		r := withReason(reason, "first", "second")
		if reason == rules.SkipNoClaim {
			r = withReason(reason, "first")
		}
		data, err := report.DefectDojo(r, report.DefectDojoOptions{})
		var unchecked *report.UncheckedError
		if errors.As(err, &unchecked) != c.refused || (!c.refused && len(data) == 0) {
			t.Errorf("%s: DefectDojo error %v, refused %v", reason, err, c.refused)
		}
		var got []string
		for _, d := range openReports(t, r, report.OpenReportsOptions{}) {
			for _, res := range d.Results {
				if res.Policy == "GPW-002" {
					got = append(got, res.Result+" "+res.Message)
				}
			}
		}
		// One result for each rule, so that result ids stay unique.
		if len(got) != 1 || !strings.HasPrefix(got[0], "skip "+c.message+"first") {
			t.Errorf("%s: %v", reason, got)
		}
		if reason != rules.SkipNoClaim && len(got) == 1 && !strings.Contains(got[0], "second") {
			t.Errorf("%s: a detail is lost: %v", reason, got)
		}
	}
}

func TestExportsCarryEvidence(t *testing.T) {
	f := sampleFinding(func(f *rules.Finding) { f.Evidence, f.Unconfirmed = "configured", true })
	got := dojo(t, one(f), report.DefectDojoOptions{}).Findings[0]
	for _, want := range []string{"Evidence: configured", "Unconfirmed"} {
		if !strings.Contains(got["severity_justification"].(string), want) {
			t.Errorf("justification %q lacks %q", got["severity_justification"], want)
		}
	}
	found := false
	for _, d := range openReports(t, one(f), report.OpenReportsOptions{}) {
		for _, res := range d.Results {
			if res.Policy == "GPW-001" {
				found = res.Properties["evidence"] == "configured" && res.Properties["unconfirmed"] == "true"
			}
		}
	}
	if !found {
		t.Error("evidence or unconfirmed missing from the result properties")
	}
}

// Over every fixture: OpenReports result ids are unique within a file.
func TestOpenReportsResultIDsAreUnique(t *testing.T) {
	for _, dir := range []string{"../../test/fixtures/bad", "../../test/fixtures/good", "../../test/fixtures/gpu-inventory"} {
		seen := map[string]bool{}
		for _, d := range openReports(t, build(t, dir), report.OpenReportsOptions{}) {
			for _, res := range d.Results {
				id := res.Properties["resultID"]
				if seen[id] {
					t.Errorf("%s: %s twice", dir, id)
				}
				seen[id] = true
			}
		}
	}
}

// A gap that leaves the run complete is accepted rule by rule.
func TestDefectDojoAcceptsNamedGaps(t *testing.T) {
	skip := func(id, reason string) rules.Skip {
		return rules.Skip{RuleID: id, Reason: reason, Partial: true, Detail: "d"}
	}
	build := func(skips ...rules.Skip) report.Report {
		return report.Build(report.Input{Skips: skips, Resources: 1, Platform: rules.PlatformKubernetes})
	}
	r := build(skip("GPW-002", rules.SkipNotJudged), skip("GPW-003", rules.SkipNotCovered), skip("GPW-003", rules.SkipNotCovered))
	refusal := func(r report.Report, accept ...string) string {
		_, err := report.DefectDojo(r, report.DefectDojoOptions{Accept: accept})
		if err == nil {
			return ""
		}
		return err.Error()
	}
	for _, accept := range [][]string{nil, {"GPW-002"}, {"GPW-003", "GPW-999"}} {
		if got := refusal(r, accept...); !strings.Contains(got, "--accept-not-judged GPW-002,GPW-003") {
			t.Errorf("accept %v: %q", accept, got)
		}
	}
	data, err := report.DefectDojo(r, report.DefectDojoOptions{Accept: []string{"GPW-003", "GPW-002", "GPW-010"}})
	if err != nil || !strings.Contains(string(data), "Accepted as not judged or not covered: GPW-002, GPW-003.") {
		t.Fatalf("%v: %s", err, data)
	}
	if !report.IsDefectDojoExport(data) {
		t.Error("the file is not recognized as ours")
	}
	// Accepting a rule accepts nothing else about it.
	other := build(skip("GPW-002", rules.SkipNotJudged), skip("GPW-002", rules.SkipNotCollected))
	if got := refusal(other, "GPW-002"); got == "" {
		t.Error("input that was not read was accepted")
	}
}
