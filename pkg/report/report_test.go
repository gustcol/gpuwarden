// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

var update = flag.Bool("update", false, "rewrite the golden file")

func build(t *testing.T, dir string) report.Report {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.FromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return report.Build(report.Input{
		Version: "test", SourceType: "dir", SourceLoc: "test/fixtures/bad",
		Started: at, Finished: at.Add(2 * time.Second),
		Rules: rs, Resources: len(res), Findings: rules.Evaluate(rs, res),
	})
}

// The JSON report is a contract. If this test fails because the output
// changed on purpose, run `go test ./pkg/report -update`, and decide whether
// the change needs a new schemaVersion.
func TestGoldenReportForBadFixtures(t *testing.T) {
	got, err := report.Marshal(build(t, "../../test/fixtures/bad"))
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/bad.golden.json"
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

func TestReportIsDeterministicAndSorted(t *testing.T) {
	a, _ := report.Marshal(build(t, "../../test/fixtures/bad"))
	b, _ := report.Marshal(build(t, "../../test/fixtures/bad"))
	if !bytes.Equal(a, b) {
		t.Fatal("two builds of the same input differ")
	}
	rep := build(t, "../../test/fixtures/bad")
	for i := 1; i < len(rep.Findings); i++ {
		p, c := rep.Findings[i-1], rep.Findings[i]
		pr, cr := rules.SeverityRank(p.Severity), rules.SeverityRank(c.Severity)
		if pr < cr || (pr == cr && p.RuleID > c.RuleID) {
			t.Fatalf("findings %d and %d are out of order: %s %s, %s %s", i-1, i, p.Severity, p.RuleID, c.Severity, c.RuleID)
		}
	}
}

// A clean scan must still give findings: [] and zero counts, not null.
func TestEmptyReportHasArraysAndCounts(t *testing.T) {
	rep := report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "x"})
	data, err := report.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if f, ok := m["findings"].([]any); !ok || len(f) != 0 {
		t.Errorf("findings = %#v, want an empty array", m["findings"])
	}
	if m["platform"] != "unknown" {
		t.Errorf("platform = %v", m["platform"])
	}
	sev := m["summary"].(map[string]any)["bySeverity"].(map[string]any)
	for _, s := range []string{"critical", "high", "medium", "low"} {
		if sev[s] != float64(0) {
			t.Errorf("summary.bySeverity.%s = %v", s, sev[s])
		}
	}
}

// The JSON Schema file and the code must agree on the version and on the
// top level fields.
func TestSchemaFileMatchesCode(t *testing.T) {
	data, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	var sv struct {
		Const string `json:"const"`
	}
	if err := json.Unmarshal(schema.Properties["schemaVersion"], &sv); err != nil || sv.Const != report.SchemaVersion {
		t.Errorf("schemaVersion const = %q (%v), want %q", sv.Const, err, report.SchemaVersion)
	}
	out, _ := report.Marshal(build(t, "../../test/fixtures/bad"))
	var m map[string]json.RawMessage
	_ = json.Unmarshal(out, &m)
	for k := range m {
		if _, ok := schema.Properties[k]; !ok {
			t.Errorf("report field %q is not in the schema", k)
		}
	}
	for _, k := range schema.Required {
		if _, ok := m[k]; !ok {
			t.Errorf("schema requires %q but the report has none", k)
		}
	}
}

// skippedRules carries a reason for each entry, and rules that did not run
// show applied=false in the catalogue.
func TestSkippedRulesHaveReasons(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{Platform: "kubernetes", NotCollected: map[string]bool{"ResourceQuota": true}})
	rep := report.Build(report.Input{Version: "test", SourceType: "live", SourceLoc: "kubectl",
		Platform: "kubernetes", PlatformSource: "no-scc-api", Skips: skips, Rules: rs})
	data, err := report.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		SkippedRules []map[string]string `json:"skippedRules"`
		Catalogue    struct {
			Rules []struct {
				ID      string `json:"id"`
				Applied bool   `json:"applied"`
			} `json:"rules"`
		} `json:"catalogue"`
	}
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	reasons := map[string]string{}
	for _, s := range m.SkippedRules {
		reasons[s["ruleId"]] = s["reason"]
		if s["detail"] == "" {
			t.Errorf("%s has no detail", s["ruleId"])
		}
	}
	if reasons["GPW-011"] != "not-collected" || reasons["GPW-025"] != "platform" {
		t.Fatalf("reasons = %v", reasons)
	}
	for _, r := range m.Catalogue.Rules {
		if _, skipped := reasons[r.ID]; skipped == r.Applied {
			t.Errorf("%s: applied=%v but skipped=%v", r.ID, r.Applied, skipped)
		}
	}
}

// The top level namespace lets consumers group by tenant, including findings
// on cluster scoped Namespace objects.
func TestFindingNamespaceForGrouping(t *testing.T) {
	rep := report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "x", Findings: []rules.Finding{
		{RuleID: "GPW-001", Severity: "critical", Kind: "Pod", Namespace: "a", Name: "p"},
		{RuleID: "GPW-010", Severity: "high", Kind: "Namespace", Name: "b"},
		{RuleID: "GPW-023", Severity: "high", Kind: "Project", Name: "c"},
		{RuleID: "GPW-021", Severity: "high", Kind: "ClusterRoleBinding", Name: "x"},
	}})
	got := map[string][2]string{}
	for _, f := range rep.Findings {
		got[f.RuleID] = [2]string{f.Namespace, f.Resource.Namespace}
	}
	want := map[string][2]string{"GPW-001": {"a", "a"}, "GPW-010": {"b", ""}, "GPW-023": {"c", ""}, "GPW-021": {"", ""}}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: namespace/resource.namespace = %v, want %v", id, got[id], w)
		}
	}
}

func TestPartialRuleStaysApplied(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{Platform: "kubernetes", NotCollected: map[string]bool{"ServiceAccount": true}})
	rep := report.Build(report.Input{Version: "test", SourceType: "live", SourceLoc: "oc", Platform: "kubernetes", Skips: skips, Rules: rs})
	var listed, applied bool
	for _, s := range rep.SkippedRules {
		if s.RuleID == "GPW-017" && s.Reason == "not-collected" {
			listed = true
		}
	}
	for _, r := range rep.Catalogue.Rules {
		if r.ID == "GPW-017" {
			applied = r.Applied
		}
	}
	if !listed || !applied {
		t.Fatalf("GPW-017 listed=%v applied=%v, want both true", listed, applied)
	}
}

// The declared platform namespaces are recorded in the JSON and shown in the
// HTML header, and are absent when none were declared.
func TestScopeRecordsPlatformNamespaces(t *testing.T) {
	rep := build(t, "../../test/fixtures/good")
	if out, _ := report.Marshal(rep); bytes.Contains(out, []byte(`"scope"`)) {
		t.Error("scope must be left out without --platform-namespaces")
	}
	rs, _ := rules.Default()
	rep = report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "x", Rules: rs,
		PlatformNamespaces: []string{"kyverno", "cert-manager"}})
	out, err := report.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Scope struct {
			PlatformNamespaces []string `json:"platformNamespaces"`
		} `json:"scope"`
	}
	if err := json.Unmarshal(out, &m); err != nil || len(m.Scope.PlatformNamespaces) != 2 || m.Scope.PlatformNamespaces[0] != "cert-manager" {
		t.Errorf("scope: %v %+v", err, m)
	}
	var html bytes.Buffer
	if err := report.RenderHTML(&html, rep); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(html.Bytes(), []byte("Platform namespaces")) || !bytes.Contains(html.Bytes(), []byte("cert-manager, kyverno")) {
		t.Error("HTML header does not list the platform namespaces")
	}
}

// A version that could not be judged is a note with no namespaces, and the
// report stays valid and complete.
func TestVersionNoteGoesToNotes(t *testing.T) {
	rep := report.Build(report.Input{Skips: []rules.Skip{{
		RuleID: "GPW-056", Reason: rules.SkipVersion, Partial: true, Detail: "KAI Scheduler not judged (x): y",
	}}})
	if len(rep.SkippedRules) != 0 || len(rep.Notes) != 1 || rep.Notes[0].Namespaces == nil || len(rep.Notes[0].Namespaces) != 0 {
		t.Fatalf("skipped=%v notes=%v", rep.SkippedRules, rep.Notes)
	}
}

// DEL, C1 and bidirectional controls are escaped, the decoded values are the
// ones that went in, and a report without them is what encoding/json writes.
func TestMarshalEscapesUnseenCharacters(t *testing.T) {
	const name = "a\x1b\x7f\u0080\u009b\u061c\u200e\u200f\u202a\u202e\u2066\u2069z-\u200c\u200d-näme-東京\U0001f4bb \\u202e"
	for _, value := range []string{name, "plain näme-東京 <a&b> \\ \""} {
		r := report.Report{Source: report.Source{Location: value}, Findings: []report.Finding{{Message: value}}}
		data, err := report.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var got report.Report
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got.Source.Location != value || got.Findings[0].Message != value {
			t.Errorf("decoded %q, want %q", got.Source.Location, value)
		}
		plain, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if value != name {
			if string(data) != string(plain)+"\n" {
				t.Errorf("changed:\n%s", data)
			}
			continue
		}
		for _, c := range string(data) {
			if c >= 0x7f && c <= 0x9f || unicode.Is(unicode.Bidi_Control, c) {
				t.Errorf("raw %U", c)
			}
		}
		if !strings.Contains(string(data), `\u007f\u0080\u009b\u061c\u200e\u200f\u202a\u202e\u2066\u2069z-`+"\u200c\u200d-näme-東京") {
			t.Errorf("escapes:\n%s", data)
		}
	}
}
