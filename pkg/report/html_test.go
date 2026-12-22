// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
)

func render(t *testing.T, r report.Report) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := report.RenderHTML(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestGoldenHTMLForBadFixtures(t *testing.T) {
	got := render(t, build(t, "../../test/fixtures/bad"))
	const golden = "testdata/bad.golden.html"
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
		t.Errorf("HTML differs from %s; run go test ./pkg/report -update if the change is intended", golden)
	}
}

func TestHTMLIsSelfContained(t *testing.T) {
	out := string(render(t, build(t, "../../test/fixtures/bad")))
	for _, bad := range []string{"http://", "https://", "src=", "<link", "@import", "url("} {
		if strings.Contains(out, bad) {
			t.Errorf("page contains %q, so it may fetch something", bad)
		}
	}
	for _, want := range []string{`role="img"`, "prefers-color-scheme", "@media print", `scope="col"`} {
		if !strings.Contains(out, want) {
			t.Errorf("page is missing %q", want)
		}
	}
}

func TestHTMLEscapesHostileStrings(t *testing.T) {
	const evil = `<script>alert(1)</script>`
	rep := build(t, "../../test/fixtures/bad")
	rep.Source.Location = evil
	rep.Tool.Version = evil
	rep.SkippedRules = append(rep.SkippedRules, report.SkippedRule{RuleID: evil, Reason: "not-collected", Detail: evil})
	f := rep.Findings[0]
	f.Namespace, f.Message, f.Title, f.Remediation = evil, evil, evil, evil
	f.Resource.Name, f.Resource.Kind, f.Resource.Namespace = evil, evil, evil
	rep.Findings = append(rep.Findings, f)
	out := string(render(t, rep))
	if strings.Contains(out, "<script>alert") {
		t.Fatal("hostile string was not escaped")
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("escaped form not found")
	}
	if n := strings.Count(out, "<script>"); n != 1 {
		t.Fatalf("want exactly the one built-in script, got %d", n)
	}
}

func TestHTMLShowsNotCollected(t *testing.T) {
	rep := report.Build(report.Input{Version: "t", SourceType: "dir", SourceLoc: "x"})
	if strings.Contains(string(render(t, rep)), `role="alert"`) {
		t.Fatal("incomplete banner shown for a complete scan")
	}
	rep.SkippedRules = []report.SkippedRule{{RuleID: "GPW-009", Reason: "not-collected", Detail: "NetworkPolicy not readable"}}
	out := string(render(t, rep))
	for _, want := range []string{`role="alert"`, "NetworkPolicy not readable", "not collected"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestParseChecksSchemaVersion(t *testing.T) {
	data, _ := report.Marshal(build(t, "../../test/fixtures/bad"))
	if _, err := report.Parse(data); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{`{"schemaVersion":"2"}`, `{}`, `nope`} {
		if _, err := report.Parse([]byte(in)); err == nil {
			t.Errorf("Parse(%q) should fail", in)
		}
	}
	_, err := report.Parse([]byte(`{"schemaVersion":"2"}`))
	if err == nil || !strings.Contains(err.Error(), `unsupported schemaVersion "2"`) {
		t.Errorf("unclear error: %v", err)
	}
}

// Rendering the parsed JSON must give the same page as rendering the model.
func TestHTMLFromJSONMatchesModel(t *testing.T) {
	rep := build(t, "../../test/fixtures/bad")
	data, _ := report.Marshal(rep)
	back, err := report.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(render(t, rep), render(t, back)) {
		t.Fatal("HTML from JSON differs from HTML from the model")
	}
}
