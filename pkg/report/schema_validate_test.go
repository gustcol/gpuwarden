// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// validate checks doc against the subset of JSON Schema that
// docs/report.schema.json uses: $ref into $defs, type, enum, const, required,
// properties, items, pattern and minimum. Unknown keywords (description,
// format, $schema) are ignored. It returns one message per violation.
func validate(root, schema map[string]any, doc any, path string) []string {
	if ref, ok := schema["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/$defs/")
		defs, _ := root["$defs"].(map[string]any)
		target, ok := defs[name].(map[string]any)
		if !ok {
			return []string{path + ": unresolved $ref " + ref}
		}
		return validate(root, target, doc, path)
	}
	var errs []string
	if c, ok := schema["const"]; ok && fmt.Sprint(c) != fmt.Sprint(doc) {
		errs = append(errs, fmt.Sprintf("%s: %v is not the constant %v", path, doc, c))
	}
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(doc) {
				found = true
			}
		}
		if !found {
			errs = append(errs, fmt.Sprintf("%s: %v is not one of %v", path, doc, enum))
		}
	}
	if typ, ok := schema["type"].(string); ok && !isType(typ, doc) {
		return append(errs, fmt.Sprintf("%s: want %s, got %T", path, typ, doc))
	}
	switch v := doc.(type) {
	case string:
		if pat, ok := schema["pattern"].(string); ok && !regexp.MustCompile(pat).MatchString(v) {
			errs = append(errs, fmt.Sprintf("%s: %q does not match %s", path, v, pat))
		}
	case float64:
		if min, ok := schema["minimum"].(float64); ok && v < min {
			errs = append(errs, fmt.Sprintf("%s: %v is below %v", path, v, min))
		}
	case map[string]any:
		if req, ok := schema["required"].([]any); ok {
			for _, r := range req {
				if _, present := v[r.(string)]; !present {
					errs = append(errs, fmt.Sprintf("%s: missing required %q", path, r))
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if sub, ok := props[k].(map[string]any); ok {
				errs = append(errs, validate(root, sub, v[k], path+"."+k)...)
			}
		}
	case []any:
		if items, ok := schema["items"].(map[string]any); ok {
			for i, e := range v {
				errs = append(errs, validate(root, items, e, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	return errs
}

func isType(typ string, doc any) bool {
	switch typ {
	case "object":
		_, ok := doc.(map[string]any)
		return ok
	case "array":
		_, ok := doc.([]any)
		return ok
	case "string":
		_, ok := doc.(string)
		return ok
	case "boolean":
		_, ok := doc.(bool)
		return ok
	case "integer":
		f, ok := doc.(float64)
		return ok && f == math.Trunc(f)
	}
	return true
}

func loadSchema(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	return schema
}

func checkAgainstSchema(t *testing.T, name string, data []byte) {
	t.Helper()
	schema := loadSchema(t)
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	for _, e := range validate(schema, schema, doc, "$") {
		t.Errorf("%s: %s", name, e)
	}
}

func TestGoldenReportsValidateAgainstSchema(t *testing.T) {
	for _, g := range []string{"bad", "slurm-bad", "inventory"} {
		data, err := os.ReadFile("testdata/" + g + ".golden.json")
		if err != nil {
			t.Fatal(err)
		}
		checkAgainstSchema(t, g, data)
	}
	// The good fixtures have no golden file: build them here, with the
	// Cilium notes a real scan adds.
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rs, _ := rules.Default()
	res, err := collect.FromDir("../../test/fixtures/good")
	if err != nil {
		t.Fatal(err)
	}
	skips := append(rules.Skips(rs, rules.Options{}), rules.CiliumNotes(rs, res, rules.Options{})...)
	good, _ := report.Marshal(report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "good",
		Skips: skips, Started: at, Finished: at,
		Rules: rs, Resources: len(res), Findings: rules.Evaluate(rs, res)}))
	checkAgainstSchema(t, "good", good)

	srs, _ := rules.DefaultSlurm()
	sres, err := collect.SlurmFromDir("../../test/fixtures/slurm/good")
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: sres.NotCollected}
	sgood, _ := report.Marshal(report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "slurm-good",
		Platform: rules.PlatformSlurm, PlatformSource: "flag", Skips: rules.Skips(srs, opts),
		Started: at, Finished: at, Rules: srs, Resources: len(sres.Resources),
		Findings: rules.EvaluateWith(srs, sres.Resources, opts)}))
	checkAgainstSchema(t, "slurm-good", sgood)
}

// A Cilium "not evaluated" entry goes to notes, never to skippedRules, and
// the result still validates.
func TestCiliumNoteIsNotASkippedRule(t *testing.T) {
	rep := report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "x",
		Skips: []rules.Skip{{RuleID: "GPW-010", Reason: rules.SkipCilium, Partial: true,
			Detail: "not evaluated for namespaces guarded by Cilium policies: team-b, team-a"}}})
	if len(rep.SkippedRules) != 0 || len(rep.Notes) != 1 {
		t.Fatalf("skipped=%v notes=%v", rep.SkippedRules, rep.Notes)
	}
	if n := rep.Notes[0]; n.RuleID != "GPW-010" || strings.Join(n.Namespaces, ",") != "team-a,team-b" {
		t.Errorf("note = %+v", n)
	}
	if rep.Scope != nil {
		t.Errorf("scope = %+v, want none when nothing was set", rep.Scope)
	}
	data, _ := report.Marshal(rep)
	checkAgainstSchema(t, "cilium", data)
}

// A setting GPW-114 could not judge goes to notes with its own reason, built
// from a real scan, and the result still validates.
func TestSettingNoteValidatesAgainstSchema(t *testing.T) {
	rs, _ := rules.DefaultSlurm()
	res := collect.BuildSlurm(map[string][]byte{"config": []byte(
		"SLURM_VERSION = 26.05.4\nMetricsType = metrics/openmetrics\nPrivateData = none\nTLSType = tls/s2n\n")})
	opts := rules.Options{Platform: rules.PlatformSlurm}
	rep := report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "x",
		Platform: rules.PlatformSlurm, PlatformSource: "flag", Rules: rs,
		Skips: rules.VersionNotes(rs, res.Resources, opts)})
	if len(rep.SkippedRules) != 0 || len(rep.Notes) != 1 {
		t.Fatalf("skipped=%v notes=%v", rep.SkippedRules, rep.Notes)
	}
	if n := rep.Notes[0]; n.RuleID != "GPW-114" || n.Reason != rules.SkipSetting || len(n.Namespaces) != 0 {
		t.Errorf("note = %+v", n)
	}
	data, _ := report.Marshal(rep)
	checkAgainstSchema(t, "setting-unknown", data)
}

// A release the Slurm rules were not checked against is a note with its own
// reason, so it can be told apart from a setting that was not judged.
func TestReleaseNoteValidatesAgainstSchema(t *testing.T) {
	rs, _ := rules.DefaultSlurm()
	res := collect.BuildSlurm(map[string][]byte{"config": []byte(
		"SLURM_VERSION = 27.05.0\nProctrackType = proctrack/cgroup\n")})
	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
	rep := report.Build(report.Input{Version: "test", SourceType: "dir", SourceLoc: "x",
		Platform: rules.PlatformSlurm, PlatformSource: "flag", Rules: rs,
		Skips: rules.SettingNotes(rs, res.Resources, opts)})
	released := 0
	for _, n := range rep.Notes {
		if n.Reason == rules.SkipRelease {
			released++
		}
	}
	if released == 0 || len(rep.SkippedRules) != 0 {
		t.Fatalf("skipped=%v notes=%v", rep.SkippedRules, rep.Notes)
	}
	data, _ := report.Marshal(rep)
	checkAgainstSchema(t, "release-unchecked", data)
}

func TestValidatorRejectsBadReportsAndAllowsUnknownFields(t *testing.T) {
	schema := loadSchema(t)
	for name, doc := range map[string]string{
		"missing required": `{"schemaVersion":"1"}`,
		"bad enum":         `{"schemaVersion":"1","tool":{"name":"s","version":"v"},"source":{"type":"file","location":"x"}}`,
		"bad version":      `{"schemaVersion":"2"}`,
	} {
		var d any
		_ = json.Unmarshal([]byte(doc), &d)
		if len(validate(schema, schema, d, "$")) == 0 {
			t.Errorf("%s: validator accepted it", name)
		}
	}
	good, _ := report.Marshal(report.Build(report.Input{Version: "t", SourceType: "dir", SourceLoc: "x"}))
	var m map[string]any
	_ = json.Unmarshal(good, &m)
	m["futureField"] = 1
	if errs := validate(schema, schema, m, "$"); len(errs) != 0 {
		t.Errorf("unknown field rejected: %v", errs)
	}
}
