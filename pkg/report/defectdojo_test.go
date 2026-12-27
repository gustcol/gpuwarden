// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

type dojoDoc struct {
	Type        string           `json:"type"`
	Version     string           `json:"version"`
	Description string           `json:"description"`
	Findings    []map[string]any `json:"findings"`
}

func dojo(t *testing.T, r report.Report, o report.DefectDojoOptions) dojoDoc {
	t.Helper()
	data, err := report.DefectDojo(r, o)
	if err != nil {
		t.Fatal(err)
	}
	var d dojoDoc
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// complete is the report of the bad fixtures with nothing left unjudged.
func complete(t *testing.T) report.Report {
	t.Helper()
	r := build(t, "../../test/fixtures/bad")
	kept := r.SkippedRules[:0]
	for _, s := range r.SkippedRules {
		if s.Reason == "platform" {
			kept = append(kept, s)
		}
	}
	r.SkippedRules, r.Notes, r.SkippedInputs = kept, nil, nil
	return r
}

func one(f report.Finding) report.Report {
	return report.Report{
		StartedAt: "2026-03-04T05:06:07Z", Tool: report.Tool{Name: "gpuwarden", Version: "t"},
		Summary: report.Summary{Resources: 1}, Findings: []report.Finding{f},
	}
}

// sampleFinding is a finding as report.Build gives it, fingerprint included.
func sampleFinding(change ...func(*rules.Finding)) report.Finding {
	f := rules.Finding{
		RuleID: "GPW-001", Severity: "critical", Title: "Pod shares the host IPC namespace",
		Kind: "Pod", APIVersion: "v1", Namespace: "a", AffectedNamespace: "a", Name: "p",
		Message: "pod shares the host IPC namespace", Remediation: "Add a quota for <class> & friends.",
		Controls: []string{"tenant-isolation/ipc"},
	}
	for _, c := range change {
		c(&f)
	}
	return report.Build(report.Input{Findings: []rules.Finding{f}}).Findings[0]
}

// The keys the Generic Findings Import parser of DefectDojo 3.6.200 accepts
// that this export uses. Any other key makes the whole import fail.
var dojoKeys = map[string]bool{
	"title": true, "severity": true, "description": true, "date": true, "mitigation": true,
	"severity_justification": true, "impact": true, "unique_id_from_tool": true, "vuln_id_from_tool": true,
	"static_finding": true, "dynamic_finding": true, "nb_occurences": true,
}

func TestDefectDojoFields(t *testing.T) {
	r := complete(t)
	d := dojo(t, r, report.DefectDojoOptions{})
	if d.Type != "GPUWarden" || d.Version != r.Tool.Version {
		t.Errorf("type %q version %q", d.Type, d.Version)
	}
	ids := map[string]bool{}
	for _, f := range d.Findings {
		for k := range f {
			if !dojoKeys[k] {
				t.Fatalf("key %q is not accepted", k)
			}
		}
		switch f["severity"] {
		case "Critical", "High", "Medium", "Low":
		default:
			t.Errorf("severity %v", f["severity"])
		}
		if n := len([]rune(f["title"].(string))); n == 0 || n > 511 {
			t.Errorf("title of %d characters", n)
		}
		if f["date"] != "2026-01-02" {
			t.Errorf("date %v", f["date"])
		}
		id := f["unique_id_from_tool"].(string)
		if ids[id] {
			t.Errorf("repeated unique id %s: DefectDojo would drop it", id)
		}
		ids[id] = true
		if !strings.Contains(f["description"].(string), id) {
			t.Errorf("the description must carry the fingerprint, DefectDojo hashes it")
		}
	}
	want := map[string]bool{}
	for _, f := range r.Findings {
		want[f.Fingerprint] = true
	}
	if len(ids) != len(want) {
		t.Errorf("%d findings for %d fingerprints", len(ids), len(want))
	}
}

// DefectDojo matches findings of a reimport by a hash of title and
// description, so neither may change when only the scan or the catalogue does.
// A message can quote data that changes from day to day (advisory lists, check
// dates), so it is in neither: they differ only where the fingerprint does.
func TestDefectDojoHashedFieldsAreStable(t *testing.T) {
	a := sampleFinding()
	b := sampleFinding(func(f *rules.Finding) {
		f.Severity, f.Title, f.Remediation, f.Controls, f.APIVersion = "low", "A new title", "other", nil, "v2"
	})
	rb := one(b)
	rb.StartedAt = time.Now().UTC().Format(time.RFC3339)
	rb.Tool.Version = "next"
	x := dojo(t, one(a), report.DefectDojoOptions{}).Findings[0]
	y := dojo(t, rb, report.DefectDojoOptions{}).Findings[0]
	for _, k := range []string{"title", "description", "unique_id_from_tool"} {
		if x[k] != y[k] {
			t.Errorf("%s changed: %q vs %q", k, x[k], y[k])
		}
	}
	c := sampleFinding(func(f *rules.Finding) { f.Message = "fixed versions checked on 2026-12-24" })
	z := dojo(t, one(c), report.DefectDojoOptions{}).Findings[0]
	if x["title"] != z["title"] {
		t.Errorf("the title follows the message: %q", z["title"])
	}
	same := strings.ReplaceAll(z["description"].(string), c.Fingerprint, a.Fingerprint)
	if same != x["description"] {
		t.Errorf("the description follows the message: %q", z["description"])
	}
	if !strings.Contains(z["impact"].(string), c.Message) {
		t.Errorf("the message is lost: %q", z["impact"])
	}
	// A rule with a key may word its message as it likes.
	keyed := func(message string) map[string]any {
		f := sampleFinding(func(f *rules.Finding) { f.Key, f.Message = "host-ipc", message })
		return dojo(t, one(f), report.DefectDojoOptions{}).Findings[0]
	}
	if one, two := keyed("2 tenants"), keyed("3 tenants"); one["title"] != two["title"] || one["description"] != two["description"] {
		t.Errorf("a keyed finding changed with its message: %q vs %q", one["description"], two["description"])
	}
}

func TestDefectDojoTreatsManifestTextAsHostile(t *testing.T) {
	evil := "x\n\n![i](http://example.invalid/t) <script>alert(1)</script>\r\n```\n# h\u202e\x00"
	f := sampleFinding(func(f *rules.Finding) { f.Name, f.Message = evil, evil+strings.Repeat("A", 100000) })
	got := dojo(t, one(f), report.DefectDojoOptions{}).Findings[0]
	for _, line := range strings.Split(got["description"].(string)+got["impact"].(string), "\n") {
		// Only lines indented as a code block may hold scanned text.
		if strings.HasPrefix(line, "    ") {
			continue
		}
		for _, bad := range []string{"<", "![", "```", "example.invalid"} {
			if strings.Contains(line, bad) {
				t.Errorf("scanned text outside the code block: %q", line)
			}
		}
	}
	for _, k := range []string{"title", "description", "impact"} {
		for _, c := range got[k].(string) {
			if c != '\n' && (unicode.IsControl(c) || unicode.Is(unicode.Cf, c)) {
				t.Fatalf("%s holds the control character %U", k, c)
			}
		}
	}
	if n := len(got["description"].(string)); n > 16*1024 {
		t.Errorf("description of %d bytes", n)
	}
	// Titles go on into trackers and mail, so no tags survive in them.
	if strings.ContainsAny(got["title"].(string), "<>") {
		t.Errorf("markup in the title: %q", got["title"])
	}
	if n := len([]rune(got["title"].(string))); n > 511 {
		t.Errorf("title of %d characters", n)
	}
	if m := got["mitigation"].(string); strings.Contains(m, "<class>") || !strings.Contains(m, "&lt;class&gt; &amp; friends") {
		t.Errorf("mitigation not escaped: %q", m)
	}
}

func TestDefectDojoRefusesAnIncompleteScan(t *testing.T) {
	cases := map[string]func(*report.Report){
		"rule skipped": func(r *report.Report) {
			r.SkippedRules = []report.SkippedRule{{RuleID: "GPW-010", Reason: "not-collected"}}
		},
		"file skipped": func(r *report.Report) { r.SkippedInputs = []report.SkippedInput{{Path: "a.yaml"}} },
		"not judged": func(r *report.Report) {
			r.Notes = []report.Note{{RuleID: "GPW-010", Reason: "cilium-not-evaluated"}}
		},
		"nothing read": func(r *report.Report) { r.Summary.Resources = 0 },
	}
	for name, change := range cases {
		r := one(sampleFinding())
		change(&r)
		_, err := report.DefectDojo(r, report.DefectDojoOptions{})
		var u *report.UncheckedError
		if !errors.As(err, &u) || len(u.Reasons) != 1 {
			t.Errorf("%s: err %v", name, err)
		}
		d := dojo(t, r, report.DefectDojoOptions{AllowUnchecked: true})
		if !strings.Contains(d.Description, "close_old_findings=false") {
			t.Errorf("%s: a partial export must say how to upload it: %q", name, d.Description)
		}
	}
	r := one(sampleFinding())
	r.SkippedRules = []report.SkippedRule{{RuleID: "GPW-025", Reason: "platform"}}
	dojo(t, r, report.DefectDojoOptions{})
}

func TestDefectDojoRepeatsAndEmpty(t *testing.T) {
	r := one(sampleFinding())
	r.Findings = append(r.Findings, sampleFinding())
	d := dojo(t, r, report.DefectDojoOptions{})
	if len(d.Findings) != 1 || d.Findings[0]["nb_occurences"] != float64(2) {
		t.Errorf("repeats: %v", d.Findings)
	}
	r.Findings = nil
	data, err := report.DefectDojo(r, report.DefectDojoOptions{})
	if err != nil || !strings.Contains(string(data), `"findings": []`) {
		t.Errorf("a clean scan needs an empty list: %v %s", err, data)
	}
	if !report.IsDefectDojoExport(data) || report.IsDefectDojoExport([]byte(`{"findings":[]}`)) {
		t.Error("IsDefectDojoExport")
	}
	// Only the exact shape is ours to delete.
	for name, other := range map[string]string{
		"another tool":  `{"type":"GPUWarden","findings":[]}`,
		"unknown field": strings.Replace(string(data), `"findings"`, `"notes":"mine","findings"`, 1),
		"in a finding":  `{"type":"GPUWarden","description":"GPUWarden tenant isolation checks.","findings":[{"cwe":1}]}`,
		"two documents": string(data) + "{}",
		"other marker":  strings.Replace(string(data), "tenant isolation checks.", "tenant isolation checks, edited.", 1),
	} {
		if report.IsDefectDojoExport([]byte(other)) {
			t.Errorf("%s: taken for our own file", name)
		}
	}
}

// Triage in DefectDojo hangs on title and description. A tenant that arrives
// must not change either for anything that was already there.
func TestDefectDojoIdentitySurvivesAnUnrelatedTenant(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	identities := func(extra string) map[string]bool {
		res, err := collect.FromDir("../../test/fixtures/bad")
		if err != nil {
			t.Fatal(err)
		}
		more, err := collect.Decode([]byte(extra))
		if err != nil {
			t.Fatal(err)
		}
		ran, err := rules.Run(context.Background(), rs, append(more, res...), rules.Options{})
		if err != nil {
			t.Fatal(err)
		}
		r := report.Build(report.Input{Rules: rs, Findings: ran.Findings, Resources: len(res)})
		out := map[string]bool{}
		for _, f := range dojo(t, r, report.DefectDojoOptions{AllowUnchecked: true}).Findings {
			out[f["title"].(string)+"\n"+f["description"].(string)] = true
		}
		return out
	}
	before := identities("")
	after := identities(`
{apiVersion: v1, kind: Namespace, metadata: {name: team-c}}
---
{apiVersion: v1, kind: Pod, metadata: {name: train, namespace: team-c}, spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}
`)
	if len(before) == 0 {
		t.Fatal("no findings")
	}
	for id := range before {
		if !after[id] {
			t.Errorf("changed with a new tenant:\n%s", id)
		}
	}
}

// GPW-056 is about the cluster and is reported on whichever node showed the
// version first. That node must not be part of what DefectDojo compares.
func TestDefectDojoClusterFindingsDoNotFollowTheObject(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	node := func(name string) string {
		return "{apiVersion: v1, kind: Node, metadata: {name: " + name + `, labels: {nvidia.com/gpu.present: "true", nvidia.com/cuda.driver-version.full: 535.54.03}}, status: {allocatable: {nvidia.com/gpu: 8}}}`
	}
	version := func(manifests string) []map[string]any {
		res, err := collect.Decode([]byte(manifests))
		if err != nil {
			t.Fatal(err)
		}
		ran, err := rules.Run(context.Background(), rs, res, rules.Options{})
		if err != nil {
			t.Fatal(err)
		}
		r := report.Build(report.Input{Rules: rs, Findings: ran.Findings, Resources: len(res)})
		var out []map[string]any
		for _, f := range dojo(t, r, report.DefectDojoOptions{AllowUnchecked: true}).Findings {
			if f["vuln_id_from_tool"] == "GPW-056" {
				out = append(out, f)
			}
		}
		if len(out) != 1 {
			t.Fatalf("GPW-056 findings: %v", out)
		}
		return out
	}
	one, two := version(node("n1"))[0], version(node("n0") + "\n---\n" + node("n1"))[0]
	for _, k := range []string{"title", "description", "unique_id_from_tool"} {
		if one[k] != two[k] {
			t.Errorf("%s follows the node: %q vs %q", k, one[k], two[k])
		}
	}
	if !strings.Contains(one["impact"].(string), "n1") || !strings.Contains(two["impact"].(string), "n0") {
		t.Errorf("impact must name the object: %q, %q", one["impact"], two["impact"])
	}
}

// A finding without an object is named after the namespace it is about.
func TestDefectDojoTitleNamesTheAffectedNamespace(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	f := rules.Finding{RuleID: "GPW-091", Severity: "medium", Kind: "Namespace", Name: "tenant-a", AffectedNamespace: "tenant-a", NoObject: true, Message: "m"}
	r := report.Build(report.Input{Rules: rs, Findings: []rules.Finding{f}, Resources: 1})
	if got := dojo(t, r, report.DefectDojoOptions{AllowUnchecked: true}).Findings[0]["title"]; got != "GPW-091 on namespace tenant-a" {
		t.Errorf("title: %v", got)
	}
}
