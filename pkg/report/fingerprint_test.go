// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func sample() rules.Finding {
	return rules.Finding{
		RuleID: "GPW-001", Severity: "critical", Title: "Pod shares the host IPC namespace",
		Kind: "Pod", Namespace: "tenant-bad", Name: "host-namespaces", APIVersion: "v1",
		Message: "pod shares the host IPC namespace", Remediation: "Remove hostIPC.", Controls: []string{"tenant-isolation/ipc"},
	}
}

func fingerprintOf(f rules.Finding) string {
	return report.Build(report.Input{Findings: []rules.Finding{f}}).Findings[0].Fingerprint
}

// The value printed in docs/EMBEDDING.md. If it changes, every stored
// fingerprint changes: that needs a new prefix, not an edit here.
const sampleFingerprint = "v1:8c0cbd141b51582c02041d223157f7a9d9fb6793d59b8e6fe674b3db66a4dc81"

func TestFingerprintIsPinned(t *testing.T) {
	if got := fingerprintOf(sample()); got != sampleFingerprint || !regexp.MustCompile(`^v1:[0-9a-f]{64}$`).MatchString(got) {
		t.Errorf("got %s, want %s", got, sampleFingerprint)
	}
}

func TestFingerprintIgnoresWhatIsNotIdentity(t *testing.T) {
	keyed := sample()
	keyed.Key = "k"
	wide := keyed
	wide.NoObject = true
	for name, c := range map[string]struct {
		base   rules.Finding
		change func(*rules.Finding)
	}{
		"severity":                 {sample(), func(f *rules.Finding) { f.Severity = "low" }},
		"title":                    {sample(), func(f *rules.Finding) { f.Title = "x" }},
		"remediation":              {sample(), func(f *rules.Finding) { f.Remediation = "x" }},
		"controls":                 {sample(), func(f *rules.Finding) { f.Controls = nil }},
		"API version":              {sample(), func(f *rules.Finding) { f.APIVersion = "v2" }},
		"what is absent":           {sample(), func(f *rules.Finding) { f.Absent = []string{"Pod"} }},
		"message with a key":       {keyed, func(f *rules.Finding) { f.Message = "x" }},
		"object, for the cluster":  {wide, func(f *rules.Finding) { f.Kind, f.Name, f.Namespace, f.APIVersion = "Node", "n", "", "apps/v1" }},
		"message, for the cluster": {wide, func(f *rules.Finding) { f.Message = "x" }},
	} {
		f := c.base
		c.change(&f)
		if fingerprintOf(f) != fingerprintOf(c.base) {
			t.Errorf("%s changed the fingerprint", name)
		}
	}
}

func TestFingerprintSeparatesDifferentProblems(t *testing.T) {
	binding := func(affected string) rules.Finding {
		f := sample()
		f.Kind, f.Namespace, f.AffectedNamespace = "ClusterRoleBinding", "", affected
		return f
	}
	seen := map[string]string{
		fingerprintOf(sample()):     "original",
		fingerprintOf(binding("a")): "binding for a",
		fingerprintOf(binding("b")): "binding for b",
	}
	if len(seen) != 3 {
		t.Error("the affected namespace does not count")
	}
	for name, change := range map[string]func(*rules.Finding){
		"rule":               func(f *rules.Finding) { f.RuleID = "GPW-002" },
		"API group":          func(f *rules.Finding) { f.APIVersion = "apps/v1" },
		"kind":               func(f *rules.Finding) { f.Kind = "Job" },
		"resource namespace": func(f *rules.Finding) { f.Namespace = "b" },
		"name":               func(f *rules.Finding) { f.Name = "b" },
		"message":            func(f *rules.Finding) { f.Message = "b" },
		"key":                func(f *rules.Finding) { f.Key = "c" },
		"no object":          func(f *rules.Finding) { f.NoObject = true },
		// The same characters split differently over two fields.
		"moved boundary": func(f *rules.Finding) { f.Kind, f.Namespace = "Podt", "enant-bad" },
	} {
		f := sample()
		change(&f)
		if other, dup := seen[fingerprintOf(f)]; dup {
			t.Errorf("%s collides with %s", name, other)
		}
		seen[fingerprintOf(f)] = name
	}
}

// A consumer that computes it from the JSON must get the same value, even when
// a name is not valid UTF-8 (the JSON encoder replaces the bad bytes).
func TestFingerprintSurvivesJSON(t *testing.T) {
	f := sample()
	f.Name = "a\xff\xfeb<&>\u2028"
	data, err := json.Marshal(report.Build(report.Input{Findings: []rules.Finding{f}}))
	if err != nil {
		t.Fatal(err)
	}
	var back report.Report
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	f.Name = back.Findings[0].Resource.Name
	if got := back.Findings[0].Fingerprint; got == "" || got != fingerprintOf(f) {
		t.Errorf("the JSON has %q, its own values give %s", got, fingerprintOf(f))
	}
}
