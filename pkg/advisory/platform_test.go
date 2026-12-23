// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package advisory

import (
	"strings"
	"testing"
)

func TestSchedulerAndInferenceVersions(t *testing.T) {
	cases := []struct {
		component, version string
		want               Status
		id                 string
	}{
		{VLLM, "v0.21.0", Vulnerable, "CVE-2026-48746"},
		{VLLM, "0.34.0", Vulnerable, "GHSA-mcj5-2fwq-8jq4"},
		{VLLM, "0.35.0", NoKnownFlaw, ""},
		{VLLM, "0.8.5.post1", Vulnerable, "CVE-2026-48746"},
		{SGLang, "v0.5.9", Vulnerable, "CVE-2026-3059"},
		{SGLang, "0.5.22", Vulnerable, "CVE-2026-15978"},
		{SGLang, "1.0.0", NoKnownFlaw, ""},
		{SGLang, "0.3.0", NoKnownFlaw, ""}, // older than every lower bound
		{Triton, "26.06-py3", Vulnerable, "CVE-2026-16497"},
		{Triton, "26.07-py3", NoKnownFlaw, ""},
		{Dynamo, "1.6.1", Vulnerable, "CVE-2026-47474"},
		{Dynamo, "1.6.2", NoKnownFlaw, ""},
		{YuniKorn, "1.9.0", Vulnerable, "CVE-2026-97146"},
		{YuniKorn, "1.10.0", NoKnownFlaw, ""},
		{Volcano, "1.9.0", Vulnerable, "CVE-2025-32777"},
		{Volcano, "1.10.2", Vulnerable, "CVE-2026-44247"},
		{Volcano, "1.12.4", NoKnownFlaw, ""},
		{Volcano, "1.13.2", Vulnerable, "CVE-2026-44247"},
		{Volcano, "1.15.1", Vulnerable, "GHSA-j38h-7pfq-cxmw"},
		{Volcano, "1.15.2", NoKnownFlaw, ""},
		{ArgoWorkflows, "3.6.19", Vulnerable, "CVE-2026-31892"},
		{ArgoWorkflows, "3.7.15", Vulnerable, "GHSA-vm9v-p987-xm32"},
		{ArgoWorkflows, "4.0.5", Vulnerable, "CVE-2026-54526"},
		{ArgoWorkflows, "4.0.11", Vulnerable, "GHSA-vm9v-p987-xm32"},
		{ArgoWorkflows, "4.0.12", NoKnownFlaw, ""},
		{SGLang, "0.5.22", Vulnerable, "CVE-2026-126021"},
		{SGLang, "0.5.22", Vulnerable, "CVE-2026-15976"},
		{VLLM, "0.23.0", Vulnerable, "CVE-2026-116176"},
		{VLLM, "0.7.3", Vulnerable, "CVE-2025-29783"},
		{VLLM, "v0.10.1.1", Vulnerable, "CVE-2026-48746"},
		{ArgoWorkflows, "4.1.3", Vulnerable, "GHSA-q65w-j2vp-47c4"},
		{ArgoWorkflows, "4.1.4", NoKnownFlaw, ""},
		{ArgoWorkflows, "4.0", Unknown, ""}, // cannot be told from 4.0.6
		{VLLM, "0.8.3", Vulnerable, "CVE-2026-22778"},
		{VLLM, "0.14.0", Vulnerable, "CVE-2026-22778"},
		{ArgoWorkflows, "3.6.13", Vulnerable, "CVE-2025-66626"},
		{ArgoWorkflows, "3.7.4", Vulnerable, "CVE-2025-66626"},
	}
	d := db(t)
	for _, c := range cases {
		r := d.Match(c.component, c.version)
		if r.Status != c.want {
			t.Errorf("%s %q: got %v (%s), want %v", c.component, c.version, r.Status, r.Reason, c.want)
			continue
		}
		if c.id != "" && !strings.Contains(strings.Join(r.CVEs(), " "), c.id) {
			t.Errorf("%s %q: %s missing from %v", c.component, c.version, c.id, r.CVEs())
		}
	}
}

func TestLoadLowerBound(t *testing.T) {
	entry := func(component, extra string) string {
		extra += "    severity: low\n"
		return "advisories:\n  - component: " + component + "\n    cves: [CVE-2026-1000]\n    fixed: \"1.2.0\"\n" + extra +
			"    affected: x\n    source: https://example.com\n    checked: 2026-12-23\n"
	}
	if _, err := Load([]byte(entry(VLLM, "    from: \"1.0.0\"\n"))); err != nil {
		t.Errorf("good: %v", err)
	}
	for name, data := range map[string]string{
		"from not a release":      entry(VLLM, "    from: \"1.0\"\n"),
		"from not below fixed":    entry(VLLM, "    from: \"1.2.0\"\n"),
		"two numbers, not Triton": strings.Replace(entry(VLLM, ""), "1.2.0", "1.2", 1),
	} {
		if _, err := Load([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadDemandsSeverity(t *testing.T) {
	const entry = "advisories:\n  - component: vllm\n    cves: [CVE-2026-1000]\n    fixed: \"1.2.0\"\n" +
		"    affected: x\n    source: https://example.com\n    checked: 2026-12-23\n"
	if _, err := Load([]byte(entry)); err == nil {
		t.Error("an entry without a severity was accepted")
	}
}

func TestNewAdvisoriesEndAtTheFix(t *testing.T) {
	d := db(t)
	for component, versions := range map[string]map[string]string{
		VLLM:          {"0.14.1": "CVE-2026-22778", "0.8.2": "CVE-2026-22778"},
		ArgoWorkflows: {"3.6.14": "CVE-2025-66626", "3.7.5": "CVE-2025-66626", "4.0.0": "CVE-2025-66626"},
	} {
		for version, id := range versions {
			r := d.Match(component, version)
			if got := strings.Join(r.CVEs(), " "); strings.Contains(got, id) {
				t.Errorf("%s %s: %s", component, version, got)
			}
		}
	}
}

// A finding lists the ids of several entries, so each condition names its own.
func TestLoadDemandsTheIDInACondition(t *testing.T) {
	entry := func(condition string) []byte {
		return []byte("advisories:\n  - component: vllm\n    cves: [CVE-2026-1000, CVE-2026-1001]\n    fixed: \"1.2.0\"\n" +
			"    affected: x\n    severity: low\n    condition: \"" + condition + "\"\n    source: https://example.com\n    checked: 2026-12-23\n")
	}
	for _, good := range []string{"CVE-2026-1000 needs x", "CVE-2026-1001 and CVE-2026-1000 need x"} {
		if _, err := Load(entry(good)); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"needs x", "only with CVE-2026-1000", "CVE-2026-2000 needs x", "CVE-2026-10000 needs x"} {
		if _, err := Load(entry(bad)); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestOneSourceForTwoRanges(t *testing.T) {
	const two = "advisories:\n" +
		"  - {component: argo-workflows, cves: [CVE-2026-1000], fixed: \"1.2.0\", affected: x, severity: low, source: \"https://example.com\", checked: 2026-12-23}\n" +
		"  - {component: argo-workflows, cves: [CVE-2026-1000], from: \"2.0.0\", fixed: \"2.2.0\", affected: x, severity: low, source: \"https://example.com\", checked: 2026-12-23}\n"
	if _, err := Load([]byte(two)); err != nil {
		t.Error(err)
	}
	for _, a := range db(t).Advisories {
		if strings.Contains(a.Source, "?") {
			t.Errorf("made up source %s", a.Source)
		}
	}
}
