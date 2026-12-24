// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package advisory

import (
	"slices"
	"testing"
)

// Just below a fix is affected by the id, the fix itself is not.
func TestRuntimeAndPlatformBoundaries(t *testing.T) {
	cases := []struct {
		component, id, affected, fixed string
	}{
		{Containerd, "CVE-2026-53492", "2.1.8", "2.1.9"},
		{Containerd, "CVE-2026-53492", "2.2.4", "2.2.5"},
		{Containerd, "CVE-2026-53492", "2.3.1", "2.3.2"},
		{Containerd, "CVE-2026-53488", "1.7.32", "1.7.33"},
		{Containerd, "CVE-2026-53488", "2.0.9", "2.0.10"},
		{Containerd, "CVE-2026-95837", "2.1.9", "2.2.7"}, // no fix on 2.1
		{Containerd, "CVE-2026-95837", "2.3.3", "2.3.4"},
		{Containerd, "CVE-2026-46680", "1.7.31", "1.7.32"},
		{Containerd, "CVE-2026-46680", "2.1.9", "2.2.4"},
		{CRIO, "CVE-2026-92574", "1.34.13", "1.34.14"},
		{CRIO, "CVE-2026-92574", "1.36.5", "1.36.6"},
		{CRIO, "CVE-2026-15801", "1.37.0", "1.37.1"},
		{CRIO, "CVE-2026-62146", "1.35.6", "1.35.7"},
		{CRIO, "CVE-2026-106096", "1.37.3", "1.37.4"},
		{DCGM, "CVE-2026-47483", "4.5.2", "4.5.3"},
		{DCGMExporter, "CVE-2026-47483", "4.8.1", "4.8.2"},
		{Ray, "CVE-2026-126195", "2.56.0", "2.57.0"},
		{Ray, "CVE-2026-41486", "2.54.0", "2.55.0"},
		{SGLang, "CVE-2026-126021", "0.5.22", "0.5.23"},
		{SGLang, "CVE-2026-5760", "0.5.10", "0.5.11"},
		{Triton, "CVE-2026-47487", "26.02", "26.03"},
		{KubeflowPipelines, "GHSA-w9j6-6675-75m4", "2.18.0", "2.18.1"},
		{KubeflowPipelines, "CVE-2026-77596", "2.17.3", "2.18.0"},
		{ModelRegistry, "CVE-2026-63631", "0.3.10", "0.3.11"},
		{KubeVirt, "CVE-2025-64324", "1.6.0", "1.6.1"},
		{KubeVirt, "CVE-2025-64432", "1.5.2", "1.5.3"},
		{NVSentinel, "CVE-2026-65131", "1.19.0", "1.20.0"},
	}
	d := db(t)
	for _, c := range cases {
		if r := d.Match(c.component, c.affected); r.Status != Vulnerable || !slices.Contains(r.CVEs(), c.id) {
			t.Errorf("%s %s: %v %v, want %s", c.component, c.affected, r.Status, r.CVEs(), c.id)
		}
		if r := d.Match(c.component, c.fixed); slices.Contains(r.CVEs(), c.id) {
			t.Errorf("%s %s still has %s", c.component, c.fixed, c.id)
		}
	}
}

func TestContainerdOlderThanJudged(t *testing.T) {
	d := db(t)
	for _, v := range []string{"1.6.38", "1.2.0", "0.2.3", "", "latest"} {
		if r := d.Match(Containerd, v); r.Status != Unknown {
			t.Errorf("%q: %v", v, r.Status)
		}
	}
	// Versions as runtimes and distributions write them.
	for _, v := range []string{"v2.2.1", "2.2.1", "2.2.5-k3s1.33", "1.7.24~ds1", "1.7.27+unknown"} {
		if r := d.Match(Containerd, v); r.Status != Vulnerable {
			t.Errorf("%q: %v %s", v, r.Status, r.Reason)
		}
	}
	// A release range does not reach before its start.
	if r := d.Match(Containerd, "2.0.14"); slices.Contains(r.CVEs(), "CVE-2026-53492") {
		t.Errorf("2.0: %v", r.CVEs())
	}
}

func TestLoadRejectsBadJudgedFrom(t *testing.T) {
	const entry = "advisories:\n  - {component: containerd, cves: [CVE-2026-1000], fixed: \"1.7.1\", affected: x, severity: low, source: \"https://example.com\", checked: 2026-12-24}\n"
	if _, err := Load([]byte("judged-from: {containerd: \"1.7.0\"}\n" + entry)); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{"judged-from: {nothing: \"1.7.0\"}\n", "judged-from: {containerd: \"1.7\"}\n"} {
		if _, err := Load([]byte(bad + entry)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Ray publishes hotfix images with a commit in the tag.
func TestRayCommitTags(t *testing.T) {
	d := db(t)
	for _, v := range []string{"2.54.0.77f20b-py311-gpu", "2.56.0.9679a5-extra-py313-cu129", "2.56.0.123456"} {
		if r := d.Match(Ray, v); r.Status != Vulnerable || !slices.Contains(r.CVEs(), "CVE-2026-126195") {
			t.Errorf("%q: %v %s", v, r.Status, r.Reason)
		}
	}
	if r := d.Match(Ray, "2.57.0.9679a5-py313"); r.Status != NoKnownFlaw {
		t.Errorf("fixed: %v %s", r.Status, r.Reason)
	}
	// Only a six digit commit, and only for Ray.
	for _, c := range [][2]string{{Ray, "2.54.0.77f2"}, {Ray, "2.54.0.zzzzzz"}, {Containerd, "2.2.1.77f20b"}} {
		if r := d.Match(c[0], c[1]); r.Status != Unknown {
			t.Errorf("%v: %v", c, r.Status)
		}
	}
}
