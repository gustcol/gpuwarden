// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package advisory

import (
	"strings"
	"testing"
)

func db(t *testing.T) *DB {
	t.Helper()
	d, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestParseVersion(t *testing.T) {
	cases := []struct {
		in    string
		parts string // "" means unreadable
		pre   bool
	}{
		{"1.19.1", "1.19.1", false},
		{"v1.17.8-ubuntu20.04", "1.17.8", false},
		{"v1.17.8-ubi8", "1.17.8", false},
		{"v0.12.0-fips", "0.12.0", false},
		{"580.105.08", "580.105.8", false},
		{"580.105.08-ubuntu22.04", "580.105.8", false},
		{"580.105", "580.105", false},
		{"1.17.4+dfsg1", "1.17.4", false},
		{"26.05.0rc1", "26.5.0", true},
		{"25.11.0-0rc1", "25.11.0", true},
		{"v1.19.1-rc.2", "1.19.1", true},
		{"26.05.4-1.el9", "26.5.4", false},
		{"  v24.9.0 ", "24.9.0", false},
		{"", "", false},
		{"latest", "", false},
		{"v1", "", false},
		{"580", "", false},
		{"580-ubuntu22.04", "", false},
		{"1.2.3.4", "", false},
		{"1..2", "", false},
		{"1.2.", "", false},
		{"1.x", "", false},
		{"1.2x", "", false},
		{"sha256:0123abcd", "", false},
		{"ubuntu20.04", "", false},
		{"99999999999999999999.1", "", false},
		{"-1.2", "", false},
		{"1.2 3", "", false},
	}
	for _, c := range cases {
		v, ok := ParseVersion(c.in)
		if ok != (c.parts != "") {
			t.Errorf("%q: ok=%v", c.in, ok)
			continue
		}
		if ok && (v.Numbers() != c.parts || v.Pre != c.pre) {
			t.Errorf("%q: got %s pre=%v", c.in, v.Numbers(), v.Pre)
		}
	}
}

func TestImageVersion(t *testing.T) {
	cases := []struct{ ref, repo, tag, digest string }{
		{"nvcr.io/nvidia/gpu-operator:v25.3.0", "nvcr.io/nvidia/gpu-operator", "v25.3.0", ""},
		{"reg.local:5000/nvidia/k8s/container-toolkit", "reg.local:5000/nvidia/k8s/container-toolkit", "", ""},
		{"reg.local:5000/a/b:v1.2.3@sha256:ab", "reg.local:5000/a/b", "v1.2.3", "sha256:ab"},
		{"registry.connect.redhat.com/nvidia/gpu-operator@sha256:ab", "registry.connect.redhat.com/nvidia/gpu-operator", "", "sha256:ab"},
		{"busybox:latest", "busybox", "latest", ""},
		{"", "", "", ""},
	}
	for _, c := range cases {
		repo, tag, digest := SplitImage(c.ref)
		if repo != c.repo || tag != c.tag || digest != c.digest {
			t.Errorf("%q: got %q %q %q", c.ref, repo, tag, digest)
		}
	}
}

// Every fixed version, per component and branch: just below is affected, the
// fixed version and just above are not affected by that entry.
func TestBoundaries(t *testing.T) {
	cases := []struct {
		component, version string
		want               Status
		cve                string // a CVE that must (vulnerable) or must not be listed
	}{
		{ContainerToolkit, "1.16.1", Vulnerable, "CVE-2024-0132"},
		{ContainerToolkit, "1.16.2", Vulnerable, "CVE-2024-0134"},
		{ContainerToolkit, "1.17.0", Vulnerable, "CVE-2024-0135"},
		{ContainerToolkit, "1.17.3", Vulnerable, "CVE-2025-23359"},
		{ContainerToolkit, "1.17.7", Vulnerable, "CVE-2025-23266"},
		{ContainerToolkit, "1.17.8", Vulnerable, "CVE-2026-24260"},
		{ContainerToolkit, "1.19.0", Vulnerable, "CVE-2026-24260"},
		{ContainerToolkit, "1.19.1", NoKnownFlaw, ""},
		{ContainerToolkit, "1.19.2", NoKnownFlaw, ""},
		{ContainerToolkit, "v1.20.0-ubuntu20.04", NoKnownFlaw, ""},
		{ContainerToolkit, "1.19.1-rc.1", Unknown, ""},
		{ContainerToolkit, "1.19", Unknown, ""},
		{ContainerToolkit, "1.20", NoKnownFlaw, ""},
		{ContainerToolkit, "latest", Unknown, ""},
		{GPUOperator, "26.3.1", Vulnerable, "CVE-2026-24260"},
		{GPUOperator, "26.3.2", NoKnownFlaw, ""},
		{GPUOperator, "26.3.3", NoKnownFlaw, ""},
		{GPUOperator, "v24.6.1", Vulnerable, "CVE-2024-0132"},
		{GPUOperator, "25.3.2", Vulnerable, "CVE-2026-24260"},
		{KAIScheduler, "v0.12.99", Vulnerable, "CVE-2026-24176"},
		{KAIScheduler, "v0.13.0", NoKnownFlaw, ""},
		{KAIScheduler, "v0.13.1", NoKnownFlaw, ""},

		{GPUDriver, "535.309.00", Vulnerable, ""},
		{GPUDriver, "535.309.01", Unknown, ""}, // older branch, newest bulletins say nothing
		{GPUDriver, "535.310.00", Unknown, ""},
		{GPUDriver, "570.211.00", Vulnerable, ""},
		{GPUDriver, "570.211.01", Unknown, ""},
		{GPUDriver, "580.196.10", Vulnerable, "CVE-2026-65152"},
		{GPUDriver, "580.196.11", NoKnownFlaw, ""},
		{GPUDriver, "580.196.12", NoKnownFlaw, ""},
		{GPUDriver, "590.48.00", Vulnerable, ""},
		{GPUDriver, "590.48.01", Unknown, ""},
		{GPUDriver, "595.112.12", Vulnerable, "CVE-2026-65152"},
		{GPUDriver, "595.112.13", NoKnownFlaw, ""},
		{GPUDriver, "595.112.14", NoKnownFlaw, ""},
		{GPUDriver, "610.57.03", Vulnerable, ""},
		{GPUDriver, "610.57.04", Unknown, ""},
		{GPUDriver, "610.57.05", Unknown, ""},
		{GPUDriver, "615.71.08", Vulnerable, ""},
		{GPUDriver, "615.71.09", Unknown, ""},
		{GPUDriver, "615.71.10", Unknown, ""},
		{GPUDriver, "620.70.09", Vulnerable, "CVE-2026-65152"},
		{GPUDriver, "620.70.10", NoKnownFlaw, ""},
		{GPUDriver, "620.70.11", NoKnownFlaw, ""},
		{GPUDriver, "625.10.01", NoKnownFlaw, ""},
		{GPUDriver, "550.90.07", Unknown, ""},
		{GPUDriver, "580", Unknown, ""},

		{VGPUManager, "580.178.04", Vulnerable, "CVE-2026-47489"},
		{VGPUManager, "580.178.05", NoKnownFlaw, ""},
		{VGPUManager, "580.196.09", NoKnownFlaw, ""},
		{VGPUManager, "595.91.03", Vulnerable, "CVE-2026-47604"},
		{VGPUManager, "595.91.04", NoKnownFlaw, ""},
		{VGPUManager, "595.112.08", NoKnownFlaw, ""},
		{VGPUManager, "580.126.08", Vulnerable, "CVE-2026-24187"},
		{VGPUManager, "535.309.01", Unknown, ""},
		{VGPUManager, "550.163.02", Unknown, ""},
		{VGPUManager, "570.211.01", Unknown, ""},
		{VGPUManager, "590.44.01", Unknown, ""}, // only a Cloud Gaming row, which is left out
		{VGPUManager, "590.48.01", Unknown, ""},
		{VGPUManager, "620.70.04", NoKnownFlaw, ""},
		{VGPUManager, "582.51", Unknown, ""},
		{VGPUManager, "596.38", Unknown, ""},
		{VGPUManager, "2026.01.01", Unknown, ""},
		{VGPUManager, "580", Unknown, ""},

		{Slurm, "23.11.10", Vulnerable, "CVE-2025-43904"},
		{Slurm, "23.11.11", Unknown, ""},
		{Slurm, "23.11.12", Unknown, ""},
		{Slurm, "24.05.7", Vulnerable, "CVE-2025-43904"},
		{Slurm, "24.05.8", Unknown, ""},
		{Slurm, "24.05.9", Unknown, ""},
		{Slurm, "24.11.4", Vulnerable, "CVE-2025-43904"},
		{Slurm, "24.11.5", Unknown, ""},
		{Slurm, "24.11.6", Unknown, ""},
		{Slurm, "25.05.8", Vulnerable, "CVE-2026-65168"},
		{Slurm, "25.05.9", NoKnownFlaw, ""},
		{Slurm, "25.05.10", NoKnownFlaw, ""},
		{Slurm, "25.11.7", Vulnerable, "CVE-2026-65107"},
		{Slurm, "25.11.8", NoKnownFlaw, ""},
		{Slurm, "25.11.9", NoKnownFlaw, ""},
		{Slurm, "26.05.3", Vulnerable, "CVE-2026-65140"},
		{Slurm, "26.05.4", NoKnownFlaw, ""},
		{Slurm, "26.05.5", NoKnownFlaw, ""},
		{Slurm, "26.05.0rc1", Vulnerable, "CVE-2026-65107"},
		{Slurm, "26.11.0", NoKnownFlaw, ""},
		{Slurm, "22.05.8", Unknown, ""},
		{Slurm, "", Unknown, ""},
		{"no-such-component", "1.0.0", Unknown, ""},
	}
	d := db(t)
	for _, c := range cases {
		r := d.Match(c.component, c.version)
		if r.Status != c.want {
			t.Errorf("%s %q: got %v (%s), want %v", c.component, c.version, r.Status, r.Reason, c.want)
			continue
		}
		if c.cve != "" && !strings.Contains(strings.Join(r.CVEs(), " "), c.cve) {
			t.Errorf("%s %q: %s missing from %v", c.component, c.version, c.cve, r.CVEs())
		}
		if (r.Status == Unknown) != (r.Reason != "") {
			t.Errorf("%s %q: reason %q", c.component, c.version, r.Reason)
		}
		if r.Status == Vulnerable && (r.Fixed() == "" || len(r.Sources()) == 0 || r.Checked() == "") {
			t.Errorf("%s %q: incomplete result %+v", c.component, c.version, r)
		}
	}
}

// Each entry of the shipped data is checked on its own branch: the fixed
// version is never matched by it.
func TestEveryEntryExcludesItsFixedVersion(t *testing.T) {
	d := db(t)
	for _, a := range d.Advisories {
		for _, m := range d.Match(a.Component, a.Fixed).Matches {
			if m.Fixed == a.Fixed && m.Source == a.Source {
				t.Errorf("%s %s matches its own fixed version", a.Component, a.Fixed)
			}
		}
	}
}

func TestLoadRejectsBadData(t *testing.T) {
	const good = `
branches:
  slurm: {parts: 2, current: ["25.11"]}
advisories:
  - component: slurm
    branch: "25.11"
    cves: [CVE-2026-65107]
    fixed: "25.11.8"
    affected: before 25.11.8
    source: https://example.org/a
    checked: 2026-12-22
`
	if _, err := Load([]byte(good)); err != nil {
		t.Fatalf("good data rejected: %v", err)
	}
	bad := map[string]string{
		"empty":             "",
		"no advisories":     "advisories: []",
		"not yaml":          "advisories: [",
		"unknown field":     strings.Replace(good, "affected:", "affectd:", 1),
		"unknown component": strings.ReplaceAll(good, "slurm", "munge"),
		"no cves":           strings.Replace(good, "[CVE-2026-65107]", "[]", 1),
		"bad cve":           strings.Replace(good, "CVE-2026-65107", "CVE-26-1", 1),
		"repeated cve":      strings.Replace(good, "CVE-2026-65107", "CVE-2026-65107, CVE-2026-65107", 1),
		"unreadable fixed":  strings.Replace(good, `fixed: "25.11.8"`, `fixed: "latest"`, 1),
		"short fixed":       strings.Replace(good, `fixed: "25.11.8"`, `fixed: "25.11"`, 1),
		"suffixed fixed":    strings.Replace(good, `fixed: "25.11.8"`, `fixed: "25.11.8-rc1"`, 1),
		"fixed off branch":  strings.Replace(good, `fixed: "25.11.8"`, `fixed: "25.05.8"`, 1),
		"missing branch":    strings.Replace(good, `    branch: "25.11"`+"\n", "", 1),
		"short branch":      strings.Replace(good, `branch: "25.11"`, `branch: "25"`, 1),
		"bad current":       strings.Replace(good, `current: ["25.11"]`, `current: ["x"]`, 1),
		"http source":       strings.Replace(good, "https://", "http://", 1),
		"no source":         strings.Replace(good, "source: https://example.org/a", "source: ''", 1),
		"bad date":          strings.Replace(good, "2026-12-22", "22/12/2026", 1),
		"no affected":       strings.Replace(good, "affected: before 25.11.8", "affected: ''", 1),
		"bad severity":      strings.Replace(good, "checked:", "severity: urgent\n    checked:", 1),
		"duplicate entry":   good + good[strings.Index(good, "  - component"):],
		"two documents":     good + "---\n" + good,
	}
	for name, data := range bad {
		if _, err := Load([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"v1.17.8-ubuntu20.04", "580.105.08", "26.05.0rc1", "latest", "sha256:ab", "", "1..2", "v", "9999999999.1"} {
		f.Add(s)
	}
	d, err := Default()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := ParseVersion(s)
		if ok {
			if len(v.Parts) < 2 || len(v.Parts) > 3 {
				t.Fatalf("%q: %v", s, v.Parts)
			}
			again, ok2 := ParseVersion(v.Numbers())
			if !ok2 || again.Numbers() != v.Numbers() {
				t.Fatalf("%q: %s does not parse back", s, v.Numbers())
			}
		}
		for _, c := range []string{ContainerToolkit, GPUDriver, Slurm} {
			if r := d.Match(c, s); !ok && r.Status != Unknown {
				t.Fatalf("%q: unreadable but %v", s, r.Status)
			}
		}
		SplitImage(s)
	})
}

// A driver branch may only be listed as current when the newest bulletin has a
// row for it. Otherwise a fixed version would look fine without NVIDIA having
// said so.
func TestCurrentDriverBranchesAreInNewestBulletin(t *testing.T) {
	db, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, component := range []string{GPUDriver, VGPUManager} {
		newest, covered := "", map[string]bool{}
		for _, a := range db.Advisories {
			if a.Component == component && a.Source > newest {
				newest = a.Source
			}
		}
		for _, a := range db.Advisories {
			if a.Component == component && a.Source == newest {
				covered[a.Branch] = true
			}
		}
		for _, b := range db.Branches[component].Current {
			if !covered[b] {
				t.Errorf("%s branch %s is current but %s has no entry for it", component, b, newest)
			}
		}
	}
}

// vGPU 19.4 is 580.126.08, not the 580.129.08 of bulletin 5747, so it has the
// later flaws and not those of 5747.
func TestVGPUManagerCorrectedRow(t *testing.T) {
	cves := strings.Join(db(t).Match(VGPUManager, "580.126.08").CVEs(), " ")
	if !strings.Contains(cves, "CVE-2026-47489") || strings.Contains(cves, "CVE-2025-33219") {
		t.Errorf("got %s", cves)
	}
}
