// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"bytes"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/verify"
)

func pick(t *testing.T, names ...string) Map {
	t.Helper()
	m, err := load(t).Select(names)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func names(m Map) []string {
	var out []string
	for _, c := range m.Controls {
		out = append(out, c.Name())
	}
	return out
}

func mapText(t *testing.T, m Map) string {
	t.Helper()
	known, err := KnownIDs()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	WriteMap(&b, m, known)
	return b.String()
}

var (
	defaultNames = []string{"SP 800-234 SC-4", "SP 800-234 AC-2", "SP 800-53 AC-3", "SP 800-53 AC-4(21)",
		"SP 800-53 AC-6", "SP 800-53 CM-6", "SP 800-53 SC-4", "SP 800-53 SC-7(21)", "SP 800-53 SC-39",
		"SP 800-53 SI-2", aiAccess}
	nis2Names = []string{"NIS2 (EU) 2024/2690 Annex 6.8.1", "NIS2 (EU) 2024/2690 Annex 6.8.2(e)",
		"NIS2 (EU) 2024/2690 Annex 6.7.2", "NIS2 (EU) 2024/2690 Annex 6.3",
		"NIS2 (EU) 2024/2690 Annex 11.2", "NIS2 (EU) 2024/2690 Annex 11.3"}
	c5Names = []string{"BSI C5:2026 OPS-31", "BSI C5:2026 COS-06", "BSI C5:2026 COS-05",
		"BSI C5:2026 OPS-35", "BSI C5:2026 OPS-26", "BSI C5:2026 IAM-06"}
)

// Without a choice the output is that of before the other frameworks.
func TestNoChoiceLeavesTheOutputAsItWas(t *testing.T) {
	m := pick(t)
	if !slices.Equal(names(m), defaultNames) {
		t.Errorf("%v", names(m))
	}
	out := mapText(t, m) + text(t, Assess(m, scanReport(t, nil), allProbes(verify.Pass, verify.NotFound)))
	for _, s := range []string{"NIS2", "C5", "ISO/IEC", "crosswalk", "BSI"} {
		if strings.Contains(out, s) {
			t.Errorf("default output names %s", s)
		}
	}
	if !slices.Equal(names(pick(t, "nist", "ai-conformance")), defaultNames) {
		t.Error("the default is not nist and ai-conformance")
	}
}

func TestSelectFrameworks(t *testing.T) {
	for _, c := range []struct {
		choose []string
		want   []string
	}{
		{[]string{"nis2"}, nis2Names},
		{[]string{"c5"}, c5Names},
		{[]string{"c5", "nis2", "c5"}, slices.Concat(nis2Names, c5Names)},
		{[]string{"ai-conformance"}, []string{aiAccess}},
		{[]string{"iso27001"}, defaultNames[2:10]},
		{[]string{"all"}, slices.Concat(defaultNames, nis2Names, c5Names)},
	} {
		if got := names(pick(t, c.choose...)); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v", c.choose, got)
		}
	}
	for _, bad := range [][]string{{"soc2"}, {""}, {"nis2", "x\x1b"}, {"ISO27001"}} {
		if _, err := load(t).Select(bad); err == nil || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Whom a framework covers and whose text it is are said wherever it is shown.
func TestFrameworkNotes(t *testing.T) {
	for framework, want := range map[string][]string{
		"nis2":     {"cloud computing service providers", "data centre service providers", "not legal advice"},
		"c5":       {"Federal Office for Information Security", "CC BY-ND 4.0", "https://creativecommons.org/licenses/by-nd/4.0/", "our own"},
		"iso27001": {"800-53-Rev5-to-ISO 27001-2022", "version 1.0.0", "have not read", "not equivalent", "Rev 5.1.1", "Rev 5.2.0"},
	} {
		m := pick(t, framework)
		for _, out := range []string{mapText(t, m), text(t, Assess(m, scanReport(t, nil), nil))} {
			for _, s := range want {
				if !strings.Contains(out, s) {
					t.Errorf("%s: no %q", framework, s)
				}
			}
		}
	}
}

// The ISO/IEC 27001 line is what NIST's crosswalk lists, identifiers only.
func TestISOLineIsNISTsCrosswalk(t *testing.T) {
	want := map[string]string{
		"AC-3":     "A.5.15, A.5.33, A.8.3, A.8.4, A.8.18, A.8.20, A.8.26",
		"AC-4(21)": "",
		"AC-6":     "A.5.15, A.8.2, A.8.18",
		"CM-6":     "A.8.9",
		"SC-4":     "",
		"SC-7(21)": "",
		"SC-39":    "",
		"SI-2":     "A.6.8, A.8.8, A.8.32",
	}
	m := pick(t, "iso27001")
	if len(m.Controls) != len(want) {
		t.Fatalf("%v", names(m))
	}
	const doc = "NIST's crosswalk 800-53-Rev5-to-ISO 27001-2022, version 1.0.0, "
	out := text(t, Assess(m, scanReport(t, nil), nil))
	for _, c := range m.Controls {
		line := doc + "relates this SP 800-53 control to ISO/IEC 27001:2022 " + want[c.ID]
		if want[c.ID] == "" {
			line = doc + "lists no ISO/IEC 27001:2022 identifier for this SP 800-53 control"
		}
		if c.Crosswalk != line+"." {
			t.Errorf("%s: %q", c.ID, c.Crosswalk)
		}
		if !strings.Contains(out, c.Crosswalk) || !strings.Contains(mapText(t, m), c.Crosswalk) {
			t.Errorf("%s: line not printed", c.ID)
		}
	}
	for _, c := range pick(t, "nist").Controls {
		if c.Crosswalk != "" {
			t.Errorf("%s: a line nobody asked for", c.Name())
		}
	}
	// Only SP 800-53 controls carry it, not the SP 800-234 ones.
	for _, c := range pick(t, "all").Controls {
		if (c.Crosswalk != "") != (c.Source.Name == "SP 800-53") {
			t.Errorf("%s: %q", c.Name(), c.Crosswalk)
		}
	}
	if ids := regexp.MustCompile(`A\.\d+\.\d+`).FindAllString(out, -1); len(ids) == 0 {
		t.Error("no identifiers")
	}
}

func TestLoadRefusesABadCrosswalk(t *testing.T) {
	ok := "sources: [{key: s, framework: f, name: S, url: u}]\n" +
		"controls: [{source: s, id: X-1, title: T, entries: [{ids: [B1], why: w, not: n}]}]\n" +
		"crosswalk: {of: s, framework: i, name: N, version: \"1\", url: u, note: n, ids: {X-1: [A.8.9]}}\n"
	if _, err := Load([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"a control left out": strings.Replace(ok, "{X-1: [A.8.9]}", "{}", 1),
		"unknown control":    strings.Replace(ok, "{X-1: [A.8.9]}", "{X-1: [], Z-9: []}", 1),
		"not an identifier":  strings.Replace(ok, "A.8.9", "Network controls", 1),
		"unknown source":     strings.Replace(ok, "of: s", "of: z", 1),
		"no version":         strings.Replace(ok, `version: "1", `, "", 1),
		"no framework":       strings.Replace(ok, "framework: f, ", "", 1),
	} {
		if _, err := Load([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The new controls follow the rules of the old ones: no best result for a
// narrowed scan, nor without the probes a control maps.
func TestOtherFrameworksNeverLookBetter(t *testing.T) {
	m, v := pick(t, "nis2", "c5"), allProbes(verify.Pass, verify.NotFound)
	narrow := scanReport(t, nil)
	narrow.Scope.Namespace = ptr("tenant-a")
	for _, a := range Assess(m, narrow, v).Controls {
		if a.Rank() == RankNothing {
			t.Errorf("%s: a narrowed scan ranks best", a.Control.Name())
		}
	}
	probes := map[string]bool{}
	for _, p := range verify.All() {
		probes[p.ID] = true
	}
	other := allProbes(verify.Pass, verify.NotFound)
	other.Platform = "openshift"
	for name, p := range map[string]*verify.Report{"no probes": nil, "other platform": other} {
		for _, a := range Assess(m, scanReport(t, nil), p).Controls {
			if slices.ContainsFunc(a.Control.IDs(), func(id string) bool { return probes[id] }) && a.Rank() == RankNothing {
				t.Errorf("%s: %s ranks best", name, a.Control.Name())
			}
		}
	}
}

func TestOtherFrameworksDoNotOverclaim(t *testing.T) {
	m := pick(t, "all")
	out := mapText(t, m)
	for _, v := range []*verify.Report{nil, allProbes(verify.Pass, verify.NotFound), allProbes(verify.Leak, verify.Found)} {
		out += text(t, Assess(m, scanReport(t, nil), v))
	}
	doc, err := os.ReadFile("../../docs/CONTROLS.md")
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"output": out, "docs/CONTROLS.md": string(doc)} {
		if w := overclaim(s); w != "" {
			t.Errorf("%s holds %q", name, w)
		}
	}
}
