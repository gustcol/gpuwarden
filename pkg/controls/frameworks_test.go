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

	"github.com/gustcol/gpuwarden/pkg/rules"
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
	sncNames = []string{"SecNumCloud 3.2 5.3 c)", "SecNumCloud 3.2 9.7 a)", "SecNumCloud 3.2 9.7 c)",
		"SecNumCloud 3.2 10.1 a)", "SecNumCloud 3.2 12.11", "SecNumCloud 3.2 13.2 a)"}
	doraNames = []string{doraAct + "28(5)", doraAct + "30(2)(c)", doraAct + "30(3)(c)",
		doraRTS + "6(2)", doraRTS + "10(2)", doraRTS + "11(2)(b)", doraRTS + "13(a)", doraRTS + "13(c)", doraRTS + "21(a)"}
)

const (
	doraAct = "DORA (EU) 2022/2554 Article "
	doraRTS = "DORA RTS (EU) 2024/1774 Article "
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
		{[]string{"secnumcloud"}, sncNames},
		{[]string{"dora"}, doraNames},
		{[]string{"fedramp20x"}, defaultNames[2:10]},
		{[]string{"fedramp20x", "iso27001"}, defaultNames[2:10]},
		{[]string{"all"}, slices.Concat(defaultNames, nis2Names, c5Names, sncNames, doraNames)},
	} {
		if got := names(pick(t, c.choose...)); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v", c.choose, got)
		}
	}
	for _, bad := range [][]string{{"soc2"}, {""}, {"nis2", "x\x1b"}, {"ISO27001"}, {"fedramp"}, {"DORA"}} {
		if _, err := load(t).Select(bad); err == nil || strings.Contains(err.Error(), "\x1b") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Whom a framework covers and whose text it is are said wherever it is shown.
func TestFrameworkNotes(t *testing.T) {
	for framework, want := range map[string][]string{
		"nis2":        {"cloud computing service providers", "data centre service providers", "not legal advice"},
		"c5":          {"Federal Office for Information Security", "CC BY-ND 4.0", "https://creativecommons.org/licenses/by-nd/4.0/", "our own"},
		"iso27001":    {"800-53-Rev5-to-ISO 27001-2022", "version 1.0.0", "have not read", "not equivalent", "Rev 5.1.1", "Rev 5.2.0"},
		"secnumcloud": {"ANSSI", "our own", "French", "qualification"},
		"dora": {"financial entities", "critical ICT third-party service providers", "Article 2",
			"never says who is in scope", "not legal advice"},
		"fedramp20x": {"Consolidated Rules for 2026", "version 33", "43e916b3ad2c2a82b1bc682df894ec10de25f195",
			"does not validate", "persistent"},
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
		if !slices.Equal(c.Crosswalks, []string{line + "."}) {
			t.Errorf("%s: %q", c.ID, c.Crosswalks)
		}
		if !strings.Contains(out, line+".") || !strings.Contains(mapText(t, m), line+".") {
			t.Errorf("%s: line not printed", c.ID)
		}
	}
	for _, c := range pick(t, "nist").Controls {
		if len(c.Crosswalks) != 0 {
			t.Errorf("%s: a line nobody asked for", c.Name())
		}
	}
	// Only SP 800-53 controls carry it, not the SP 800-234 ones.
	for _, c := range pick(t, "all").Controls {
		want := 0
		if c.Source.Name == "SP 800-53" {
			want = 2
		}
		if len(c.Crosswalks) != want {
			t.Errorf("%s: %q", c.Name(), c.Crosswalks)
		}
	}
	if ids := regexp.MustCompile(`A\.\d+\.\d+`).FindAllString(out, -1); len(ids) == 0 {
		t.Error("no identifiers")
	}
}

func TestLoadRefusesABadCrosswalk(t *testing.T) {
	ok := "sources: [{key: s, framework: f, name: S, url: u}]\n" +
		"controls: [{source: s, id: X-1, title: T, entries: [{ids: [B1], why: w, not: n}]}]\n" +
		"crosswalks: [{of: s, framework: i, by: B, name: N, version: \"1\", target: T, url: u, note: n, ids: {X-1: [A.8.9]}}]\n"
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
		"no publisher":       strings.Replace(ok, "by: B, ", "", 1),
		"no target":          strings.Replace(ok, "target: T, ", "", 1),
		"half an indicator":  strings.Replace(ok, "A.8.9", "KSI-CNA", 1),
		"same framework":     strings.Replace(ok, "ids: {X-1: [A.8.9]}}]", "ids: {X-1: [A.8.9]}}, {of: s, framework: i, by: B, name: N, version: \"1\", target: T, url: u, note: n, ids: {X-1: []}}]", 1),
	} {
		if _, err := Load([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The new controls follow the rules of the old ones: no best result for a
// narrowed scan, nor without the probes a control maps.
func TestOtherFrameworksNeverLookBetter(t *testing.T) {
	m, v := pick(t, "nis2", "c5", "secnumcloud", "dora"), allProbes(verify.Pass, verify.NotFound)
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

// A collection the API refused leaves a rule not judged, and no control that
// maps it may end best.
func TestRejectedCollectionNeverLooksBest(t *testing.T) {
	m := pick(t, "secnumcloud", "dora")
	r := scanReport(t, []rules.Skip{{RuleID: "GPW-010", Reason: rules.SkipNotCollected}})
	seen := 0
	for _, a := range Assess(m, r, allProbes(verify.Pass, verify.NotFound)).Controls {
		if slices.Contains(a.Control.IDs(), "GPW-010") {
			seen++
			if a.Rank() == RankNothing || slices.Contains(a.Clean, "GPW-010") {
				t.Errorf("%s: %v", a.Control.Name(), a.Rank())
			}
		}
	}
	if seen == 0 {
		t.Fatal("GPW-010 is on no control")
	}
}

// The KSI line is what FedRAMP's rules file relates, identifiers only: every
// indicator that names the control itself, not its base control and not its
// enhancements.
func TestFedRAMPLineIsFedRAMPsRules(t *testing.T) {
	want := map[string]string{
		"AC-3":     "KSI-IAM-APM, KSI-IAM-ELP, KSI-IAM-JIT",
		"AC-4(21)": "KSI-CNA-ULN",
		"AC-6":     "KSI-IAM-ELP, KSI-IAM-JIT",
		"CM-6":     "KSI-CMT-LMC, KSI-CMT-RMV, KSI-MLA-EVC, KSI-SVC-ACM",
		"SC-4":     "KSI-CNA-ULN, KSI-IAM-ELP, KSI-PIY-RSD, KSI-SVC-PRR, KSI-SVC-SIN",
		"SC-7(21)": "KSI-CNA-RNT, KSI-CNA-ULN",
		"SC-39":    "KSI-IAM-ELP, KSI-IAM-JIT, KSI-SVC-EIS",
		"SI-2":     "KSI-CMT-VTD",
	}
	m := pick(t, "fedramp20x")
	if len(m.Controls) != len(want) {
		t.Fatalf("%v", names(m))
	}
	out := text(t, Assess(m, scanReport(t, nil), nil))
	for _, c := range m.Controls {
		line := "FedRAMP's rules file CR26, version 33, relates this SP 800-53 control to FedRAMP 20x " + want[c.ID] + "."
		if !slices.Equal(c.Crosswalks, []string{line}) || !strings.Contains(out, line) {
			t.Errorf("%s: %q", c.ID, c.Crosswalks)
		}
	}
	if strings.Contains(out, "ISO/IEC") {
		t.Error("the ISO line came along")
	}
}

// Articles that ask for security in general take every built-in rule and
// every probe of a default run, so that none was left out to make
// them look better.
func TestGeneralClausesTakeEveryRuleAndProbe(t *testing.T) {
	all, err := KnownIDs()
	if err != nil {
		t.Fatal(err)
	}
	// B7 runs only when named, so the map leaves it out.
	all = slices.DeleteFunc(all, func(id string) bool { return id == "B7" })
	general := []string{doraAct + "28(5)", doraAct + "30(3)(c)"}
	seen := 0
	for _, c := range pick(t, "dora").Controls {
		if slices.Contains(general, c.Name()) {
			seen++
			if got := slices.Sorted(slices.Values(c.IDs())); !slices.Equal(got, all) {
				t.Errorf("%s: %v, want %v", c.Name(), got, all)
			}
		}
	}
	if seen != len(general) {
		t.Errorf("%d of %d", seen, len(general))
	}
}

// An item about stored data takes no rule or probe about network traffic, and
// an item about the network none about storage.
func TestStorageAndNetworkAreNotMixed(t *testing.T) {
	network := []string{"B4", "B6", "GPW-003", "GPW-010", "GPW-014", "GPW-043", "GPW-044", "GPW-058", "GPW-059",
		"GPW-060", "GPW-061", "GPW-067", "GPW-130", "GPW-201", "GPW-202", "GPW-322"}
	storage := []string{"B1", "B2", "B3", "GPW-006", "GPW-063", "GPW-068", "GPW-069", "GPW-070", "GPW-071",
		"GPW-072", "GPW-073", "GPW-074", "GPW-075", "GPW-076", "GPW-077", "GPW-320", "GPW-321"}
	never := map[string][]string{}
	for _, name := range []string{"SecNumCloud 3.2 10.1 a)", "BSI C5:2026 OPS-31", "SP 800-53 SC-4"} {
		never[name] = network
	}
	for _, name := range []string{"SecNumCloud 3.2 13.2 a)", "SecNumCloud 3.2 9.7 c)", doraRTS + "13(a)", doraRTS + "13(c)",
		"BSI C5:2026 COS-06", "BSI C5:2026 COS-05", "SP 800-53 AC-4(21)", "SP 800-53 SC-7(21)",
		"NIS2 (EU) 2024/2690 Annex 6.8.1", "NIS2 (EU) 2024/2690 Annex 6.8.2(e)", "NIS2 (EU) 2024/2690 Annex 6.7.2"} {
		never[name] = storage
	}
	seen := 0
	for _, c := range load(t).Controls {
		if never[c.Name()] == nil {
			continue
		}
		seen++
		for _, id := range c.IDs() {
			if slices.Contains(never[c.Name()], id) {
				t.Errorf("%s takes %s", c.Name(), id)
			}
		}
	}
	if seen != len(never) {
		t.Errorf("%d of %d controls", seen, len(never))
	}
}

// A provision on protecting data takes the weak exports of shared storage and
// an unchecked storage certificate.
func TestDataProtectionTakesTheStorageSettings(t *testing.T) {
	for _, c := range load(t).Controls {
		if c.Name() != doraAct+"30(2)(c)" {
			continue
		}
		for _, id := range []string{"GPW-069", "GPW-070", "GPW-071", "GPW-073", "GPW-074", "GPW-075", "GPW-076", "GPW-077"} {
			if !slices.Contains(c.IDs(), id) {
				t.Errorf("%s is missing", id)
			}
		}
		return
	}
	t.Fatal("no such control")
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
