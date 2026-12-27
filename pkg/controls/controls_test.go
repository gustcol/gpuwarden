// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

var (
	forbidden = regexp.MustCompile(`(?i)compliant|meets|\bmet\b|satisf|passes|fulfil`)
	// These may only appear in a sentence that denies them.
	deniable = regexp.MustCompile(`(?i)compliance|complies|certified`)
	denial   = regexp.MustCompile(`(?i)\b(not|never|no|nothing)\b`)
	sentence = regexp.MustCompile(`[.!?:]\s|\n\n`)
)

func overclaim(out string) string {
	if w := forbidden.FindString(out); w != "" {
		return w
	}
	for _, s := range sentence.Split(out, -1) {
		if deniable.MatchString(s) && !denial.MatchString(s) {
			return s
		}
	}
	return ""
}

func load(t *testing.T) Map {
	t.Helper()
	m, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func catalogue(t *testing.T) []rules.Rule {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// scanReport is a complete Kubernetes scan with these findings and skips.
func scanReport(t *testing.T, skips []rules.Skip, findings ...rules.Finding) report.Report {
	t.Helper()
	at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	return report.Build(report.Input{Version: "test", Started: at, Finished: at, Rules: catalogue(t),
		Resources: 5, Findings: findings, Skips: skips, Platform: "kubernetes", Namespace: new(string)})
}

func probe(id string, v verify.Verdict, broken, isolated verify.Outcome) verify.ProbeResult {
	return verify.ProbeResult{ID: id, Name: id, Verdict: v,
		Broken: &verify.ModeResult{Outcome: broken}, Isolated: &verify.ModeResult{Outcome: isolated}}
}

func allProbes(v verify.Verdict, isolated verify.Outcome) *verify.Report {
	var l []verify.ProbeResult
	for _, p := range verify.All() {
		l = append(l, probe(p.ID, v, verify.Found, isolated))
	}
	r := verify.BuildReport(verify.Meta{Version: "test", CLI: "kubectl", Platform: "kubernetes", Started: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}, l)
	return &r
}

func find(t *testing.T, res Result, name string) Assessment {
	t.Helper()
	for _, a := range res.Controls {
		if a.Control.Name() == name {
			return a
		}
	}
	t.Fatalf("no control %s", name)
	return Assessment{}
}

func text(t *testing.T, res Result) string {
	t.Helper()
	var b bytes.Buffer
	WriteResult(&b, res)
	return b.String()
}

func TestEveryMappedIDExists(t *testing.T) {
	known, err := KnownIDs()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"GPW-001", "GPW-100", "GPW-201", "B1", "B6"} {
		if !slices.Contains(known, id) {
			t.Fatalf("known ids miss %s", id)
		}
	}
	for _, c := range load(t).Controls {
		for _, id := range c.IDs() {
			if !slices.Contains(known, id) {
				t.Errorf("%s maps %s, which is no rule or probe", c.Name(), id)
			}
		}
	}
}

// The NFS rules are settings of shared storage, as GPW-069 to 071 are, so they
// sit on the same configuration controls, and each on the access control its
// argument is about, even where that keeps a scan of another platform from the
// best result.
func TestNFSRulesAreDecided(t *testing.T) {
	known, err := KnownIDs()
	if err != nil {
		t.Fatal(err)
	}
	settings := []string{"SP 800-53 CM-6", "NIS2 (EU) 2024/2690 Annex 6.3", "BSI C5:2026 OPS-26"}
	settings = append(settings, doraAct+"28(5)", doraAct+"30(2)(c)", doraAct+"30(3)(c)", doraRTS+"11(2)(b)")
	access := append([]string{doraRTS + "21(a)"}, settings...)
	want := map[string][]string{"GPW-069": settings, "GPW-071": settings,
		"GPW-070": append([]string{"SP 800-53 AC-6"}, access...),
		"GPW-073": append([]string{"SP 800-53 AC-6"}, access...)}
	for _, id := range []string{"GPW-074", "GPW-075", "GPW-076", "GPW-077"} {
		want[id] = append([]string{"SP 800-53 AC-3"}, access...)
	}
	// The Lustre rules sit where the NFS root rule does: root and trusted IDs.
	want["GPW-083"] = append([]string{"SP 800-53 AC-6"}, access...)
	want["GPW-084"] = append([]string{"SP 800-53 AC-3"}, access...)
	for id, controls := range want {
		var in []string
		for _, c := range load(t).Controls {
			if slices.Contains(c.IDs(), id) {
				in = append(in, c.Name())
			}
		}
		slices.Sort(in)
		controls = slices.Sorted(slices.Values(controls))
		if !slices.Contains(known, id) || !slices.Equal(in, controls) {
			t.Errorf("%s: mapped to %q, want %q", id, in, controls)
		}
	}
}

// The table of docs/CONTROLS.md names the same rules and probes as the map.
func TestDocsTableMatchesTheMap(t *testing.T) {
	doc, err := os.ReadFile("../../docs/CONTROLS.md")
	if err != nil {
		t.Fatal(err)
	}
	var rows [][]string
	_, table, _ := strings.Cut(string(doc), "| Control | Rules and probes |\n|---|---|\n")
	for _, line := range strings.Split(table, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 4 {
			break
		}
		var ids []string
		for _, id := range strings.Split(cells[2], ",") {
			if id = strings.TrimSpace(id); !strings.HasPrefix(id, "B") && !strings.HasPrefix(id, "GPW-") {
				id = "GPW-" + id
			}
			ids = append(ids, id)
		}
		slices.Sort(ids)
		rows = append(rows, ids)
	}
	m := load(t)
	if len(rows) != len(m.Controls) {
		t.Fatalf("%d rows for %d controls", len(rows), len(m.Controls))
	}
	for i, c := range m.Controls {
		ids := c.IDs()
		slices.Sort(ids)
		if !slices.Equal(ids, rows[i]) {
			t.Errorf("%s: map %v, docs %v", c.Name(), ids, rows[i])
		}
	}
}

func TestLoadRefusesABadMap(t *testing.T) {
	ok := "sources: [{key: s, framework: f, name: S, url: u}]\ncontrols: [{source: s, id: X-1, title: T, entries: [{ids: [B1], why: w, not: n}]}]\n"
	if _, err := Load([]byte(ok)); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"empty":          "",
		"unknown field":  strings.Replace(ok, "why:", "reason: r, why:", 1),
		"unknown source": strings.Replace(ok, "source: s", "source: z", 1),
		"no why":         strings.Replace(ok, "why: w, ", "", 1),
		"no not":         strings.Replace(ok, ", not: n", "", 1),
		"no ids":         strings.Replace(ok, "[B1]", "[]", 1),
		"id twice":       strings.Replace(ok, "[B1]", "[B1, B1]", 1),
	} {
		if _, err := Load([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A rule the map does not name, such as a new one, is shown as unmapped.
func TestRuleWithoutEntryIsListedAsUnmapped(t *testing.T) {
	m := load(t)
	known := []string{"B1", "GPW-001", "GPW-999"}
	var b bytes.Buffer
	WriteMap(&b, m, known)
	_, unmapped, ok := strings.Cut(b.String(), "Not in the map")
	if !ok || !strings.Contains(unmapped, "GPW-999") || strings.Contains(unmapped, "GPW-001") {
		t.Errorf("unmapped part:\n%s", unmapped)
	}

	r := scanReport(t, nil, rules.Finding{RuleID: "GPW-999", Severity: "high"})
	r.Catalogue.Rules = append(r.Catalogue.Rules, report.RuleInfo{ID: "GPW-999", Applied: true})
	res := Assess(m, r, nil)
	if !slices.ContainsFunc(res.Unmapped, func(u Unmapped) bool { return u.ID == "GPW-999" && u.Findings == 1 }) {
		t.Errorf("unmapped: %+v", res.Unmapped)
	}
	if !strings.Contains(text(t, res), "GPW-999 (1 finding)") {
		t.Error("the unmapped finding is not shown")
	}
}

func TestFindingsSpeakAgainst(t *testing.T) {
	r := scanReport(t, nil, rules.Finding{RuleID: "GPW-035", Severity: "high"}, rules.Finding{RuleID: "GPW-035", Severity: "high"})
	a := find(t, Assess(load(t), r, nil), "SP 800-53 SC-4")
	if a.Findings() != 2 || a.Rank() != RankAgainst {
		t.Errorf("findings %d rank %d", a.Findings(), a.Rank())
	}
	out := text(t, Assess(load(t), r, nil))
	if !strings.Contains(out, "evidence toward SP 800-53 SC-4 for the objects scanned on 2026-12-20: 2 findings speak against it") {
		t.Error(out)
	}
}

// A finding counts even when a catalogue of the user's own names a rule like a probe.
func TestRuleNamedLikeAProbeStillCounts(t *testing.T) {
	r := scanReport(t, nil, rules.Finding{RuleID: "B1", Severity: "high"})
	a := find(t, Assess(load(t), r, allProbes(verify.Pass, verify.NotFound)), "SP 800-234 SC-4")
	if a.Findings() != 1 || a.Rank() != RankAgainst || slices.Contains(a.Clean, "B1") {
		t.Errorf("%+v", a)
	}
}

func TestProbeVerdicts(t *testing.T) {
	m, r := load(t), scanReport(t, nil)
	for name, c := range map[string]struct {
		p       verify.ProbeResult
		against int
		clean   bool
	}{
		"pass":                   {probe("B1", verify.Pass, verify.Found, verify.NotFound), 0, true},
		"leak":                   {probe("B1", verify.Leak, verify.Found, verify.Found), 1, false},
		"leak called pass":       {probe("B1", verify.Pass, verify.Found, verify.Found), 1, false},
		"inconclusive":           {probe("B1", verify.Inconclusive, verify.Errored, verify.NotFound), 0, false},
		"pass without a control": {probe("B1", verify.Pass, verify.NotFound, verify.NotFound), 0, false},
		"pass without runs":      {verify.ProbeResult{ID: "B1", Verdict: verify.Pass}, 0, false},
	} {
		v := verify.BuildReport(verify.Meta{CLI: "kubectl", Platform: "kubernetes"}, []verify.ProbeResult{c.p})
		a := find(t, Assess(m, r, &v), "SP 800-234 SC-4")
		if a.Findings() != c.against || slices.Contains(a.Clean, "B1") != c.clean {
			t.Errorf("%s: %+v", name, a)
		}
	}
	// One leak among two results for a probe is a leak.
	v := verify.BuildReport(verify.Meta{CLI: "kubectl", Platform: "kubernetes"}, []verify.ProbeResult{
		probe("B1", verify.Leak, verify.Found, verify.Found), probe("B1", verify.Pass, verify.Found, verify.NotFound)})
	if a := find(t, Assess(m, r, &v), "SP 800-234 SC-4"); a.Findings() != 1 || slices.Contains(a.Clean, "B1") {
		t.Errorf("two results: %+v", a)
	}
}

func TestOnlySkippedOrMissingIsNotJudged(t *testing.T) {
	// A Kubernetes scan has no Slurm rule, and AC-2 has Slurm rules only.
	a := find(t, Assess(load(t), scanReport(t, nil), nil), "SP 800-234 AC-2")
	if a.Rank() != RankNotJudged {
		t.Errorf("rank %d: %+v", a.Rank(), a)
	}
	if !strings.Contains(text(t, Assess(load(t), scanReport(t, nil), nil)), "SP 800-234 AC-2 for the objects scanned on 2026-12-20: not judged") {
		t.Error("no 'not judged' line")
	}
}

// No gap in a scan may make a control rank higher than the complete scan did.
func TestIncompleteNeverLooksBetter(t *testing.T) {
	m, v := load(t), allProbes(verify.Pass, verify.NotFound)
	complete := Assess(m, scanReport(t, nil), v)
	var all []string
	for _, r := range catalogue(t) {
		all = append(all, r.ID)
	}
	gaps := map[string]func() Result{
		"unread input": func() Result {
			r := scanReport(t, nil)
			r.SkippedInputs = []report.SkippedInput{{Path: "a.yaml", Reason: "bad"}}
			return Assess(m, r, v)
		},
		"no objects": func() Result {
			r := scanReport(t, nil)
			r.Summary.Resources = 0
			return Assess(m, r, v)
		},
		"no probes": func() Result { return Assess(m, scanReport(t, nil), nil) },
		"inconclusive probes": func() Result {
			return Assess(m, scanReport(t, nil), allProbes(verify.Inconclusive, verify.Errored))
		},
	}
	for _, reason := range []string{rules.SkipNotCollected, rules.SkipSetting, rules.SkipNotJudged, rules.SkipNotCovered,
		rules.SkipVersion, rules.SkipCilium, rules.SkipNoClaim, rules.SkipPlatform, "a reason of a later release"} {
		for _, partial := range []bool{false, true} {
			var skips []rules.Skip
			for _, id := range all {
				skips = append(skips, rules.Skip{RuleID: id, Reason: reason, Partial: partial, Detail: "d: a, b"})
			}
			gaps[reason+map[bool]string{true: " partial"}[partial]] = func() Result { return Assess(m, scanReport(t, skips), v) }
		}
	}
	for name, f := range gaps {
		got := f()
		for i, a := range got.Controls {
			if a.Rank() > complete.Controls[i].Rank() {
				t.Errorf("%s: %s ranks %d, complete scan %d", name, a.Control.Name(), a.Rank(), complete.Controls[i].Rank())
			}
		}
		// Every rule of the scan has a gap, so no rule may count as clean.
		if name != "no probes" && name != "inconclusive probes" {
			for _, a := range got.Controls {
				for _, id := range a.Clean {
					if strings.HasPrefix(id, "GPW-") {
						t.Errorf("%s: %s counts %s as found nothing", name, a.Control.Name(), id)
					}
				}
			}
		}
	}
}

func TestForbiddenWordsAreNeverPrinted(t *testing.T) {
	m := load(t)
	known, err := KnownIDs()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	WriteMap(&b, m, known)
	full := scanReport(t, []rules.Skip{{RuleID: "GPW-010", Reason: rules.SkipNotCollected, Detail: "it passes"}},
		rules.Finding{RuleID: "GPW-001", Severity: "critical", Message: "compliant", Name: "meets"})
	full.SkippedInputs = []report.SkippedInput{{Path: "satisfies", Reason: "passes"}}
	for _, v := range []*verify.Report{nil, allProbes(verify.Pass, verify.NotFound), allProbes(verify.Leak, verify.Found), allProbes(verify.Inconclusive, verify.Errored)} {
		WriteResult(&b, Assess(m, full, v))
		WriteResult(&b, Assess(m, scanReport(t, nil), v))
	}
	if w := overclaim(b.String()); w != "" {
		t.Errorf("output holds %q", w)
	}
}

func TestOverclaimAllowsOnlyADenial(t *testing.T) {
	for _, s := range []string{"It complies.", "Certified today.", "For compliance.", "The criterion is met.", "It is fulfilled."} {
		if overclaim(s) == "" {
			t.Errorf("%q accepted", s)
		}
	}
	if w := overclaim("This is not a certified result. It is no statement of compliance."); w != "" {
		t.Errorf("refused %q", w)
	}
}

// Text from the input files cannot start a line or move the cursor.
func TestInputTextIsEscaped(t *testing.T) {
	r := scanReport(t, nil)
	r.Catalogue.Rules = append(r.Catalogue.Rules, report.RuleInfo{ID: "X\n\x1b[2Jevidence toward", Applied: true})
	v := allProbes(verify.Pass, verify.NotFound)
	v.Probes[0].Isolated.GPU = &verify.GPUInfo{Name: "a\nb\x1b", DriverVersion: "\u202e1"}
	v.Probes = append(v.Probes, probe("B9\n\x1b", verify.Pass, verify.Found, verify.NotFound))
	out := text(t, Assess(load(t), r, v))
	if strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "X\n") || strings.Contains(out, "B9\n") || strings.Contains(out, "a\nb") {
		t.Errorf("unescaped:\n%q", out)
	}
}

func TestParseScan(t *testing.T) {
	good, err := report.Marshal(scanReport(t, nil, rules.Finding{RuleID: "GPW-001", Severity: "critical"}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseScan(good); err != nil {
		t.Fatal(err)
	}
	change := func(f func(map[string]any)) []byte {
		var o map[string]any
		if err := json.Unmarshal(good, &o); err != nil {
			t.Fatal(err)
		}
		f(o)
		b, _ := json.Marshal(o)
		return b
	}
	set := func(k string, v any) []byte { return change(func(o map[string]any) { o[k] = v }) }
	verifyFile, _ := verify.Marshal(*allProbes(verify.Pass, verify.NotFound))
	for name, data := range map[string][]byte{
		"empty":            nil,
		"not JSON":         []byte("{"),
		"null":             []byte("null"),
		"a list":           []byte("[]"),
		"trailing text":    append(slices.Clone(good), "{}"...),
		"only the version": []byte(`{"schemaVersion":"1"}`),
		"unknown version":  set("schemaVersion", "2"),
		"no version":       set("schemaVersion", ""),
		"a verify file":    verifyFile,
		"another tool":     set("tool", map[string]any{"name": "other"}),
		"no findings":      set("findings", nil),
		"findings cut":     set("findings", []any{}),
		"no skippedRules":  set("skippedRules", nil),
		"no catalogue":     set("catalogue", map[string]any{}),
		"bad date":         set("startedAt", "yesterday"),
		"finding no rule":  set("findings", []any{map[string]any{}}),
		"wrong type":       set("findings", "none"),
	} {
		if _, err := ParseScan(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseVerify(t *testing.T) {
	good, err := verify.Marshal(*allProbes(verify.Pass, verify.NotFound))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseVerify(good); err != nil {
		t.Fatal(err)
	}
	scan, _ := report.Marshal(scanReport(t, nil))
	for name, data := range map[string]string{
		"empty":           "",
		"not JSON":        "{",
		"only version":    `{"schemaVersion":"1"}`,
		"unknown version": strings.Replace(string(good), `"schemaVersion": "1"`, `"schemaVersion": "9"`, 1),
		"a scan file":     string(scan),
		"unknown verdict": strings.Replace(string(good), `"verdict": "PASS"`, `"verdict": "OK"`, 1),
		"probe no id":     strings.Replace(string(good), `"id": "B1"`, `"id": ""`, 1),
		"a probe cut out": strings.Replace(string(good), `"pass": 6`, `"pass": 7`, 1),
		"bad date":        strings.Replace(string(good), `"startedAt": "2026`, `"startedAt": "x`, 1),
	} {
		if _, err := ParseVerify([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// rank of AC-6 for a report with no finding, changed by f.
func ac6(t *testing.T, f func(*report.Report)) (Assessment, string) {
	t.Helper()
	r := scanReport(t, nil)
	// AC-6 maps a rule on NFS export lists and one on Lustre settings, which a
	// Kubernetes scan does not run, and two that run only where there is a Slurm cluster. They are added
	// here so that each case shows its own gap.
	r.Catalogue.Rules = append(r.Catalogue.Rules, report.RuleInfo{ID: "GPW-073", Check: "nfs-root-squash", Applied: true},
		report.RuleInfo{ID: "GPW-083", Check: "lustre-root", Applied: true},
		report.RuleInfo{ID: "GPW-078", Check: "slurm-key-read", Applied: true},
		report.RuleInfo{ID: "GPW-079", Check: "slurm-pod-access", Applied: true})
	f(&r)
	res := Assess(load(t), r, nil)
	return find(t, res, "SP 800-53 AC-6"), text(t, res)
}

func TestGapsThatTheScanDoesNotSkip(t *testing.T) {
	if a, _ := ac6(t, func(*report.Report) {}); a.Rank() != RankNothing {
		t.Fatalf("complete scan ranks %d: %+v", a.Rank(), a.Gaps)
	}
	rule := func(r *report.Report, id string) *report.RuleInfo {
		i := slices.IndexFunc(r.Catalogue.Rules, func(x report.RuleInfo) bool { return x.ID == id })
		return &r.Catalogue.Rules[i]
	}
	for name, c := range map[string]struct {
		change func(*report.Report)
		say    string
	}{
		"another check under the id": {func(r *report.Report) { rule(r, "GPW-004").Check = "host-ipc" }, "another check"},
		"no check recorded":          {func(r *report.Report) { rule(r, "GPW-004").Check = "" }, "does not say which check ran"},
		"not applied":                {func(r *report.Report) { rule(r, "GPW-004").Applied = false }, "GPW-004 (not run)"},
		"namespace":                  {func(r *report.Report) { r.Scope.Namespace = ptr("tenant-b") }, "limited with --namespace"},
		"no namespace field": {func(r *report.Report) { r.Scope = nil },
			"This file does not say whether the scan was limited with --namespace."},
		"system namespaces":   {func(r *report.Report) { r.Scope.SystemNamespaces = []string{"a"} }, "--system-namespaces"},
		"tenant namespaces":   {func(r *report.Report) { r.Scope.TenantNamespaces = []string{"b"} }, "tenantNamespaces"},
		"platform namespaces": {func(r *report.Report) { r.Scope.PlatformNamespaces = []string{"a"} }, "1 namespaces were declared as platform namespaces"},
	} {
		a, out := ac6(t, c.change)
		if a.Rank() == RankNothing || !strings.Contains(out, c.say) {
			t.Errorf("%s: rank %d, want %q in\n%s", name, a.Rank(), c.say, out)
		}
	}
	// A Slurm scan has no --namespace.
	if _, out := ac6(t, func(r *report.Report) { r.Platform, r.Scope = "slurm", nil }); strings.Contains(out, "--namespace.") {
		t.Error("a Slurm report is asked for --namespace")
	}
}

func TestFindingOfAnUnlistedRuleIsAlsoAGap(t *testing.T) {
	a, _ := ac6(t, func(r *report.Report) {
		r.Catalogue.Rules = slices.DeleteFunc(r.Catalogue.Rules, func(x report.RuleInfo) bool { return x.ID == "GPW-004" })
		r.Findings = []report.Finding{{RuleID: "GPW-004"}}
	})
	if a.Findings() != 1 || !slices.ContainsFunc(a.Gaps, func(g Gap) bool { return g.ID == "GPW-004" }) {
		t.Errorf("%+v", a)
	}
}

func TestNotes(t *testing.T) {
	m := load(t)
	r := scanReport(t, nil)
	r.SkippedNamespaces = &report.SkippedNamespaces{Resources: 7}
	v := allProbes(verify.Pass, verify.NotFound)
	v.CLI, v.Platform = "docker", "host"
	out := text(t, Assess(m, r, v))
	for _, want := range []string{
		"7 objects in system namespaces were left out.",
		"same cluster as the scan",
		"with docker on one host",
		"The platforms differ: the scan was of kubernetes, the probes ran on host.",
		"B1 (probe run 2026-12-21)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	for name, c := range map[string]struct {
		scan, probes string
		flag         bool
	}{
		"same":          {"openshift", "openshift", false},
		"other":         {"kubernetes", "openshift", true},
		"files":         {"unknown", "kubernetes", false},
		"Slurm on host": {"slurm", "host", false},
	} {
		r.Platform, v.Platform = c.scan, c.probes
		if got := strings.Contains(text(t, Assess(m, r, v)), "The platforms differ"); got != c.flag {
			t.Errorf("%s: flagged %v", name, got)
		}
	}
	leak := text(t, Assess(m, scanReport(t, nil), allProbes(verify.Leak, verify.Found)))
	if !strings.Contains(leak, "B1 (leak, probe run 2026-12-21)") {
		t.Error(leak)
	}
}

func TestLongSchemaVersionIsCut(t *testing.T) {
	data := []byte(`{"schemaVersion":"` + strings.Repeat("9", 100000) + `"}`)
	_, scanErr := ParseScan(data)
	_, verifyErr := ParseVerify(data)
	for _, err := range []error{scanErr, verifyErr} {
		if err == nil || len(err.Error()) > 200 {
			t.Errorf("error of %d bytes", len(fmt.Sprint(err)))
		}
	}
}

func ptr(s string) *string { return &s }

const aiAccess = "AI Conformance 1.37 secure_accelerator_access"

func TestProbesOfAnotherPlatformDoNotCountAsFoundNothing(t *testing.T) {
	m := load(t)
	for name, c := range map[string]struct {
		scan, probes string
		gap          bool
	}{
		"same":                     {"kubernetes", "kubernetes", false},
		"openshift probes":         {"kubernetes", "openshift", true},
		"docker host":              {"kubernetes", "host", true},
		"kubernetes probes":        {"openshift", "kubernetes", true},
		"files and docker host":    {"unknown", "host", true},
		"files and a cluster":      {"unknown", "kubernetes", false},
		"Slurm and docker host":    {"slurm", "host", false},
		"Slurm and cluster probes": {"slurm", "kubernetes", false},
	} {
		r, v := scanReport(t, nil), allProbes(verify.Pass, verify.NotFound)
		r.Platform, v.Platform = c.scan, c.probes
		a := find(t, Assess(m, r, v), aiAccess)
		if slices.Contains(a.Clean, "B5") == c.gap || c.gap && a.Rank() == RankNothing {
			t.Errorf("%s: %+v", name, a)
		}
		leak := allProbes(verify.Leak, verify.Found)
		leak.Platform = c.probes
		if a := find(t, Assess(m, r, leak), aiAccess); a.Findings() != 2 {
			t.Errorf("%s: a leak does not count: %+v", name, a)
		}
	}
}

// Declaring platform namespaces leaves open only the rules that do not count
// them as tenants, and those a sharing config there can change.
func TestPlatformNamespacesLeaveOnlyTheirRulesOpen(t *testing.T) {
	r := scanReport(t, nil)
	r.Scope.PlatformNamespaces = []string{"cert-manager"}
	res := Assess(load(t), r, allProbes(verify.Pass, verify.NotFound))
	for control, want := range map[string][]string{
		aiAccess:          {"GPW-009", "GPW-081"},
		"SP 800-53 AC-3":  {"GPW-009", "GPW-047", "GPW-053", "GPW-066", "GPW-082"},
		"SP 800-53 AC-6":  {"GPW-042", "GPW-051", "GPW-054"},
		"SP 800-53 SC-39": nil,
		// Volumes and pods of a declared namespace are no tenant's.
		"SP 800-53 SC-4": {"GPW-035", "GPW-036", "GPW-048", "GPW-065", "GPW-068", "GPW-072", "GPW-092"},
		"SP 800-53 CM-6": {"GPW-039"},
	} {
		var open []string
		for _, g := range find(t, res, control).Gaps {
			// Fabric rules are open anyway: they did not run in this scan.
			if strings.Contains(g.Why, "platform namespaces") {
				open = append(open, g.ID)
			}
		}
		slices.Sort(open)
		if !slices.Equal(open, want) {
			t.Errorf("%s open: %v, want %v", control, open, want)
		}
	}
}

// The list in the code is the one the report schema gives.
func TestPlatformRulesMatchTheSchema(t *testing.T) {
	doc, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "not judged as tenants by "+platformRules+".") {
		t.Error("docs/report.schema.json names other rules than " + platformRules)
	}
	if !strings.Contains(string(doc), "count for GPW-009, 045, 047 and 081") {
		t.Error("docs/report.schema.json leaves out the rules a sharing config changes")
	}
	for id, want := range map[string]bool{"GPW-033": false, "GPW-034": true, "GPW-039": true, "GPW-040": false,
		"GPW-042": true, "GPW-047": false, "GPW-055": false, "GPW-056": true, "GPW-066": true, "GPW-067": false,
		"GPW-068": true, "GPW-069": false, "GPW-070": false, "GPW-071": false, "GPW-072": true,
		"GPW-078": true, "GPW-079": true, "GPW-080": false} {
		if skipsPlatformNamespaces(id) != want {
			t.Errorf("%s: %v", id, !want)
		}
	}
}

// A sharing config in tenant-a renames the GPU. It is read only when the
// namespace is declared, and tenant-b then counts as requesting a GPU.
const renamedInTenant = `
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: policy}
spec: {devicePlugin: {config: {name: plugin-config, default: any}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: tenant-a}
data:
  any: |
    version: v1
    sharing:
      timeSlicing:
        resources: [{name: nvidia.com/gpu, rename: example.com/widget, replicas: 4}]
---
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: nvidia}
handler: nvidia
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec:
  runtimeClassName: nvidia
  containers:
    - name: c
      env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]
      resources: {limits: {example.com/widget: 1}}
`

// A rule that loses findings when its namespace is declared a platform
// namespace must be in one of the two lists.
func TestNoOtherRuleDropsPlatformNamespaces(t *testing.T) {
	renamed := t.TempDir()
	if err := os.WriteFile(filepath.Join(renamed, "renamed.yaml"), []byte(renamedInTenant), 0o600); err != nil {
		t.Fatal(err)
	}
	lost := map[string]bool{}
	for _, dir := range []string{"../../test/fixtures/bad", renamed} {
		dr, err := collect.ScanDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		namespaces := map[string]bool{}
		for _, r := range dr.Resources {
			namespaces[r.Namespace()] = true
			if r.Kind() == "Namespace" || r.Kind() == "Project" {
				namespaces[r.Name()] = true
			}
		}
		delete(namespaces, "")
		found := func(o rules.Options) map[string]int {
			ran, err := rules.Run(context.Background(), catalogue(t), dr.Resources, o)
			if err != nil {
				t.Fatal(err)
			}
			n := map[string]int{}
			for _, f := range ran.Findings {
				n[f.RuleID]++
			}
			return n
		}
		declared := found(rules.Options{PlatformNamespaces: slices.Collect(maps.Keys(namespaces))})
		for id, n := range found(rules.Options{}) {
			if declared[id] >= n {
				continue
			}
			lost[id] = true
			if !skipsPlatformNamespaces(id) && !readsSharingNames(id) {
				t.Errorf("%s: %d findings, %d with every namespace declared", id, n, declared[id])
			}
		}
	}
	for _, id := range []string{"GPW-009", "GPW-047"} {
		if !lost[id] {
			t.Errorf("%s: the renamed GPU case no longer clears it", id)
		}
	}
}

func TestIncompleteScanIsSaid(t *testing.T) {
	const say = "The scan is incomplete"
	m := load(t)
	if out := text(t, Assess(m, scanReport(t, nil), nil)); strings.Contains(out, say) {
		t.Error("a complete scan is called incomplete")
	}
	unread := scanReport(t, nil)
	unread.SkippedInputs = []report.SkippedInput{{Path: "a", Reason: "bad"}}
	empty := scanReport(t, nil)
	empty.Summary.Resources = 0
	for name, r := range map[string]report.Report{
		"unread input":  unread,
		"no objects":    empty,
		"not collected": scanReport(t, []rules.Skip{{RuleID: "GPW-001", Reason: rules.SkipNotCollected}}),
		"setting":       scanReport(t, []rules.Skip{{RuleID: "GPW-001", Reason: rules.SkipSetting}}),
	} {
		if !strings.Contains(text(t, Assess(m, r, nil)), say) {
			t.Errorf("%s: not said", name)
		}
	}
}

// A storage rule that could not judge something keeps its control from the
// best result.
func TestStorageNotesLeaveControlsOpen(t *testing.T) {
	m := load(t)
	data := []string{"SP 800-53 SC-4", "BSI C5:2026 OPS-31"}
	settings := []string{"SP 800-53 CM-6", "NIS2 (EU) 2024/2690 Annex 6.3", "BSI C5:2026 OPS-26"}
	for id, controls := range map[string][]string{"GPW-068": data, "GPW-069": settings,
		"GPW-070": settings, "GPW-071": settings, "GPW-072": data} {
		skips := []rules.Skip{{RuleID: id, Reason: rules.SkipNotJudged, Partial: true, Detail: "d"}}
		for _, control := range controls {
			a := find(t, Assess(m, scanReport(t, skips), allProbes(verify.Pass, verify.NotFound)), control)
			if slices.Contains(a.Clean, id) || !slices.ContainsFunc(a.Gaps, func(g Gap) bool { return g.ID == id }) || a.Rank() == RankNothing {
				t.Errorf("%s: %s %+v", id, control, a)
			}
		}
	}
}

// A declared Slurm namespace leaves open the rules that do not judge it as a
// tenant, like a declared platform namespace.
func TestSlurmNamespacesLeaveOnlyTheirRulesOpen(t *testing.T) {
	r := scanReport(t, nil)
	r.Scope.SlurmNamespaces = []string{"slurm"}
	res := Assess(load(t), r, allProbes(verify.Pass, verify.NotFound))
	open := map[string]bool{}
	for _, c := range res.Controls {
		for _, g := range c.Gaps {
			if strings.Contains(g.Why, "Slurm namespaces") {
				open[g.ID] = true
			}
		}
	}
	for id := range open {
		if !skipsSlurmNamespaces(id) {
			t.Errorf("%s is left open", id)
		}
	}
	if len(open) == 0 {
		t.Error("no rule is left open")
	}
	doc, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "not judged in them by "+slurmRules+".") {
		t.Error("docs/report.schema.json names other rules than " + slurmRules)
	}
}

// A tenant label or a tenant map takes findings between namespaces out, on the
// operator's word. The rules that compare tenants are then not fully judged.
func TestTenantGroupingLeavesItsRulesOpen(t *testing.T) {
	plain := Assess(load(t), scanReport(t, nil), allProbes(verify.Pass, verify.NotFound))
	for name, g := range map[string]*rules.Grouping{
		"map":            {Map: true, JoinedNamespaces: 2},
		"label":          {Label: "example.com/tenant", JoinedNamespaces: 2},
		"label not used": {Label: "example.com/tenant", LabelNotUsed: "x"},
	} {
		r := scanReport(t, nil)
		r.Scope.TenantGrouping = g
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if r, err = ParseScan(data); err != nil {
			t.Fatal(err)
		}
		res := Assess(load(t), r, allProbes(verify.Pass, verify.NotFound))
		for control, want := range map[string][]string{
			aiAccess:             nil,
			"SP 800-53 AC-6":     nil,
			"SP 800-53 AC-4(21)": {"GPW-058", "GPW-059"},
			"SP 800-53 SC-4":     {"GPW-035", "GPW-036", "GPW-048", "GPW-065", "GPW-068", "GPW-092"},
		} {
			a := find(t, res, control)
			var open []string
			for _, gap := range a.Gaps {
				if strings.Contains(gap.Why, "grouped") {
					open = append(open, gap.ID)
				}
			}
			slices.Sort(open)
			if !slices.Equal(open, want) {
				t.Errorf("%s, %s open: %v, want %v", name, control, open, want)
			}
			if want == nil && a.Rank() != find(t, plain, control).Rank() {
				t.Errorf("%s: %s does not depend on grouping and changed rank", name, control)
			}
			if want != nil && a.Rank() == RankNothing {
				t.Errorf("%s: %s has the best result", name, control)
			}
		}
		if out := text(t, res); !strings.Contains(out, "grouped into tenants") {
			t.Errorf("%s: no note in\n%s", name, out)
		}
	}
	if out := text(t, plain); strings.Contains(out, "grouped") {
		t.Errorf("an ungrouped scan speaks of grouping:\n%s", out)
	}
}

// Every rule that can lose a finding to grouping is in the list.
func TestNoOtherRuleDropsGroupedFindings(t *testing.T) {
	dr, err := collect.ScanDir("../../test/fixtures/bad")
	if err != nil {
		t.Fatal(err)
	}
	one := map[string]string{}
	for _, r := range dr.Resources {
		if ns := r.Namespace(); ns != "" {
			one[ns] = "one"
		}
		if r.Kind() == "Namespace" || r.Kind() == "Project" {
			one[r.Name()] = "one"
		}
	}
	ran, err := rules.Run(context.Background(), catalogue(t), dr.Resources, rules.Options{TenantMap: one})
	if err != nil {
		t.Fatal(err)
	}
	if len(ran.Grouping.Removed) == 0 {
		t.Fatal("the fixtures lose nothing to grouping, so this test shows nothing")
	}
	for id := range ran.Grouping.Removed {
		if !comparesTenants(id) {
			t.Errorf("%s loses findings to grouping and is not in the list", id)
		}
	}
}

// A scan of input that contradicts itself is incomplete, and no rule it left
// open has a clean result.
func TestContradictionIsAGap(t *testing.T) {
	r := scanReport(t, []rules.Skip{{RuleID: "GPW-047", Reason: rules.SkipSetting, Partial: true,
		Detail: "Slurm cluster slurm/slurm not judged: the input contradicts itself"}})
	res := Assess(load(t), r, allProbes(verify.Pass, verify.NotFound))
	if !strings.Contains(text(t, res), "The scan is incomplete") {
		t.Error("not called incomplete")
	}
	found := false
	for _, c := range res.Controls {
		for _, g := range c.Gaps {
			found = found || g.ID == "GPW-047"
		}
	}
	if !found {
		t.Error("GPW-047 is no gap")
	}
}

// In a Kubernetes scan the Slurm rules run under a check name of their own.
// That is the right check, so a clean cluster is not called unjudged, and one
// with findings is not told that another check ran.
func TestSlurmRulesCountInAKubernetesScan(t *testing.T) {
	const why = "another check"
	withSlurm := func(change func(*report.RuleInfo)) Result {
		rs, err := rules.WithSlurmClusters(catalogue(t), rules.Options{SlurmClusters: make([]model.SlurmCluster, 1)})
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
		r := report.Build(report.Input{Version: "test", Started: at, Finished: at, Rules: rs,
			Resources: 5, Platform: "kubernetes", Namespace: new(string)})
		seen := false
		for i := range r.Catalogue.Rules {
			if r.Catalogue.Rules[i].ID == "GPW-107" {
				seen = true
				change(&r.Catalogue.Rules[i])
			}
		}
		if !seen {
			t.Fatal("GPW-107 is not in the scan")
		}
		return Assess(load(t), r, nil)
	}
	if out := text(t, withSlurm(func(*report.RuleInfo) {})); strings.Contains(out, why) {
		t.Errorf("a Slurm rule is called another check:\n%s", out)
	}
	for _, check := range []string{"cluster/host-ipc", "host-ipc", "cluster/"} {
		if out := text(t, withSlurm(func(x *report.RuleInfo) { x.Check = check })); !strings.Contains(out, why) {
			t.Errorf("GPW-107 with check %q is taken for the built-in rule", check)
		}
	}
}
