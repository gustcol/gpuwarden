// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

var forbidden = regexp.MustCompile(`(?i)compliant|meets|satisf|passes`)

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
		Resources: 5, Findings: findings, Skips: skips, Platform: "kubernetes"})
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
	r := verify.BuildReport(verify.Meta{Version: "test", CLI: "kubectl", Started: time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)}, l)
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
	ok := "sources: [{key: s, name: S, url: u}]\ncontrols: [{source: s, id: X-1, title: T, entries: [{ids: [B1], why: w, not: n}]}]\n"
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
		v := verify.BuildReport(verify.Meta{CLI: "kubectl"}, []verify.ProbeResult{c.p})
		a := find(t, Assess(m, r, &v), "SP 800-234 SC-4")
		if a.Findings() != c.against || slices.Contains(a.Clean, "B1") != c.clean {
			t.Errorf("%s: %+v", name, a)
		}
	}
	// One leak among two results for a probe is a leak.
	v := verify.BuildReport(verify.Meta{CLI: "kubectl"}, []verify.ProbeResult{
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
	if w := forbidden.FindString(b.String()); w != "" {
		t.Errorf("output holds %q", w)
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
