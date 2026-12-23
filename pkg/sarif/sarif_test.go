// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package sarif_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/sarif"
)

var update = flag.Bool("update", false, "rewrite the golden file")

func catalogue(t *testing.T) []rules.Rule {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// scan reads dir the way the command does and places each finding, with paths
// relative to base.
func scan(t *testing.T, base, dir string) sarif.Input {
	t.Helper()
	r, err := collect.ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	abs, err = filepath.Abs(abs)
	if err != nil {
		t.Fatal(err)
	}
	places := map[uintptr]sarif.Location{}
	for i, res := range r.Resources {
		file, err := filepath.Abs(r.Origins[i].File)
		if err != nil {
			t.Fatal(err)
		}
		rel, err := filepath.Rel(abs, file)
		if err != nil {
			t.Fatal(err)
		}
		places[reflect.ValueOf(res).Pointer()] = sarif.Location{Path: filepath.ToSlash(rel), Line: r.Origins[i].Line, Index: r.Origins[i].Index}
	}
	rs := catalogue(t)
	return sarif.Input{Version: "test", Rules: rs, Findings: rules.Evaluate(rs, r.Resources), Fingerprint: report.Fingerprint,
		Locate: func(f rules.Finding) (sarif.Location, bool) {
			l, ok := places[reflect.ValueOf(f.Subject).Pointer()]
			return l, ok
		}}
}

// doc is the part of a log the tests read back.
type doc struct {
	Version string
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name  string
				Rules []struct {
					ID                                string
					ShortDescription, FullDescription struct{ Text string }
					Help                              struct{ Text string }
					DefaultConfiguration              struct{ Level string }
					Properties                        struct {
						Tags             []string
						SecuritySeverity string `json:"security-severity"`
					}
				}
			}
		}
		Invocations []struct {
			ExecutionSuccessful        bool
			ExitCode                   int
			ToolExecutionNotifications []struct {
				Level   string
				Message struct{ Text string }
			}
			ToolConfigurationNotifications []struct {
				Level   string
				Message struct{ Text string }
			}
		}
		Results []struct {
			RuleID    string
			RuleIndex int
			Level     string
			Message   struct{ Text string }
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI, URIBaseID string }
					Region           *struct{ StartLine int }
				}
			}
			PartialFingerprints map[string]string
		}
	}
}

func build(t *testing.T, in sarif.Input) (doc, []byte) {
	t.Helper()
	log, err := sarif.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	data, err := sarif.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	checkSchema(t, t.Name(), data)
	var d doc
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	return d, data
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func pod(name, extra string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: tenant-a}\nspec:\n  " + extra +
		"\n  containers: [{name: c, image: x}]\n"
}

func TestGoldenForBadFixtures(t *testing.T) {
	_, got := build(t, scan(t, "../..", "../../test/fixtures/bad"))
	const golden = "testdata/bad.golden.sarif"
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s (run go test ./pkg/sarif -update and read the diff)", golden)
	}
	if _, again := build(t, scan(t, "../..", "../../test/fixtures/bad")); !bytes.Equal(got, again) {
		t.Error("two runs on the same input differ")
	}
}

// What GitHub code scanning requires of rules and results.
func TestFieldsCodeScanningRequires(t *testing.T) {
	d, _ := build(t, scan(t, "../..", "../../test/fixtures/bad"))
	run := d.Runs[0]
	if d.Version != "2.1.0" || run.Tool.Driver.Name != "GPUWarden" || len(run.Results) == 0 {
		t.Fatalf("version=%s name=%s results=%d", d.Version, run.Tool.Driver.Name, len(run.Results))
	}
	for i, r := range run.Tool.Driver.Rules {
		if r.ID == "" || r.ShortDescription.Text == "" || r.FullDescription.Text == "" || r.Help.Text == "" ||
			len([]rune(r.FullDescription.Text)) > 1024 || len(r.Properties.Tags) > 10 || r.Properties.Tags[0] != "security" ||
			r.Properties.SecuritySeverity == "" {
			t.Errorf("rule %d incomplete: %+v", i, r)
		}
		if i > 0 && run.Tool.Driver.Rules[i-1].ID >= r.ID {
			t.Errorf("rules are not sorted by id at %s", r.ID)
		}
	}
	seen := map[string]bool{}
	for _, r := range run.Results {
		if run.Tool.Driver.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("ruleIndex of %s points elsewhere", r.RuleID)
		}
		loc := r.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URIBaseID != "%SRCROOT%" || !strings.HasPrefix(loc.ArtifactLocation.URI, "test/fixtures/bad/") ||
			loc.Region == nil || loc.Region.StartLine < 1 {
			t.Errorf("%s: location %+v", r.RuleID, loc)
		}
		fp := r.PartialFingerprints["primaryLocationLineHash"]
		if fp == "" || seen[fp] {
			t.Errorf("%s: fingerprint %q is empty or repeated", r.RuleID, fp)
		}
		seen[fp] = true
		if r.Message.Text == "" || r.Level == "" {
			t.Errorf("%s: no message or level", r.RuleID)
		}
	}
	inv := run.Invocations[0]
	if !inv.ExecutionSuccessful {
		t.Errorf("a complete scan reports executionSuccessful false: %+v", inv)
	}
}

func TestSeverityMapping(t *testing.T) {
	var rs []rules.Rule
	var fs []rules.Finding
	for i, sev := range []string{"critical", "high", "medium", "low"} {
		id := fmt.Sprintf("GPW-9%02d", i)
		rs = append(rs, rules.Rule{ID: id, Title: sev, Severity: sev})
		fs = append(fs, rules.Finding{RuleID: id, Severity: sev, Kind: "Pod", Name: "p", Message: "m"})
	}
	// A finding can be milder than its rule.
	fs = append(fs, rules.Finding{RuleID: "GPW-901", Severity: "medium", Kind: "Pod", Name: "q", Message: "m"})
	d, _ := build(t, sarif.Input{Version: "t", Rules: rs, Findings: fs,
		Locate: func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: "a.yaml", Line: 1}, true }})
	var got []string
	for _, r := range d.Runs[0].Tool.Driver.Rules {
		if r.ID != "GPW-000" {
			got = append(got, r.DefaultConfiguration.Level+" "+r.Properties.SecuritySeverity)
		}
	}
	if want := "error 9.5,error 8.0,warning 5.5,note 2.0"; strings.Join(got, ",") != want {
		t.Errorf("rules = %v, want %s", got, want)
	}
	got = nil
	for _, r := range d.Runs[0].Results {
		got = append(got, r.RuleID+" "+r.Level)
	}
	want := "GPW-900 error,GPW-901 error,GPW-901 warning,GPW-902 warning,GPW-903 note"
	if strings.Join(got, ",") != want {
		t.Errorf("results = %v, want %s", got, want)
	}
}

func fingerprints(d doc) map[string]string {
	out := map[string]string{}
	for _, r := range d.Runs[0].Results {
		loc := r.Locations[0].PhysicalLocation
		out[r.PartialFingerprints["primaryLocationLineHash"]] =
			fmt.Sprintf("%s %s %s", r.RuleID, loc.ArtifactLocation.URI, r.Message.Text)
	}
	return out
}

func TestFingerprintsDoNotMoveWithLines(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write(t, a, "x.yaml", pod("one", "hostPID: true"))
	write(t, b, "x.yaml", "# new comment\n\n"+pod("zero", "automountServiceAccountToken: false")+"---\n"+pod("one", "hostPID: true"))
	da, _ := build(t, scan(t, a, a))
	db, _ := build(t, scan(t, b, b))
	after := fingerprints(db)
	for fp, what := range fingerprints(da) {
		if after[fp] != what {
			t.Errorf("fingerprint of %q changed after the object moved", what)
		}
	}
}

// The same object in two files, twice in one file, or two containers that fail
// one rule must not share a fingerprint. Neither may namesakes in other groups.
func TestFingerprintsAreNotShared(t *testing.T) {
	dir := t.TempDir()
	two := "apiVersion: v1\nkind: Pod\nmetadata: {name: two, namespace: tenant-a}\nspec:\n  containers:\n" +
		"  - {name: a, image: x, securityContext: {privileged: true}}\n  - {name: b, image: x, securityContext: {privileged: true}}\n"
	write(t, dir, "base/x.yaml", pod("one", "hostPID: true")+"---\n"+pod("one", "hostPID: true")+"---\n"+two)
	write(t, dir, "overlay/x.yaml", pod("one", "hostPID: true"))
	d, _ := build(t, scan(t, dir, dir))
	hostPID, privileged, all := 0, 0, map[string]bool{}
	for _, r := range d.Runs[0].Results {
		fp := r.PartialFingerprints["primaryLocationLineHash"]
		if all[fp] {
			t.Errorf("%s: fingerprint %s used twice", r.RuleID, fp)
		}
		all[fp] = true
		switch r.RuleID {
		case "GPW-002":
			hostPID++
		case "GPW-004":
			privileged++
		}
	}
	if hostPID != 3 || privileged != 2 {
		t.Errorf("hostPID=%d privileged=%d, want 3 and 2", hostPID, privileged)
	}
}

// The same file read twice (a link inside the directory) is one alert, not two.
func TestSameFileReadTwiceIsReportedOnce(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "x.yaml", pod("one", "hostPID: true"))
	once, _ := build(t, scan(t, dir, dir))
	if err := os.Symlink("x.yaml", filepath.Join(dir, "y.yaml")); err != nil {
		t.Skip(err)
	}
	twice, _ := build(t, scan(t, dir, dir))
	count := func(d doc) (n int) {
		for _, r := range d.Runs[0].Results {
			if r.RuleID == "GPW-002" {
				n++
			}
		}
		return n
	}
	if count(once) != 1 || count(twice) != 1 {
		t.Errorf("GPW-002 once=%d twice=%d", count(once), count(twice))
	}
}

func TestUntrustedNamesAndPaths(t *testing.T) {
	name := "a](http://evil) [b {0} \\ \n::error::x \u202e" + strings.Repeat("z", 3000)
	in := sarif.Input{Version: "t", Rules: catalogue(t),
		Findings: []rules.Finding{{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: name, Namespace: "n", Message: "uses " + name}},
		Locate: func(rules.Finding) (sarif.Location, bool) {
			return sarif.Location{Path: "a:b/dir with space/ü#?%[1].yaml", Line: 3}, true
		}}
	d, _ := build(t, in)
	r := d.Runs[0].Results[0]
	msg := r.Message.Text
	for _, bad := range []string{"\n", "\u202e", "](", " [b", " {0}"} {
		if strings.Contains(strings.ReplaceAll(msg, `\]`, ""), bad) {
			t.Errorf("message keeps %q: %.200s", bad, msg)
		}
	}
	if len([]rune(msg)) > 2200 {
		t.Errorf("message is %d runes", len([]rune(msg)))
	}
	uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
	if want := "./a:b/dir%20with%20space/%C3%BC%23%3F%25%5B1%5D.yaml"; uri != want {
		t.Errorf("uri = %s, want %s", uri, want)
	}
}

func TestUnknownLineNamesTheFileOnly(t *testing.T) {
	d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t),
		Findings: []rules.Finding{{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: "p", Message: "m"}},
		Locate:   func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: "a.yaml"}, true }})
	if reg := d.Runs[0].Results[0].Locations[0].PhysicalLocation.Region; reg != nil {
		t.Errorf("region invented: %+v", reg)
	}
}

// A finding that cannot be placed would be dropped by GitHub, so it is an error.
func TestFindingWithoutAFileIsAnError(t *testing.T) {
	_, err := sarif.Build(sarif.Input{Version: "t", Rules: catalogue(t),
		Findings: []rules.Finding{{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: "p", Message: "m"}},
		Locate:   func(rules.Finding) (sarif.Location, bool) { return sarif.Location{}, false }})
	if err == nil {
		t.Fatal("no error")
	}
}

func TestIncompleteScanNeverLooksClean(t *testing.T) {
	rs := catalogue(t)
	cases := map[string]sarif.Input{
		"unchecked file": {Version: "t", Rules: rs, ExitCode: 3, Unchecked: []sarif.Unchecked{
			{Path: "m/bad.yaml", Reason: "is not valid YAML or JSON (line 3)"}}},
		"no objects": {Version: "t", Rules: rs, ExitCode: 3, NoObjects: true},
		"rules not run": {Version: "t", Rules: rs, ExitCode: 3, Skips: []rules.Skip{
			{RuleID: "GPW-010", Reason: rules.SkipNotCollected, Detail: "could not read NetworkPolicy"}}},
	}
	for name, in := range cases {
		d, _ := build(t, in)
		inv := d.Runs[0].Invocations[0]
		if inv.ExecutionSuccessful || inv.ExitCode != 3 || len(inv.ToolExecutionNotifications) == 0 ||
			inv.ToolExecutionNotifications[0].Level != "error" {
			t.Errorf("%s: %+v", name, inv)
		}
	}
	// GitHub ignores invocations, so a file that was not checked is a result too.
	d, _ := build(t, cases["unchecked file"])
	res := d.Runs[0].Results
	if len(res) != 1 || res[0].RuleID != "GPW-000" || res[0].Locations[0].PhysicalLocation.Region != nil ||
		res[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "m/bad.yaml" {
		t.Fatalf("results = %+v", res)
	}
	moved := cases["unchecked file"]
	moved.Unchecked = []sarif.Unchecked{{Path: "m/bad.yaml", Reason: "is not valid YAML or JSON (line 9, column 2)"}}
	d2, _ := build(t, moved)
	if res[0].PartialFingerprints["primaryLocationLineHash"] != d2.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"] {
		t.Error("fingerprint follows the parser's line")
	}
}

// Rules for another platform and unjudged versions are visible but complete.
func TestInformationalSkipsKeepTheScanComplete(t *testing.T) {
	d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t),
		Notices: []string{"only namespace x was reported"},
		Skips: []rules.Skip{
			{RuleID: "GPW-025", Reason: "platform", Detail: "applies to openshift only"},
			{RuleID: "GPW-056", Reason: rules.SkipVersion, Partial: true, Detail: "driver not judged"}}})
	inv := d.Runs[0].Invocations[0]
	if !inv.ExecutionSuccessful || len(inv.ToolExecutionNotifications) != 2 || len(inv.ToolConfigurationNotifications) != 1 {
		t.Errorf("%+v", inv)
	}
}

func TestTooManyResultsIsNotComplete(t *testing.T) {
	var fs []rules.Finding
	for i := 0; i < sarif.MaxResults+1; i++ {
		fs = append(fs, rules.Finding{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: fmt.Sprint(i), Message: "m"})
	}
	log, err := sarif.Build(sarif.Input{Version: "t", Rules: catalogue(t), Findings: fs,
		Locate: func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: "a.yaml", Line: 1}, true }})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(log.Runs[0].Results); n != sarif.MaxResults || log.Runs[0].Invocations[0].ExecutionSuccessful {
		t.Errorf("results=%d successful=%v", n, log.Runs[0].Invocations[0].ExecutionSuccessful)
	}
}

func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skip(err)
	}
}
