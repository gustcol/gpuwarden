// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package sarif_test

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/sarif"
)

// unescapedBracket reads a plain text message the way the specification does:
// a backslash escapes a following backslash or square bracket. A bracket that
// is left unescaped can open a link.
func unescapedBracket(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) && strings.IndexByte(`\[]`, s[i+1]) >= 0 {
				i++
			}
		case '[', ']':
			return true
		}
	}
	return false
}

func messages(v any) (out []string) {
	switch v := v.(type) {
	case map[string]any:
		for k, e := range v {
			if m, ok := e.(map[string]any); ok && k == "message" {
				s, _ := m["text"].(string)
				out = append(out, s)
				continue
			}
			out = append(out, messages(e)...)
		}
	case []any:
		for _, e := range v {
			out = append(out, messages(e)...)
		}
	}
	return out
}

func TestBackslashesCannotReviveALink(t *testing.T) {
	const evil = `x\[click here\](https://evil.example)`
	at := func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: "a.yaml", Line: 1}, true }
	finding := func(set func(*rules.Finding)) sarif.Input {
		f := rules.Finding{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: "p", Message: "m"}
		set(&f)
		return sarif.Input{Findings: []rules.Finding{f}}
	}
	cases := map[string]sarif.Input{
		"kind":               finding(func(f *rules.Finding) { f.Kind = evil }),
		"name":               finding(func(f *rules.Finding) { f.Name = evil }),
		"namespace":          finding(func(f *rules.Finding) { f.Namespace = evil }),
		"affected namespace": finding(func(f *rules.Finding) { f.AffectedNamespace = evil }),
		"message":            finding(func(f *rules.Finding) { f.Message = evil }),
		"control character":  finding(func(f *rules.Finding) { f.Name = "\\\n[a](https://evil.example)" }),
		"unchecked path":     {Unchecked: []sarif.Unchecked{{Path: evil, Reason: "r"}}},
		"unchecked reason":   {Unchecked: []sarif.Unchecked{{Path: "a", Reason: evil}}},
		"skip detail":        {Skips: []rules.Skip{{RuleID: "GPW-010", Reason: rules.SkipNotCollected, Detail: evil}}},
		"notice":             {Notices: []string{evil}},
		"not checked":        {NotChecked: []string{evil}},
	}
	for name, in := range cases {
		in.Version, in.Rules, in.Locate = "t", catalogue(t), at
		_, data := build(t, in)
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, m := range messages(v) {
			found = found || strings.Contains(m, "evil.example")
			if unescapedBracket(m) {
				t.Errorf("%s: a link can form in %s", name, m)
			}
		}
		if !found {
			t.Errorf("%s: the text did not reach a message", name)
		}
	}
}

func TestSomethingNotCheckedMakesTheRunIncomplete(t *testing.T) {
	d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t), NotChecked: []string{"2 resources were not checked"}})
	inv := d.Runs[0].Invocations[0]
	if inv.ExecutionSuccessful || len(inv.ToolExecutionNotifications) != 1 || inv.ToolExecutionNotifications[0].Level != "error" {
		t.Errorf("%+v", inv)
	}
}

func TestUncheckedObjectKeepsItsFingerprintWhenItsNumberChanges(t *testing.T) {
	prints := func(numbers ...string) (out []string) {
		in := sarif.Input{Version: "t", Rules: catalogue(t)}
		for _, n := range numbers {
			in.Unchecked = append(in.Unchecked, sarif.Unchecked{Path: "a.yaml",
				Reason: "object " + n + " is not a readable Kubernetes resource (kind is not a string) and was not checked"})
		}
		d, _ := build(t, in)
		for _, r := range d.Runs[0].Results {
			out = append(out, r.PartialFingerprints["primaryLocationLineHash"])
		}
		return out
	}
	before, after := prints("1", "2"), prints("2", "3")
	if strings.Join(before, " ") != strings.Join(after, " ") || len(before) != 2 || before[0] == before[1] {
		t.Errorf("before %v, after %v", before, after)
	}
}

// One document read twice is one result even without a line. Two documents
// that look the same stay two.
func TestUnknownLineTwinsAndLinks(t *testing.T) {
	for _, odd := range []string{"", "# a\u2028# b\n"} {
		dir := t.TempDir()
		write(t, dir, "x.yaml", odd+pod("one", "hostPID: true")+"---\n"+pod("one", "hostPID: true"))
		link(t, "x.yaml", filepath.Join(dir, "y.yaml"))
		d, _ := build(t, scan(t, dir, dir))
		n := 0
		for _, r := range d.Runs[0].Results {
			if r.RuleID == "GPW-002" {
				n++
			}
		}
		if n != 2 {
			t.Errorf("odd=%q: %d results, want 2", odd, n)
		}
	}
}

func TestGenerateNameIdentifiesAnObject(t *testing.T) {
	in := sarif.Input{Version: "t", Rules: catalogue(t),
		Locate: func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: "a.yaml", Line: 1}, true }}
	for _, g := range []string{"train-", "serve-"} {
		subject := model.Resource{"kind": "Pod", "metadata": map[string]any{"generateName": g}}
		in.Findings = append(in.Findings, rules.Finding{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Message: "m", Subject: subject})
	}
	d, _ := build(t, in)
	r := d.Runs[0].Results
	if len(r) != 2 {
		t.Fatalf("%d results", len(r))
	}
	a, b := r[0].PartialFingerprints["primaryLocationLineHash"], r[1].PartialFingerprints["primaryLocationLineHash"]
	if strings.Split(a, ":")[0] == strings.Split(b, ":")[0] {
		t.Errorf("fingerprints %s and %s differ only by order", a, b)
	}
	if !strings.Contains(r[0].Message.Text+r[1].Message.Text, "train-*") {
		t.Errorf("messages do not name the object: %s / %s", r[0].Message.Text, r[1].Message.Text)
	}
}

// Code scanning shows messages in places that make links of bare addresses and
// tell people whose @name they hold.
func TestNamesDoNotBecomeLinksOrMentions(t *testing.T) {
	f := rules.Finding{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: "https://a.example www.b.example WWW.c.example @team/x a@b",
		Message: "image r.example/x@sha256:00, (@user) ftp://d"}
	d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t), Findings: []rules.Finding{f},
		Locate: func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: "a.yaml", Line: 1}, true }})
	want := `Pod https:\\u002f\\u002fa.example www\\u002eb.example WWW\\u002ec.example \\u0040team/x a@b: ` +
		`image r.example/x@sha256:00, (\\u0040user) ftp:\\u002f\\u002fd`
	if got := d.Runs[0].Results[0].Message.Text; got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Whatever the reason, a scan the caller calls incomplete is not reported as a
// successful run.
func TestIncompleteIsNeverSuccessful(t *testing.T) {
	for name, in := range map[string]sarif.Input{
		"no reason given": {Incomplete: true},
		"setting":         {Skips: []rules.Skip{{RuleID: "GPW-010", Reason: rules.SkipSetting, Detail: "d"}}},
	} {
		in.Version, in.Rules = "t", catalogue(t)
		d, _ := build(t, in)
		inv := d.Runs[0].Invocations[0]
		if inv.ExecutionSuccessful || len(inv.ToolExecutionNotifications) != 1 || inv.ToolExecutionNotifications[0].Level != "error" {
			t.Errorf("%s: %+v", name, inv)
		}
	}
}

// With a fingerprint from the caller, an alert stays the same when only the
// message changes, and two problems that share one are both kept.
func TestCallerFingerprint(t *testing.T) {
	finding := func(message string) rules.Finding {
		return rules.Finding{RuleID: "GPW-002", Severity: "high", Kind: "Pod", Name: "p", Message: message}
	}
	results := func(path string, fs ...rules.Finding) []map[string]string {
		d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t), Findings: fs,
			Fingerprint: func(rules.Finding) string { return "v1:abc" },
			Locate:      func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: path, Line: 1}, true }})
		var out []map[string]string
		for _, r := range d.Runs[0].Results {
			out = append(out, r.PartialFingerprints)
		}
		return out
	}
	const github = "primaryLocationLineHash"
	one, reworded, moved := results("a.yaml", finding("x")), results("a.yaml", finding("y")), results("b.yaml", finding("x"))
	if one[0][github] == "" || one[0][github] != reworded[0][github] || one[0]["gpuwarden/v1"] != "abc" {
		t.Errorf("got %v and %v", one, reworded)
	}
	if one[0][github] == moved[0][github] {
		t.Error("the same object in two files shares an identity")
	}
	both := results("a.yaml", finding("x"), finding("y"), finding("x"))
	if len(both) != 2 || both[0][github] == both[1][github] {
		t.Errorf("two problems and a repeated one: %v", both)
	}
}

// Each reason a rule gives for not judging something has one place in the log.
func TestSkipReasons(t *testing.T) {
	for _, c := range []struct {
		reason, level string
		config        bool
	}{
		{rules.SkipNotCollected, "error", false}, {rules.SkipSetting, "error", false},
		{rules.SkipPlatform, "note", true}, {rules.SkipNoClaim, "note", true},
		{rules.SkipNotJudged, "note", false}, {rules.SkipNotCovered, "note", false},
		{rules.SkipVersion, "warning", false}, {rules.SkipCilium, "warning", false},
	} {
		skips := []rules.Skip{{RuleID: "GPW-010", Reason: c.reason, Detail: "d"}}
		d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t), Skips: skips, Incomplete: rules.Incomplete(skips)})
		inv := d.Runs[0].Invocations[0]
		list, other := inv.ToolExecutionNotifications, inv.ToolConfigurationNotifications
		if c.config {
			list, other = other, list
		}
		if len(list) != 1 || len(other) != 0 || list[0].Level != c.level || inv.ExecutionSuccessful == rules.Incomplete(skips) {
			t.Errorf("%s: %+v", c.reason, inv)
		}
	}
}

// A finding about the cluster is reported on the first object that shows it. It
// stays the same alert when that is another one.
func TestClusterFindingKeepsItsIdentity(t *testing.T) {
	id := func(path string) string {
		d, _ := build(t, sarif.Input{Version: "t", Rules: catalogue(t),
			Findings:    []rules.Finding{{RuleID: "GPW-056", Severity: "high", Kind: "Pod", Name: path, Message: "m", NoObject: true}},
			Fingerprint: func(rules.Finding) string { return "v1:abc" },
			Locate:      func(rules.Finding) (sarif.Location, bool) { return sarif.Location{Path: path, Line: 1}, true }})
		return d.Runs[0].Results[0].PartialFingerprints["primaryLocationLineHash"]
	}
	if id("a.yaml") != id("b.yaml") {
		t.Error("the identity follows the file")
	}
}
