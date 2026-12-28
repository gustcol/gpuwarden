// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func readFeatures(t *testing.T) features {
	t.Helper()
	data, err := os.ReadFile("../../docs/features.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := parseFeatures(data)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// Every rule of the scan is on the features page once.
func TestFeaturesPageHasEveryRule(t *testing.T) {
	page, err := os.ReadFile("../../site/features.html")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := ruleRows()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if n := strings.Count(string(page), "<summary><code>"+r[0]+"</code>"); n != 1 {
			t.Errorf("%s is on the page %d times, want 1", r[0], n)
		}
	}
}

// Every ANM and XLR finding the code can write is in docs/features.json, and
// no other one.
func TestEveryDetectionIsListed(t *testing.T) {
	inCode := map[string]bool{}
	id := regexp.MustCompile(`\b(?:ANM|XLR)-\d{3}\b`)
	for _, folder := range []string{"anomaly", "correlate"} {
		files, err := filepath.Glob("../../pkg/" + folder + "/*.go")
		if err != nil || len(files) == 0 {
			t.Fatalf("no files in pkg/%s: %v", folder, err)
		}
		for _, file := range files {
			if strings.HasSuffix(file, "_test.go") {
				continue
			}
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range id.FindAllString(string(data), -1) {
				inCode[m] = true
			}
		}
	}
	for _, d := range readFeatures(t).Detections {
		if !inCode[d.ID] {
			t.Errorf("%s is listed and not in the code", d.ID)
		}
		delete(inCode, d.ID)
	}
	for m := range inCode {
		t.Errorf("%s is not in docs/features.json", m)
	}
}

// Every command of the program is named on the features page.
func TestEveryCommandIsExplained(t *testing.T) {
	src, err := os.ReadFile("../../cmd/gpuwarden/main.go")
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../site/features.html")
	if err != nil {
		t.Fatal(err)
	}
	var found int
	for _, m := range regexp.MustCompile(`(?m)^\tcase "([a-z-]+)":$`).FindAllSubmatch(src, -1) {
		found++
		name := string(m[1])
		if !regexp.MustCompile(`gpuwarden ` + name + `\b|<code>` + name + `</code>`).Match(page) {
			t.Errorf("the command %q is not on the features page", name)
		}
	}
	if found < 10 {
		t.Errorf("only %d commands found in main.go", found)
	}
}

func TestParseFeaturesRejects(t *testing.T) {
	const ok = `{"groups":[{"id":"a","title":"A","intro":"I","features":[{"title":"T","text":"x","doc":"GUIDE.md"}]}],"detections":[{"id":"ANM-001","looksFor":"x"}]}`
	if _, err := parseFeatures([]byte(ok)); err != nil {
		t.Fatalf("valid features: %v", err)
	}
	for name, in := range map[string]string{
		"unknown field":      strings.Replace(ok, `"intro"`, `"x":1,"intro"`, 1),
		"no text":            strings.Replace(ok, `"text":"x",`, "", 1),
		"no intro":           strings.Replace(ok, `"intro":"I",`, "", 1),
		"no detections":      strings.Replace(ok, `{"id":"ANM-001","looksFor":"x"}`, "", 1),
		"trailing data":      ok + "{}",
		"question alone":     strings.Replace(ok, `"detections":[`, `"coming":[{"item":"a","question":"Q"}],"detections":[`, 1),
		"repeated detection": strings.Replace(ok, `"detections":[`, `"detections":[{"id":"ANM-001","looksFor":"x"},`, 1),
	} {
		if _, err := parseFeatures([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestComingNext(t *testing.T) {
	plan := roadmap{Phases: []phase{{Items: []item{
		{ID: "a", Status: "active"}, {ID: "n", Status: "next"}, {ID: "d", Status: "done"},
		{ID: "l", Status: "later"}, {ID: "b", Status: "blocked"},
	}}}}
	got, err := comingNext([]coming{{Item: "n"}, {Item: "d"}, {Item: "a"}}, plan)
	if err != nil {
		t.Fatal(err)
	}
	if want := []coming{{Item: "n", Status: "Up next"}, {Item: "a", Status: "Being built"}}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, id := range []string{"l", "b", "missing"} {
		if _, err := comingNext([]coming{{Item: id}}, plan); err == nil {
			t.Errorf("%s: no error", id)
		}
	}
	// With nothing left there is no empty section.
	page, err := replaceBlock([]byte("<!--coming-->old<!--end coming-->"), "coming", []coming(nil))
	if err != nil || strings.Contains(string(page), "section") || strings.Contains(string(page), "old") {
		t.Errorf("got %q, %v", page, err)
	}
}

func TestRuleGroups(t *testing.T) {
	r := func(id, topic string) rules.Rule {
		return rules.Rule{ID: id, Controls: []string{"tenant-isolation/" + topic}}
	}
	got, err := ruleGroups([]ruleSet{
		{rules: []rules.Rule{r("A", "network"), r("A", "network")}},
		{title: "Slurm", rules: []rules.Rule{r("B", "anything"), r("A", "network")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string][]string{}
	for _, g := range got {
		for _, x := range g.Rules {
			ids[g.Title] = append(ids[g.Title], x.ID)
		}
	}
	if len(ids) != 2 || !slices.Equal(ids["Network"], []string{"A"}) || !slices.Equal(ids["Slurm"], []string{"B"}) {
		t.Errorf("got %v", ids)
	}
	if _, err := ruleGroups([]ruleSet{{rules: []rules.Rule{r("C", "new-topic")}}}); err == nil {
		t.Error("a topic without a heading passed")
	}
}

func TestReplaceBlockEscapes(t *testing.T) {
	f := features{Groups: []featureGroup{{ID: "a", Title: "<b>", Intro: "run `x <y>`", Features: []feature{{Title: "T", Text: "<script>", Doc: "GUIDE.md", Command: "a <b>"}}}}}
	got, err := replaceBlock([]byte("1<!--features-->old<!--end features-->2"), "features", f)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	for _, bad := range []string{"<b>\n", "<script>", "a <b>", "old"} {
		if strings.Contains(s, bad) {
			t.Errorf("%q is in %s", bad, s)
		}
	}
	if !strings.Contains(s, "run <code>x &lt;y&gt;</code>") {
		t.Errorf("no code element in %s", s)
	}
	for _, page := range []string{"none", "<!--end features--><!--features-->"} {
		if _, err := replaceBlock([]byte(page), "features", f); err == nil {
			t.Errorf("%q: no error", page)
		}
	}
}
