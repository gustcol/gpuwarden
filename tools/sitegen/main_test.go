// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The committed site must match the catalogue and the roadmap file.
func TestSiteIsUpToDate(t *testing.T) {
	if err := run("../..", true); err != nil {
		t.Fatal(err)
	}
}

// Every page names the newest released version, and no other one.
func TestPagesNameTheReleasedVersion(t *testing.T) {
	changelog, err := os.ReadFile("../../CHANGELOG.md")
	if err != nil {
		t.Fatal(err)
	}
	newest := regexp.MustCompile(`(?m)^## (\d+\.\d+\.\d+) - `).FindSubmatch(changelog)
	if newest == nil {
		t.Fatal("no released version in CHANGELOG.md")
	}
	for _, name := range []string{"index.html", "roadmap.html", "features.html"} {
		page, err := os.ReadFile("../../site/" + name)
		if err != nil {
			t.Fatal(err)
		}
		links := regexp.MustCompile(`releases/latest">version ([^<]+)<`).FindAllSubmatch(page, -1)
		if len(links) == 0 {
			t.Errorf("%s names no version", name)
		}
		for _, l := range links {
			if string(l[1]) != string(newest[1]) {
				t.Errorf("%s says version %s, the newest release is %s", name, l[1], newest[1])
			}
		}
	}
}

// Every rule of every catalogue in pkg/rules is on the site, so that a new
// catalogue cannot be left out of ruleRows.
func TestEveryCatalogueReachesTheSite(t *testing.T) {
	rows, err := ruleRows()
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, r := range rows {
		listed[r[0]] = true
	}
	files, err := filepath.Glob("../../pkg/rules/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no catalogue found: %v", err)
	}
	ids := regexp.MustCompile(`(?m)^\s*- id: (GPW-\d+)`)
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ids.FindAllSubmatch(data, -1) {
			if !listed[string(m[1])] {
				t.Errorf("%s of %s is not on the site: load its catalogue in ruleRows", m[1], file)
			}
		}
	}
}

// README.md says how many rules there are, in the badge and in the text.
func TestRuleCountInReadme(t *testing.T) {
	const old = `<img src="https://img.shields.io/badge/rules-9-d42a20" alt="9 rules">` + "\n24 hours, settings against 9 rules."
	got, err := readmeRules([]byte(old), 124)
	want := strings.ReplaceAll(strings.ReplaceAll(old, "9 rules", "124 rules"), "rules-9-", "rules-124-")
	if err != nil || string(got) != want {
		t.Errorf("got %s, %v", got, err)
	}
	if _, err := readmeRules([]byte("settings against 9 rules"), 124); err == nil {
		t.Error("a README without the badge passed")
	}
}

// The page's descriptions say how many rules there are.
func TestRuleCountInDescriptions(t *testing.T) {
	rows, err := ruleRows()
	if err != nil {
		t.Fatal(err)
	}
	page, err := os.ReadFile("../../site/index.html")
	if err != nil {
		t.Fatal(err)
	}
	want := strconv.Itoa(len(rows)) + " rules for "
	if n := strings.Count(string(page), want); n != 2 {
		t.Errorf("%q is in the page %d times, want 2", want, n)
	}
	old := `<meta name="description" content="x. 7 rules for A."><meta property="og:description" content="7 rules for A."><p>7 rules for A</p>`
	got, err := ruleCount([]byte(old), 12)
	if err != nil || strings.Count(string(got), "12 rules for ") != 2 || !strings.Contains(string(got), "<p>7 rules for A</p>") {
		t.Errorf("%v: %s", err, got)
	}
	if _, err := ruleCount([]byte("<p>7 rules for A</p>"), 12); err == nil {
		t.Error("a page without the descriptions must be an error")
	}
}

func TestParseRoadmapRejects(t *testing.T) {
	wrap := func(items string) string {
		return `{"updated":"2026-01-01","phases":[{"id":"p","title":"P","items":[` + items + `]}]}`
	}
	ok := `{"id":"a","title":"A","status":"next","done_when":"x"}`
	if _, err := parseRoadmap([]byte(wrap(ok))); err != nil {
		t.Fatalf("valid roadmap: %v", err)
	}
	for name, in := range map[string]string{
		"unknown status": wrap(strings.Replace(ok, "next", "soon", 1)),
		"repeated id":    wrap(ok + "," + ok),
		"no done_when":   wrap(`{"id":"a","title":"A","status":"next"}`),
		"unknown field":  wrap(strings.Replace(ok, `"id"`, `"x":1,"id"`, 1)),
		"no phases":      `{"updated":"2026-01-01","phases":[]}`,
		"trailing data":  wrap(ok) + "{}",
	} {
		if _, err := parseRoadmap([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestInject(t *testing.T) {
	got, err := inject([]byte("a /*x*/old/*end x*/ b"), "x", "</script>")
	if err != nil {
		t.Fatal(err)
	}
	if s := string(got); strings.Contains(s, "</script>") || strings.Contains(s, "old") || !strings.HasSuffix(s, "/*end x*/ b") {
		t.Errorf("got %s", s)
	}
	for _, page := range []string{"none", "/*end x*//*x*/", "/*x*//*x*//*end x*/"} {
		if _, err := inject([]byte(page), "x", 1); err == nil {
			t.Errorf("%q: no error", page)
		}
	}
}
