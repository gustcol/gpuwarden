// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"
)

// The committed site must match the catalogue and the roadmap file.
func TestSiteIsUpToDate(t *testing.T) {
	if err := run("../..", true); err != nil {
		t.Fatal(err)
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
