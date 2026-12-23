// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package kubeyaml

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// Each document is judged twice: parsed, and decoded. Both have to know a key
// that only looks like kind or apiVersion.
func TestNotAnObject(t *testing.T) {
	for name, c := range map[string]struct {
		file, doc string
		none      bool // no object
	}{
		"kind":                          {"a.yaml", "kind: Pod", false},
		"apiVersion":                    {"a.yaml", "apiVersion: v1", false},
		"Kind":                          {"a.yaml", "Kind: Pod", false},
		"KIND":                          {"a.yaml", "KIND: Pod", false},
		"APIVersion":                    {"a.yaml", "APIVersion: v1", false},
		"space at the end":              {"a.yaml", `"kind ": Pod`, false},
		"space inside":                  {"a.yaml", `"api Version": v1`, false},
		"no-break space":                {"a.yaml", `"\u00a0kind": Pod`, false},
		"zero width space":              {"a.yaml", `"ki\u200bnd": Pod`, false},
		"byte order mark":               {"a.yaml", `"\ufeffkind": Pod`, false},
		"soft hyphen":                   {"a.yaml", `"ki\u00adnd": Pod`, false},
		"variation selector":            {"a.yaml", `"kind\ufe0f": Pod`, false},
		"Hangul filler":                 {"a.yaml", `"kind\u3164": Pod`, false},
		"empty Braille cell":            {"a.yaml", `"kind\u2800": Pod`, false},
		"combining mark":                {"a.yaml", `"kind\u0301": Pod`, false},
		"control character":             {"a.yaml", `"kind\x01": Pod`, false},
		"key that looks like a new doc": {"a.yaml", "\"---#x\": |\n  kind: Pod", false},
		"key in another place":          {"a.yaml", "a: 1\nb: 2\nKind: Pod", false},
		"values":                        {"values.yaml", "image: {tag: v1}\nreplicas: 2", true},
		"kind further down":             {"values.yaml", "ref: {kind: Issuer, apiVersion: v1}", true},
		"kind in a longer word":         {"values.yaml", "kinds: [Pod]\nkindOf: x\napiVersions: [v1]", true},
		"empty map":                     {"a.yaml", "{}", true},
		"chart":                         {"c/Chart.yaml", "apiVersion: v2\nname: x\nversion: 1.0.0", true},
		"chart with a number":           {"c/Chart.yaml", "apiVersion: v2\nname: x\nversion: 1.0", true},
		"chart in another file":         {"c/other.yaml", "apiVersion: v2\nname: x\nversion: 1.0.0", false},
		"chart without a version":       {"c/Chart.yaml", "apiVersion: v2\nname: x", false},
		"chart with a kind":             {"c/Chart.yaml", "apiVersion: v1\nkind: Pod\nname: x\nversion: 1", false},
		"chart with a Kind":             {"c/Chart.yaml", "apiVersion: v1\nKind: Pod\nname: x\nversion: 1", false},
		"chart with a spec":             {"c/Chart.yaml", "apiVersion: v1\nname: x\nversion: 1\nspec: {}", false},
		"chart with items":              {"c/Chart.yaml", "apiVersion: v1\nname: x\nversion: 1\nitems: []", false},
		"chart with two versions":       {"c/Chart.yaml", "apiVersion: v1\nAPIVersion: v1\nname: x\nversion: 1", false},
		"chart of another API":          {"c/Chart.yaml", "apiVersion: apps/v1\nname: x\nversion: 1", false},
	} {
		t.Run(name, func(t *testing.T) {
			node := parse(t, c.doc)
			var doc map[string]any
			if err := node.Decode(&doc); err != nil {
				t.Fatal(err)
			}
			if got := NotAnObject(c.file, doc); got != c.none {
				t.Errorf("NotAnObject = %v, want %v", got, c.none)
			}
			// The parsed form does not know the file name, so it leaves
			// charts to NotAnObject.
			if none := c.none && !strings.HasSuffix(c.file, "Chart.yaml"); mayBeObject(node) == none {
				t.Errorf("mayBeObject = %v, want %v", none, !none)
			}
		})
	}
}

func TestMayBeObject(t *testing.T) {
	for doc, want := range map[string]bool{
		"[a, b]":                            false,
		"[{a: 1}, [{b: 2}]]":                false,
		"[{a: 1}, [{kind: Pod}]]":           true,
		"[{a: 1}, [{KIND: Pod}]]":           true,
		"[&x {a: 1}, *x, [*x]]":             false,
		"[{a: &x {kind: Pod}}, *x]":         true,
		"{a: &x {kind: Pod}}":               false,
		"{a: &x {kind: Pod}, <<: *x}":       true,
		"{a: &x kind, *x : Pod}":            true,
		"{a: &x other, *x : Pod}":           false,
		"{!!binary a2luZA==: Pod}":          true,
		"&x [*x]":                           true, // not valid, and Decode says so
		"[[[[[[[[[[[a: 1]]]]]]]]]]]":        true, // too deep to look
		"[{a: &x {kind: Pod}, *x : 1}, *x]": true,
		"[&x [{a: 1}], [[[*x]]], *x]":       false,
		"[{a: &x [{kind: Pod}]}, [*x]]":     true,
	} {
		if got := mayBeObject(parse(t, doc)); got != want {
			t.Errorf("mayBeObject(%s) = %v, want %v", doc, got, want)
		}
	}
}

// Following an alias each time it is used takes time that has nothing to do
// with the size of the file. These took from 17 seconds to hours.
func TestMayBeObjectReadsAnAliasOnce(t *testing.T) {
	var lists strings.Builder
	fmt.Fprintf(&lists, "- &a0 [%s[]]\n", strings.Repeat("[],", 39))
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&lists, "- &a%d [%s*a%d]\n", i, strings.Repeat(fmt.Sprintf("*a%d,", i-1), 39), i-1)
	}
	var wide strings.Builder
	wide.WriteString("- &m\n")
	for i := range 20000 {
		fmt.Fprintf(&wide, "  k%d: 1\n", i)
	}
	wide.WriteString(strings.Repeat("- *m\n", 100000))
	keys := "a: &k " + strings.Repeat("x", 1<<20) + "\n" + strings.Repeat("*k : 1\n", 100000)
	for name, doc := range map[string]string{"nested lists": lists.String(), "one map many times": wide.String(), "one key many times": keys} {
		node := parse(t, doc)
		done := make(chan bool, 1)
		go func() { done <- mayBeObject(node) }()
		select {
		case may := <-done:
			if may {
				t.Errorf("%s: may be an object", name)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: still busy after 5 seconds", name)
		}
	}
}

func parse(t *testing.T, doc string) *yaml.Node {
	t.Helper()
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &node); err != nil {
		t.Fatal(err)
	}
	return &node
}
