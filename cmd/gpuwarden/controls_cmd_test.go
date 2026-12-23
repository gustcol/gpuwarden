// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var overclaims = regexp.MustCompile(`(?i)compliant|meets|satisf|passes`)

func TestControlsListsTheMap(t *testing.T) {
	code, out, errOut := capture(t, func() int { return run([]string{"controls"}) })
	if code != 0 || !strings.Contains(out, "SP 800-234 SC-4") || !strings.Contains(out, "Not in the map") {
		t.Errorf("exit %d, %q", code, errOut)
	}
	if w := overclaims.FindString(out); w != "" {
		t.Errorf("output holds %q", w)
	}
}

func TestControlsReadsAScan(t *testing.T) {
	scan := filepath.Join(t.TempDir(), "scan.json")
	capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/bad", "--json", scan}) })
	code, out, errOut := capture(t, func() int { return run([]string{"controls", "--results", scan}) })
	if code != 0 || !strings.Contains(out, "evidence toward SP 800-53 SC-4 for the objects scanned on ") ||
		!strings.Contains(out, "speak against it") || !strings.Contains(out, "no verify file given") {
		t.Errorf("exit %d, %q\n%s", code, errOut, out)
	}
	if w := overclaims.FindString(out); w != "" {
		t.Errorf("output holds %q", w)
	}
}

func TestControlsRefusesBadInput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := filepath.Join(dir, "good.json")
	capture(t, func() int { return run([]string{"scan", "--dir", "../../test/fixtures/good", "--json", good}) })
	for name, args := range map[string][]string{
		"missing file":           {"--results", filepath.Join(dir, "none")},
		"empty file":             {"--results", write("empty", "")},
		"not JSON":               {"--results", write("text", "hello")},
		"other schema":           {"--results", write("v2", `{"schemaVersion":"2"}`)},
		"cut report":             {"--results", write("cut", `{"schemaVersion":"1"}`)},
		"empty --results":        {"--results", ""},
		"empty --verify":         {"--results", good, "--verify", ""},
		"bad --verify":           {"--results", good, "--verify", write("v", "{")},
		"scan as verify":         {"--results", good, "--verify", good},
		"verify without results": {"--verify", good},
		"extra argument":         {"extra"},
		"unknown flag":           {"--nope"},
	} {
		code, out, errOut := capture(t, func() int { return run(append([]string{"controls"}, args...)) })
		if code != 2 || out != "" || errOut == "" {
			t.Errorf("%s: exit %d, stdout %q", name, code, out)
		}
	}
	if code, out, _ := capture(t, func() int { return run([]string{"controls", "-h"}) }); code != 0 || !strings.Contains(out, "--results") {
		t.Errorf("-h: exit %d, %q", code, out)
	}
}
