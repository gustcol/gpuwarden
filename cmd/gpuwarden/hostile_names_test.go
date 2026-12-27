// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// A name with an escape sequence, a bell, DEL, a C1 control, bidirectional
// overrides and isolates and a line separator, next to letters that must stay.
const hostileName = `x\e[31m\a\x7f\x9B\u202E\u2066\u2028-näme-東京`

// rawControls are the characters of hostileName that no output may hold as
// they are.
func rawControls(s string) (out []rune) {
	for _, r := range s {
		if r != '\n' && r != '\t' && unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			out = append(out, r)
		}
	}
	return out
}

func TestHostileNameInEveryOutput(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	// SARIF wants the files of a repository.
	if err := os.Mkdir(filepath.Join(in, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, in, "a.yaml", `apiVersion: apps/v1
kind: Deployment
metadata: {name: "`+hostileName+`", namespace: team-a}
spec:
  template:
    spec:
      containers:
      - {name: "`+hostileName+`", image: "`+hostileName+`", securityContext: {privileged: true}}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: "`+hostileName+`"}
spec: {hostPID: true, containers: [{name: c, image: i}]}
`)
	file := func(name string) string { return filepath.Join(out, name) }
	written := []string{"report.json", "report.html", "report.sarif", "dojo.json", "open.yaml", "ocsf.jsonl", "metrics.prom"}
	outputs := map[string]string{}
	scan := []string{"scan", "--dir", in, "--json", file("report.json"), "--html", file("report.html"), "--sarif", file("report.sarif"),
		"--defectdojo", file("dojo.json"), "--defectdojo-partial", "--openreports", file("open.yaml"), "--ocsf", file("ocsf.jsonl"),
		"--metrics", file("metrics.prom")}
	code, stdout, stderr := capture(t, func() int { return run(scan) })
	if code != 1 && code != 3 {
		t.Fatalf("scan: exit %d\n%s", code, stderr)
	}
	outputs["text"], outputs["stderr"] = stdout, stderr
	// The two report kinds cannot be written in one scan.
	code, _, stderr = capture(t, func() int { return run([]string{"scan", "--dir", in, "--policyreport", file("policy.yaml")}) })
	if code != 1 && code != 3 {
		t.Fatalf("policyreport: exit %d\n%s", code, stderr)
	}
	code, _, stderr = capture(t, func() int {
		return run([]string{"report", "--from", file("report.json"), "--html", file("again.html")})
	})
	if code != 0 {
		t.Fatalf("report: exit %d\n%s", code, stderr)
	}
	for _, name := range append(written, "policy.yaml", "again.html") {
		data, err := os.ReadFile(file(name))
		if err != nil {
			t.Fatal(err)
		}
		outputs[name] = string(data)
	}
	for _, kind := range []string{"--webhook", "--otlp", "--alertmanager"} {
		_, body := sendTo(t, kind, "--in", file("ocsf.jsonl"))
		if body == "" {
			t.Fatalf("send %s sent nothing", kind)
		}
		outputs["send "+kind] = body
	}
	for name, text := range outputs {
		if !utf8.ValidString(text) {
			t.Errorf("%s: not valid UTF-8", name)
		}
		if got := rawControls(text); len(got) != 0 {
			t.Errorf("%s: %d raw characters, first %U", name, len(got), got[0])
		}
		// Metrics have no label for a resource name, and stderr counts.
		if name == "metrics.prom" || name == "stderr" {
			continue
		}
		// An escape in JSON or YAML gives the reader the character back, so
		// the decoded values count too.
		values := []string{text}
		if !strings.HasSuffix(name, ".html") && name != "text" {
			values = decodedStrings(t, name, text)
		}
		named := false
		for _, v := range values {
			named = named || strings.Contains(v, "näme-東京")
			// The JSON report is the data itself: the file is escaped, and a
			// reader of it gets the name as it is.
			if name == "report.json" {
				continue
			}
			if got := rawControls(v); len(got) != 0 {
				t.Errorf("%s: a value decodes to %U: %.80q", name, got[0], v)
				break
			}
		}
		if !named {
			t.Errorf("%s: the name is not in it, so it tests nothing", name)
		}
	}
	for _, name := range []string{"report.html", "again.html"} {
		for _, want := range []string{`\u001b[31m`, `\u007f`, `\u009b`, `\u202e`, `\u2066`, `\u2028`, "-näme-東京"} {
			if !strings.Contains(outputs[name], want) {
				t.Errorf("%s: %q is not in the page", name, want)
			}
		}
	}
}

// decodedStrings are the keys and values of every JSON or YAML document of a
// file.
func decodedStrings(t *testing.T, name, text string) (out []string) {
	t.Helper()
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			for k, e := range v {
				out = append(out, k)
				walk(e)
			}
		}
	}
	docs := json.NewDecoder(strings.NewReader(text)).Decode
	if strings.HasSuffix(name, ".yaml") {
		docs = yaml.NewDecoder(strings.NewReader(text)).Decode
	}
	for {
		var v any
		switch err := docs(&v); {
		case errors.Is(err, io.EOF):
			return out
		case err != nil:
			t.Fatalf("%s: %v", name, err)
		}
		walk(v)
	}
}
