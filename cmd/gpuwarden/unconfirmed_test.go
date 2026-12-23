// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The policy may be in the file that does not parse, so the finding that there
// is none has to say so in every form of the output.
func TestDoubtShowsInEveryOutput(t *testing.T) {
	run := func(files map[string]string) (stdout, json, html string) {
		dir, out := t.TempDir(), t.TempDir()
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		js, page := filepath.Join(out, "r.json"), filepath.Join(out, "r.html")
		_, stdout, _ = capture(t, func() int {
			return scan([]string{"--dir", dir, "--platform", "kubernetes", "--json", js, "--html", page})
		})
		a, _ := os.ReadFile(js)
		b, _ := os.ReadFile(page)
		return stdout, string(a), string(b)
	}
	files := map[string]string{
		"ns.yaml":  "apiVersion: v1\nkind: Namespace\nmetadata: {name: a}\n",
		"pod.yaml": "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\nspec: {hostIPC: true, containers: [{name: c}]}\n",
	}
	for form, text := range forms(run(files)) {
		if strings.Contains(strings.ToLower(text), "unconfirmed") {
			t.Errorf("%s of a complete scan has an unconfirmed finding", form)
		}
	}
	files["policy.yaml"] = "a: ["
	stdout, json, html := run(files)
	for form, text := range forms(stdout, json, html) {
		if !strings.Contains(strings.ToLower(text), "unconfirmed") {
			t.Errorf("%s does not say that a finding is unconfirmed", form)
		}
	}
	for _, line := range strings.Split(stdout, "\n") {
		marked := strings.Contains(line, "unconfirmed")
		if strings.Contains(line, " GPW-010 ") && !marked || strings.Contains(line, " GPW-001 ") && marked {
			t.Errorf("wrong mark: %s", line)
		}
	}
}

func forms(stdout, json, html string) map[string]string {
	return map[string]string{"text": stdout, "JSON": json, "HTML": html}
}
