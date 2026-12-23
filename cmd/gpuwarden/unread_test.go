// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// fakeKubectl puts a kubectl on PATH that serves a small cluster. FAKE_DENY
// names one list it refuses, FAKE_DISCOVERY=timeout breaks API discovery.
func fakeKubectl(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell")
	}
	script := `#!/bin/sh
case "$*" in
*--raw=/version*) echo '{"gitVersion":"v1.33.1"}'; exit 0 ;;
*--raw=/apis/security.openshift.io*)
  if [ "$FAKE_DISCOVERY" = timeout ]; then echo 'Unable to connect to the server: TLS handshake timeout' >&2
  else echo 'Error from server (NotFound): the server could not find the requested resource' >&2; fi
  exit 1 ;;
"get $FAKE_DENY "*) echo 'Error from server (Forbidden): forbidden' >&2; exit 1 ;;
"get securitycontextconstraints"*) echo 'error: the server doesn'"'"'t have a resource type "securitycontextconstraints"' >&2; exit 1 ;;
"get projects team-a "*) echo '{"apiVersion":"project.openshift.io/v1","kind":"Project","metadata":{"name":"team-a"}}' ;;
"get projects "*) echo '{"kind":"List","items":[{"apiVersion":"project.openshift.io/v1","kind":"Project","metadata":{"name":"team-a"}}]}' ;;
"get namespaces "*) echo '{"kind":"List","items":[{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"team-a","labels":{"pod-security.kubernetes.io/enforce":"restricted"}}}]}' ;;
*) echo '{"kind":"List","items":[]}' ;;
esac
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestUnreadInputShowsEverywhere(t *testing.T) {
	cases := map[string]struct{ deny, discovery, skipped, platform string }{
		"refused statefulsets": {deny: "statefulsets", skipped: "GPW-001", platform: `"platform": "kubernetes"`},
		"discovery timeout":    {discovery: "timeout", skipped: "GPW-025", platform: `"platform": "unknown"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fakeKubectl(t)
			t.Setenv("FAKE_DENY", c.deny)
			t.Setenv("FAKE_DISCOVERY", c.discovery)
			out := t.TempDir()
			js, html, prom := filepath.Join(out, "r.json"), filepath.Join(out, "r.html"), filepath.Join(out, "r.prom")
			args := []string{"--live", "--cli", "kubectl", "--fail-on", "critical", "--json", js, "--html", html, "--metrics", prom}
			read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
			if code := scan(args); code != 3 {
				t.Fatalf("exit %d, want 3", code)
			}
			report := read(js)
			if !strings.Contains(report, c.platform) || !strings.Contains(report, `"ruleId": "`+c.skipped+`",
      "reason": "not-collected"`) {
				t.Errorf("JSON does not show %s as not collected on %s", c.skipped, c.platform)
			}
			if !strings.Contains(read(html), "not-collected") && !strings.Contains(strings.ToLower(read(html)), "incomplete") {
				t.Error("HTML does not say the scan is incomplete")
			}
			if !regexp.MustCompile(`(?m)^gpuwarden_run_complete(\{.*\})? 0$`).MatchString(read(prom)) {
				t.Errorf("metrics call the scan complete:\n%s", read(prom))
			}
			if code := scan(append(args, "--allow-skipped")); code != 0 {
				t.Errorf("--allow-skipped: exit %d", code)
			}
		})
	}
	// Nothing refused, no OpenShift: complete.
	fakeKubectl(t)
	if code := scan([]string{"--live", "--cli", "kubectl", "--fail-on", "critical"}); code != 0 {
		t.Errorf("clean cluster: exit %d", code)
	}
}

func TestProjectsInPlaceOfNamespaces(t *testing.T) {
	fakeKubectl(t)
	t.Setenv("FAKE_DENY", "namespaces")
	out := t.TempDir()
	js, prom := filepath.Join(out, "r.json"), filepath.Join(out, "r.prom")
	args := []string{"--live", "--cli", "kubectl", "--fail-on", "critical", "--json", js, "--metrics", prom}
	if code := scan(args); code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	b, _ := os.ReadFile(js)
	report := string(b)
	if !strings.Contains(report, `"reason": "not-collected"`) || !strings.Contains(report, `"kind": "Namespace"`) ||
		strings.Contains(report, `"kind": "Project"`) {
		t.Errorf("JSON:\n%s", report)
	}
	p, _ := os.ReadFile(prom)
	if !regexp.MustCompile(`(?m)^gpuwarden_run_complete(\{.*\})? 0$`).Match(p) {
		t.Error("metrics call the scan complete")
	}
	if code := scan(append(args, "--namespace", "team-a")); code != 0 {
		t.Errorf("--namespace: exit %d", code)
	}
}
