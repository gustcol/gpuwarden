// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	library "github.com/gustcol/gpuwarden/pkg/scan"
)

func readReport(t *testing.T, path string) report.Report {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rep report.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// The library and the command must say the same about the same input.
func TestLibraryAgreesWithTheCommand(t *testing.T) {
	broken := t.TempDir()
	writeFile(t, broken, "pod.yaml", okPod)
	writeFile(t, broken, "bad.yaml", "a: [unclosed\n")
	for _, dir := range []string{"../../test/fixtures/bad", "../../test/fixtures/good", broken} {
		for name, c := range map[string]struct {
			args []string
			opts library.Options
		}{
			"defaults":   {nil, library.Options{}},
			"kubernetes": {[]string{"--platform", "kubernetes"}, library.Options{Platform: "kubernetes"}},
			"openshift":  {[]string{"--platform", "openshift"}, library.Options{Platform: "openshift"}},
			"system":     {[]string{"--include-system"}, library.Options{IncludeSystem: true}},
			"platform namespaces": {[]string{"--platform-namespaces", "tenant-a,tenant-bad"},
				library.Options{PlatformNamespaces: []string{"tenant-a", "tenant-bad"}}},
			"one namespace": {[]string{"--namespace", "tenant-bad"}, library.Options{Namespaces: []string{"tenant-bad"}}},
		} {
			t.Run(filepath.Base(dir)+"/"+name, func(t *testing.T) {
				file := filepath.Join(t.TempDir(), "r.json")
				code, errOut := scanDirCode(t, append([]string{"--dir", dir, "--json", file}, c.args...)...)
				rep := readReport(t, file)
				res, err := library.Run(context.Background(), library.Input{Dir: dir}, c.opts)
				if err != nil && !errors.Is(err, library.ErrIncomplete) {
					t.Fatal(err)
				}

				var got, want []string
				for _, f := range res.Findings {
					got = append(got, f.Fingerprint+string(f.Severity)+f.Title+f.Object.APIVersion+f.Remediation)
				}
				for _, f := range rep.Findings {
					want = append(want, f.Fingerprint+f.Severity+f.Title+f.Resource.APIVersion+f.Remediation)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("library has %d findings, the command %d, or they differ", len(got), len(want))
				}
				if res.Platform != rep.Platform || res.Objects != rep.Summary.Resources || len(res.Notes) != len(rep.Notes) {
					t.Errorf("platform %s/%s, objects %d/%d, notes %d/%d", res.Platform, rep.Platform,
						res.Objects, rep.Summary.Resources, len(res.Notes), len(rep.Notes))
				}
				for i, r := range rep.Catalogue.Rules {
					ran := res.Rules[i].Status == library.RuleRan || res.Rules[i].Status == library.RulePartial
					if res.Rules[i].ID != r.ID || ran != r.Applied {
						t.Errorf("rule %s: applied %v, library says %+v", r.ID, r.Applied, res.Rules[i])
					}
				}
				for _, ns := range res.SkippedNamespaces {
					if !strings.Contains(errOut, ns) {
						t.Errorf("the command does not mention the skipped namespace %s", ns)
					}
				}
				// The library may also call a namespace that matches nothing a gap.
				if code == 3 && res.Complete {
					t.Error("the command calls the scan incomplete, the library does not")
				}
				if res.Complete != (err == nil) {
					t.Errorf("Complete = %v with error %v", res.Complete, err)
				}
			})
		}
	}
}

// docBlocks returns the fenced code blocks of one language.
func docBlocks(t *testing.T, lang string) []string {
	t.Helper()
	data, err := os.ReadFile("../../docs/EMBEDDING.md")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, part := range strings.Split(string(data), "```"+lang+"\n")[1:] {
		block, _, _ := strings.Cut(part, "```")
		out = append(out, block)
	}
	if len(out) == 0 {
		t.Fatalf("docs/EMBEDDING.md has no %s block", lang)
	}
	return out
}

func TestShellExampleInTheDocs(t *testing.T) {
	for _, tool := range []string{"sh", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not installed")
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	wrapper := "#!/bin/sh\nGPUWARDEN_TEST_AS_COMMAND=1 exec '" + self + "' \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "gpuwarden"), []byte(wrapper), 0o755); err != nil {
		t.Fatal(err)
	}
	clean, partial, both, broken := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	const quiet = `apiVersion: v1
kind: Service
metadata: {name: s, namespace: team-a}
`
	writeFile(t, clean, "a.yaml", quiet)
	writeFile(t, partial, "a.yaml", quiet)
	writeFile(t, partial, "b.yaml", "a: [\n")
	writeFile(t, both, "a.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\nspec: {hostIPC: true}\n")
	writeFile(t, both, "b.yaml", "a: [\n")
	writeFile(t, broken, "b.yaml", "a: [\n")
	for name, c := range map[string]struct{ dir, want string }{
		"clean":                   {clean, "clean"},
		"findings":                {"../../test/fixtures/bad", "findings"},
		"incomplete":              {partial, "incomplete"},
		"findings and incomplete": {both, "findings, and the scan is incomplete"},
		"nothing to scan":         {t.TempDir(), "incomplete"},
		"failed":                  {broken, "failed"},
	} {
		cmd := exec.Command("sh", "-c", docBlocks(t, "sh")[0])
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "MANIFESTS="+c.dir)
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != c.want {
			t.Errorf("%s: got %q (%v), want %q", name, out, err, c.want)
		}
	}
}

// The Go blocks in the document are cut from examples that run as tests.
func TestGoExamplesInTheDocs(t *testing.T) {
	src, err := os.ReadFile("../../pkg/scan/example_test.go")
	if err != nil {
		t.Fatal(err)
	}
	flat := func(s string) string {
		lines := strings.Split(strings.TrimSpace(s), "\n")
		for i := range lines {
			lines[i] = strings.TrimSpace(lines[i])
		}
		return strings.Join(lines, "\n")
	}
	for _, block := range docBlocks(t, "go") {
		if !strings.Contains(flat(string(src)), flat(block)) {
			t.Errorf("this block is not in pkg/scan/example_test.go:\n%s", block)
		}
	}
}

func TestFingerprintExampleInTheDocs(t *testing.T) {
	values, want, _ := strings.Cut(strings.TrimSpace(docBlocks(t, "text")[0]), "\n")
	if got := fmt.Sprintf("v1:%x", sha256.Sum256([]byte(values))); got != want {
		t.Errorf("the values in docs/EMBEDDING.md give %s, not %s", got, want)
	}
	f := rules.Finding{RuleID: "GPW-001", Message: "pod shares the host IPC namespace",
		Kind: "Pod", Namespace: "tenant-bad", Name: "host-namespaces", APIVersion: "v1"}
	if got := report.Build(report.Input{Findings: []rules.Finding{f}}).Findings[0].Fingerprint; got != want {
		t.Errorf("the example in docs/EMBEDDING.md should be %s", got)
	}
}
