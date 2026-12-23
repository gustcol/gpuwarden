// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const privilegedPod = `apiVersion: v1
kind: Pod
metadata: {name: p, namespace: tenant-a}
spec:
  containers: [{name: c, image: x, securityContext: {privileged: true}}]
`

// repo makes a checkout with the given files and makes it the working directory.
func repo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	chdir(t, root)
	return root
}

func chdir(t *testing.T, dir string) {
	t.Helper()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
}

type sarifSummary struct {
	Runs []struct {
		Invocations []struct {
			ExecutionSuccessful bool
			ExitCode            int
		}
		Results []struct {
			RuleID    string
			Locations []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI string }
				}
			}
		}
	}
}

func readSARIF(t *testing.T, path string) (sarifSummary, string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s sarifSummary
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatal(err)
	}
	return s, string(data)
}

func TestScanSARIFPathsAreRelativeToTheRepository(t *testing.T) {
	root := repo(t, map[string]string{"deploy/k8s/pod.yaml": privilegedPod})
	// From the root and from a directory below it, the paths are the same.
	for _, c := range []struct{ cwd, dir string }{{root, "deploy"}, {filepath.Join(root, "deploy"), "k8s"}} {
		chdir(t, c.cwd)
		out := filepath.Join(t.TempDir(), "r.sarif")
		code, _, errs := capture(t, func() int { return run([]string{"scan", "--dir", c.dir, "--sarif", out}) })
		if code != 1 {
			t.Fatalf("code=%d %s", code, errs)
		}
		s, raw := readSARIF(t, out)
		if strings.Contains(raw, root) || strings.Contains(raw, filepath.Base(filepath.Dir(root))) {
			t.Error("the absolute path of the checkout is in the log")
		}
		for _, r := range s.Runs[0].Results {
			if uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "deploy/k8s/pod.yaml" {
				t.Errorf("uri = %s", uri)
			}
		}
		if inv := s.Runs[0].Invocations[0]; !inv.ExecutionSuccessful || inv.ExitCode != 1 {
			t.Errorf("invocation = %+v", inv)
		}
	}
}

func TestScanSARIFDirOutsideTheRepositoryIsRefused(t *testing.T) {
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, "pod.yaml"), []byte(privilegedPod), 0o600); err != nil {
		t.Fatal(err)
	}
	repo(t, nil)
	out := filepath.Join(t.TempDir(), "r.sarif")
	code, _, errs := capture(t, func() int { return run([]string{"scan", "--dir", other, "--sarif", out}) })
	if code != 2 || !strings.Contains(errs, "outside") {
		t.Errorf("code=%d %s", code, errs)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a log was written")
	}
}

func TestScanSARIFIncomplete(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		args    []string
		code    int
		results []string
	}{
		{"broken file", map[string]string{"m/ok.yaml": "kind: ConfigMap\nmetadata: {name: a}\n", "m/pod.yaml": "kind: Namespace\nmetadata: {name: kube-system}\n", "m/bad.yaml": "a: [\n"}, nil, 3, []string{"m/bad.yaml"}},
		{"broken file accepted", map[string]string{"m/pod.yaml": "kind: Namespace\nmetadata: {name: kube-system}\n", "m/bad.yaml": "a: [\n"}, []string{"--allow-skipped"}, 0, []string{"m/bad.yaml"}},
		{"no objects", map[string]string{"m/values.yaml": "a: 1\n"}, nil, 3, nil},
	}
	for _, c := range cases {
		repo(t, c.files)
		code, _, errs := capture(t, func() int {
			return run(append([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}, c.args...))
		})
		if code != c.code {
			t.Errorf("%s: code=%d %s", c.name, code, errs)
			continue
		}
		s, _ := readSARIF(t, "r.sarif")
		if inv := s.Runs[0].Invocations[0]; inv.ExecutionSuccessful || inv.ExitCode != c.code {
			t.Errorf("%s: invocation = %+v", c.name, inv)
		}
		var got []string
		for _, r := range s.Runs[0].Results {
			got = append(got, r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
		if strings.Join(got, ",") != strings.Join(c.results, ",") {
			t.Errorf("%s: results in %v, want %v", c.name, got, c.results)
		}
	}
}

// A scan that stops must not leave an older log behind to be uploaded, and a
// log that cannot be written is exit 2 whatever the findings.
func TestScanSARIFFailures(t *testing.T) {
	repo(t, map[string]string{"m/pod.yaml": privilegedPod, "old.sarif": "{}", "broken/a.yaml": "a: [\n", "keep.yaml": "x: 1\n"})
	code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", "broken", "--sarif", "old.sarif"}) })
	if _, err := os.Stat("old.sarif"); code != 2 || err == nil {
		t.Errorf("code=%d, old log still there: %v", code, err == nil)
	}
	if err := os.Mkdir("d.sarif", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("keep.yaml", "l.sarif"); err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{"missing/r.sarif", "d.sarif", "l.sarif", "keep.yaml"} {
		code, _, errs := capture(t, func() int { return run([]string{"scan", "--dir", "m", "--sarif", out}) })
		if code != 2 || !strings.Contains(errs, "sarif") {
			t.Errorf("%s: code=%d %s", out, code, errs)
		}
	}
	if b, _ := os.ReadFile("keep.yaml"); string(b) != "x: 1\n" {
		t.Errorf("keep.yaml was changed: %q", b)
	}
}

func TestSARIFNeedsManifestFiles(t *testing.T) {
	for _, args := range [][]string{{"--live"}, {"--slurm"}, {"--slurm-dir", "x"}} {
		code, _, errs := capture(t, func() int { return run(append([]string{"scan", "--sarif", "r.sarif"}, args...)) })
		if code != 2 || !strings.Contains(errs, "--sarif works with --dir only") {
			t.Errorf("%v: code=%d %s", args, code, errs)
		}
	}
}

// The script behind action.yml: it builds this source, takes its inputs as
// data and reports whether the log is complete.
func TestActionScript(t *testing.T) {
	for _, tool := range []string{"bash", "go", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	src, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	ws, tmp := t.TempDir(), t.TempDir()
	hostile := `m $(touch pwned); "x`
	if err := os.MkdirAll(filepath.Join(ws, hostile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, hostile, "pod.yaml"), []byte(privilegedPod), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(tmp, "output")
	cmd := exec.Command("bash", filepath.Join(src, "tools/action-scan.sh"))
	cmd.Dir = ws
	cmd.Env = append(os.Environ(), "GITHUB_ACTION_PATH="+src, "RUNNER_TEMP="+tmp, "GITHUB_OUTPUT="+output,
		"INPUT_DIRECTORY="+hostile, "INPUT_FAIL_ON=high")
	log, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
		t.Fatalf("want exit 1, got %v\n%s", err, log)
	}
	if _, err := os.Stat(filepath.Join(ws, "pwned")); err == nil {
		t.Error("an input was run as a command")
	}
	got, _ := os.ReadFile(output)
	for _, want := range []string{"sarif-file=" + tmp, "complete=true\n", "exit-code=1\n"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("outputs lack %q:\n%s", want, got)
		}
	}
	if !strings.Contains(string(log), "::stop-commands::") {
		t.Errorf("scan output is not fenced:\n%s", log)
	}
}
