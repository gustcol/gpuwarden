// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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

// The repository is the one that holds the scanned directory, as after a
// checkout with path: src, whatever the working directory is.
func TestScanSARIFFindsTheRepositoryFromTheScannedDirectory(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{"src/.git", "src/deploy", "plain"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"src/deploy/p.yaml", "plain/p.yaml"} {
		if err := os.WriteFile(filepath.Join(ws, f), []byte(privilegedPod), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	chdir(t, ws)
	code, _, errs := capture(t, func() int { return run([]string{"scan", "--dir", "src/deploy", "--sarif", "r.sarif"}) })
	if code != 1 {
		t.Fatalf("code=%d %s", code, errs)
	}
	s, _ := readSARIF(t, "r.sarif")
	for _, r := range s.Runs[0].Results {
		if uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "deploy/p.yaml" {
			t.Errorf("uri = %s", uri)
		}
	}
	code, _, errs = capture(t, func() int { return run([]string{"scan", "--dir", "plain", "--sarif", "r.sarif"}) })
	if code != 2 || !strings.Contains(errs, "no git repository") {
		t.Errorf("code=%d %s", code, errs)
	}
}

// A link that leaves the repository it is written in must not let another
// checked out repository be scanned in its place.
func TestScanSARIFLinkIntoAnotherRepositoryIsRefused(t *testing.T) {
	ws := t.TempDir()
	for _, d := range []string{"a/.git", "a/real", "b/.git", "b/deploy", "outside"} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"a/real/p.yaml", "b/deploy/p.yaml"} {
		if err := os.WriteFile(filepath.Join(ws, f), []byte(privilegedPod), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"a/to-dir":    "b/deploy",
		"a/to-root":   "b",
		"a/to-own":    "a/real",
		"outside/toa": "a",
	} {
		if err := os.Symlink(filepath.Join(ws, target), filepath.Join(ws, link)); err != nil {
			t.Skip(err)
		}
	}
	chdir(t, filepath.Join(ws, "a"))
	for _, c := range []struct {
		dir  string
		code int
	}{
		{"to-dir", 2}, {"to-root", 2}, {"to-root/deploy", 2}, {"to-root/deploy/..", 2},
		{"to-own", 1}, {"real", 1},
		// A checkout reached through a link from outside any repository.
		{filepath.Join(ws, "outside/toa/real"), 1}, {filepath.Join(ws, "outside/toa"), 1},
	} {
		out := filepath.Join(t.TempDir(), "r.sarif")
		code, _, errs := capture(t, func() int { return run([]string{"scan", "--dir", c.dir, "--sarif", out}) })
		if code != c.code || (code == 2 && !strings.Contains(errs, "another repository")) {
			t.Errorf("%s: code=%d, want %d: %s", c.dir, code, c.code, errs)
		}
	}
}

func TestScanSARIFSkippedSystemResourcesAreNotComplete(t *testing.T) {
	repo(t, map[string]string{"m/p.yaml": strings.Replace(privilegedPod, "tenant-a", "kube-system", 1)})
	for _, c := range []struct {
		args     []string
		code     int
		complete bool
	}{{nil, 0, false}, {[]string{"--include-system"}, 1, true}} {
		code, _, errs := capture(t, func() int {
			return run(append([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}, c.args...))
		})
		s, _ := readSARIF(t, "r.sarif")
		if code != c.code || s.Runs[0].Invocations[0].ExecutionSuccessful != c.complete {
			t.Errorf("%v: code=%d invocation=%+v %s", c.args, code, s.Runs[0].Invocations[0], errs)
		}
	}
}

func TestScanSARIFSkippedFileBehindALinkIsReportedOnceByItsPath(t *testing.T) {
	root := repo(t, map[string]string{"m/p.yaml": privilegedPod, "m/z/bad.yaml": "a: [\n"})
	if err := os.Symlink("z/bad.yaml", filepath.Join(root, "m/a-link.yaml")); err != nil {
		t.Skip(err)
	}
	capture(t, func() int { return run([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}) })
	s, _ := readSARIF(t, "r.sarif")
	var got []string
	for _, r := range s.Runs[0].Results {
		if r.RuleID == "GPW-000" {
			got = append(got, r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
		}
	}
	if strings.Join(got, ",") != "m/z/bad.yaml" {
		t.Errorf("unchecked = %v", got)
	}
}

func TestScanSARIFKeepsTheOldLogWhenDirIsWrongAndFollowsTheUmask(t *testing.T) {
	repo(t, map[string]string{"m/p.yaml": privilegedPod, "old.sarif": "{}"})
	code, _, _ := capture(t, func() int { return run([]string{"scan", "--dir", "nope", "--sarif", "old.sarif"}) })
	if b, _ := os.ReadFile("old.sarif"); code != 2 || string(b) != "{}" {
		t.Errorf("code=%d old log = %q", code, b)
	}
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	capture(t, func() int { return run([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}) })
	st, err := os.Stat("r.sarif")
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v under umask 077", st.Mode().Perm())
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

// actionScript runs the script behind action.yml in a workspace and returns
// its exit code, its log and the outputs it set.
func actionScript(t *testing.T, ws, directory string, env ...string) (int, string, string) {
	t.Helper()
	for _, tool := range []string{"bash", "go", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("no %s here", tool)
		}
	}
	src, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	output := filepath.Join(tmp, "output")
	cmd := exec.Command("bash", filepath.Join(src, "tools/action-scan.sh"))
	cmd.Dir = ws
	cmd.Env = append(os.Environ(), "GITHUB_ACTION_PATH="+src, "RUNNER_TEMP="+tmp, "GITHUB_OUTPUT="+output,
		"INPUT_DIRECTORY="+directory, "INPUT_FAIL_ON=high")
	cmd.Env = append(cmd.Env, env...)
	log, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(output)
	return code, string(log), string(got)
}

// It builds this source, takes its inputs as data, checks system namespaces
// too and reports whether the log is complete.
func TestActionScript(t *testing.T) {
	ws := t.TempDir()
	hostile := `src/m $(touch pwned); "x`
	for _, d := range []string{"src/.git", hostile} {
		if err := os.MkdirAll(filepath.Join(ws, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	manifest := strings.Replace(privilegedPod, "tenant-a", "kube-system", 1)
	if err := os.WriteFile(filepath.Join(ws, hostile, "pod.yaml"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	// Go settings and caches of the caller's job do not reach the build.
	caches := t.TempDir()
	code, log, got := actionScript(t, ws, hostile, "GOMODCACHE="+filepath.Join(caches, "mod"),
		"GOCACHE="+filepath.Join(caches, "build"), "GO111MODULE=off", "GOEXPERIMENT=nosuchexperiment",
		"GOFLAGS=-tags=caller", "GOCACHEPROG=/nonexistent")
	if used, _ := os.ReadDir(caches); len(used) != 0 {
		t.Errorf("the caller's caches were used: %v", used)
	}
	if code != 1 {
		t.Fatalf("code=%d\n%s", code, log)
	}
	if _, err := os.Stat(filepath.Join(ws, "pwned")); err == nil {
		t.Error("an input was run as a command")
	}
	for _, want := range []string{"sarif-file=/", "complete=true\n", "exit-code=1\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("outputs lack %q:\n%s", want, got)
		}
	}
	if !strings.Contains(log, "::stop-commands::") {
		t.Errorf("scan output is not fenced:\n%s", log)
	}
}

func TestActionScriptNeedsADirectory(t *testing.T) {
	code, log, got := actionScript(t, t.TempDir(), "")
	if code != 2 || !strings.Contains(log, "directory") || strings.Contains(got, "sarif-file=/") {
		t.Errorf("code=%d outputs=%q\n%s", code, got, log)
	}
}

// A build that fails is "could not run", not "findings".
func TestActionScriptBuildFailureIsNotAFinding(t *testing.T) {
	ws := t.TempDir()
	code, log, got := actionScript(t, ws, ".", "GOPROXY=off")
	if code != 2 || !strings.Contains(log, "could not build") || strings.Contains(got, "sarif-file=/") {
		t.Errorf("code=%d outputs=%q\n%s", code, got, log)
	}
}

// A shell that entered the checkout through a link keeps that name in PWD.
func TestScanSARIFFromALinkedWorkingDirectory(t *testing.T) {
	root := repo(t, map[string]string{"m/p.yaml": privilegedPod})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Skip(err)
	}
	chdir(t, link)
	t.Setenv("PWD", link)
	code, _, errs := capture(t, func() int { return run([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}) })
	if code != 1 {
		t.Fatalf("code=%d %s", code, errs)
	}
}
