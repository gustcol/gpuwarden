// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"net/url"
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

const service = "apiVersion: v1\nkind: Service\nmetadata: {name: s, namespace: tenant-a}\n"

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
		Invocations []invocation
		Results     []struct {
			RuleID              string
			Message             struct{ Text string }
			PartialFingerprints map[string]string
			Locations           []struct {
				PhysicalLocation struct {
					ArtifactLocation struct{ URI string }
					Region           struct{ StartLine int }
				}
			}
		}
	}
}

type invocation struct {
	ExecutionSuccessful        bool
	ExitCode                   int
	ToolExecutionNotifications []struct {
		Level   string
		Message struct{ Text string }
	}
}

func (i invocation) says(level, text string) bool {
	for _, n := range i.ToolExecutionNotifications {
		if n.Level == level && strings.Contains(n.Message.Text, text) {
			return true
		}
	}
	return false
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

// A --dir scan checks every namespace. What the operator leaves out by name is
// said in the log, and does not make it incomplete.
func TestScanSARIFSaysWhatWasLeftOut(t *testing.T) {
	repo(t, map[string]string{"m/p.yaml": strings.Replace(privilegedPod, "tenant-a", "kube-system", 1),
		"m/values.yaml": "replicas: 1\n", "m/Chart.yaml": "apiVersion: v2\nname: x\nversion: 1.0.0\n"})
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 1, "was ignored in 2 files, since it is not a Kubernetes object: Chart.yaml, values.yaml"},
		{[]string{"--system-namespaces", "kube-*"}, 0, "1 resources in namespaces left out with --system-namespaces were not checked: kube-system"},
	} {
		code, _, errs := capture(t, func() int {
			return run(append([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}, c.args...))
		})
		s, _ := readSARIF(t, "r.sarif")
		inv := s.Runs[0].Invocations[0]
		if code != c.code || !inv.ExecutionSuccessful || !inv.says("warning", c.want) {
			t.Errorf("%v: code=%d invocation=%+v %s", c.args, code, inv, errs)
		}
	}
}

// GitHub closes the alerts that a new log does not hold, so a log of a scan
// that checked nothing, or not everything, must say so.
func TestScanSARIFNamespaceNobodyIsIn(t *testing.T) {
	repo(t, map[string]string{"m/p.yaml": privilegedPod})
	for _, args := range [][]string{nil, {"--allow-skipped"}} {
		code, _, errs := capture(t, func() int {
			return run(append([]string{"scan", "--dir", "m", "--namespace", "tenant-typo", "--sarif", "r.sarif"}, args...))
		})
		s, _ := readSARIF(t, "r.sarif")
		inv := s.Runs[0].Invocations[0]
		if code != 3 || inv.ExitCode != 3 || inv.ExecutionSuccessful || !inv.says("error", "no object in the files is in namespace tenant-typo") {
			t.Errorf("%v: code=%d invocation=%+v %s", args, code, inv, errs)
		}
	}
	code, _, _ := capture(t, func() int {
		return run([]string{"scan", "--dir", "m", "--namespace", "tenant-a", "--sarif", "r.sarif"})
	})
	s, _ := readSARIF(t, "r.sarif")
	if inv := s.Runs[0].Invocations[0]; code != 1 || !inv.ExecutionSuccessful || !inv.says("warning", "only findings for namespace tenant-a") {
		t.Errorf("a namespace that is there: code=%d %+v", code, inv)
	}
}

// Names and paths are data: the path is a URI that leads back to the file, and
// neither holds the escapes of the text output.
func TestScanSARIFNamesAndPathsAreData(t *testing.T) {
	const dir, name = "m/a b#ü%[1]", "c?\\d\n::error::##[x]\x1b.yaml"
	files := map[string]string{
		dir + "/" + name: strings.Replace(privilegedPod, "name: p,", `name: "##vso[x] https://evil.example",`, 1),
		"m/z/bad##.yaml": "a: [\n", "m/z/other.yaml": privilegedPod, "outside/o.yaml": privilegedPod,
	}
	root := repo(t, files)
	for link, target := range map[string]string{"m/alias": "z", "m/out.yaml": "../outside/o.yaml", "m/outdir": "../outside", "m/a b#ü%[1]/out.yaml": "../../outside/o.yaml"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Skip(err)
		}
	}
	capture(t, func() int { return run([]string{"scan", "--dir", "m", "--sarif", "r.sarif"}) })
	s, raw := readSARIF(t, "r.sarif")
	if strings.Contains(raw, `\x`) || !strings.Contains(raw, "##vso") {
		t.Error("a name is escaped as in the text output")
	}
	if strings.Contains(raw, "://evil") {
		t.Error("a name can become a link")
	}
	got := map[string]bool{}
	for _, r := range s.Runs[0].Results {
		uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		u, err := url.Parse(uri)
		if err != nil || u.IsAbs() || u.Host != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("%q is not a relative path: %v", uri, err)
		}
		got[strings.TrimPrefix(u.Path, "./")] = true
	}
	for _, want := range []string{dir + "/" + name, "m/z/bad##.yaml", "m/z/other.yaml", "m/out.yaml", "m/outdir", dir + "/out.yaml"} {
		if !got[want] {
			t.Errorf("no result for %q in %v", want, got)
		}
		delete(got, want)
	}
	if len(got) != 0 {
		t.Errorf("other paths: %v", got)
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
		{"broken file", map[string]string{"m/ok.yaml": service, "m/bad.yaml": "a: [\n"}, nil, 3, []string{"m/bad.yaml"}},
		{"broken file accepted", map[string]string{"m/ok.yaml": service, "m/bad.yaml": "a: [\n"}, []string{"--allow-skipped"}, 0, []string{"m/bad.yaml"}},
		{"only one of kind and apiVersion", map[string]string{"m/ok.yaml": service, "m/x.yaml": "kind: Pod\n"}, nil, 3, []string{"m/x.yaml"}},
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
	for _, args := range [][]string{{"--live"}, {"--slurm"}, {"--slurm-dir", "x"}, {"--fabric-dir", "x"}, {"--ufm-dir", "x"}} {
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

// The step ends with the exit code of the scan, and says it in its outputs. To
// save time a stand-in for go hands out a binary that was built once.
func TestActionScriptPassesTheExitCodeOn(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go here")
	}
	bin := t.TempDir()
	if out, err := exec.Command("go", "build", "-o", filepath.Join(bin, "gpuwarden"), ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	stand := "#!/usr/bin/env bash\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = -o ]; then cp '" + filepath.Join(bin, "gpuwarden") + "' \"$2\"; exit; fi\n  shift\ndone\nexit 1\n"
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte(stand), 0o700); err != nil {
		t.Fatal(err)
	}
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	ws := repo(t, map[string]string{"clean/s.yaml": service, "finding/p.yaml": privilegedPod, "broken/b.yaml": "a: [\n",
		"partly/s.yaml": service, "partly/b.yaml": "a: [\n", "empty/values.yaml": "a: 1\n"})
	chdir(t, here)
	for _, c := range []struct {
		dir      string
		code     int
		complete string
		log      bool
	}{
		{"clean", 0, "true", true}, {"finding", 1, "true", true}, {"broken", 2, "false", false}, {"missing", 2, "false", false},
		{"partly", 3, "false", true}, {"empty", 3, "false", true},
	} {
		code, log, got := actionScript(t, ws, c.dir, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		if code != c.code || !strings.Contains(got, fmt.Sprintf("exit-code=%d\n", c.code)) ||
			!strings.Contains(got, "complete="+c.complete+"\n") || strings.Contains(got, "sarif-file=/") != c.log {
			t.Errorf("%s: code=%d, want %d, outputs:\n%s\n%s", c.dir, code, c.code, got, log)
		}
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

// identities scans dir and gives the alert identities of one rule by message.
func identities(t *testing.T, dir, rule string) map[string]string {
	t.Helper()
	capture(t, func() int { return run([]string{"scan", "--dir", dir, "--sarif", "r.sarif", "--json", "r.json"}) })
	s, _ := readSARIF(t, "r.sarif")
	var rep struct {
		Findings []struct{ RuleID, Fingerprint string }
	}
	data, err := os.ReadFile("r.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	inReport := map[string]bool{}
	for _, f := range rep.Findings {
		inReport[f.Fingerprint] = true
	}
	out, seen := map[string]string{}, map[string]bool{}
	for _, r := range s.Runs[0].Results {
		if r.RuleID != rule {
			continue
		}
		id := r.PartialFingerprints["primaryLocationLineHash"]
		if id == "" || seen[id] {
			t.Errorf("identity %q of %q is empty or used twice", id, r.Message.Text)
		}
		seen[id] = true
		if fp := r.PartialFingerprints["gpuwarden/v1"]; !inReport["v1:"+fp] {
			t.Errorf("%q: fingerprint %q is not the one in the JSON report", r.Message.Text, fp)
		}
		out[r.Message.Text] = id
	}
	return out
}

func TestScanSARIFIdentityIsTheFindings(t *testing.T) {
	named := func(name string) string { return strings.Replace(privilegedPod, "name: p,", "name: "+name+",", 1) }
	repo(t, map[string]string{
		"a/x.yaml": named("one") + "---\n" + named("two"),
		"b/x.yaml": named("one") + "---\n" + named("two"),
	})
	const rule = "GPW-004"
	before := identities(t, "a", rule)
	if len(before) != 2 {
		t.Fatalf("got %d alerts of %s, want 2: %v", len(before), rule, before)
	}
	// Other lines, the other order, and a file that is read earlier.
	for name, text := range map[string]string{
		"a/x.yaml": "# a comment\n\n" + named("two") + "---\n# more\n" + named("one"),
		"a/0.yaml": named("three"),
	} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	after := identities(t, "a", rule)
	if len(after) != 3 {
		t.Fatalf("got %d alerts, want 3: %v", len(after), after)
	}
	other := identities(t, "b", rule)
	for text, id := range before {
		if after[text] != id {
			t.Errorf("%q changed its identity after a move", text)
		}
		if other[text] == id {
			t.Errorf("%q has the same identity in another file", text)
		}
	}
}

// Whatever happens in a scan, the log and the exit code say the same.
func TestScanSARIFAgreesWithTheExitCode(t *testing.T) {
	const runtimeClass = "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: x}\nhandler: %s\n"
	repo(t, map[string]string{
		"clean/s.yaml": service, "finding/p.yaml": privilegedPod,
		"partly/s.yaml": service, "partly/b.yaml": "a: [\n",
		"both/p.yaml": privilegedPod, "both/b.yaml": "a: [\n",
		"empty/values.yaml": "a: 1\n",
		"handler/r.yaml":    fmt.Sprintf(runtimeClass, "something"),
		"claim/r.yaml":      fmt.Sprintf(runtimeClass, "kata-qemu-snp"),
		"type/c.yaml":       "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team}\nspec: {storageClassName: 7}\n",
		"unknown/c.yaml":    "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: c, namespace: team}\nspec: {storageClassName: other}\n",
	})
	for _, c := range []struct {
		dir      string
		args     []string
		code     int
		complete bool
	}{
		{"clean", nil, 0, true},
		{"finding", nil, 1, true},
		{"finding", []string{"--fail-on", "critical"}, -1, true},
		{"partly", nil, 3, false},
		{"partly", []string{"--allow-skipped"}, 0, false}, // accepted, and still not everything
		{"both", nil, 1, false},
		{"empty", nil, 3, false},
		{"clean", []string{"--namespace", "typo"}, 3, false},
		{"clean", []string{"--namespace", "typo", "--allow-skipped"}, 3, false},
		{"handler", nil, -1, true},
		{"claim", nil, -1, true},
		{"type", nil, 3, false},
		{"unknown", nil, 0, true},
		// A DefectDojo file that is not written makes the scan exit 3.
		{"unknown", []string{"--defectdojo", "d.json"}, 3, false},
	} {
		code, _, errs := capture(t, func() int {
			return run(append([]string{"scan", "--dir", c.dir, "--sarif", "r.sarif"}, c.args...))
		})
		s, _ := readSARIF(t, "r.sarif")
		inv := s.Runs[0].Invocations[0]
		if c.code < 0 { // whatever the rules say, the two must agree
			c.complete = code != 3
			c.code = code
		}
		if code != c.code || inv.ExitCode != code || inv.ExecutionSuccessful != c.complete {
			t.Errorf("%s %v: code=%d, want %d, invocation=%+v\n%s", c.dir, c.args, code, c.code, inv, errs)
		}
		if !inv.ExecutionSuccessful && !inv.says("error", "") {
			t.Errorf("%s %v: no notification says why", c.dir, c.args)
		}
	}
}

// The same object at two versions in two files is two problems, and each is
// reported in the file that has that version.
func TestScanSARIFVersionIsInItsOwnFile(t *testing.T) {
	const deployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: op, namespace: gpu-operator}\n" +
		"spec: {template: {spec: {containers: [{name: c, image: 'nvcr.io/nvidia/gpu-operator:%s'}]}}}\n"
	repo(t, map[string]string{
		"k/a.yaml": fmt.Sprintf(deployment, "v23.9.0"),
		"k/b.yaml": "# one line more\n" + fmt.Sprintf(deployment, "v24.6.0"),
		"k/c.yaml": fmt.Sprintf(deployment, "v24.6.0"),
	})
	run([]string{"scan", "--dir", "k", "--sarif", "r.sarif", "--platform-namespaces", "gpu-operator"})
	s, _ := readSARIF(t, "r.sarif")
	got := map[string]string{}
	for _, r := range s.Runs[0].Results {
		if r.RuleID != "GPW-056" {
			continue
		}
		at := r.Locations[0].PhysicalLocation
		for _, v := range []string{"23.9.0", "24.6.0"} {
			if strings.Contains(r.Message.Text, "GPU Operator "+v) {
				got[v] += fmt.Sprintf("%s:%d ", at.ArtifactLocation.URI, at.Region.StartLine)
			}
		}
	}
	if len(got) != 2 || got["23.9.0"] != "k/a.yaml:1 " || got["24.6.0"] != "k/b.yaml:2 " {
		t.Errorf("%v", got)
	}
}

func TestSARIFSharesNoPath(t *testing.T) {
	for _, flag := range []string{"--json", "--html", "--defectdojo", "--openreports", "--policyreport"} {
		repo(t, map[string]string{"k/s.yaml": service})
		if code := run([]string{"scan", "--dir", "k", "--sarif", "r.sarif.json", flag, "./r.sarif.json"}); code != 2 {
			t.Errorf("%s: one path for two outputs: exit %d", flag, code)
		}
	}
}
