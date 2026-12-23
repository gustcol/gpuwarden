// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanUFMDir(t *testing.T) {
	const bad, good = "../../test/fixtures/ufm/bad", "../../test/fixtures/ufm/good"
	out := filepath.Join(t.TempDir(), "r.json")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"scan", "--ufm-dir", bad, "--json", out}, 1},
		{[]string{"scan", "--ufm-dir", good}, 0},
		{[]string{"scan", "--ufm-dir", t.TempDir()}, 3},
		{[]string{"scan", "--ufm-dir", t.TempDir(), "--allow-skipped"}, 0},
		{[]string{"scan", "--ufm-dir", good, "--dir", good}, 2},
		{[]string{"scan", "--ufm-dir", good, "--slurm"}, 2},
		{[]string{"scan", "--ufm-dir", good, "--fabric-dir", good}, 2},
		{[]string{"scan", "--ufm-dir", filepath.Join(good, "nothing")}, 2},
	} {
		if got := run(c.args); got != c.want {
			t.Errorf("%v: exit %d, want %d", c.args, got, c.want)
		}
	}
	if st, err := os.Stat(out); err != nil || st.Size() == 0 {
		t.Errorf("no JSON report: %v", err)
	}
}

func TestCollectUFMUsage(t *testing.T) {
	t.Setenv("GPUWARDEN_UFM_TOKEN", "")
	out := filepath.Join(t.TempDir(), "out")
	for _, args := range [][]string{
		{"collect-ufm"},
		{"collect-ufm", "--url", "https://ufm.invalid"},
		{"collect-ufm", "--url", "https://ufm.invalid", "--out", out},
		{"collect-ufm", "--url", "http://ufm.invalid", "--out", out},
		{"collect-ufm", "--url", "https://ufm.invalid", "--out", out, "extra"},
	} {
		if got := run(args); got != 2 {
			t.Errorf("%v: exit %d, want 2", args, got)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("the folder was created by a run that could not start")
	}
}

// --metrics writes the file for a UFM scan too, clean ones included, so that an
// older file does not stand for this run.
func TestScanUFMMetrics(t *testing.T) {
	for _, c := range []struct {
		dir, complete string
		want          int
	}{
		// The bad fixture also leaves a setting out.
		{"../../test/fixtures/ufm/bad", "0", 1},
		{"../../test/fixtures/ufm/good", "1", 0},
		{t.TempDir(), "0", 3},
	} {
		out := filepath.Join(t.TempDir(), "m.prom")
		if got := run([]string{"scan", "--ufm-dir", c.dir, "--metrics", out}); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.dir, got, c.want)
		}
		data, err := os.ReadFile(out)
		if err != nil {
			t.Errorf("%s: %v", c.dir, err)
			continue
		}
		complete := ""
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "gpuwarden_run_complete{") {
				complete = line[len(line)-1:]
			}
		}
		if complete != c.complete || !strings.Contains(string(data), "GPW-201") {
			t.Errorf("%s: complete %q in\n%s", c.dir, complete, data)
		}
	}
}

// A catalogue without a rule for the source checks nothing, which must not
// read as a clean result.
func TestCatalogueThatChecksNothing(t *testing.T) {
	const kube, fabric, slurm = "../../pkg/rules/catalogue.yaml", "../../pkg/rules/fabric.yaml", "../../pkg/rules/slurm.yaml"
	empty := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(empty, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args    []string
		nothing string // a catalogue with no rule for this source
	}{
		{[]string{"--ufm-dir", "../../test/fixtures/ufm/good"}, kube},
		{[]string{"--fabric-dir", "../../test/fixtures/fabric/good"}, kube},
		{[]string{"--slurm-dir", "../../test/fixtures/slurm/good"}, kube},
		{[]string{"--dir", "../../test/fixtures/good"}, fabric},
		{[]string{"--dir", "../../test/fixtures/good", "--openshift"}, slurm},
	} {
		for _, catalogue := range []string{c.nothing, empty} {
			args := append([]string{"scan", "--rules", catalogue}, c.args...)
			code, out, errOut := capture(t, func() int { return run(args) })
			if code != 2 || strings.Contains(out, "No findings") || !strings.Contains(errOut, "no rule") {
				t.Errorf("%v: exit %d, %q %q", args, code, out, errOut)
			}
		}
	}
	// A catalogue with rules for the source is used.
	if code := run([]string{"scan", "--rules", fabric, "--ufm-dir", "../../test/fixtures/ufm/good"}); code != 0 {
		t.Errorf("fabric catalogue on --ufm-dir: exit %d", code)
	}
}

// A rule for one platform only must not pass for a scan of the other.
func TestCatalogueForTheOtherPlatform(t *testing.T) {
	only := filepath.Join(t.TempDir(), "openshift.yaml")
	body := "rules:\n  - id: X-1\n    title: t\n    severity: high\n    check: host-ipc\n    platforms: [openshift]\n"
	if err := os.WriteFile(only, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := capture(t, func() int {
		return run([]string{"scan", "--rules", only, "--dir", "../../test/fixtures/good", "--platform", "kubernetes"})
	})
	if code != 2 || strings.Contains(out, "No findings") {
		t.Errorf("exit %d, %q %q", code, out, errOut)
	}
}

func TestScanUFMShowsTheCollectionDate(t *testing.T) {
	_, out, _ := capture(t, func() int { return run([]string{"scan", "--ufm-dir", "../../test/fixtures/ufm/good"}) })
	if !strings.Contains(out, "collected=2026-12-23T00:00:00Z") {
		t.Errorf("no date in %q", out)
	}
}

func TestFabricConflictNamesUFMDir(t *testing.T) {
	_, _, errOut := capture(t, func() int {
		return run([]string{"scan", "--fabric-dir", "x", "--ufm-dir", "x"})
	})
	if !strings.Contains(errOut, "--ufm-dir") {
		t.Errorf("message %q", errOut)
	}
}
