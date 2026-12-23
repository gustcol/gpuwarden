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
}

// The OpenSM and UFM checks share a platform and rule ids but read different
// saved files, so the rules of one are not rules for the other.
func TestCatalogueOfTheOtherInfiniBandSource(t *testing.T) {
	const fabric, ufm = "../../pkg/rules/fabric.yaml", "../../pkg/rules/ufm.yaml"
	both := filepath.Join(t.TempDir(), "both.yaml")
	body := "rules:\n" +
		"  - {id: X-1, title: t, severity: high, check: fabric-partitions, platforms: [fabric]}\n" +
		"  - {id: X-2, title: t, severity: high, check: ufm-partitions, platforms: [fabric]}\n"
	if err := os.WriteFile(both, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		source, dir, own, other, id, notID string
	}{
		{"--fabric-dir", "../../test/fixtures/fabric/bad", fabric, ufm, "X-1", "X-2"},
		{"--ufm-dir", "../../test/fixtures/ufm/bad", ufm, fabric, "X-2", "X-1"},
	} {
		code, out, errOut := capture(t, func() int {
			return run([]string{"scan", c.source, c.dir, "--rules", c.other})
		})
		if code != 2 || strings.Contains(out, "No findings") || !strings.Contains(errOut, "no rule") {
			t.Errorf("%s with the other catalogue: exit %d, %q %q", c.source, code, out, errOut)
		}
		if code := run([]string{"scan", c.source, c.dir, "--rules", c.own}); code != 1 {
			t.Errorf("%s with its own catalogue: exit %d", c.source, code)
		}
		code, out, _ = capture(t, func() int {
			return run([]string{"scan", c.source, c.dir, "--rules", both})
		})
		if code != 1 || !strings.Contains(out, c.id) || strings.Contains(out, c.notID) {
			t.Errorf("%s with both: exit %d, %q", c.source, code, out)
		}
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

// Names and status texts from a saved collection can't start a line, color a
// terminal or give a command to a CI system.
func TestScanUFMEscapesNames(t *testing.T) {
	dir := copyWithout(t, "../../test/fixtures/ufm/bad", "")
	for file, edit := range map[string][2]string{
		"tenants.yaml":        {"team-a:", `"a\e[2J\n##vso[task]":`},
		"ufm-collection.json": {`"pkeys": "ok"`, `"pkeys": "x\u001b[2J\n##teamcity[y]"`},
	} {
		p := filepath.Join(dir, file)
		data, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(data), edit[0]) {
			t.Fatalf("%s does not hold %q: %v", file, edit[0], err)
		}
		if err := os.WriteFile(p, []byte(strings.Replace(string(data), edit[0], edit[1], 1)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	report := filepath.Join(t.TempDir(), "r.json")
	code, out, errOut := capture(t, func() int { return run([]string{"scan", "--ufm-dir", dir, "--json", report}) })
	if code != 1 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	all := out + errOut
	if strings.Contains(all, "\x1b") || strings.Contains(all, "##") || strings.Contains(all, "\n[task]") {
		t.Errorf("output: %q", all)
	}
	for _, want := range []string{"vso[task]", "teamcity[y]"} {
		if !strings.Contains(all, want) {
			t.Errorf("%s is not shown, so the case tests nothing: %q", want, all)
		}
	}
	data, err := os.ReadFile(report)
	if err != nil || strings.Contains(string(data), `\u001b`) {
		t.Errorf("JSON report: %v\n%s", err, data)
	}
}
