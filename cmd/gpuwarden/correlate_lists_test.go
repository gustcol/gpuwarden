// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
)

func listFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lists.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCorrelateListFileErrorsAreUsageErrors(t *testing.T) {
	telem, _, _ := writeScenarioFiles(t, "benign-idle")
	for name, path := range map[string]string{
		"typo":   filepath.Join(t.TempDir(), "list.yaml"),
		"empty":  "",
		"broken": listFile(t, "pool: [x]\n"),
	} {
		code, out, errOut := correlateCode(t, "--telemetry", telem, "--allow-skipped", "--lists", path)
		if code != 2 || out != "" || !strings.Contains(errOut, "--lists") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, out, errOut)
		}
	}
	good := listFile(t, "processes: [xmrig]\n")
	if code, _, _ := correlateCode(t, "--telemetry", telem, "--allow-skipped", "--lists", good, "--lists", "/nonexistent/x"); code != 2 {
		t.Errorf("second file missing: exit %d", code)
	}
}

func TestCorrelateWithLists(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s2-obvious")
	lists := listFile(t, "pools: [\"203.0.113.50:3333\"]\nprocesses: [xmrig]\ngpuShares:\n  window: 8h\n  tenants: {tenant-b: 2}\n")
	all := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]"}
	code, out, errOut := correlateCode(t, append(all, "--lists", lists)...)
	if code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errOut, out)
	}
	for _, want := range []string{"operator's pool list", "operator's process list", "XLR-006", "[LOW] XLR-006", "the agreed share is 2"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q:\n%s", want, out)
		}
	}
}

// The example file must load, and it must only name documentation addresses.
func TestExampleListFile(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "benign-training")
	code, _, errOut := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows, "--allow-skipped", "--lists", "../../docs/lists.example.yaml")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestCorrelateSacctSpan(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "share-over-under")
	lists := listFile(t, "gpuShares:\n  window: 8h\n  tenants: {tenant-g: 100}\n")
	o, err := scenario.Generate(scenario.Options{Name: "share-over-under", Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	const form = "2006-01-02T15:04:05"
	start, end := o.SacctSpan.Start.Format(form), o.SacctSpan.End.Format(form)
	args := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--allow-skipped", "--lists", lists,
		"--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]"}
	for name, c := range map[string]struct {
		extra []string
		code  int
		want  string
	}{
		"not stated":           {nil, 0, "--sacct-span"},
		"stated":               {[]string{"--sacct-span", start + "/" + end}, 0, ""},
		"one for two files":    {[]string{"--sacct", sacct, "--sacct-span", start + "/" + end}, 2, "one --sacct-span for each --sacct"},
		"no slash":             {[]string{"--sacct-span", start}, 2, "--sacct-span"},
		"relative":             {[]string{"--sacct-span", "now-1days/now"}, 2, "--sacct-span"},
		"end before start":     {[]string{"--sacct-span", end + "/" + start}, 2, "not after the start"},
		"jobs end after E":     {[]string{"--sacct-span", start + "/" + o.SacctSpan.End.Add(-time.Minute).Format(form)}, 0, ""},
		"a job starts after E": {[]string{"--sacct-span", start + "/" + o.SacctSpan.Start.Add(time.Hour).Format(form)}, 0, "after the stated end"},
		"in the future":        {[]string{"--sacct-span", start + "/2999-01-01"}, 2, "in the future"},
	} {
		code, out, errOut := correlateCode(t, append(append([]string{}, args...), c.extra...)...)
		all := out + errOut
		if code != c.code || !strings.Contains(all, c.want) || (name == "stated" && strings.Contains(all, "--sacct-span")) {
			t.Errorf("%s: exit %d, want %d with %q\n%s", name, code, c.code, c.want, all)
		}
	}
}

// A file saved before E cannot be complete up to E.
func TestCorrelateSacctFileSavedBeforeTheStatedEnd(t *testing.T) {
	_, sacct, _ := writeScenarioFiles(t, "share-over-under")
	args := []string{"--sacct", sacct, "--allow-skipped", "--sacct-span", "2026-03-02T06:00:00/2026-03-02T18:00:00"}
	saved := time.Date(2026, 3, 2, 17, 0, 0, 0, time.UTC)
	if err := os.Chtimes(sacct, saved, saved); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := correlateCode(t, args...)
	if code != 2 || !strings.Contains(errOut, "saved at 2026-03-02T17:00:00Z, before the stated end") {
		t.Errorf("before: exit %d\n%s%s", code, out, errOut)
	}
	saved = saved.Add(time.Hour)
	if err := os.Chtimes(sacct, saved, saved); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := correlateCode(t, args...); code != 0 {
		t.Errorf("at the end: exit %d\n%s%s", code, out, errOut)
	}
}

func TestCorrelateRequeuedJobIsWarnedAbout(t *testing.T) {
	sacct := filepath.Join(t.TempDir(), "sacct.txt")
	text := "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES|Restarts\n" +
		"5|u|a|gpu|COMPLETED|2026-03-02T07:00:00|2026-03-02T08:00:00|n1|gres/gpu=1|0\n" +
		"7|u|a|gpu|PENDING|Unknown|Unknown|None assigned||1\n"
	if err := os.WriteFile(sacct, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out, errOut := correlateCode(t, "--sacct", sacct, "--allow-skipped", "--sacct-span", "2026-03-02T06:00:00/2026-03-02T18:00:00")
	if !strings.Contains(errOut, "warning:") || !strings.Contains(errOut, "run with -D") {
		t.Errorf("%s%s", out, errOut)
	}
}

func TestDocumentedSacctCommandsAskForDuplicates(t *testing.T) {
	for _, path := range []string{"correlate_cmd.go", "../../docs/GUIDE.md", "../../docs/CORRELATE.md", "../../pkg/correlate/input.go"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "sacct -a ") {
				n++
				if !strings.Contains(line, " -D ") {
					t.Errorf("%s: %s", path, line)
				}
			}
		}
		if n == 0 {
			t.Errorf("%s: no sacct command found", path)
		}
	}
}

// Without the period the outflow of s3-slow is rated lower. The run must still
// not end clean.
func TestCorrelateWithheldEvidenceIsIncomplete(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s3-slow")
	code, out, errOut := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows,
		"--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]", "--fail-on", "medium")
	if code != 3 || !strings.Contains(out, "--sacct-span") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
}
