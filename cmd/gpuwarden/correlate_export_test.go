// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeExportFile writes what the export script writes around the given sacct
// output.
func writeExportFile(t *testing.T, start, end, table string) string {
	t.Helper()
	body := "#gpuwarden-sacct-export version=1 start=" + start + " end=" + end + " saved=" + end + " flags=-a,-D,-X,-P,--local\n" + table
	p := filepath.Join(t.TempDir(), "export.txt")
	text := body + fmt.Sprintf("#gpuwarden-sacct-end rows=%d sha256=%x\n", strings.Count(table, "\n")-1, sha256.Sum256([]byte(body)))
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) // copied, no matter
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCorrelateExportNeedsNoSpan(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "share-over-under")
	table, err := os.ReadFile(sacct)
	if err != nil {
		t.Fatal(err)
	}
	export := writeExportFile(t, "2026-03-02T06:00:00Z", "2026-03-02T17:59:00Z", string(table))
	lists := listFile(t, "gpuShares:\n  window: 8h\n  tenants: {tenant-g: 100}\n")
	base := []string{"--telemetry", telem, "--flows", flows, "--allow-skipped", "--lists", lists,
		"--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]", "--sacct-tz", "Europe/Amsterdam"}
	const span = "2026-03-02T07:00:00/2026-03-02T18:59:00" // the same, in Amsterdam
	for name, c := range map[string]struct {
		extra     []string
		code      int
		want, not string
	}{
		"nothing to state":                {[]string{"--sacct", export}, 0, "", "--sacct-span"},
		"no statement line":               {[]string{"--sacct", export}, 0, "", "your statement"},
		"the same period":                 {[]string{"--sacct", export, "--sacct-span", span}, 0, "", "your statement"},
		"another period":                  {[]string{"--sacct", export, "--sacct-span", "2026-03-02T07:00:00/2026-03-02T19:59:00"}, 2, "header", ""},
		"one span for the hand-made file": {[]string{"--sacct", export, "--sacct", sacct, "--sacct-tz", "UTC", "--sacct-span", "2026-03-02T06:00:00/2026-03-02T17:59:00"}, 0, "your statement", ""},
		"too many spans":                  {[]string{"--sacct", export, "--sacct-span", span, "--sacct-span", span}, 2, "--sacct-span", ""},
	} {
		code, out, errOut := correlateCode(t, append(append([]string{}, base...), c.extra...)...)
		all := out + errOut
		if code != c.code || !strings.Contains(all, c.want) || c.not != "" && strings.Contains(all, c.not) {
			t.Errorf("%s: exit %d, want %d with %q and without %q\n%s", name, code, c.code, c.want, c.not, all)
		}
	}
	// A cut file never ends clean.
	text, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(export, text[:len(text)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := correlateCode(t, "--telemetry", telem, "--flows", flows, "--sacct", export)
	if code != 3 || !strings.Contains(out+errOut, "cut") {
		t.Errorf("cut: exit %d\n%s%s", code, out, errOut)
	}
}

// What a warning quotes may come from a file.
func TestCorrelateWarningsAreSafeToPrint(t *testing.T) {
	const table = "JobID|State|Start|End|NodeList|Cluster\n1|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|s1|"
	one := writeExportFile(t, "2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", table+"c\n")
	two := writeExportFile(t, "2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", table+"d\x1b[2J\n")
	_, _, stderr := correlateCode(t, "--sacct", one, "--sacct", two)
	if !strings.Contains(stderr, "two clusters") || strings.Contains(stderr, "\x1b") {
		t.Errorf("%q", stderr)
	}
}
