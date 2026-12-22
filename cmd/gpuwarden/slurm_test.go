// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"os"
	"path/filepath"
	"testing"
)

func TestScanSlurmExitCodes(t *testing.T) {
	empty := t.TempDir() // no saved output at all: every source is missing
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"bad fixture fails", []string{"--slurm-dir", "../../test/fixtures/slurm/bad"}, 1},
		{"good fixture passes", []string{"--slurm-dir", "../../test/fixtures/slurm/good"}, 0},
		{"missing sources give 3", []string{"--slurm-dir", empty}, 3},
		{"missing sources accepted", []string{"--slurm-dir", empty, "--allow-skipped"}, 0},
		{"unreadable directory", []string{"--slurm-dir", filepath.Join(empty, "nope")}, 2},
		{"slurm and dir conflict", []string{"--slurm-dir", empty, "--dir", empty}, 2},
		{"slurm and live conflict", []string{"--slurm-dir", empty, "--live"}, 2},
		{"unknown severity", []string{"--slurm-dir", empty, "--fail-on", "bogus"}, 2},
		{"critical threshold still fails on bad", []string{"--slurm-dir", "../../test/fixtures/slurm/bad", "--fail-on", "critical"}, 1},
	}
	for _, c := range cases {
		if got := scan(c.args); got != c.want {
			t.Errorf("%s: want exit %d, got %d", c.name, c.want, got)
		}
	}
}

func TestScanSlurmWritesSchemaV1Report(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	if got := scan([]string{"--slurm-dir", "../../test/fixtures/slurm/bad", "--json", out}); got != 1 {
		t.Fatalf("exit %d", got)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		SchemaVersion  string
		Platform       string
		PlatformSource string
		Source         struct{ Type, Location string }
		Summary        struct{ Findings int }
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.SchemaVersion != "1" || rep.Platform != "slurm" || rep.PlatformSource != "flag" ||
		rep.Source.Type != "dir" || rep.Summary.Findings != 14 {
		t.Errorf("unexpected report: %+v", rep)
	}
}

func TestKeepForNamespaceKeepsClusterWide(t *testing.T) {
	f := rules.Finding{Namespace: "gpu-operator", Kind: "DaemonSet", ClusterWide: true}
	if !keepForNamespace(f, "team-a") {
		t.Error("a cluster wide finding was dropped by --namespace")
	}
}
