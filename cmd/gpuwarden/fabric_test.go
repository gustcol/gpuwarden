// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	fabricBad  = "../../test/fixtures/fabric/bad"
	fabricGood = "../../test/fixtures/fabric/good"
)

func TestScanFabricExitCodes(t *testing.T) {
	empty := t.TempDir()
	for _, c := range []struct {
		name string
		args []string
		want int
	}{
		{"bad fixture fails", []string{"--fabric-dir", fabricBad}, 1},
		{"good fixture passes", []string{"--fabric-dir", fabricGood}, 0},
		{"missing sources give 3", []string{"--fabric-dir", empty}, 3},
		{"missing sources accepted", []string{"--fabric-dir", empty, "--allow-skipped"}, 0},
		{"unreadable directory", []string{"--fabric-dir", filepath.Join(empty, "nope")}, 2},
		{"fabric and dir conflict", []string{"--fabric-dir", empty, "--dir", empty}, 2},
		{"fabric and live conflict", []string{"--fabric-dir", empty, "--live"}, 2},
		{"fabric and slurm conflict", []string{"--fabric-dir", empty, "--slurm-dir", empty}, 2},
		{"unknown severity", []string{"--fabric-dir", empty, "--fail-on", "bogus"}, 2},
	} {
		if got := scan(c.args); got != c.want {
			t.Errorf("%s: want exit %d, got %d", c.name, c.want, got)
		}
	}
}

// scanOutput runs a scan and returns everything it printed or wrote.
func scanOutput(t *testing.T, dir string) string {
	t.Helper()
	tmp := t.TempDir()
	log, err := os.Create(filepath.Join(tmp, "out"))
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = log, log
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	jsonPath, htmlPath := filepath.Join(tmp, "r.json"), filepath.Join(tmp, "r.html")
	scan([]string{"--fabric-dir", dir, "--json", jsonPath, "--html", htmlPath})
	os.Stdout, os.Stderr = oldOut, oldErr
	if _, err := log.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	all, err := io.ReadAll(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{jsonPath, htmlPath} {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, data...)
	}
	return string(all)
}

func TestScanFabricFindings(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	if got := scan([]string{"--fabric-dir", fabricBad, "--json", out}); got != 1 {
		t.Fatalf("exit %d", got)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Platform string
		Findings []struct{ RuleID, Severity, Message string }
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, f := range rep.Findings {
		got[f.RuleID+" "+f.Severity]++
	}
	// 201: the listed GUID, the saved table, the shared partition.
	// 202: m_key and enforcement high, sm_key and sa_key medium.
	want := map[string]int{"GPW-201 high": 3, "GPW-202 high": 2, "GPW-202 medium": 2}
	if rep.Platform != "fabric" || len(got) != len(want) {
		t.Fatalf("platform %q, findings %v", rep.Platform, got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %d findings, want %d (%+v)", k, got[k], n, rep.Findings)
		}
	}
}

// No key value reaches the text output, stderr, JSON or HTML, whatever file it
// was saved in and however broken that file is.
func TestScanFabricNeverPrintsKeys(t *testing.T) {
	const conf = "m_key 0x5ec2e75ec2e70001\nsm_key 0x5ec2e75ec2e70002\nsa_key 0x5ec2e75ec2e70003\n"
	leaks := []string{"5ec2e7", "5EC2E7", "1f2e3d4c", "2a3b4c5d", "3b4c5d6e"}
	for _, k := range []uint64{0x5ec2e75ec2e70001, 0x5ec2e75ec2e70002, 0x5ec2e75ec2e70003, 0x1f2e3d4c5b6a7988, 0x2a3b4c5d6e7f8091, 0x3b4c5d6e7f8091a2} {
		leaks = append(leaks, strconv.FormatUint(k, 10))
	}
	dirs := []string{fabricGood}
	for _, name := range []string{"opensm.conf", "partitions.conf", "tenants.yaml", "smpquery-pkeys-node01.txt"} {
		for _, content := range []string{conf, strings.ReplaceAll(conf, " ", " = "), strings.ReplaceAll(conf, "\n", "zz\n")} {
			dir := t.TempDir()
			for _, f := range []string{"opensm.conf", "partitions.conf", "tenants.yaml", "smpquery-pkeys-node01.txt", "smpquery-pkeys-node02.txt"} {
				data, err := os.ReadFile(filepath.Join(fabricGood, f))
				if err != nil {
					t.Fatal(err)
				}
				if f == name {
					data = []byte(content)
				}
				if err := os.WriteFile(filepath.Join(dir, f), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			dirs = append(dirs, dir)
		}
	}
	for _, dir := range dirs {
		out := scanOutput(t, dir)
		for _, s := range leaks {
			if strings.Contains(out, s) {
				t.Errorf("%s: output holds part of a key (%s)", dir, s)
			}
		}
	}
}

// Tenant names, partition names and file names are written by others.
func TestScanFabricEscapesNames(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"tenants.yaml":               "tenants:\n  \"a\\e[31m<zz>\": [{guid: 0x1}]\n  \"b\\u202e\": [{guid: 0x2}]\n",
		"partitions.conf":            "Default=0x7fff : ALL=limited ;\nP\x1b]0x=5 : 0x1=full, 0x2=full ;\n",
		"smpquery-pkeys-\x1b[2J.txt": "no",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := scanOutput(t, dir)
	for _, bad := range []string{"\x1b", "\u202e"} {
		if strings.Contains(out, bad) {
			t.Errorf("output holds %q", bad)
		}
	}
	// The text output is plain text; the HTML page must escape markup.
	if page := out[strings.Index(out, "<!DOCTYPE"):]; strings.Contains(page, "<zz>") {
		t.Error("the HTML page holds markup from a tenant name")
	}
	if !strings.Contains(out, "GPW-201") {
		t.Error("the shared partition was not reported")
	}
}
