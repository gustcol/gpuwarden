// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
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
	// 202: m_key high; enforcement, sm_key and sa_key medium.
	want := map[string]int{"GPW-201 high": 3, "GPW-202 high": 1, "GPW-202 medium": 3}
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

type fabricResult struct {
	Findings     []struct{ RuleID, Severity, Message string }
	SkippedRules []struct{ RuleID, Detail string }
}

// scanCase scans two tenants (a on port 0x10, b on 0x20) with the given files.
// A table is the key list of one port, as smpquery prints it.
func scanCase(t *testing.T, partitions, opensm string, tables map[string]string) fabricResult {
	t.Helper()
	dir := t.TempDir()
	port := func(guid, name string) string {
		if _, ok := tables[name]; ok {
			return "{guid: \"" + guid + "\", pkeys: smpquery-pkeys-" + name + ".txt}"
		}
		return "{guid: \"" + guid + "\"}"
	}
	files := map[string]string{
		"partitions.conf": partitions,
		"opensm.conf":     opensm,
		"tenants.yaml": "tenants:\n  a: [" + port("0x10", "a") + "]\n  b: [" + port("0x20", "b") + "]\n" +
			"infrastructure: [" + port("0x1", "sm") + "]\n",
	}
	for name, keys := range tables {
		row := strings.Fields(keys)
		for len(row) < 8 {
			row = append(row, "0x0000")
		}
		files["smpquery-pkeys-"+name+".txt"] = "   0: " + strings.Join(row, " ") + "\n8 pkeys capacity for this port\n"
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "r.json")
	scan([]string{"--fabric-dir", dir, "--json", out})
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r fabricResult
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r fabricResult) severities(rule string) string {
	var s []string
	for _, f := range r.Findings {
		if f.RuleID == rule {
			s = append(s, f.Severity)
		}
	}
	return strings.Join(s, ",")
}

func (r fabricResult) text() string { return fmt.Sprint(r.Findings, r.SkippedRules) }

const (
	safeSM   = "m_key 0x5\nm_key_protection_level 2\nsm_key 5\nsa_key 5\n"
	safeDef  = "Default=0x7fff: ALL=limited, SELF=full;\n"
	mismatch = "does not match partitions.conf"
)

func TestScanFabricCombinesConfAndTables(t *testing.T) {
	// b is full in 0x5 by the file, a's table holds it.
	r := scanCase(t, safeDef+"B=0x5: 0x20=full;\n", safeSM, map[string]string{"a": "0x7fff 0x8005"})
	if got := r.severities("GPW-201"); got != "high" || !strings.Contains(r.text(), "0x0005") {
		t.Errorf("shared partition: %q %s", got, r.text())
	}
	if !strings.Contains(r.text(), mismatch) {
		t.Errorf("no gap for the table: %s", r.text())
	}
	// A table that lacks a key the file gives.
	r = scanCase(t, safeDef+"A=0xa: 0x10=full;\n", safeSM, map[string]string{"a": "0x7fff"})
	if !strings.Contains(r.text(), mismatch) {
		t.Errorf("missing key is not a gap: %s", r.text())
	}
	// The SM's own port: SELF is in the file, its GUID is not.
	r = scanCase(t, safeDef+"A=0xa: 0x10=full, SELF=full;\n", safeSM,
		map[string]string{"sm": "0xffff 0x800a", "a": "0x7fff 0x800a"})
	if len(r.SkippedRules) != 0 || len(r.Findings) != 0 {
		t.Errorf("subnet manager port: %s", r.text())
	}
}

func TestScanFabricBlanketFullMembership(t *testing.T) {
	r := scanCase(t, "Default=0x7fff: ALL=full, 0x10=limited, 0x20=limited;\n", safeSM, nil)
	if got := r.severities("GPW-201"); got != "low" {
		t.Errorf("every tenant port limited: %q", got)
	}
	r = scanCase(t, "Default=0x7fff: ALL=full, 0x10=limited;\n", safeSM, nil)
	if got := r.severities("GPW-201"); got != "high" {
		t.Errorf("one tenant port full: %q", got)
	}
}

func TestScanFabricOpenSMSettings(t *testing.T) {
	r := scanCase(t, safeDef, safeSM+"part_enforce off\n", nil)
	if got := r.severities("GPW-202"); got != "medium" {
		t.Errorf("enforcement off: %q", got)
	}
	r = scanCase(t, safeDef, safeSM+"partition_config_file /etc/opensm/other.conf\n", nil)
	if !strings.Contains(r.text(), "/etc/opensm/other.conf") {
		t.Errorf("other partition file: %s", r.text())
	}
	r = scanCase(t, safeDef, "sm_priority 3\n", nil)
	if n := strings.Count(r.text(), "not set in the file"); n != 3 {
		t.Errorf("absent options: %d say so: %s", n, r.text())
	}
}

// Names that only differ past the point where output cuts them are still two
// tenants, and two ports.
func TestScanFabricLongNamesStayApart(t *testing.T) {
	long := strings.Repeat("t", 90)
	table := "smpquery-pkeys-" + strings.Repeat("n", 90)
	dir := t.TempDir()
	const row = "   0: 0xffff 0x0000 0x0000 0x0000 0x0000 0x0000 0x0000 0x0000\n8 pkeys capacity for this port\n"
	for name, content := range map[string]string{
		"partitions.conf": safeDef + "S=0x5: 0x10=full, 0x20=full;\n",
		"opensm.conf":     safeSM,
		"tenants.yaml": "tenants:\n  " + long + "-one: [{guid: \"0x10\", pkeys: " + table + "-one.txt}]\n" +
			"  " + long + "-two: [{guid: \"0x20\", pkeys: " + table + "-two.txt}]\n",
		table + "-one.txt": row,
		table + "-two.txt": row,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(t.TempDir(), "r.json")
	scan([]string{"--fabric-dir", dir, "--json", out})
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Findings []struct {
			Message  string
			Resource struct{ Kind, Name string }
		}
	}
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	ports, shared := map[string]bool{}, ""
	for _, f := range r.Findings {
		if f.Resource.Kind == "InfiniBandPort" {
			ports[f.Resource.Name] = true
		}
		if strings.Contains(f.Message, "partition 0x0005") {
			shared = f.Message
		}
	}
	if len(ports) != 2 {
		t.Errorf("port names: %v", ports)
	}
	if !strings.Contains(shared, "#1") || !strings.Contains(shared, "#2") {
		t.Errorf("shared partition does not name both tenants apart: %q", shared)
	}
}

// Tables saved before the configuration changed must not add up to sharing
// that never existed.
func TestScanFabricStaleTablesAreNotSharing(t *testing.T) {
	r := scanCase(t, safeDef+"B=0x5: 0x20=full;\n", safeSM, map[string]string{"a": "0x7fff 0x8005", "b": "0x7fff"})
	if got := r.severities("GPW-201"); got != "" {
		t.Errorf("sharing that never existed: %q %s", got, r.text())
	}
	if !strings.Contains(r.text(), mismatch) {
		t.Errorf("no gap: %s", r.text())
	}
	// The file alone still counts when the tables say otherwise.
	r = scanCase(t, safeDef+"S=0x5: 0x10=full, 0x20=full;\n", safeSM, map[string]string{"a": "0x7fff", "b": "0x7fff"})
	if got := r.severities("GPW-201"); got != "high" {
		t.Errorf("configured sharing: %q %s", got, r.text())
	}
	// And so do the tables alone.
	r = scanCase(t, safeDef+"S=0x5: 0x20=limited;\n", safeSM, map[string]string{"a": "0x7fff 0x8005", "b": "0x7fff 0x8005"})
	if got := r.severities("GPW-201"); got != "high" {
		t.Errorf("sharing in the tables: %q %s", got, r.text())
	}
}

// Which file opensm.conf means is shown, without making the scan incomplete.
func TestScanFabricShowsThePartitionFile(t *testing.T) {
	const path = "/usr/local/etc/opensm/partitions.conf"
	dir := t.TempDir()
	for name, content := range map[string]string{
		"partitions.conf": safeDef,
		"opensm.conf":     safeSM + "partition_config_file " + path + "\n",
		"tenants.yaml":    "tenants:\n  a: [{guid: \"0x10\"}]\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code := scan([]string{"--fabric-dir", dir}); code != 0 {
		t.Errorf("exit %d", code)
	}
	// Text, JSON and HTML output together.
	all := scanOutput(t, dir)
	if strings.Count(all, path) < 3 || !strings.Contains(all, `"partition-file"`) {
		t.Errorf("output does not name the file:\n%s", all)
	}
}
