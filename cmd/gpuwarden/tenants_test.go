// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
)

const twoNamespaces = `
apiVersion: v1
kind: Node
metadata: {name: n1}
status: {allocatable: {nvidia.com/gpu: '4'}}
---
apiVersion: v1
kind: Namespace
metadata: {name: red-1, labels: {team: red}}
---
apiVersion: v1
kind: Namespace
metadata: {name: red-2, labels: {team: red}}
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: red-1}
spec: {nodeName: n1, containers: [{name: c, image: i, resources: {limits: {nvidia.com/gpu: 1}}}]}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: red-2}
spec: {nodeName: n1, containers: [{name: c, image: i, resources: {limits: {nvidia.com/gpu: 1}}}]}
`

func scanReport(t *testing.T, args ...string) (report.Report, string) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "r.json")
	code, stdout, errOut := capture(t, func() int { return scan(append(args, "--json", out)) })
	if code == 2 {
		t.Fatalf("exit 2: %s", errOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var r report.Report
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r, stdout
}

func shared(r report.Report) (n int) {
	for _, f := range r.Findings {
		if f.RuleID == "GPW-038" {
			n++
		}
	}
	return n
}

func TestScanTenantMapAndLabel(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "m.yaml", twoNamespaces)
	cfgDir := t.TempDir()
	writeFile(t, cfgDir, "tenants.yaml", "namespaces: {red-1: red, red-2: red}\n")
	writeFile(t, cfgDir, "scan.yaml", "tenantMap: tenants.yaml\n")

	plain, text := scanReport(t, "--dir", dir)
	if shared(plain) != 2 || plain.Scope == nil || plain.Scope.TenantGrouping != nil || strings.Contains(text, "grouping") {
		t.Fatalf("without the setting: %d findings, scope %+v", shared(plain), plain.Scope)
	}
	for _, args := range [][]string{
		{"--tenant-map", filepath.Join(cfgDir, "tenants.yaml")},
		// The file name in the config starts at the config's folder.
		{"--config", filepath.Join(cfgDir, "scan.yaml")},
	} {
		r, text := scanReport(t, append([]string{"--dir", dir}, args...)...)
		if shared(r) != 0 || r.Scope == nil || r.Scope.TenantGrouping == nil || r.Scope.TenantGrouping.JoinedNamespaces != 2 {
			t.Fatalf("%v: %d findings, scope %+v", args, shared(r), r.Scope)
		}
		if !strings.Contains(text, "Tenant grouping by the tenant map: 2 namespaces") || !strings.Contains(text, `tenant "red": red-1, red-2`) {
			t.Errorf("%v: text:\n%s", args, text)
		}
	}
	// A label in files is not used, and the report says so.
	r, text := scanReport(t, "--dir", dir, "--tenant-label", "team")
	if g := r.Scope.TenantGrouping; shared(r) != 2 || g.Label != "team" || g.JoinedNamespaces != 0 || g.LabelNotUsed == "" {
		t.Errorf("label in files: %d findings, %+v", shared(r), g)
	}
	if !strings.Contains(text, "The label was not used") {
		t.Errorf("text:\n%s", text)
	}
	page := filepath.Join(t.TempDir(), "r.html")
	if code, errOut := scanDirCode(t, "--dir", dir, "--tenant-label", "team", "--tenant-map", filepath.Join(cfgDir, "tenants.yaml"), "--html", page); code == 2 {
		t.Fatalf("html: %s", errOut)
	}
	if data, err := os.ReadFile(page); err != nil || !strings.Contains(string(data), "Tenant grouping") || !strings.Contains(string(data), "The label was not used") {
		t.Errorf("html lacks the grouping: %v", err)
	}
	schema := loadReportSchema(t)
	if _, ok := schema["properties"].(map[string]any)["scope"].(map[string]any)["properties"].(map[string]any)["tenantGrouping"]; !ok {
		t.Error("docs/report.schema.json has no scope.tenantGrouping")
	}
}

func loadReportSchema(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile("../../docs/report.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestScanTenantSettingsRefused(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "m.yaml", twoNamespaces)
	bad := t.TempDir()
	writeFile(t, bad, "typo.yaml", "namespace: {red-1: red}\n")
	writeFile(t, bad, "empty.yaml", "")
	writeFile(t, bad, "scan.yaml", "tenantLabel: \"a b\"\n")
	writeFile(t, bad, "gone.yaml", "tenantMap: nothing-here.yaml\n")
	for _, args := range [][]string{
		{"--tenant-map", filepath.Join(bad, "typo.yaml")},
		{"--tenant-map", filepath.Join(bad, "empty.yaml")},
		{"--tenant-map", filepath.Join(bad, "nothing-here.yaml")},
		{"--config", filepath.Join(bad, "gone.yaml")},
		{"--config", filepath.Join(bad, "scan.yaml")},
		{"--tenant-label", "a b"},
	} {
		if code, errOut := scanDirCode(t, append([]string{"--dir", dir}, args...)...); code != 2 {
			t.Errorf("%v: exit %d, %s", args, code, errOut)
		}
	}
	if code, errOut := scanDirCode(t, "--slurm-dir", dir, "--tenant-label", "team"); code != 2 || !strings.Contains(errOut, "do not apply") {
		t.Errorf("slurm: exit %d, %s", code, errOut)
	}
}

// A report of a grouped scan says so, and the controls reading counts the
// rules that compare tenants as not fully judged.
func TestControlsReadsTenantGrouping(t *testing.T) {
	dir, out := t.TempDir(), t.TempDir()
	writeFile(t, dir, "m.yaml", twoNamespaces)
	writeFile(t, out, "tenants.yaml", "namespaces: {red-1: red, red-2: red}\n")
	read := func(name string, args ...string) string {
		file := filepath.Join(out, name)
		capture(t, func() int { return run(append([]string{"scan", "--dir", dir, "--json", file}, args...)) })
		_, text, _ := capture(t, func() int { return run([]string{"controls", "--results", file}) })
		return text
	}
	const why = "grouped into tenants"
	if text := read("grouped.json", "--tenant-map", filepath.Join(out, "tenants.yaml")); !strings.Contains(text, why) {
		t.Errorf("no word of grouping:\n%s", text)
	}
	if text := read("plain.json"); strings.Contains(text, why) {
		t.Errorf("an ungrouped scan speaks of grouping:\n%s", text)
	}
}
