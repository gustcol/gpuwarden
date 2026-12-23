// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

func TestParseScanConfig(t *testing.T) {
	c, err := parseScanConfig([]byte("platformNamespaces: [a, b]\ntenantNamespaces: [\"team-*\", ml]\ngpuDrivers: [gpu.nvidia.com]\nfailOn: Medium\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.FailOn != "medium" || len(c.TenantNamespaces) != 2 || c.GPUDrivers[0] != "gpu.nvidia.com" {
		t.Fatalf("%+v", c)
	}
	if _, err := parseScanConfig(nil); err != nil {
		t.Fatalf("empty file: %v", err)
	}
}

func TestParseScanConfigRejects(t *testing.T) {
	for name, in := range map[string]string{
		"unknown key":  "platformNamespace: [a]\n",
		"duplicate":    "failOn: low\nfailOn: high\n",
		"bad severity": "failOn: urgent\n",
		"bad glob":     "tenantNamespaces: [\"[\"]\n",
		"empty entry":  "platformNamespaces: [\"\"]\n",
	} {
		if _, err := parseScanConfig([]byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestMergeConfig(t *testing.T) {
	file := scanConfig{PlatformNamespaces: []string{"b", "a"}, TenantNamespaces: []string{"team-*"}, FailOn: "medium"}
	e, err := mergeConfig("soperator", file, []string{"c", "a"}, "high", false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a", "b", "c", "soperator-system"}
	if !reflect.DeepEqual(e.PlatformNamespaces, want) {
		t.Fatalf("namespaces %v", e.PlatformNamespaces)
	}
	if e.FailOn != "medium" || e.Profile != "soperator" {
		t.Fatalf("%+v", e)
	}
	e, _ = mergeConfig("", file, nil, "critical", true)
	if e.FailOn != "critical" {
		t.Fatalf("flag must win: %q", e.FailOn)
	}
	e, _ = mergeConfig("", scanConfig{}, nil, "high", false)
	if e.FailOn != "high" {
		t.Fatalf("default: %q", e.FailOn)
	}
	if _, err := mergeConfig("nope", file, nil, "high", false); err == nil {
		t.Fatal("unknown profile must fail")
	}
}

func TestVerifyNeedsContextOrYes(t *testing.T) {
	if err := requireExplicitCluster("", false); err == nil || !strings.Contains(err.Error(), "--context") || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("want a clear error, got %v", err)
	}
	if requireExplicitCluster("lab", false) != nil || requireExplicitCluster("", true) != nil {
		t.Fatal("--context or --yes must be enough")
	}
	if code := verifyCmd([]string{"b4"}); code != 2 {
		t.Fatalf("verify without --context/--yes must exit 2, got %d", code)
	}
}

func TestExampleConfigParses(t *testing.T) {
	c, err := loadScanConfig("../../docs/gpuwarden.example.yaml")
	if err != nil || c.FailOn != "high" || len(c.PlatformNamespaces) != 2 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestAnnounceCluster(t *testing.T) {
	run := func(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
		return []byte("lab\nhttps://api:6443"), nil, nil
	}
	var buf bytes.Buffer
	var info collect.ClusterInfo
	announceCluster(collect.Selection{Kubeconfig: "/k"}, &info, run, &buf)("kubectl")
	if !strings.Contains(buf.String(), "kubeconfig=/k") || !strings.Contains(buf.String(), "context=lab") || info.Server != "https://api:6443" {
		t.Fatalf("%q %+v", buf.String(), info)
	}
}

// The text output says what a Slurm declaration did, and what it could not.
func TestSlurmNamespacesAreSaidOutLoud(t *testing.T) {
	cluster := model.SlurmCluster{Object: model.Resource{"kind": "Controller", "metadata": map[string]any{"name": "s", "namespace": "slurm"}}}
	resources := []model.Resource{{"kind": "Namespace", "metadata": map[string]any{"name": "team"}}, cluster.Object}
	o := rules.Options{SlurmNamespaces: []string{"slurm", "team", "typo*"}, SlurmClusters: []model.SlurmCluster{cluster}}
	var out, warn strings.Builder
	printSlurmQuieted(&out, &warn, o, resources, []rules.Finding{{RuleID: "GPW-011", Kind: "Namespace", Name: "slurm", Message: "namespace has no ResourceQuota"}})
	for _, want := range []string{"not verified", "quieted by the declaration: 1", "GPW-011"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout lacks %q: %s", want, out.String())
		}
	}
	for _, want := range []string{"team", "holds no Slurm cluster", "typo*", "matches no namespace"} {
		if !strings.Contains(warn.String(), want) {
			t.Errorf("stderr lacks %q: %s", want, warn.String())
		}
	}
	out.Reset()
	printSlurmQuieted(&out, &warn, rules.Options{}, resources, nil)
	if out.Len() != 0 {
		t.Errorf("nothing declared: %s", out.String())
	}
}

// The JSON report lists what a Slurm declaration quieted.
func TestSlurmQuietedIsInTheJSON(t *testing.T) {
	out := report.Build(report.Input{SlurmNamespaces: []string{"slurm"},
		SlurmQuieted: []rules.Finding{{RuleID: "GPW-011", Kind: "Namespace", Name: "slurm", Message: "m"}}})
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if want := `"slurmQuieted":[{"ruleId":"GPW-011","kind":"Namespace","name":"slurm","message":"m"}]`; !strings.Contains(string(data), want) {
		t.Errorf("no %s in %s", want, data)
	}
}
