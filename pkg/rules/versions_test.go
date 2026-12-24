// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// versions runs GPW-056 over a manifest and returns its findings and notes.
func versions(t *testing.T, manifest string, opts rules.Options) (found []rules.Finding, notes string) {
	t.Helper()
	all, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var rs []rules.Rule
	for _, r := range all {
		if r.ID == "GPW-056" {
			rs = append(rs, r)
		}
	}
	if len(rs) != 1 {
		t.Fatal("GPW-056 is not in the catalogue")
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	var n []string
	for _, s := range rules.VersionNotes(rs, res, opts) {
		if s.Reason != rules.SkipVersion || !s.Partial {
			t.Errorf("bad note %+v", s)
		}
		n = append(n, s.Detail)
	}
	return rules.EvaluateWith(rs, res, opts), strings.Join(n, "\n")
}

func clusterPolicy(spec string) string {
	return "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: gpu-policy}\nstatus: {namespace: gpu-operator}\nspec:\n" + spec + "\n---\n"
}

func workload(kind, ns, name, image string) string {
	return fmt.Sprintf("apiVersion: apps/v1\nkind: %s\nmetadata: {name: %s, namespace: %s}\nspec:\n  template:\n    spec:\n      containers: [{name: c, image: '%s'}]\n---\n", kind, name, ns, image)
}

func gpuNode(name, labels string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Node\nmetadata:\n  name: %s\n  labels: {nvidia.com/gpu.present: 'true'%s}\nstatus: {allocatable: {nvidia.com/gpu: '8'}, nodeInfo: {containerRuntimeVersion: 'containerd://v2.4.4'}}\n---\n", name, labels)
}

func driverLabel(v string) string { return ", nvidia.com/cuda.driver-version.full: '" + v + "'" }

const fixedStack = "  toolkit: {enabled: true, repository: nvcr.io/nvidia/k8s, image: container-toolkit, version: v1.19.1-ubuntu20.04}\n  driver: {enabled: true, version: '580.196.11'}"

var fixedOperator = workload("Deployment", "gpu-operator", "gpu-operator", "nvcr.io/nvidia/gpu-operator:v26.3.2")

func TestVersionsFixedStackIsQuiet(t *testing.T) {
	found, notes := versions(t, clusterPolicy(fixedStack)+fixedOperator+gpuNode("n1", driverLabel("580.196.11")), rules.Options{})
	if len(found) != 0 || notes != "" {
		t.Errorf("findings %v notes %q", found, notes)
	}
}

func TestVersionsOneFindingPerComponentAndVersion(t *testing.T) {
	m := clusterPolicy("  toolkit: {version: v1.19.0-ubuntu20.04}\n  driver: {version: '580.105.08'}") +
		workload("DaemonSet", "gpu-operator", "nvidia-container-toolkit-daemonset", "nvcr.io/nvidia/k8s/container-toolkit:v1.19.0-ubi8") +
		workload("Deployment", "gpu-operator", "gpu-operator", "nvcr.io/nvidia/gpu-operator:v26.3.1") +
		gpuNode("n1", driverLabel("580.105.08")) + gpuNode("n2", driverLabel("580.105.08")) +
		gpuNode("n3", ", nvidia.com/cuda.driver.major: '535', nvidia.com/cuda.driver.minor: '288', nvidia.com/cuda.driver.rev: '01'")
	found, notes := versions(t, m, rules.Options{})
	if len(found) != 4 || notes != "" {
		t.Fatalf("want 4 findings and no notes, got %d, %q: %v", len(found), notes, found)
	}
	all := ""
	for _, f := range found {
		all += f.Severity + " " + f.Kind + "/" + f.Name + ": " + f.Message + "\n"
		if !f.ClusterWide {
			t.Errorf("not cluster wide: %s", f.Message)
		}
	}
	for _, want := range []string{
		"high ClusterPolicy/gpu-policy: NVIDIA Container Toolkit 1.19.0",
		"DaemonSet gpu-operator/nvidia-container-toolkit-daemonset", "CVE-2026-24260", "fixed in 1.19.1",
		"GPU Operator 26.3.1", "fixed in 26.3.2",
		"NVIDIA GPU driver 580.105.08 (Node n1, Node n2)", "fixed in 580.196.11", "CVE-2026-65152",
		"NVIDIA GPU driver 535.288.01", "fixed in 535.309.01",
		"github.com/NVIDIA/product-security/blob/main/2026/5850/5850.md", "checked 2026-12-22",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
}

// The nodes say what runs; a ClusterPolicy value is only used without them.
func TestVersionsNodeLabelsWinOverClusterPolicy(t *testing.T) {
	m := clusterPolicy("  toolkit: {version: v1.19.1}\n  driver: {version: '535.104.05'}") + fixedOperator
	if found, _ := versions(t, m+gpuNode("n1", driverLabel("580.196.11")), rules.Options{}); len(found) != 0 {
		t.Errorf("got %v", found)
	}
	if found, _ := versions(t, m, rules.Options{}); len(found) != 1 || !strings.Contains(found[0].Message, "535.104.05") {
		t.Errorf("got %v", found)
	}
}

func TestVersionsUnreadableIsANoteNeverAFinding(t *testing.T) {
	cases := map[string]struct{ manifest, note string }{
		"digest only": {clusterPolicy("  toolkit: {version: 'sha256:0123'}\n  driver: {enabled: false}") + fixedOperator,
			"NVIDIA Container Toolkit"},
		"latest": {clusterPolicy(fixedStack) + workload("Deployment", "gpu-operator", "gpu-operator", "nvcr.io/nvidia/gpu-operator:latest"),
			"GPU Operator"},
		"operator image by digest": {clusterPolicy(fixedStack) + workload("Deployment", "gpu-operator", "gpu-operator", "registry.connect.redhat.com/nvidia/gpu-operator@sha256:ab"),
			"GPU Operator"},
		"no operator image": {clusterPolicy(fixedStack), "GPU Operator"},
		"toolkit on the host": {clusterPolicy("  toolkit: {enabled: false}") + fixedOperator + gpuNode("n1", driverLabel("580.196.11")),
			"NVIDIA Container Toolkit"},
		"gpu node without driver labels": {clusterPolicy("  toolkit: {version: v1.19.1}\n  driver: {enabled: false}") + fixedOperator + gpuNode("n1", ""),
			"Node n1"},
		"precompiled driver branch": {clusterPolicy("  toolkit: {version: v1.19.1}\n  driver: {version: '580', usePrecompiled: true}") + fixedOperator,
			"NVIDIA GPU driver"},
		"branch not judged": {clusterPolicy(fixedStack) + fixedOperator + gpuNode("n1", driverLabel("550.90.07")),
			"550.90.07"},
		"kai outside a platform namespace": {workload("Deployment", "team-a", "scheduler", "ghcr.io/nvidia/kai-scheduler/scheduler:v0.4.0"),
			"team-a"},
		"kai by digest": {workload("Deployment", "kai-scheduler", "scheduler", "ghcr.io/kai-scheduler/kai-scheduler/scheduler@sha256:ab"),
			"KAI Scheduler"},
	}
	for name, c := range cases {
		found, notes := versions(t, c.manifest, rules.Options{})
		if len(found) != 0 {
			t.Errorf("%s: findings %v", name, found)
		}
		if !strings.Contains(notes, c.note) {
			t.Errorf("%s: note %q does not mention %q", name, notes, c.note)
		}
	}
}

// Only platform namespaces say what the platform runs.
func TestVersionsIgnoreTenantImages(t *testing.T) {
	m := workload("Deployment", "team-a", "x", "nvcr.io/nvidia/gpu-operator:v1.0.0") +
		workload("DaemonSet", "team-a", "y", "nvcr.io/nvidia/k8s/container-toolkit:v1.0.0") +
		workload("Deployment", "team-a", "z", "nvcr.io/nvidia/gpu-operator:latest")
	if found, notes := versions(t, m, rules.Options{}); len(found) != 0 || notes != "" {
		t.Errorf("findings %v notes %q", found, notes)
	}
}

func TestVersionsKAIAndSeverity(t *testing.T) {
	m := workload("Deployment", "kai-scheduler", "binder", "ghcr.io/nvidia/kai-scheduler/binder:v0.12.9") +
		workload("Deployment", "kai-scheduler", "scheduler", "ghcr.io/nvidia/kai-scheduler/scheduler:v0.12.9")
	found, _ := versions(t, m, rules.Options{})
	if len(found) != 1 || !strings.Contains(found[0].Message, "CVE-2026-24176") || !strings.Contains(found[0].Message, "0.13.0") {
		t.Fatalf("got %v", found)
	}
	// A toolkit old enough for a flaw NVIDIA rates critical.
	found, _ = versions(t, clusterPolicy("  toolkit: {version: v1.17.4}\n  driver: {enabled: false}")+fixedOperator, rules.Options{})
	if len(found) != 1 || found[0].Severity != "critical" || !strings.Contains(found[0].Message, "only in CDI mode") {
		t.Errorf("got %v", found)
	}
}

func TestGoodAndBadFixtureVersionNotes(t *testing.T) {
	rs, _ := rules.Default()
	res, err := collect.FromDir("../../test/fixtures/good")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rules.VersionNotes(rs, res, rules.Options{}) {
		t.Errorf("good fixtures: %s", s.Detail)
	}
}

func TestSlurmVersion(t *testing.T) {
	cases := []struct {
		line, want, note string
	}{
		{"SLURM_VERSION           = 26.05.4", "", ""},
		{"SLURM_VERSION           = 26.05.3", "CVE-2026-65140", ""},
		{"SLURM_VERSION           = 25.11.8", "", ""},
		{"SLURM_VERSION           = 25.11.7", "fixed in 25.11.8", ""},
		{"SLURM_VERSION           = 25.05.8", "fixed in 25.05.9", ""},
		{"SLURM_VERSION           = 24.05.3", "fixed in 24.05.8", ""},
		{"SLURM_VERSION           = 24.11.5", "", "24.11.5"},
		{"SLURM_VERSION           = unknown", "", "unknown"},
		{"SLURM_VERSION           = (null)", "", "SLURM_VERSION"},
		{"", "", "SLURM_VERSION"},
	}
	for _, c := range cases {
		dir := copyFixture(t, "good", replaceIn("scontrol-show-config.txt", "SLURM_VERSION           = 26.05.4", c.line))
		rs, _ := rules.DefaultSlurm()
		res, err := collect.SlurmFromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected}
		var got, notes []string
		for _, f := range rules.EvaluateWith(rs, res.Resources, opts) {
			got = append(got, f.RuleID+" "+f.Message)
		}
		for _, s := range rules.VersionNotes(rs, res.Resources, opts) {
			if s.RuleID == "GPW-113" { // GPW-130 has its own release note
				notes = append(notes, s.RuleID+" "+s.Detail)
			}
		}
		g, n := strings.Join(got, "\n"), strings.Join(notes, "\n")
		if (c.want == "") != (g == "") || (c.want != "" && (!strings.HasPrefix(g, "GPW-113 ") || !strings.Contains(g, c.want))) {
			t.Errorf("%q: findings %q", c.line, g)
		}
		if (c.note == "") != (n == "") || !strings.Contains(n, c.note) {
			t.Errorf("%q: notes %q", c.line, n)
		}
	}
}
