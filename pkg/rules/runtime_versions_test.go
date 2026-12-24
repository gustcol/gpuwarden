// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// runtimeNode is a GPU node with a fixed driver and a container runtime.
func runtimeNode(name, runtime, osImage string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Node\nmetadata:\n  name: %s\n  labels: {nvidia.com/gpu.present: 'true'%s}\n"+
		"status:\n  allocatable: {nvidia.com/gpu: '8'}\n  nodeInfo: {containerRuntimeVersion: '%s', osImage: '%s'}\n---\n",
		name, driverLabel("580.196.11"), runtime, osImage)
}

func runtimeScan(t *testing.T, nodes string) ([]rules.Finding, string) {
	t.Helper()
	return versions(t, clusterPolicy(fixedStack)+fixedOperator+nodes, rules.Options{})
}

func TestRuntimeVersionsJudged(t *testing.T) {
	for _, c := range []struct{ runtime, os, want string }{
		{"containerd://v2.2.1", "Ubuntu 24.04.4 LTS", "containerd 2.2.1"}, // upstream build
		{"containerd://2.2.1-k3s1", "Ubuntu 24.04.4 LTS", "containerd 2.2.1"},
		{"containerd://2.3.1-k3s1.36", "", "containerd 2.3.1"},
		{"containerd://2.2.1", "Rocky Linux 9.6 (Blue Onyx)", "containerd 2.2.1"}, // no containerd of its own
		{"cri-o://1.34.2", "Ubuntu 24.04.4 LTS", "CRI-O 1.34.2"},
	} {
		found, notes := runtimeScan(t, runtimeNode("n1", c.runtime, c.os))
		if len(found) != 1 || !strings.Contains(found[0].Message, c.want) || found[0].Severity != "critical" || notes != "" {
			t.Errorf("%s on %s: %v %q", c.runtime, c.os, found, notes)
		}
	}
}

// A distribution build can carry the fix under the old number.
func TestRuntimeDistributionBuildsAreNotJudged(t *testing.T) {
	for _, c := range []struct{ runtime, os string }{
		{"containerd://2.2.1", "Ubuntu 24.04.4 LTS"},
		{"containerd://1.7.24~ds1", "Debian GNU/Linux 13 (trixie)"},
		{"containerd://2.1.5", "Amazon Linux 2023.9"},
		{"containerd://1.7.27-1", ""},
		// SUSE's package writes a "v" like upstream's own build.
		{"containerd://v1.7.27", "SUSE Linux Enterprise Server 15 SP7"},
		{"containerd://v2.2.1", "openSUSE Leap 16.0"},
		{"cri-o://1.31.5-4.rhaos4.18.gitabc1234.el9", "Red Hat Enterprise Linux CoreOS 418"},
	} {
		found, notes := runtimeScan(t, runtimeNode("n1", c.runtime, c.os))
		if len(found) != 0 || !strings.Contains(notes, "may be fixed by your distribution") || !strings.Contains(notes, "CVE-2026-") || !strings.Contains(notes, "Node n1") {
			t.Errorf("%s on %s: %v %q", c.runtime, c.os, found, notes)
		}
	}
	// A distribution build past every fix says nothing.
	found, notes := runtimeScan(t, runtimeNode("n1", "containerd://2.4.4", "Ubuntu 26.10"))
	if len(found) != 0 || notes != "" {
		t.Errorf("fixed: %v %q", found, notes)
	}
}

// One patched-looking node never hides another node.
func TestRuntimeNodesAreSeparate(t *testing.T) {
	found, notes := runtimeScan(t, runtimeNode("a", "containerd://2.2.1", "Ubuntu 24.04")+runtimeNode("b", "containerd://v2.2.1", "Ubuntu 24.04"))
	if len(found) != 1 || !strings.Contains(found[0].Message, "Node b") || strings.Contains(found[0].Message, "Node a") || !strings.Contains(notes, "Node a") {
		t.Errorf("%v %q", found, notes)
	}
}

func TestRuntimeVersionsUnreadable(t *testing.T) {
	for _, c := range []struct{ runtime, want string }{
		{"", "no containerRuntimeVersion"},
		{"docker://29.1.0", "not containerd or CRI-O"},
		{"containerd://latest", "not a readable version"},
		{"containerd://1.6.38", "older than"},
		{"containerd://", "not a readable version"},
		{"2.2.1", "not containerd or CRI-O"},
	} {
		found, notes := runtimeScan(t, runtimeNode("n1", c.runtime, ""))
		if len(found) != 0 || !strings.Contains(notes, c.want) {
			t.Errorf("%q: %v %q", c.runtime, found, notes)
		}
	}
	// A node with no GPU is not part of the GPU stack.
	cpu := "apiVersion: v1\nkind: Node\nmetadata: {name: cpu}\nstatus: {nodeInfo: {containerRuntimeVersion: 'containerd://v2.2.1'}}\n---\n"
	if found, notes := runtimeScan(t, runtimeNode("n1", "containerd://v2.4.4", "")+cpu); len(found) != 0 || notes != "" {
		t.Errorf("cpu node: %v %q", found, notes)
	}
}

func TestPlatformImagesJudged(t *testing.T) {
	for _, c := range []struct{ image, want string }{
		{"nvcr.io/nvidia/k8s/dcgm-exporter:4.5.2-4.8.1-distroless", "DCGM Exporter 4.8.1"},
		{"nvcr.io/nvidia/k8s/dcgm-exporter:4.8.1", "DCGM Exporter 4.8.1"},
		{"nvcr.io/nvidia/cloud-native/dcgm:4.5.2-1-ubuntu22.04", "DCGM 4.5.2"},
		{"rayproject/ray:2.54.0-py311-gpu", "Ray 2.54.0"},
		{"ghcr.io/kubeflow/kfp-api-server:2.14.0", "Kubeflow Pipelines 2.14.0"},
		{"gcr.io/ml-pipeline/frontend:2.3.0", "Kubeflow Pipelines 2.3.0"},
		{"ghcr.io/kubeflow/hub/server:v0.3.10", "Kubeflow Model Registry 0.3.10"},
		{"quay.io/kubevirt/virt-handler:v1.6.0", "KubeVirt 1.6.0"},
		{"ghcr.io/nvidia/nvsentinel/platform-connectors:v1.19.0", "NVSentinel 1.19.0"},
	} {
		found, notes := versions(t, workload("Deployment", "team-a", "w", c.image), rules.Options{})
		if len(found) != 1 || !strings.Contains(found[0].Message, c.want) || found[0].Severity == "critical" {
			t.Errorf("%s: %v %q", c.image, found, notes)
		}
	}
	for _, image := range []string{"nvcr.io/nvidia/k8s/dcgm-exporter:latest", "rayproject/ray:nightly", "quay.io/kubevirt/virt-api@sha256:ab"} {
		found, notes := versions(t, workload("Deployment", "team-a", "w", image), rules.Options{})
		if len(found) != 0 || !strings.Contains(notes, "not judged") {
			t.Errorf("%s: %v %q", image, found, notes)
		}
	}
}

func TestRayCommitTagsAreOneRelease(t *testing.T) {
	m := workload("Deployment", "team-a", "a", "rayproject/ray:2.56.0.9679a5-extra-py313-cu129") +
		workload("Deployment", "team-a", "b", "rayproject/ray:2.56.0-py312")
	found, notes := versions(t, m, rules.Options{})
	if len(found) != 1 || !strings.Contains(found[0].Message, "Ray 2.56.0 (") || notes != "" {
		t.Errorf("%v %q", found, notes)
	}
}
