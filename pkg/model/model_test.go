// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

func TestIsSystemNamespace(t *testing.T) {
	for _, ns := range []string{"kube-system", "kube-public", "kube-node-lease"} {
		if !IsSystemNamespace(ns) {
			t.Errorf("%s should be a system namespace", ns)
		}
	}
	tenant := []string{"default", "kube-team-a", "kubeflow", "kube-", "tenant-a",
		"gpu-operator", "kube-flannel", "openshift-monitoring", "my-openshift"}
	for _, ns := range tenant {
		if IsSystemNamespace(ns) {
			t.Errorf("%s is not a system namespace on every cluster", ns)
		}
	}
	if !IsFlannelNamespace("kube-flannel") || IsFlannelNamespace("flannel") {
		t.Error("flannel namespace match is wrong")
	}
	if !IsOpenShiftNamespace("openshift") || !IsOpenShiftNamespace("openshift-etcd") || IsOpenShiftNamespace("my-openshift") {
		t.Error("openshift namespace match is wrong")
	}
	if !IsGPUOperatorNamespace("gpu-operator") || !IsGPUOperatorNamespace("nvidia-gpu-operator") || IsGPUOperatorNamespace("gpu-operator-lab") {
		t.Error("gpu operator namespace match is wrong")
	}
}

func TestContainersIncludesEphemeral(t *testing.T) {
	spec := map[string]any{
		"containers":          []any{map[string]any{"name": "a"}},
		"initContainers":      []any{map[string]any{"name": "b"}},
		"ephemeralContainers": []any{map[string]any{"name": "c"}},
	}
	if got := len(Containers(spec)); got != 3 {
		t.Fatalf("want 3 containers, got %d", got)
	}
}
