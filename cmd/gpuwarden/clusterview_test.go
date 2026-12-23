// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// What a `--namespace tenant-a` live scan holds once pods and DaemonSets are
// read cluster-wide: the standalone device plugin in kube-system, and GPU pods
// of two tenants.
const clusterViewManifest = `
apiVersion: v1
kind: Namespace
metadata: {name: tenant-a}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-device-plugin, namespace: kube-system}
spec:
  template:
    spec:
      containers: [{name: p}]
      volumes: [{name: c, configMap: {name: cfg}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg, namespace: kube-system}
data:
  config.yaml: "sharing:\n  timeSlicing:\n    resources:\n      - {name: nvidia.com/gpu, replicas: 4}\n"
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a}
spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}
`

func TestNamespaceScanKeepsOnlyTheRequestedTenantsGPUFindings(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	if !rules.NeedsClusterView(rs) {
		t.Fatal("the default catalogue has GPU sharing rules: they need the cluster-wide view")
	}
	res, err := collect.Decode([]byte(clusterViewManifest))
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res, rules.Options{Namespaces: []string{"tenant-a"}})
	if err != nil {
		t.Fatal(err)
	}
	var kept []rules.Finding
	for _, f := range out.Findings {
		if f.RuleID == "GPW-035" {
			kept = append(kept, f)
		}
	}
	if len(kept) != 1 || kept[0].Kind != "DaemonSet" || kept[0].AffectedNamespace != "tenant-a" {
		t.Fatalf("want the one GPW-035 finding for tenant-a, got %+v", kept)
	}
	// The report counts what is in scope, not what was read on the side:
	// the Namespace and its pod, and nothing of kube-system or tenant-b.
	if out.Resources != 2 {
		t.Errorf("Resources = %d, want 2 (namespace and its pod)", out.Resources)
	}
}

func TestPlatformNamespacesFlagTakesCommaListsAndRepeats(t *testing.T) {
	var n nameList
	for _, v := range []string{"kyverno, cert-manager", "kyverno", ",kargo,"} {
		if err := n.Set(v); err != nil {
			t.Fatal(err)
		}
	}
	got := n.list()
	if len(got) != 3 || got[0] != "cert-manager" || got[1] != "kargo" || got[2] != "kyverno" {
		t.Errorf("list = %v", got)
	}
}
