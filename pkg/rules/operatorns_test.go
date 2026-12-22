// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// operatorIn builds a GPU operator in namespace ns with the device plugin
// config keys given, a ClusterPolicy default, and GPU pods of two tenants.
// owned makes the plugin DaemonSet an operand of the ClusterPolicy.
func operatorIn(ns, def string, owned bool, keys string) string {
	owner := ""
	if owned {
		owner = ", ownerReferences: [{apiVersion: nvidia.com/v1, kind: ClusterPolicy, name: policy, uid: u1, controller: true}]"
	}
	defLine := ""
	if def != "" {
		defLine = ", default: " + def
	}
	return `apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: policy, uid: u1}
spec: {devicePlugin: {config: {name: plugin-config` + defLine + `}}}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-device-plugin-daemonset, namespace: ` + ns + owner + `}
spec: {template: {spec: {containers: [{name: p}]}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: ` + ns + `}
data:
` + keys + `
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
}

const (
	sliced = "  sliced: |\n    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n          - {name: nvidia.com/gpu, replicas: 4}\n"
	whole  = "  whole: |\n    version: v1\n    flags: {migStrategy: none}\n"
)

// The operator can live in a namespace with any name. The ClusterPolicy
// reports it in status.namespace, so the namespace is a platform namespace
// and its ConfigMap is read.
func TestOperatorInAnyNamespaceIsRead(t *testing.T) {
	got := run(t, "GPW-035", withStatusNS(operatorIn("nvidia", "sliced", true, sliced), "nvidia"), rules.Options{})
	if len(got) != 2 || got[0].Kind != "ClusterPolicy" {
		t.Fatalf("operator in namespace nvidia: %+v", got)
	}
	// The namespace is a platform namespace, not a tenant one.
	for _, f := range got {
		if f.AffectedNamespace == "nvidia" {
			t.Errorf("operator namespace counted as a tenant: %+v", f)
		}
	}
}

// withStatusNS adds status.namespace to the ClusterPolicy of operatorIn.
func withStatusNS(manifest, ns string) string {
	return strings.Replace(manifest, "metadata: {name: policy, uid: u1}", "metadata: {name: policy, uid: u1}\nstatus: {namespace: "+ns+"}", 1)
}

// Tenants write the ownerReferences of their own objects, so an owner
// reference to a real ClusterPolicy (same name and uid) must not make a
// namespace a platform namespace.
func TestOperatorNamespaceNeedsProof(t *testing.T) {
	// Unowned DaemonSet in a namespace of an unusual name: tenant ConfigMap.
	if got := run(t, "GPW-035", operatorIn("nvidia", "sliced", false, sliced), rules.Options{}); len(got) != 0 {
		t.Errorf("unproven namespace was read: %+v", got)
	}
	// A forged but perfectly matching ownerReference is not proof either.
	if got := run(t, "GPW-035", operatorIn("nvidia", "sliced", true, sliced), rules.Options{}); len(got) != 0 {
		t.Errorf("a forged owner reference exempted the namespace: %+v", got)
	}
}

// A tenant namespace with a forged owner reference stays in the scan and its
// workloads are still evaluated.
func TestForgedOwnerReferenceDoesNotSkipNamespace(t *testing.T) {
	manifest := `apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: policy, uid: u1}
spec: {}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: evil, namespace: tenant-x, ownerReferences: [{apiVersion: nvidia.com/v1, kind: ClusterPolicy, name: policy, uid: u1, controller: true}]}
spec: {template: {spec: {containers: [{name: c, securityContext: {privileged: true}}]}}}
`
	res := decode(t, manifest)
	if len(res) == 0 {
		t.Fatal("namespace with a forged ClusterPolicy owner reference was skipped")
	}
}

func TestOperatorNamespaceFromPlatformNamespaces(t *testing.T) {
	manifest := operatorIn("nvidia", "sliced", false, sliced)
	got := run(t, "GPW-035", manifest, rules.Options{PlatformNamespaces: []string{"nvidia"}})
	if len(got) != 2 {
		t.Errorf("declared operator namespace: %+v", got)
	}
}

func TestOperatorNamespaceFromClusterPolicyStatus(t *testing.T) {
	manifest := strings.Replace(operatorIn("nvidia", "sliced", false, sliced), "metadata: {name: policy, uid: u1}", "metadata: {name: policy, uid: u1}\nstatus: {namespace: nvidia}", 1)
	if got := run(t, "GPW-035", manifest, rules.Options{}); len(got) != 2 {
		t.Errorf("namespace from ClusterPolicy status: %+v", got)
	}
}

// Only the key the ClusterPolicy default, or a node label, selects is in force.
func TestSharingConfigKeyInForce(t *testing.T) {
	keys := sliced + whole
	if got := run(t, "GPW-035", operatorIn("gpu-operator", "whole", true, keys), rules.Options{}); len(got) != 0 {
		t.Errorf("a key nobody selects was read: %+v", got)
	}
	if got := run(t, "GPW-035", operatorIn("gpu-operator", "sliced", true, keys), rules.Options{}); len(got) != 2 {
		t.Errorf("default key not read: %+v", got)
	}
	// A node label selects the sliced key although the default is whole.
	node := "---\napiVersion: v1\nkind: Node\nmetadata: {name: n1, labels: {nvidia.com/device-plugin.config: sliced}}\n"
	got := run(t, "GPW-035", operatorIn("gpu-operator", "whole", true, keys)+node, rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "key sliced") {
		t.Errorf("node label key not read: %+v", got)
	}
}

func TestSharingConfigKeyUnknownFallsBackAndSaysSo(t *testing.T) {
	keys := sliced + whole
	got := run(t, "GPW-035", operatorIn("gpu-operator", "", true, keys), rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "every key is assumed in force") {
		t.Fatalf("no default: %+v", got)
	}
	// A default that names a key the ConfigMap lacks selects nothing.
	got = run(t, "GPW-035", operatorIn("gpu-operator", "missing", true, keys), rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "every key is assumed in force") {
		t.Errorf("default names a missing key: %+v", got)
	}
	// One key: nothing to guess, no note.
	got = run(t, "GPW-035", operatorIn("gpu-operator", "", true, sliced), rules.Options{})
	if len(got) != 2 || strings.Contains(got[0].Message, "assumed in force") {
		t.Errorf("single key: %+v", got)
	}
}
