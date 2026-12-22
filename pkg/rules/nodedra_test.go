// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func dra_gpuPod(name, ns, node string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + "}\n" +
		"spec: {nodeName: " + node + ", containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
}

func labelledNode(labels string) string {
	return "apiVersion: v1\nkind: Node\nmetadata:\n  name: n1\n  labels: {" + labels + "}\nstatus: {allocatable: {nvidia.com/gpu: \"4\"}}\n---\n"
}

func TestNodeReplicasWithSeveralTenants(t *testing.T) {
	pods := dra_gpuPod("a", "tenant-a", "n1") + dra_gpuPod("b", "tenant-b", "n1")
	for name, labels := range map[string]string{
		"replicas":         `nvidia.com/gpu.replicas: "4"`,
		"time-slicing":     `nvidia.com/gpu.sharing-strategy: time-slicing`,
		"mps":              `nvidia.com/gpu.sharing-strategy: mps`,
		"both":             `nvidia.com/gpu.replicas: "2", nvidia.com/gpu.sharing-strategy: mps`,
		"replicas as text": `nvidia.com/gpu.replicas: "8"`,
	} {
		got := run(t, "GPW-048", labelledNode(labels)+pods, rules.Options{})
		if len(got) != 2 || got[0].Kind != "Node" || got[0].AffectedNamespace != "tenant-a" || got[1].AffectedNamespace != "tenant-b" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNodeReplicasNegativeCases(t *testing.T) {
	two := dra_gpuPod("a", "tenant-a", "n1") + dra_gpuPod("b", "tenant-b", "n1")
	cases := map[string]string{
		"one replica":          labelledNode(`nvidia.com/gpu.replicas: "1", nvidia.com/gpu.sharing-strategy: none`) + two,
		"no labels":            labelledNode(`a: b`) + two,
		"one tenant":           labelledNode(`nvidia.com/gpu.replicas: "4"`) + dra_gpuPod("a", "tenant-a", "n1") + dra_gpuPod("b", "tenant-a", "n1"),
		"other node":           labelledNode(`nvidia.com/gpu.replicas: "4"`) + dra_gpuPod("a", "tenant-a", "n1") + dra_gpuPod("b", "tenant-b", "n2"),
		"pod without a GPU":    labelledNode(`nvidia.com/gpu.replicas: "4"`) + dra_gpuPod("a", "tenant-a", "n1") + "apiVersion: v1\nkind: Pod\nmetadata: {name: cpu, namespace: tenant-b}\nspec: {nodeName: n1, containers: [{name: c}]}\n",
		"platform namespace":   labelledNode(`nvidia.com/gpu.replicas: "4"`) + dra_gpuPod("a", "tenant-a", "n1") + dra_gpuPod("b", "kube-system", "n1"),
		"unparsable replicas":  labelledNode(`nvidia.com/gpu.replicas: lots`) + two,
		"sharing strategy off": labelledNode(`nvidia.com/gpu.sharing-strategy: none`) + two,
	}
	for name, manifest := range cases {
		if got := run(t, "GPW-048", manifest, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A pod that holds a GPU through DRA counts as a GPU pod on the node.
func TestNodeReplicasCountsDRAPods(t *testing.T) {
	manifest := labelledNode(`nvidia.com/gpu.replicas: "4"`) + dra_gpuPod("a", "tenant-a", "n1") + draClass +
		`apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata: {name: gpu, namespace: tenant-b}
spec: {spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec: {nodeName: n1, containers: [{name: c}], resourceClaims: [{name: g, resourceClaimTemplateName: gpu}]}
`
	if got := run(t, "GPW-048", manifest, rules.Options{}); len(got) != 2 {
		t.Errorf("DRA pod not counted: %+v", got)
	}
}

func TestMIGStatePendingWithTenantPods(t *testing.T) {
	for _, state := range []string{"pending", "failed", "rebooting", "Pending"} {
		manifest := labelledNode(`nvidia.com/mig.config: all-1g.5gb, nvidia.com/mig.config.state: `+state) + dra_gpuPod("a", "tenant-a", "n1")
		got := run(t, "GPW-049", manifest, rules.Options{})
		if len(got) != 1 || got[0].AffectedNamespace != "tenant-a" || !strings.Contains(got[0].Message, "all-1g.5gb") {
			t.Errorf("%s: %+v", state, got)
		}
	}
}

func TestMIGStateNegativeCases(t *testing.T) {
	cases := map[string]string{
		"success":      labelledNode(`nvidia.com/mig.config.state: success`) + dra_gpuPod("a", "tenant-a", "n1"),
		"no state":     labelledNode(`nvidia.com/mig.config: all-1g.5gb`) + dra_gpuPod("a", "tenant-a", "n1"),
		"no tenants":   labelledNode(`nvidia.com/mig.config.state: failed`),
		"system only":  labelledNode(`nvidia.com/mig.config.state: failed`) + dra_gpuPod("a", "kube-system", "n1"),
		"other node":   labelledNode(`nvidia.com/mig.config.state: failed`) + dra_gpuPod("a", "tenant-a", "n2"),
		"success text": labelledNode(`nvidia.com/mig.config.state: SUCCESS`) + dra_gpuPod("a", "tenant-a", "n1"),
	}
	for name, manifest := range cases {
		if got := run(t, "GPW-049", manifest, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

const draClass = `apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata: {name: gpu.nvidia.com}
spec: {selectors: [{cel: {expression: "device.driver == 'gpu.nvidia.com'"}}]}
---
`

const draTenant = draClass + `apiVersion: v1
kind: Namespace
metadata: {name: tenant-a}
---
apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata: {name: gpu, namespace: tenant-a}
spec: {spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: tenant-a}
spec: {containers: [{name: c}], resourceClaims: [{name: g, resourceClaimTemplateName: gpu}]}
---
`

func dra_quota(hard string) string {
	return "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: tenant-a}\nspec: {hard: {" + hard + "}}\n---\n"
}

func TestDRAQuota(t *testing.T) {
	got := run(t, "GPW-050", draTenant+dra_quota(`requests.nvidia.com/gpu: "2"`), rules.Options{})
	if len(got) != 1 || got[0].Kind != "Namespace" || got[0].Severity != "high" || !strings.Contains(got[0].Message, "gpu.nvidia.com") {
		t.Fatalf("dra_quota without a DRA entry: %+v", got)
	}
	// No dra_quota at all is reported too: nothing caps the claims.
	if got := run(t, "GPW-050", draTenant, rules.Options{}); len(got) != 1 {
		t.Errorf("no dra_quota: %+v", got)
	}
	for name, hard := range map[string]string{
		"per class":      `gpu.nvidia.com.deviceclass.resource.k8s.io/devices: "2"`,
		"claims count":   `count/resourceclaims.resource.k8s.io: "4"`,
		"requests. form": `requests.gpu.nvidia.com.deviceclass.resource.k8s.io/devices: "2"`,
	} {
		if got := run(t, "GPW-050", draTenant+dra_quota(hard), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestDRAQuotaNeedsAGPUClassAndAGPUUser(t *testing.T) {
	noClass := strings.Replace(draTenant, draClass, "", 1)
	if got := run(t, "GPW-050", noClass, rules.Options{}); len(got) != 0 {
		t.Errorf("no DeviceClass: %+v", got)
	}
	other := strings.Replace(draTenant, "gpu.nvidia.com", "nic.example.com", -1)
	if got := run(t, "GPW-050", other, rules.Options{}); len(got) != 0 {
		t.Errorf("class of another driver: %+v", got)
	}
	idle := draClass + "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n"
	if got := run(t, "GPW-050", idle, rules.Options{}); len(got) != 0 {
		t.Errorf("namespace without GPU users: %+v", got)
	}
	// Declared platform namespaces are not tenants.
	if got := run(t, "GPW-050", draTenant, rules.Options{PlatformNamespaces: []string{"tenant-a"}}); len(got) != 0 {
		t.Errorf("platform namespace: %+v", got)
	}
}

func TestDRAAdminAccess(t *testing.T) {
	claim := func(ns, adminAt string) string {
		return "apiVersion: resource.k8s.io/v1\nkind: ResourceClaim\nmetadata: {name: c, namespace: " + ns + "}\n" +
			"spec: {devices: {requests: [{name: g, " + adminAt + "}]}}\n"
	}
	for name, manifest := range map[string]string{
		"on the request":  claim("tenant-a", "deviceClassName: gpu.nvidia.com, adminAccess: true"),
		"under exactly":   claim("tenant-a", "exactly: {deviceClassName: gpu.nvidia.com, adminAccess: true}"),
		"first available": claim("tenant-a", "firstAvailable: [{name: x, deviceClassName: gpu.nvidia.com, adminAccess: true}]"),
		"template":        "apiVersion: resource.k8s.io/v1\nkind: ResourceClaimTemplate\nmetadata: {name: c, namespace: tenant-a}\nspec: {spec: {devices: {requests: [{name: g, exactly: {adminAccess: true}}]}}}\n",
		"namespace label": "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a, labels: {resource.kubernetes.io/admin-access: \"true\"}}\n",
	} {
		got := run(t, "GPW-051", manifest, rules.Options{})
		if len(got) != 1 || got[0].Severity != "critical" {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, manifest := range map[string]string{
		"false":                claim("tenant-a", "exactly: {deviceClassName: gpu.nvidia.com, adminAccess: false}"),
		"absent":               claim("tenant-a", "exactly: {deviceClassName: gpu.nvidia.com}"),
		"platform namespace":   claim("kube-system", "exactly: {adminAccess: true}"),
		"label on kube-system": "apiVersion: v1\nkind: Namespace\nmetadata: {name: kube-system, labels: {resource.kubernetes.io/admin-access: \"true\"}}\n",
		"label false":          "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a, labels: {resource.kubernetes.io/admin-access: \"false\"}}\n",
	} {
		if got := run(t, "GPW-051", manifest, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A declared platform namespace (a DRA driver) may hold adminAccess claims.
	declared := claim("dra-driver", "exactly: {adminAccess: true}")
	if got := run(t, "GPW-051", declared, rules.Options{PlatformNamespaces: []string{"dra-driver"}}); len(got) != 0 {
		t.Errorf("declared platform namespace: %+v", got)
	}
}

// DRA pods count as GPU users for the cross tenant rules, and a pod that holds
// a GPU through DRA is not an NVIDIA_VISIBLE_DEVICES bypass (GPW-009).
func TestDRAPodsCountAsGPUTenants(t *testing.T) {
	dra := func(ns string) string {
		return `apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata: {name: gpu, namespace: ` + ns + `}
spec: {spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ` + ns + `}
spec:
  containers: [{name: c, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {claims: [{name: g}]}}]
  resourceClaims: [{name: g, resourceClaimTemplateName: gpu}]
---
`
	}
	manifest := withConfig(timeSliced)
	manifest = strings.Replace(manifest, "kind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}", "kind: Namespace\nmetadata: {name: tenant-a}", 1)
	manifest = strings.Replace(manifest, "kind: Pod\nmetadata: {name: b, namespace: tenant-b}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}", "kind: Namespace\nmetadata: {name: tenant-b}", 1)
	manifest += "---\n" + draClass + dra("tenant-a") + dra("tenant-b")
	if got := run(t, "GPW-035", manifest, rules.Options{}); len(got) != 2 {
		t.Errorf("GPW-035 with DRA tenants: %+v", got)
	}
	if got := run(t, "GPW-009", manifest, rules.Options{}); len(got) != 0 {
		t.Errorf("GPW-009 on DRA pods: %+v", got)
	}
}

// Only the container that names the GPU claim in its own resources.claims is
// exempt from GPW-009. A GPU claim on the pod proves nothing for the others.
func TestDRAClaimExemptsOnlyTheContainerThatUsesIt(t *testing.T) {
	manifest := draClass + `---
apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata: {name: gpu, namespace: t}
spec: {spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: t}
spec:
  containers:
    - {name: bound, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {claims: [{name: g}]}}
    - {name: sneaky, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]}
    - {name: other-claim, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}], resources: {claims: [{name: unknown}]}}
  resourceClaims: [{name: g, resourceClaimTemplateName: gpu}]
`
	got := run(t, "GPW-009", manifest, rules.Options{})
	var hit string
	for _, f := range got {
		hit += f.Message + "\n"
	}
	if strings.Contains(hit, "container bound ") || !strings.Contains(hit, "container sneaky ") || !strings.Contains(hit, "container other-claim ") {
		t.Errorf("GPW-009 per container, got:\n%s", hit)
	}
}
