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

// reqPod is a pod that sets NVIDIA_VISIBLE_DEVICES and asks for one of res.
func reqPod(node, res, quantity string) string {
	if node != "" {
		node = "  nodeName: " + node + "\n"
	}
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n" + node +
		"  runtimeClassName: nvidia\n  containers:\n  - name: c\n    env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]\n" +
		"    resources: {limits: {" + res + ": \"" + quantity + "\"}}\n---\n"
}

func offering(name, allocatable string) string {
	return "apiVersion: v1\nkind: Node\nmetadata: {name: " + name + "}\nstatus: {allocatable: {cpu: \"8\", " + allocatable + "}}\n---\n"
}

// A request silences GPW-009 and GPW-047 only when the device plugin can have
// published the name. The kubelet drops an extended resource its node does not
// have, so with nodeName a made-up name starts and costs nothing.
func TestMadeUpGPUResourceIsNotARequest(t *testing.T) {
	gpu := offering("n1", `nvidia.com/gpu: "8"`)
	other := offering("n2", `nvidia.com/mig-1g.5gb: "7"`)
	config := func(rename string) string {
		return "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: cluster-policy}\nspec: {devicePlugin: {config: {name: c, default: any}}}\n---\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: gpu-operator}\ndata:\n  any: |\n    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n        - {name: nvidia.com/gpu, replicas: 4" + rename + "}\n---\n"
	}
	dra := "apiVersion: resource.k8s.io/v1\nkind: DeviceClass\nmetadata: {name: gpu.nvidia.com}\nspec: {extendedResourceName: nvidia.com/gpu}\n---\n"
	tests := []struct {
		name, node, res, quantity, input string
		live                             bool
		want                             int
	}{
		{name: "made-up MIG name", node: "n1", res: "nvidia.com/mig-none", want: 1},
		{name: "made-up MIG name, no nodeName", res: "nvidia.com/mig-none", want: 1},
		{name: "made-up gpu suffix", node: "n1", res: "nvidia.com/gpu.none", want: 1},
		{name: "zero", node: "n1", res: "nvidia.com/gpu", quantity: "0", input: gpu, live: true, want: 1},
		{name: "AMD does not buy an NVIDIA GPU", node: "n1", res: "amd.com/gpu", want: 1},
		{name: "made-up Intel name", node: "n1", res: "gpu.intel.com/none", want: 1},

		{name: "gpu", res: "nvidia.com/gpu"},
		{name: "shared", res: "nvidia.com/gpu.shared"},
		{name: "MIG", res: "nvidia.com/mig-1g.5gb"},
		{name: "MIG with media extensions", res: "nvidia.com/mig-1g.10gb.me"},
		{name: "MIG with all media extensions", res: "nvidia.com/mig-1g.24gb.me.all"},
		{name: "MIG without media extensions", res: "nvidia.com/mig-1g.24gb-me"},
		{name: "MIG with graphics", res: "nvidia.com/mig-4g.96gb.gfx"},
		{name: "MIG compute instance", res: "nvidia.com/mig-1c.2g.10gb"},
		{name: "shared MIG", res: "nvidia.com/mig-1g.5gb.shared"},

		{name: "node offers it", node: "n1", res: "nvidia.com/gpu", input: gpu, live: true},
		{name: "node offers none of it, but it is all in use", node: "n1", res: "nvidia.com/gpu", input: offering("n1", `nvidia.com/gpu: "0"`), live: true},
		{name: "named node does not offer it", node: "n1", res: "nvidia.com/mig-1g.5gb", input: gpu + other, live: true, want: 1},
		{name: "named node does not offer it, files", node: "n1", res: "nvidia.com/mig-1g.5gb", input: gpu + other, want: 1},
		{name: "no nodeName, some node offers it", res: "nvidia.com/mig-1g.5gb", input: gpu + other, live: true},
		// The scheduler places it only once a node offers it, for example when
		// a pool that is scaled to zero grows.
		{name: "no nodeName, no node offers it", res: "nvidia.com/mig-2g.10gb", input: gpu + other, live: true},
		{name: "scaled to zero", res: "nvidia.com/gpu", input: offering("cpu1", `pods: "10"`), live: true},
		{name: "made-up name, no nodeName, live", res: "nvidia.com/mig-none", input: gpu, live: true, want: 1},
		{name: "live node offers AMD", node: "n1", res: "amd.com/gpu", input: offering("n1", `amd.com/gpu: "8"`), live: true, want: 1},
		{name: "vgpu offered by a live node", node: "n1", res: "nvidia.com/vgpu", input: offering("n1", `nvidia.com/vgpu: "8"`), live: true},
		{name: "pgpu offered by a live node", node: "n1", res: "nvidia.com/pgpu", input: offering("n1", `nvidia.com/pgpu: "1"`), live: true},
		{name: "a100 offered by a live node", res: "nvidia.com/a100", input: offering("n1", `nvidia.com/a100: "8"`), live: true},
		{name: "passthrough model offered by a live node", node: "n1", res: "nvidia.com/GA102GL_A10", input: offering("n1", `nvidia.com/GA102GL_A10: "1"`), live: true},
		{name: "a NIC is not a GPU", node: "n1", res: "nvidia.com/rdma_shared_device_a", input: offering("n1", `nvidia.com/rdma_shared_device_a: "8"`), live: true, want: 1},
		{name: "vgpu in a file proves nothing", node: "n1", res: "nvidia.com/vgpu", input: offering("n1", `nvidia.com/vgpu: "8"`), want: 1},
		{name: "DRA class resource", res: "deviceclass.resource.kubernetes.io/gpu.nvidia.com"},
		{name: "named node was not read", node: "n3", res: "nvidia.com/mig-1g.5gb", input: gpu + other, live: true},
		{name: "node without status says nothing", node: "n1", res: "nvidia.com/gpu", input: "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\n---\n"},
		{name: "renamed, offered by a live node", node: "n1", res: "nvidia.com/gpu.a100", input: offering("n1", `nvidia.com/gpu.a100: "8"`), live: true},
		{name: "a node in a file cannot make a name up", node: "n1", res: "nvidia.com/mig-none", input: offering("n1", `nvidia.com/mig-none: "1"`), want: 1},

		{name: "renamed by a sharing config", res: "example.com/slice", input: config(", rename: example.com/slice")},
		{name: "renamed under nvidia.com", res: "nvidia.com/gpu.slice", input: config(", rename: nvidia.com/gpu.slice")},
		{name: "renamed, node offers it", node: "n1", res: "example.com/slice", input: config(", rename: example.com/slice") + offering("n1", `example.com/slice: "8"`), live: true},
		{name: "renamed, node does not offer it", node: "n1", res: "example.com/slice", input: config(", rename: example.com/slice") + gpu, live: true, want: 1},
		{name: "a class in a file cannot make a name up", node: "n1", res: "nvidia.com/mig-none", input: strings.Replace(dra, "nvidia.com/gpu}", "nvidia.com/mig-none}", 1), want: 1},
		{name: "extended resource backed by DRA", res: "nvidia.com/gpu", input: dra + offering("n1", `pods: "10"`), live: true},
		// With nodeName the scheduler, which makes the claim, is skipped.
		{name: "DRA, bound without a claim", node: "n1", res: "nvidia.com/gpu", input: dra + offering("n1", `pods: "10"`), live: true, want: 1},
		{name: "DRA class resource, bound without a claim", node: "n1", res: "deviceclass.resource.kubernetes.io/gpu.nvidia.com", input: offering("n1", `pods: "10"`), live: true, want: 1},
		{name: "HAMi", node: "n1", res: `nvidia.com/gpumem: "3000", nvidia.com/gpu`, input: gpu, live: true},
	}
	rc := "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: nvidia}\nhandler: nvidia\n---\n"
	for _, tt := range tests {
		quantity := tt.quantity
		if quantity == "" {
			quantity = "1"
		}
		for _, id := range []string{"GPW-009", "GPW-047"} {
			t.Run(id+"/"+tt.name, func(t *testing.T) {
				got := run(t, id, reqPod(tt.node, tt.res, quantity)+rc+tt.input, rules.Options{FromCluster: tt.live})
				if len(got) != tt.want {
					t.Fatalf("want %d findings, got %+v", tt.want, got)
				}
			})
		}
	}
}

// The note about a name that did not count stays out of the fingerprint.
func TestRejectedGPUResourceIsNamed(t *testing.T) {
	got := run(t, "GPW-009", reqPod("n1", "nvidia.com/mig-none", "1"), rules.Options{})
	if len(got) != 1 || !strings.Contains(got[0].Message, "nvidia.com/mig-none") {
		t.Fatalf("message must name the resource: %+v", got)
	}
	const plain = "container c sets NVIDIA_VISIBLE_DEVICES=all without requesting a GPU resource"
	if got[0].Key != plain {
		t.Errorf("key = %q, want the message of a pod that asks for nothing", got[0].Key)
	}
}

func mountPod(kind, volume, mount string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a}
spec:
  volumes: [{name: d, %s}]
  %s:
  - name: c
    resources: {limits: {nvidia.com/gpu: 1}}
    volumeMounts: [{name: d, %s}]
---
`, volume, kind, mount)
}

// NVIDIA's toolkit can read the device list from mounts of /dev/null below
// /var/run/nvidia-container-devices, and they win over the variable. A pod
// spec has no business there, with or without a GPU request.
func TestDeviceListMount(t *testing.T) {
	const null, root = "hostPath: {path: /dev/null}", "/var/run/nvidia-container-devices"
	at := func(p string) string { return "mountPath: " + p }
	tests := []struct {
		name, kind, volume, mount, says string
		want                            int
	}{
		{name: "all", volume: null, mount: at(root + "/all"), says: "every GPU", want: 1},
		{name: "index", volume: null, mount: at(root + "/0"), want: 1},
		{name: "uuid", volume: null, mount: at(root + "/GPU-b1028956-cfa2-0990-bf4a-5da9abb51763"), want: 1},
		{name: "trailing slashes", volume: "hostPath: {path: /dev/null/}", mount: at(root + "//all/"), want: 1},
		{name: "dot segments", volume: "hostPath: {path: //dev/./null}", mount: at("/var/run/x/../nvidia-container-devices/all"), want: 1},
		{name: "relative mount path", volume: null, mount: at("var/run/nvidia-container-devices/all"), want: 1},
		{name: "no separator after the root", volume: null, mount: at(root + "all"), want: 1},
		{name: "CDI form", volume: null, mount: at(root + "/cdi/nvidia.com/gpu/all"), says: "CDI", want: 1},
		{name: "IMEX form", volume: null, mount: at(root + "/imex/0"), says: "IMEX", want: 1},
		{name: "init container", kind: "initContainers", volume: null, mount: at(root + "/all"), want: 1},
		{name: "ephemeral container", kind: "ephemeralContainers", volume: null, mount: at(root + "/all"), want: 1},
		{name: "another host path may be a link to /dev/null", volume: "hostPath: {path: /lib/systemd/system/x.service}", mount: at(root + "/all"), says: "link", want: 1},

		// The kubelet and the runtimes hand the path on as written.
		{name: "the /run spelling is not read", volume: null, mount: at("/run/nvidia-container-devices/all")},
		{name: "the root itself names no device", volume: null, mount: at(root + "/")},
		{name: "elsewhere", volume: null, mount: at("/var/run/other/all")},
		// A subPath is mounted from a kubelet directory, not from /dev/null.
		{name: "subPath", volume: "hostPath: {path: /dev}", mount: at(root+"/all") + ", subPath: \"null\""},
		{name: "subPathExpr", volume: "hostPath: {path: /dev}", mount: at(root+"/all") + ", subPathExpr: \"null\""},
		{name: "emptyDir", volume: "emptyDir: {}", mount: at(root + "/all")},
		{name: "ConfigMap", volume: "configMap: {name: x}", mount: at(root + "/all")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kind := tt.kind
			if kind == "" {
				kind = "containers"
			}
			got := run(t, "GPW-009", mountPod(kind, tt.volume, tt.mount), rules.Options{})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			if tt.want > 0 && !strings.Contains(got[0].Message, tt.says) {
				t.Errorf("want %q in %q", tt.says, got[0].Message)
			}
		})
	}
}

// The variable and a mount are two ways in, and each is reported.
func TestDeviceListMountAndVariable(t *testing.T) {
	m := mountPod("containers", "hostPath: {path: /dev/null}", "mountPath: /var/run/nvidia-container-devices/all")
	m = strings.Replace(m, "resources: {limits: {nvidia.com/gpu: 1}}", "env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]", 1)
	if got := run(t, "GPW-009", m, rules.Options{}); len(got) != 2 {
		t.Fatalf("want 2 findings, got %+v", got)
	}
	// Odd input must not break the check.
	for _, spec := range []string{"{}", "{containers: [x]}", "{volumes: [x], containers: [{volumeMounts: [x, {name: d}]}]}"} {
		if got := run(t, "GPW-009", "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: t}\nspec: "+spec+"\n", rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", spec, got)
		}
	}
}

// A tenant can run a DaemonSet with the plugin's name and mount its own config.
// What it names must not excuse anything.
func TestPlantedSharingConfigDoesNotSilence(t *testing.T) {
	plugin := func(ns, rename string) string {
		return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: nvidia-device-plugin, namespace: " + ns + "}\n" +
			"spec: {template: {spec: {containers: [{name: c}], volumes: [{name: v, configMap: {name: c}}]}}}\n---\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: " + ns + "}\ndata:\n  any: |\n    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n        - {name: nvidia.com/gpu, replicas: 4, rename: " + rename + "}\n---\n"
	}
	rc := "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: nvidia}\nhandler: nvidia\n---\n"
	node := offering("n1", `example.com/slice: "8"`)
	for _, tc := range []struct {
		name, res, input string
		want             int
	}{
		{"tenant, rename cpu", "cpu", plugin("tenant-a", "cpu") + node, 1},
		{"platform, rename cpu", "cpu", plugin("kube-system", "cpu") + node, 1},
		{"tenant, extended name", "example.com/slice", plugin("tenant-a", "example.com/slice") + node, 1},
		{"platform, extended name", "example.com/slice", plugin("kube-system", "example.com/slice") + node, 0},
	} {
		for _, id := range []string{"GPW-009", "GPW-047"} {
			for _, live := range []bool{false, true} {
				got := run(t, id, reqPod("n1", tc.res, "1")+rc+tc.input, rules.Options{FromCluster: live})
				if len(got) != tc.want {
					t.Errorf("%s %s live=%v: want %d, got %+v", id, tc.name, live, tc.want, got)
				}
			}
		}
	}
}

func gpuNotes(t *testing.T, id, manifest string, o rules.Options) string {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range rules.AllSkips(rs, res, o) {
		if s.RuleID == id && s.Reason == rules.SkipNotJudged {
			out = append(out, s.Detail)
		}
	}
	return strings.Join(out, "; ")
}

func TestUnreadNodeIsNotJudged(t *testing.T) {
	for _, id := range []string{"GPW-009", "GPW-047"} {
		rc := "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: nvidia}\nhandler: nvidia\n---\n"
		unread := reqPod("n3", "nvidia.com/gpu", "1") + rc + offering("n1", `nvidia.com/gpu: "8"`)
		if got := gpuNotes(t, id, unread, rules.Options{FromCluster: true}); !strings.Contains(got, "tenant-a/Pod/a") {
			t.Errorf("%s: want a not-judged note naming the pod, got %q", id, got)
		}
		read := reqPod("n1", "nvidia.com/gpu", "1") + rc + offering("n1", `nvidia.com/gpu: "8"`)
		if got := gpuNotes(t, id, read, rules.Options{FromCluster: true}); got != "" {
			t.Errorf("%s: note for a node that was read: %q", id, got)
		}
	}
}

// NVIDIA_VISIBLE_DEVICES can come from a ConfigMap or from the pod itself.
func TestVisibleDevicesByReference(t *testing.T) {
	cm := func(name, data string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: " + name + ", namespace: tenant-a}\ndata: {" + data + "}\n---\n"
	}
	pod := func(meta, container string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a" + meta + "}\nspec:\n  containers:\n  - {name: c, " + container + "}\n---\n"
	}
	ref := func(from string) string { return "env: [{name: NVIDIA_VISIBLE_DEVICES, valueFrom: " + from + "}]" }
	key := func(k string) string { return ref("{configMapKeyRef: {name: x, key: " + k + "}}") }
	all := cm("x", `gpus: secretvalue, none: none, NVIDIA_VISIBLE_DEVICES: secretvalue, VISIBLE_DEVICES: "0"`)
	off := cm("y", "NVIDIA_VISIBLE_DEVICES: void")
	tests := []struct {
		name, manifest string
		want           int
		note           bool
	}{
		{name: "configMapKeyRef", manifest: pod("", key("gpus")) + all, want: 1},
		{name: "configMapKeyRef says none", manifest: pod("", key("none")) + all},
		{name: "key missing", manifest: pod("", key("absent")) + all},
		{name: "ConfigMap not in the input", manifest: pod("", key("gpus")), note: true},
		{name: "secretKeyRef", manifest: pod("", ref("{secretKeyRef: {name: s, key: k}}")), note: true},
		{name: "resourceFieldRef", manifest: pod("", ref("{resourceFieldRef: {resource: limits.cpu}}")), note: true},
		{name: "annotation", manifest: pod(`, annotations: {g: all}`, ref(`{fieldRef: {fieldPath: "metadata.annotations['g']"}}`)), want: 1},
		{name: "label says none", manifest: pod(`, labels: {g: none}`, ref(`{fieldRef: {fieldPath: "metadata.labels['g']"}}`))},
		{name: "missing annotation", manifest: pod("", ref(`{fieldRef: {fieldPath: "metadata.annotations['g']"}}`))},
		{name: "pod IP", manifest: pod("", ref("{fieldRef: {fieldPath: status.podIP}}")), note: true},
		{name: "envFrom", manifest: pod("", "envFrom: [{configMapRef: {name: x}}]") + all, want: 1},
		{name: "envFrom with prefix", manifest: pod("", "envFrom: [{prefix: NVIDIA_, configMapRef: {name: x}}]") + all, want: 1},
		{name: "envFrom with another prefix", manifest: pod("", "envFrom: [{prefix: APP_, configMapRef: {name: x}}]") + all},
		{name: "the later envFrom wins", manifest: pod("", "envFrom: [{configMapRef: {name: x}}, {configMapRef: {name: y}}]") + all + off},
		{name: "the later envFrom wins, other way", manifest: pod("", "envFrom: [{configMapRef: {name: y}}, {configMapRef: {name: x}}]") + all + off, want: 1},
		{name: "env wins over envFrom", manifest: pod("", "envFrom: [{configMapRef: {name: x}}], env: [{name: NVIDIA_VISIBLE_DEVICES, value: none}]") + all},
		{name: "a secret after it cannot be seen", manifest: pod("", "envFrom: [{configMapRef: {name: x}}, {secretRef: {name: s}}]") + all, want: 1},
		{name: "envFrom secret, ordinary pod", manifest: pod("", "image: nginx, envFrom: [{secretRef: {name: s}}]")},
		{name: "envFrom secret, CUDA image", manifest: pod("", "image: nvcr.io/nvidia/cuda:12, envFrom: [{secretRef: {name: s}}]"), note: true},
		{name: "envFrom ConfigMap not in the input, CUDA image", manifest: pod("", "image: nvcr.io/nvidia/cuda:12, envFrom: [{configMapRef: {name: z}}]"), note: true},
		{name: "with a GPU request", manifest: pod("", key("gpus")+", resources: {limits: {nvidia.com/gpu: 1}}") + all},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, "GPW-009", tt.manifest, rules.Options{})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			for _, f := range got {
				if strings.Contains(f.Message, "secretvalue") {
					t.Errorf("ConfigMap content in the output: %s", f.Message)
				}
			}
			if n := gpuNotes(t, "GPW-009", tt.manifest, rules.Options{}); (n != "") != tt.note {
				t.Errorf("note = %q, want one: %v", n, tt.note)
			}
		})
	}
}

// One container with a GPU used to excuse the whole pod.
func TestRuntimeClassContainersWithoutARequest(t *testing.T) {
	pod := func(sidecar string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  runtimeClassName: nvidia\n  containers:\n" +
			"  - {name: train, resources: {limits: {nvidia.com/gpu: 1}}}\n  - {name: side, " + sidecar + "}\n---\n" +
			"apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: nvidia}\nhandler: nvidia\n---\n"
	}
	for _, quiet := range []string{"image: nginx", "image: docker.io/istio/proxyv2:1", "image: acme/barracuda-agent:1", "image: nvcr.io/nvidia/cuda:12, env: [{name: NVIDIA_VISIBLE_DEVICES, value: void}]"} {
		if got := run(t, "GPW-047", pod(quiet), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", quiet, got)
		}
	}
	for _, loud := range []string{"image: pytorch/pytorch:2.1-cuda12.1", "image: acme/cuda-worker", "image: nvcr.io/nvidia/cuda:12", "image: nginx, env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]"} {
		got := run(t, "GPW-047", pod(loud), rules.Options{})
		if len(got) != 1 || got[0].Severity != "low" || !strings.Contains(got[0].Message, "side") {
			t.Errorf("%s: want one low finding naming the container, got %+v", loud, got)
		}
	}
}

// A live pod the scheduler gave a DRA claim for the resource.
func TestDRAClaimStatusCounts(t *testing.T) {
	m := reqPod("n1", "deviceclass.resource.kubernetes.io/gpu.nvidia.com", "1") + offering("n1", `pods: "10"`)
	m = strings.Replace(m, "---\n", "status: {extendedResourceClaimStatus: {resourceClaimName: x, requestMappings: [{containerName: c, resourceName: deviceclass.resource.kubernetes.io/gpu.nvidia.com, requestName: r}]}}\n---\n", 1)
	if got := run(t, "GPW-009", m, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("with a claim: %+v", got)
	}
	if got := run(t, "GPW-009", m, rules.Options{}); len(got) != 1 {
		t.Errorf("a status in a file says nothing: %+v", got)
	}
}

// The kubelet skips a missing optional reference, so what came before stays.
func TestOptionalReferenceDoesNotHide(t *testing.T) {
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x, namespace: tenant-a}\ndata: {NVIDIA_VISIBLE_DEVICES: all, off: none}\n---\n"
	pod := func(container string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  containers:\n  - {name: c, " + container + "}\n---\n"
	}
	ref := func(from string) string {
		return "{name: NVIDIA_VISIBLE_DEVICES, valueFrom: " + from + "}"
	}
	from := "envFrom: [{configMapRef: {name: x}}], env: ["
	noKey := ref("{configMapKeyRef: {name: x, key: nokey, optional: true}}")
	noMap := ref("{configMapKeyRef: {name: gone, key: k, optional: true}}")
	secret := ref("{secretKeyRef: {name: s, key: k, optional: true}}")
	collected := rules.Options{FromCluster: true}
	refused := rules.Options{FromCluster: true, NotCollected: map[string]bool{"ConfigMap": true}}
	for _, tc := range []struct {
		name, manifest string
		o              rules.Options
		want           int
		note           bool
	}{
		{"missing key, file", pod(from+noKey+"]") + cm, rules.Options{}, 1, false},
		{"missing key, live", pod(from+noKey+"]") + cm, collected, 1, false},
		{"missing map, file", pod(from+noMap+"]") + cm, rules.Options{}, 1, true},
		{"missing map, live", pod(from+noMap+"]") + cm, collected, 1, false},
		{"missing map, not collected", pod(from+noMap+"]") + cm, refused, 1, true},
		{"missing map, nothing before, not collected", pod("env: [" + noMap + "]"), refused, 0, true},
		{"missing map, nothing before, live", pod("env: [" + noMap + "]"), collected, 0, false},
		{"optional secret", pod(from+secret+"]") + cm, collected, 1, false},
		{"optional secret, nothing before", pod("env: [" + secret + "]"), collected, 0, true},
		{"falls back to the earlier entry", pod("env: ["+ref("{configMapKeyRef: {name: x, key: NVIDIA_VISIBLE_DEVICES}}")+", "+noKey+"]") + cm, collected, 1, false},
		{"the earlier entry says none", pod("envFrom: [{configMapRef: {name: x}}], env: [{name: NVIDIA_VISIBLE_DEVICES, value: none}, "+noKey+"]") + cm, collected, 0, false},
		{"a required key decides", pod(from+ref("{configMapKeyRef: {name: x, key: off}}")+"]") + cm, collected, 0, false},
		{"only the own namespace", pod(from+"]") + strings.Replace(cm, "tenant-a", "tenant-b", 1), collected, 0, false},
	} {
		got := run(t, "GPW-009", tc.manifest, tc.o)
		if len(got) != tc.want {
			t.Errorf("%s: want %d, got %+v", tc.name, tc.want, got)
		}
		if n := gpuNotes(t, "GPW-009", tc.manifest, tc.o); tc.note && n == "" {
			t.Errorf("%s: no note", tc.name)
		}
	}
}

// A namespace of the operator's name can be anybody's. A ClusterPolicy or a
// declaration makes its config count.
func TestSharingConfigNeedsMoreThanAName(t *testing.T) {
	cm := func(ns, rename string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: " + ns + "}\ndata:\n  any: |\n    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n        - {name: nvidia.com/gpu, replicas: 4, rename: " + rename + "}\n---\n"
	}
	ds := func(ns string) string {
		return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: nvidia-device-plugin, namespace: " + ns + "}\nspec: {template: {spec: {containers: [{name: c}], volumes: [{name: v, configMap: {name: c}}]}}}\n---\n"
	}
	policy := "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nspec: {devicePlugin: {config: {name: c}}}\n---\n"
	rc := "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: nvidia}\nhandler: nvidia\n---\n"
	const renamed = "example.com/slice"
	pod := reqPod("", renamed, "1") + rc
	for _, tc := range []struct {
		name, input string
		declared    []string
		want        int
	}{
		{"planted in gpu-operator", ds("gpu-operator") + cm("gpu-operator", renamed), nil, 1},
		{"declared", ds("gpu-operator") + cm("gpu-operator", renamed), []string{"gpu-operator"}, 0},
		{"GPU operator install", policy + cm("gpu-operator", renamed), nil, 0},
		{"tenant ConfigMap of the policy's name", policy + cm("tenant-a", renamed), nil, 1},
	} {
		for _, live := range []bool{false, true} {
			for _, id := range []string{"GPW-009", "GPW-047"} {
				o := rules.Options{FromCluster: live, PlatformNamespaces: tc.declared}
				if got := run(t, id, pod+tc.input, o); len(got) != tc.want {
					t.Errorf("%s %s live=%v: want %d, got %+v", id, tc.name, live, tc.want, got)
				}
			}
		}
	}
	// Publishable names need neither.
	plain := reqPod("", "nvidia.com/gpu", "1") + rc + ds("gpu-operator") + cm("gpu-operator", renamed)
	if got := run(t, "GPW-009", plain, rules.Options{}); len(got) != 0 {
		t.Errorf("file scan without ClusterPolicy: %+v", got)
	}
}
