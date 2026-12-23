// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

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
		{name: "no nodeName, no node offers it", res: "nvidia.com/mig-2g.10gb", input: gpu + other, live: true, want: 1},
		{name: "named node was not read", node: "n3", res: "nvidia.com/mig-1g.5gb", input: gpu + other, live: true},
		{name: "node without status says nothing", node: "n1", res: "nvidia.com/gpu", input: "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\n---\n"},
		{name: "renamed, offered by a live node", node: "n1", res: "nvidia.com/gpu.a100", input: offering("n1", `nvidia.com/gpu.a100: "8"`), live: true},
		{name: "a node in a file cannot make a name up", node: "n1", res: "nvidia.com/mig-none", input: offering("n1", `nvidia.com/mig-none: "1"`), want: 1},

		{name: "renamed by a sharing config", res: "example.com/slice", input: config(", rename: example.com/slice")},
		{name: "renamed under nvidia.com", res: "nvidia.com/gpu.slice", input: config(", rename: nvidia.com/gpu.slice")},
		{name: "renamed, node offers it", node: "n1", res: "example.com/slice", input: config(", rename: example.com/slice") + offering("n1", `example.com/slice: "8"`), live: true},
		{name: "renamed, node does not offer it", node: "n1", res: "example.com/slice", input: config(", rename: example.com/slice") + gpu, live: true, want: 1},
		{name: "a class in a file cannot make a name up", node: "n1", res: "nvidia.com/mig-none", input: strings.Replace(dra, "nvidia.com/gpu}", "nvidia.com/mig-none}", 1), want: 1},
		{name: "extended resource backed by DRA", node: "n1", res: "nvidia.com/gpu", input: dra + offering("n1", `pods: "10"`), live: true},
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
