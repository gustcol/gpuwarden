// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// gpuCluster is a GPU operator whose ClusterPolicy points at a ConfigMap, plus
// GPU pods in two tenant namespaces. The plugin DaemonSet makes gpu-operator a
// platform namespace. %CONFIG% is the plugin config text.
const gpuCluster = `
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: policy}
spec: {devicePlugin: {config: {name: plugin-config, default: any}}}
---
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-device-plugin-daemonset, namespace: gpu-operator, labels: {app.kubernetes.io/part-of: gpu-operator}}
spec:
  template:
    spec: {containers: [{name: p}]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: gpu-operator}
data:
  any: |
%CONFIG%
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

func withConfig(config string) string {
	var lines []string
	for _, l := range strings.Split(strings.Trim(config, "\n"), "\n") {
		lines = append(lines, "    "+l)
	}
	return strings.Replace(gpuCluster, "%CONFIG%", strings.Join(lines, "\n"), 1)
}

const timeSliced = `
version: v1
sharing:
  timeSlicing:
    resources:
      - {name: nvidia.com/gpu, replicas: 4}
`

func TestTimeSlicingWithSeveralGPUTenants(t *testing.T) {
	got := run(t, "GPW-035", withConfig(timeSliced), rules.Options{})
	if len(got) != 2 {
		t.Fatalf("want one finding per GPU tenant namespace, got %+v", got)
	}
	if got[0].Kind != "ClusterPolicy" || got[0].AffectedNamespace != "tenant-a" || got[1].AffectedNamespace != "tenant-b" {
		t.Errorf("unexpected findings: %+v", got)
	}
	// Time-sliced and not renamed: GPW-037 too. No MPS here.
	if n := len(run(t, "GPW-037", withConfig(timeSliced), rules.Options{})); n != 2 {
		t.Errorf("GPW-037: %d findings", n)
	}
	if n := len(run(t, "GPW-036", withConfig(timeSliced), rules.Options{})); n != 0 {
		t.Errorf("GPW-036 on a time-slicing config: %d findings", n)
	}
}

func TestMPSIsItsOwnRule(t *testing.T) {
	config := strings.Replace(timeSliced, "timeSlicing", "mps", 1)
	if n := len(run(t, "GPW-036", withConfig(config), rules.Options{})); n != 2 {
		t.Errorf("GPW-036: %d findings", n)
	}
	if n := len(run(t, "GPW-035", withConfig(config), rules.Options{})); n != 0 {
		t.Errorf("GPW-035 on an MPS config: %d findings", n)
	}
}

func TestSharingNegativeCases(t *testing.T) {
	cases := map[string]string{
		"one replica": strings.Replace(timeSliced, "replicas: 4", "replicas: 1", 1),
		"no sharing":  "version: v1\nflags: {migStrategy: single}\n",
		"not yaml":    "{{{ nonsense",
		"no replicas": "sharing:\n  timeSlicing:\n    resources:\n      - {name: nvidia.com/gpu}\n",
	}
	for name, config := range cases {
		for _, id := range []string{"GPW-035", "GPW-036", "GPW-037"} {
			if got := run(t, id, withConfig(config), rules.Options{}); len(got) != 0 {
				t.Errorf("%s: %s fired: %+v", name, id, got)
			}
		}
	}
}

func TestRenamedSharedGPUsAreNotFlagged(t *testing.T) {
	byDefault := strings.Replace(timeSliced, "timeSlicing:", "timeSlicing:\n    renameByDefault: true", 1)
	perResource := strings.Replace(timeSliced, "replicas: 4}", "replicas: 4, rename: nvidia.com/gpu.shared}", 1)
	for name, config := range map[string]string{"renameByDefault": byDefault, "rename": perResource} {
		if got := run(t, "GPW-037", withConfig(config), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
		// Renaming does not make time-slicing safe.
		if got := run(t, "GPW-035", withConfig(config), rules.Options{}); len(got) != 2 {
			t.Errorf("%s: GPW-035 should still fire: %+v", name, got)
		}
	}
}

func TestSharingNeedsMoreThanOneGPUTenant(t *testing.T) {
	one := strings.Replace(withConfig(timeSliced), "metadata: {name: b, namespace: tenant-b}", "metadata: {name: b, namespace: tenant-a}", 1)
	for _, id := range []string{"GPW-035", "GPW-037"} {
		if got := run(t, id, one, rules.Options{}); len(got) != 0 {
			t.Errorf("%s with one tenant: %+v", id, got)
		}
	}
	// A pod in a platform namespace is not a tenant.
	sys := strings.Replace(withConfig(timeSliced), "namespace: tenant-b", "namespace: kube-system", 1)
	if got := run(t, "GPW-035", sys, rules.Options{}); len(got) != 0 {
		t.Errorf("system namespace counted as tenant: %+v", got)
	}
	// A workload template counts, so a --dir scan of Deployments works.
	deploy := strings.Replace(withConfig(timeSliced), `kind: Pod
metadata: {name: b, namespace: tenant-b}
spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}`, `kind: Deployment
metadata: {name: b, namespace: tenant-b}
spec: {template: {spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}}`, 1)
	if got := run(t, "GPW-035", deploy, rules.Options{}); len(got) != 2 {
		t.Errorf("a Deployment template should count as a GPU tenant: %+v", got)
	}
}

// A tenant who plants a ConfigMap of the same name in their own namespace, or
// a ConfigMap the ClusterPolicy does not name, changes nothing.
func TestOnlyTheConfigMapTheClusterPolicyNamesCounts(t *testing.T) {
	decoy := withConfig("version: v1\nflags: {migStrategy: none}\n") + `---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: tenant-a}
data:
  any: |
    sharing: {timeSlicing: {resources: [{name: nvidia.com/gpu, replicas: 8}]}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: other, namespace: gpu-operator}
data:
  any: |
    sharing: {timeSlicing: {resources: [{name: nvidia.com/gpu, replicas: 8}]}}
`
	if got := run(t, "GPW-035", decoy, rules.Options{}); len(got) != 0 {
		t.Errorf("decoy ConfigMap produced %+v", got)
	}
}

func TestStandaloneDevicePluginDaemonSet(t *testing.T) {
	manifest := `
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvidia-device-plugin-daemonset, namespace: nvidia-device-plugin}
spec:
  template:
    spec:
      containers: [{name: p}]
      volumes: [{name: cfg, configMap: {name: plugin-config}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: nvidia-device-plugin}
data:
  default: |
    sharing: {timeSlicing: {resources: [{name: nvidia.com/gpu, replicas: 2}]}}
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
	got := run(t, "GPW-035", manifest, rules.Options{})
	if len(got) != 2 || got[0].Kind != "DaemonSet" {
		t.Fatalf("got %+v", got)
	}
	// The operator's own DaemonSet is left to its ClusterPolicy.
	owned := strings.Replace(manifest, "metadata: {name: nvidia-device-plugin-daemonset, namespace: nvidia-device-plugin}",
		"metadata: {name: nvidia-device-plugin-daemonset, namespace: nvidia-device-plugin, ownerReferences: [{kind: ClusterPolicy, name: p, uid: u, controller: true}]}", 1)
	if got := run(t, "GPW-035", owned, rules.Options{}); len(got) != 0 {
		t.Errorf("owned DaemonSet: %+v", got)
	}
}

func TestSharingRulesSkipWithoutTheirInputs(t *testing.T) {
	rs, _ := rules.Default()
	for _, kind := range []string{"ConfigMap", "ClusterPolicy", "DaemonSet"} {
		skips := rules.Skips(rs, rules.Options{NotCollected: map[string]bool{kind: true}})
		n := 0
		for _, s := range skips {
			if s.Reason == rules.SkipNotCollected && !s.Partial && s.RuleID >= "GPW-035" && s.RuleID <= "GPW-037" {
				n++
			}
		}
		if n != 3 {
			t.Errorf("%s not read: %d rules skipped, want the 3 sharing rules", kind, n)
		}
	}
}

func gpuNodeManifest(extraPods string, taint string) string {
	return `
apiVersion: v1
kind: Node
metadata: {name: gpu-1}
spec: {taints: [` + taint + `]}
status: {allocatable: {nvidia.com/gpu: "4"}}
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a}
spec: {nodeName: gpu-1, containers: [{name: c}]}
` + extraPods
}

func TestGPUNodeWithSeveralTenants(t *testing.T) {
	second := "---\napiVersion: v1\nkind: Pod\nmetadata: {name: b, namespace: tenant-b}\nspec: {nodeName: gpu-1, containers: [{name: c}]}\n"
	got := run(t, "GPW-038", gpuNodeManifest(second, "{key: nvidia.com/gpu, effect: NoSchedule}"), rules.Options{})
	if len(got) != 2 || got[0].Kind != "Node" || got[0].Name != "gpu-1" {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Message, "nothing on the node keeps tenants apart") {
		t.Errorf("message: %s", got[0].Message)
	}
	got = run(t, "GPW-038", gpuNodeManifest(second, "{key: tenant, value: a, effect: NoSchedule}"), rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "dedicating taint") {
		t.Errorf("dedicated node: %+v", got)
	}
}

func TestGPUNodeNegativeCases(t *testing.T) {
	second := "---\napiVersion: v1\nkind: Pod\nmetadata: {name: b, namespace: tenant-b}\nspec: {nodeName: gpu-1, containers: [{name: c}]}\n"
	elsewhere := strings.Replace(second, "nodeName: gpu-1", "nodeName: gpu-2", 1)
	sys := strings.Replace(second, "namespace: tenant-b", "namespace: kube-system", 1)
	same := strings.Replace(second, "namespace: tenant-b", "namespace: tenant-a", 1)
	done := strings.Replace(second, "spec:", "status: {phase: Succeeded}\nspec:", 1)
	for name, pods := range map[string]string{
		"one tenant": "", "other node": elsewhere, "platform namespace": sys,
		"same namespace twice": same, "finished pod": done,
	} {
		if got := run(t, "GPW-038", gpuNodeManifest(pods, ""), rules.Options{FromCluster: true}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A node without GPUs is not a GPU node.
	cpu := strings.Replace(gpuNodeManifest(second, ""), `nvidia.com/gpu: "4"`, `cpu: "4", nvidia.com/gpu: "0"`, 1)
	if got := run(t, "GPW-038", cpu, rules.Options{}); len(got) != 0 {
		t.Errorf("node with no GPUs: %+v", got)
	}
}

// Tolerations, node selectors and affinity are written by the tenant, so they
// can never make the node finding go away.
func TestPodSchedulingFieldsDoNotSuppressTheNodeFinding(t *testing.T) {
	pods := `---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b, labels: {dedicated: "true"}}
spec:
  nodeName: gpu-1
  nodeSelector: {tenant: b}
  tolerations: [{key: tenant, value: b, effect: NoSchedule}]
  affinity: {nodeAffinity: {requiredDuringSchedulingIgnoredDuringExecution: {nodeSelectorTerms: [{matchExpressions: [{key: tenant, operator: In, values: [b]}]}]}}}
  containers: [{name: c}]
`
	if got := run(t, "GPW-038", gpuNodeManifest(pods, "{key: tenant, value: a, effect: NoSchedule}"), rules.Options{}); len(got) != 2 {
		t.Errorf("got %+v", got)
	}
}

func TestMIGNodesCountAsGPUNodes(t *testing.T) {
	m := gpuNodeManifest("---\napiVersion: v1\nkind: Pod\nmetadata: {name: b, namespace: tenant-b}\nspec: {nodeName: gpu-1, containers: [{name: c}]}\n", "")
	m = strings.Replace(m, `nvidia.com/gpu: "4"`, `nvidia.com/mig-1g.5gb: 7`, 1)
	if got := run(t, "GPW-038", m, rules.Options{}); len(got) != 2 {
		t.Errorf("got %+v", got)
	}
}
