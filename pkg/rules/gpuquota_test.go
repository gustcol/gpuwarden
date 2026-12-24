// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// renamingPlugin is a device plugin DaemonSet with a config in the namespace
// ns that advertises GPUs under the name rename. Anybody who can create a
// DaemonSet and a ConfigMap can write it.
func renamingPlugin(ns, rename string) string {
	return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: nvidia-device-plugin, namespace: " + ns + "}\n" +
		"spec: {template: {spec: {containers: [{name: c}], volumes: [{name: v, configMap: {name: c}}]}}}\n---\n" +
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: " + ns + "}\ndata:\n  any: |\n    version: v1\n" +
		"    sharing:\n      timeSlicing:\n        resources:\n        - {name: nvidia.com/gpu, replicas: 4, rename: " + rename + "}\n---\n"
}

// brokenPlugin is the same with a config that cannot be read, so that every
// name in it counts.
func brokenPlugin(ns, name string) string {
	return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: nvidia-device-plugin, namespace: " + ns + "}\n" +
		"spec: {template: {spec: {containers: [{name: c}], volumes: [{name: v, configMap: {name: c}}]}}}\n---\n" +
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: " + ns + "}\ndata:\n  any: \"sharing: [ rename: " + name + "\"\n---\n"
}

func quotaOn(resource string) string {
	return "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: tenant-a}\nspec: {hard: {requests." + resource + ": \"8\"}}\n---\n"
}

func allFindings(t *testing.T, manifest string, o rules.Options) map[string]rules.Finding {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]rules.Finding{}
	for _, f := range rules.EvaluateWith(rs, res, o) {
		out[report.Fingerprint(f)] = f
	}
	return out
}

// A tenant's sharing config must not turn an ordinary quota into a GPU quota.
func TestTenantRenameDoesNotMakeAGPUQuota(t *testing.T) {
	label := ", labels: {kueue.x-k8s.io/queue-name: lq}"
	live := rules.Options{FromCluster: true}
	for _, tc := range []struct {
		name, base, tenant string
		o                  rules.Options
	}{
		{"kueue, CPU quota", kueueCQ + gpuPod("", "") + quotaOn("cpu"), renamingPlugin("team-a", "cpu"), live},
		{"volcano, memory quota", volcano + gpuPod("", "") + quotaOn("memory"), renamingPlugin("team-a", "memory"), live},
		{"config that cannot be read", kueueCQ + gpuPod("", "") + quotaOn("example.com/foo"), brokenPlugin("team-a", "example.com/foo"), live},
		{"made up name", kueueCQ + gpuPod("", "") + quotaOn("example.com/foo"), renamingPlugin("team-a", "example.com/foo"), live},
		{"own namespace", kueueCQ + gpuPod("", "") + quotaOn("cpu"), renamingPlugin("tenant-a", "cpu"), live},
		{"operator's name without the operator", kueueCQ + gpuPod("", "") + quotaOn("cpu"), renamingPlugin("gpu-operator", "cpu"), live},
		{"queue in a file", kueueCQ + kueueLQ + gpuPod(label, "") + quotaOn("cpu"), renamingPlugin("team-a", "cpu"), rules.Options{}},
	} {
		without := run(t, "GPW-052", tc.base, tc.o)
		if len(without) != 1 {
			t.Fatalf("%s: without the tenant's objects want one finding, got %+v", tc.name, without)
		}
		with := run(t, "GPW-052", tc.base+tc.tenant, tc.o)
		found := false
		for _, f := range with {
			found = found || report.Fingerprint(f) == report.Fingerprint(without[0]) && f.Severity == without[0].Severity
		}
		if !found {
			t.Errorf("%s: the tenant's objects removed the finding, got %+v", tc.name, with)
		}
	}
}

// The platform's own names still make a quota on them a GPU quota.
func TestPlatformRenameStillMakesAGPUQuota(t *testing.T) {
	const name = "example.com/slice"
	base := kueueCQ + gpuPod("", "") + quotaOn(name)
	policy := "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nspec: {devicePlugin: {config: {name: c}}}\n---\n"
	config := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: gpu-operator}\ndata:\n  any: |\n    version: v1\n" +
		"    sharing:\n      timeSlicing:\n        resources:\n        - {name: nvidia.com/gpu, replicas: 4, rename: " + name + "}\n---\n"
	for _, tc := range []struct {
		name, plugin string
		o            rules.Options
		want         int
	}{
		{"no config", "", rules.Options{FromCluster: true}, 1},
		{"ClusterPolicy", policy + config, rules.Options{FromCluster: true}, 0},
		{"standalone in kube-system", renamingPlugin("kube-system", name), rules.Options{FromCluster: true}, 0},
		{"standalone in a declared namespace", renamingPlugin("plugins", name),
			rules.Options{FromCluster: true, PlatformNamespaces: []string{"plugins"}}, 0},
	} {
		if got := run(t, "GPW-052", base+tc.plugin, tc.o); len(got) != tc.want {
			t.Errorf("%s: want %d, got %+v", tc.name, tc.want, got)
		}
	}
}

// The other readers of the advertised names may only add findings: whatever is
// found without the tenant's objects is still found with them.
func TestTenantRenameOnlyAddsFindings(t *testing.T) {
	ns := func(name string) string {
		return "apiVersion: v1\nkind: Namespace\nmetadata: {name: " + name + "}\n---\n"
	}
	pod := func(namespace, meta, resources string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: w, namespace: " + namespace + meta + "}\n" +
			"spec: {nodeName: n1, containers: [{name: c, resources: {limits: {" + resources + "}}}]}\n---\n"
	}
	node := "apiVersion: v1\nkind: Node\nmetadata: {name: n1, labels: {nvidia.com/gpu.replicas: \"4\", nvidia.com/mig.config.state: failed}}\n" +
		"status: {allocatable: {cpu: \"64\", nvidia.com/gpu: \"8\"}}\n---\n"
	cq := func(resource string) string {
		return "apiVersion: kueue.x-k8s.io/v1beta1\nkind: ClusterQueue\nmetadata: {name: q}\n" +
			"spec: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: tenant-a}}, resourceGroups: [{flavors: [{name: f, resources: [{name: " +
			resource + ", nominalQuota: \"8\"}]}]}]}\n---\n"
	}
	queued := ", labels: {kueue.x-k8s.io/queue-name: lq}"
	dra := "apiVersion: resource.k8s.io/v1\nkind: DeviceClass\nmetadata: {name: gpu.nvidia.com}\nspec: {}\n---\n"
	cluster := ns("tenant-a") + ns("tenant-b") + node + dra +
		pod("tenant-a", "", "nvidia.com/gpu: 1, cpu: 1") + pod("tenant-b", "", "nvidia.com/gpu: 1") + quotaOn("cpu")
	for name, base := range map[string]string{
		"Kueue caps CPU":                 cluster + cq("cpu") + kueueLQ,
		"Kueue caps GPUs, unqueued pod":  cluster + cq("nvidia.com/gpu") + kueueLQ,
		"Kueue caps CPU, queued CPU pod": ns("tenant-a") + pod("tenant-a", queued, "cpu: 1") + pod("tenant-a", "", "nvidia.com/gpu: 1") + cq("cpu") + kueueLQ,
		"Volcano":                        cluster + volcano,
	} {
		without := allFindings(t, base, rules.Options{FromCluster: true})
		rulesSeen := map[string]bool{}
		for _, f := range without {
			rulesSeen[f.RuleID] = true
		}
		if !rulesSeen["GPW-045"] {
			t.Errorf("%s: the base input should have a GPU quota finding, got %v", name, rulesSeen)
		}
		for _, tenant := range []string{renamingPlugin("team-a", "cpu"), brokenPlugin("team-a", "example.com/cpu")} {
			with := allFindings(t, base+tenant, rules.Options{FromCluster: true})
			for fp, f := range without {
				got, ok := with[fp]
				if !ok || got.Severity != f.Severity {
					t.Errorf("%s: %s was removed or changed by the tenant's objects: %+v, now %+v", name, f.RuleID, f, got)
				}
			}
		}
	}
}
