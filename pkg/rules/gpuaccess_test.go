// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func policy(spec string) string {
	return "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nspec:\n" + spec + "\n"
}

func TestToolkitEnvvarGPW046(t *testing.T) {
	const accept = "ACCEPT_NVIDIA_VISIBLE_DEVICES_ENVVAR_WHEN_UNPRIVILEGED"
	tests := []struct {
		name string
		spec string
		want int
	}{
		{"volume-mounts, accept not set", "  toolkit:\n    env: [{name: DEVICE_LIST_STRATEGY, value: volume-mounts}]", 1},
		{"cdi list strategy", "  toolkit:\n    env: [{name: DEVICE_LIST_STRATEGY, value: \"cdi-annotations,cdi-cri\"}]", 1},
		{"strategy on the device plugin", "  devicePlugin:\n    env: [{name: DEVICE_LIST_STRATEGY, value: volume-mounts}]", 1},
		{"cdi enabled", "  cdi: {enabled: true}", 1},
		{"accept set to true", "  toolkit:\n    env: [{name: DEVICE_LIST_STRATEGY, value: volume-mounts}, {name: " + accept + ", value: \"true\"}]", 1},
		{"accept set to false", "  toolkit:\n    env: [{name: DEVICE_LIST_STRATEGY, value: volume-mounts}, {name: " + accept + ", value: \"false\"}]", 0},
		{"last entry wins", "  toolkit:\n    env: [{name: " + accept + ", value: \"false\"}, {name: " + accept + ", value: \"true\"}, {name: DEVICE_LIST_STRATEGY, value: volume-mounts}]", 1},
		{"default envvar strategy", "  toolkit: {enabled: true}", 0},
		{"toolkit disabled", "  toolkit:\n    enabled: false\n    env: [{name: DEVICE_LIST_STRATEGY, value: volume-mounts}]", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, "GPW-046", policy(tt.spec), rules.Options{})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			if tt.want == 1 && (got[0].Severity != "high" || !strings.Contains(got[0].Message, accept+"=false")) {
				t.Errorf("message should give the fix: %+v", got[0])
			}
		})
	}
	// No ClusterPolicy (drivers on the host): nothing to read, nothing said.
	if got := run(t, "GPW-046", "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: t}\nspec: {containers: [{name: c}]}\n", rules.Options{}); len(got) != 0 {
		t.Errorf("no ClusterPolicy: %+v", got)
	}
	// An image that bakes in NVIDIA_VISIBLE_DEVICES=all has nothing in its pod
	// spec. It is not detectable statically, and no rule invents a finding.
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: t}\nspec: {containers: [{name: c, image: nvcr.io/nvidia/cuda:12.4.1-base-ubi9}]}\n"
	for _, id := range []string{"GPW-009", "GPW-046", "GPW-047"} {
		if got := run(t, id, pod, rules.Options{}); len(got) != 0 {
			t.Errorf("%s on an image-only pod: %+v", id, got)
		}
	}
}

const nvidiaRC = "apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: nvidia}\nhandler: nvidia\n---\n" +
	"apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: gvisor}\nhandler: runsc\n---\n" +
	"apiVersion: node.k8s.io/v1\nkind: RuntimeClass\nmetadata: {name: legacy}\nhandler: NVIDIA-legacy\n---\n"

func TestNvidiaRuntimeGPW047(t *testing.T) {
	pod := func(rc, res string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  runtimeClassName: " + rc +
			"\n  containers: [{name: c, resources: " + res + "}]\n---\n"
	}
	tests := []struct {
		name, manifest string
		want           int
	}{
		{"nvidia, no GPU", pod("nvidia", "{}"), 1},
		{"handler matched case blind", pod("legacy", "{}"), 1},
		{"nvidia with GPU limit", pod("nvidia", "{limits: {nvidia.com/gpu: 1}}"), 0},
		{"nvidia with GPU request", pod("nvidia", "{requests: {nvidia.com/gpu: 1}}"), 0},
		{"other handler", pod("gvisor", "{}"), 0},
		{"class not collected as an object", pod("missing", "{}"), 0},
		{"deployment template", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: tenant-a}\nspec:\n  template:\n    spec:\n      runtimeClassName: nvidia\n      containers: [{name: c}]\n---\n", 1},
		{"no runtimeClassName", "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec: {containers: [{name: c}]}\n---\n", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, "GPW-047", tt.manifest+nvidiaRC, rules.Options{})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			if tt.want == 1 && got[0].Severity != "high" {
				t.Errorf("severity: %+v", got[0])
			}
		})
	}
}

const (
	kueueCQ = "apiVersion: kueue.x-k8s.io/v1beta1\nkind: ClusterQueue\nmetadata: {name: q}\nspec: {namespaceSelector: {matchLabels: {a: b}}}\n---\n"
	volcano = "apiVersion: scheduling.volcano.sh/v1beta1\nkind: Queue\nmetadata: {name: vq}\n---\n"
	// A LocalQueue the label can point at. The ClusterQueue above selects
	// namespaces by the label a=b; nsA carries team=a instead.
	kueueLQ = "apiVersion: kueue.x-k8s.io/v1beta1\nkind: LocalQueue\nmetadata: {name: lq, namespace: tenant-a}\nspec: {clusterQueue: q}\n---\n"
	nsA     = "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a, labels: {team: a}}\n---\n"
	quota   = "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: gpu, namespace: tenant-a}\nspec: {hard: {requests.nvidia.com/gpu: \"2\"}}\n---\n"
)

func gpuPod(meta, spec string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a" + meta + "}\nspec:\n  " + spec +
		"containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]\n---\n"
}

func TestQueueBypassGPW052(t *testing.T) {
	label := ", labels: {kueue.x-k8s.io/queue-name: lq}"
	tests := []struct {
		name, manifest string
		want           int
	}{
		{"kueue, no label, no quota", kueueCQ + gpuPod("", ""), 1},
		{"kueue, label with LocalQueue", kueueCQ + kueueLQ + gpuPod(label, ""), 0},
		{"kueue, label names no LocalQueue", kueueCQ + kueueLQ + gpuPod(strings.Replace(label, "lq", "fake", 1), ""), 1},
		{"kueue, no LocalQueue in the data at all", kueueCQ + gpuPod(label, ""), 1},
		{"kueue, LocalQueue in another namespace", kueueCQ + strings.Replace(kueueLQ, "tenant-a", "tenant-b", 1) + gpuPod(label, ""), 1},
		{"kueue, selector misses the namespace labels", kueueCQ + kueueLQ + nsA + gpuPod(label, ""), 1},
		{"kueue, selector matches by label", strings.Replace(kueueCQ, "{a: b}", "{team: a}", 1) + kueueLQ + nsA + gpuPod(label, ""), 0},
		{"kueue, selector matches by expression", strings.Replace(kueueCQ, "matchLabels: {a: b}", "matchExpressions: [{key: team, operator: In, values: [a, b]}]", 1) + kueueLQ + nsA + gpuPod(label, ""), 0},
		{"kueue, ClusterQueue has no selector", strings.Replace(kueueCQ, "{namespaceSelector: {matchLabels: {a: b}}}", "{}", 1) + kueueLQ + nsA + gpuPod(label, ""), 1},
		{"kueue, namespace not collected, selector not judged", kueueCQ + kueueLQ + gpuPod(label, ""), 0},
		{"kueue, annotation (legacy) with LocalQueue", kueueCQ + kueueLQ + gpuPod(", annotations: {kueue.x-k8s.io/queue-name: lq}", ""), 0},
		{"kueue, no label, GPU quota", kueueCQ + gpuPod("", "") + quota, 0},
		{"kueue, quota on limits key is not enforced", kueueCQ + gpuPod("", "") + strings.Replace(quota, "requests.", "limits.", 1), 1},
		{"kueue, quota on bare name is not enforced", kueueCQ + gpuPod("", "") + strings.Replace(quota, "requests.", "", 1), 1},
		{"kueue, zero quota is a cap", kueueCQ + gpuPod("", "") + strings.Replace(quota, `"2"`, `"0"`, 1), 0},
		{"kueue, negative quota", kueueCQ + gpuPod("", "") + strings.Replace(quota, `"2"`, `"-1"`, 1), 1},
		{"kueue, unreadable quota value", kueueCQ + gpuPod("", "") + strings.Replace(quota, `"2"`, `"lots"`, 1), 1},
		{"kueue, scoped quota", kueueCQ + gpuPod("", "") + strings.Replace(quota, "spec: {", "spec: {scopes: [BestEffort], ", 1), 1},
		{"kueue, scopeSelector quota", kueueCQ + gpuPod("", "") + strings.Replace(quota, "spec: {", "spec: {scopeSelector: {matchExpressions: [{scopeName: PriorityClass, operator: In, values: [x]}]}, ", 1), 1},
		{"kueue, quota only in status.hard", kueueCQ + gpuPod("", "") + strings.Replace(quota, "spec: {hard", "status: {hard", 1), 1},
		{"kueue, quota on a non GPU name", kueueCQ + gpuPod("", "") + strings.Replace(quota, "nvidia.com/gpu", "example.com/foo", 1), 1},
		{"kueue, quota on cpu only", kueueCQ + gpuPod("", "") + strings.Replace(quota, "requests.nvidia.com/gpu", "requests.cpu", 1), 1},
		{"volcano, default scheduler", volcano + gpuPod("", ""), 1},
		{"volcano, volcano scheduler", volcano + gpuPod("", "schedulerName: volcano\n  "), 0},
		{"volcano, label does not count", volcano + gpuPod(label, ""), 1},
		{"both, one of them is enough", kueueCQ + volcano + gpuPod("", "schedulerName: volcano\n  "), 0},
		{"no queueing system", gpuPod("", ""), 0},
		{"pod without a GPU", kueueCQ + "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec: {containers: [{name: c}]}\n---\n", 0},
		{"deployment, label on the template", kueueCQ + kueueLQ + "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: tenant-a}\nspec:\n  template:\n    metadata: {labels: {kueue.x-k8s.io/queue-name: lq}}\n    spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n", 0},
		{"deployment, no label", kueueCQ + "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: tenant-a}\nspec:\n  template:\n    spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n", 1},
		{"platform namespace is not a tenant", kueueCQ + strings.Replace(gpuPod("", ""), "tenant-a", "kube-system", 1), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, "GPW-052", tt.manifest, rules.Options{FromCluster: true})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			if tt.want == 1 && got[0].Severity != "high" {
				t.Errorf("severity: %+v", got[0])
			}
		})
	}
}

func TestClusterQueueSelectorGPW052(t *testing.T) {
	cq := func(spec string) string {
		return "apiVersion: kueue.x-k8s.io/v1beta1\nkind: ClusterQueue\nmetadata: {name: q}\nspec: " + spec + "\n"
	}
	tests := []struct {
		spec string
		want int
	}{
		{"{namespaceSelector: {}}", 1},
		{"{namespaceSelector: {matchLabels: {}, matchExpressions: []}}", 1},
		{"{namespaceSelector: {matchLabels: {team: a}}}", 0},
		{"{namespaceSelector: {matchExpressions: [{key: team, operator: Exists}]}}", 0},
		{"{}", 0}, // absent selector matches nothing
		{"{namespaceSelector: null}", 0},
	}
	for _, tt := range tests {
		got := run(t, "GPW-052", cq(tt.spec), rules.Options{FromCluster: true})
		if len(got) != tt.want {
			t.Errorf("%s: want %d, got %+v", tt.spec, tt.want, got)
			continue
		}
		if tt.want == 1 && got[0].Severity != "medium" {
			t.Errorf("empty selector must be medium: %+v", got[0])
		}
	}
}

// A queue API that is not installed is not an input that went missing: the
// rules run and report nothing. One that was refused leaves the scan
// incomplete, and a GPU namespace quota that could not be read skips GPW-052.
func TestOptionalAPIsAndSkips(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	byID := func(o rules.Options) map[string]rules.Skip {
		m := map[string]rules.Skip{}
		for _, s := range rules.Skips(rs, o) {
			m[s.RuleID] = s
		}
		return m
	}
	if s := byID(rules.Options{}); s["GPW-046"].RuleID != "" || s["GPW-047"].RuleID != "" || s["GPW-052"].RuleID != "" {
		t.Errorf("nothing missing, nothing skipped: %+v", s)
	}
	s := byID(rules.Options{NotCollected: map[string]bool{"ClusterQueue": true}})
	if s["GPW-052"].Reason != rules.SkipNotCollected || !s["GPW-052"].Partial {
		t.Errorf("refused ClusterQueue should be partial: %+v", s["GPW-052"])
	}
	s = byID(rules.Options{NotCollected: map[string]bool{"ResourceQuota": true, "RuntimeClass": true, "ClusterPolicy": true}})
	for _, id := range []string{"GPW-046", "GPW-047", "GPW-052"} {
		if s[id].Reason != rules.SkipNotCollected || s[id].Partial {
			t.Errorf("%s should be skipped: %+v", id, s[id])
		}
	}
}

// With LocalQueues unreadable the label cannot be checked, so it is taken at
// its word and the scan is already marked incomplete for GPW-052.
func TestQueueLabelWhenLocalQueuesNotCollected(t *testing.T) {
	manifest := kueueCQ + gpuPod(", labels: {kueue.x-k8s.io/queue-name: lq}", "")
	if got := run(t, "GPW-052", manifest, rules.Options{FromCluster: true, NotCollected: map[string]bool{"LocalQueue": true}}); len(got) != 0 {
		t.Errorf("label accepted while LocalQueues are unreadable: %+v", got)
	}
	got := run(t, "GPW-052", manifest, rules.Options{FromCluster: true})
	if len(got) != 1 || !strings.Contains(got[0].Message, "names no LocalQueue") {
		t.Errorf("message should say why the label does not count: %+v", got)
	}
	rs, _ := rules.Default()
	for _, s := range rules.Skips(rs, rules.Options{NotCollected: map[string]bool{"LocalQueue": true}}) {
		if s.RuleID == "GPW-052" && s.Partial {
			return
		}
	}
	t.Error("GPW-052 should be reported as partial when LocalQueue is not collected")
}

func TestNvidiaRuntimeQuantityGPW047(t *testing.T) {
	pod := func(res string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  runtimeClassName: nvidia\n  containers: [{name: c, resources: " + res + "}]\n---\n"
	}
	for _, tt := range []struct {
		name, res string
		want      int
	}{
		{"zero limit", "{limits: {nvidia.com/gpu: 0}}", 1},
		{"zero as string", `{limits: {nvidia.com/gpu: "0"}}`, 1},
		{"zero request, positive limit", `{requests: {nvidia.com/gpu: 0}, limits: {nvidia.com/gpu: 1}}`, 0},
		{"one as string", `{limits: {nvidia.com/gpu: "1"}}`, 0},
		{"MIG slice", "{limits: {nvidia.com/mig-1g.5gb: 1}}", 0},
		{"unreadable quantity is not a request", `{limits: {nvidia.com/gpu: lots}}`, 1},
		{"AMD GPU only", "{limits: {amd.com/gpu: 1}}", 1},
		{"Intel GPU only", "{limits: {gpu.intel.com/i915: 1}}", 1},
		{"cpu only", "{limits: {cpu: 2}}", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := run(t, "GPW-047", pod(tt.res)+nvidiaRC, rules.Options{}); len(got) != tt.want {
				t.Fatalf("want %d, got %+v", tt.want, got)
			}
		})
	}
}
