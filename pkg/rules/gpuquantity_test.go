// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func envPod(res string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  containers:\n  - name: c\n" +
		"    env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]\n    resources: " + res + "\n---\n"
}

// A zero quantity is not a GPU request: nvidia.com/gpu "0" plus
// NVIDIA_VISIBLE_DEVICES=all must be reported (review item 6).
func TestEnvBypassNeedsAPositiveQuantity(t *testing.T) {
	tests := []struct {
		name, res string
		want      int
	}{
		{"zero string", `{limits: {nvidia.com/gpu: "0"}}`, 1},
		{"zero number", `{limits: {nvidia.com/gpu: 0}}`, 1},
		{"zero request and limit", `{requests: {nvidia.com/gpu: "0"}, limits: {nvidia.com/gpu: "0"}}`, 1},
		{"empty string", `{limits: {nvidia.com/gpu: ""}}`, 1},
		{"null", `{limits: {nvidia.com/gpu: null}}`, 1},
		// Here a request suppresses the finding, so a GPU quantity that is
		// there but cannot be read is not a request and the finding fires.
		{"negative", `{limits: {nvidia.com/gpu: "-1"}}`, 1},
		{"unreadable", `{limits: {nvidia.com/gpu: "lots"}}`, 1},
		{"unreadable request", `{requests: {nvidia.com/gpu: "lots"}}`, 1},
		{"unreadable with readable one", `{limits: {nvidia.com/gpu: "lots"}, requests: {nvidia.com/gpu: "1"}}`, 0},
		{"one", `{limits: {nvidia.com/gpu: "1"}}`, 0},
		{"one as number", `{limits: {nvidia.com/gpu: 1}}`, 0},
		{"request only", `{requests: {nvidia.com/gpu: "2"}}`, 0},
		{"mig profile", `{limits: {nvidia.com/mig-1g.5gb: "1"}}`, 0},
		{"suffix quantity", `{limits: {nvidia.com/gpu: "1k"}}`, 0},
		{"not a GPU resource", `{limits: {nvidia.com/hostdev: "1"}}`, 1},
		{"none", `{}`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := run(t, "GPW-009", envPod(tt.res), rules.Options{}); len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
		})
	}
}

// Everything under nvidia.com/ used to count as a GPU. The Network Operator
// advertises hostdev, rdma and sriov resources, which are NICs (review item 7).
func TestNvidiaNonGPUResourcesAreNotGPUs(t *testing.T) {
	pod := func(res string) string {
		return "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n---\n" +
			"apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  nodeName: n1\n  containers: [{name: c, resources: {limits: {" + res + ": 1}}}]\n---\n"
	}
	for _, res := range []string{"nvidia.com/hostdev", "nvidia.com/rdma_shared_device_a", "nvidia.com/sriov_netdevice"} {
		if got := run(t, "GPW-045", pod(res), rules.Options{FromCluster: true}); len(got) != 0 {
			t.Errorf("GPW-045 on %s: %+v", res, got)
		}
	}
	for _, res := range []string{"nvidia.com/gpu", "nvidia.com/gpu.shared", "nvidia.com/mig-1g.5gb"} {
		if got := run(t, "GPW-045", pod(res), rules.Options{FromCluster: true}); len(got) != 1 {
			t.Errorf("GPW-045 on %s: %+v", res, got)
		}
	}
	// A GPU node is one that advertises a GPU, not a NIC resource.
	node := "apiVersion: v1\nkind: Node\nmetadata: {name: n1}\nstatus: {allocatable: {nvidia.com/hostdev: \"8\"}}\n---\n"
	two := dra_gpuPod("a", "tenant-a", "n1") + dra_gpuPod("b", "tenant-b", "n1")
	nic := strings.ReplaceAll(two, "nvidia.com/gpu", "nvidia.com/hostdev")
	if got := run(t, "GPW-038", node+nic, rules.Options{}); len(got) != 0 {
		t.Errorf("GPW-038 on NIC resources: %+v", got)
	}
	if got := run(t, "GPW-038", strings.Replace(node, "hostdev", "gpu", 1)+two, rules.Options{}); len(got) == 0 {
		t.Error("GPW-038 must still see a real GPU node")
	}
}

func TestZeroGPURequestNeedsNoQuota(t *testing.T) {
	ns := "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n---\n"
	pod := func(q string) string {
		return ns + "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: " + q + "}}}]}\n---\n"
	}
	if got := run(t, "GPW-045", pod(`"0"`), rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("zero request: %+v", got)
	}
	if got := run(t, "GPW-045", pod(`"1"`), rules.Options{FromCluster: true}); len(got) != 1 {
		t.Errorf("one GPU: %+v", got)
	}
}

// GPW-045, GPW-052 and GPW-050 agree on what a quota is (review item 11):
// unscoped, spec.hard, a value that parses, zero is a cap.
func TestQuotaDefinitionIsShared(t *testing.T) {
	gpuQuota := func(spec string) string {
		return "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: tenant-a}\nspec: " + spec + "\n---\n"
	}
	const ns = "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n---\n"
	gpu := ns + "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
	cq := kueueCQ // a queueing system must exist for GPW-052
	tests := []struct {
		name, quota string
		capped      bool
	}{
		{"requests key", `{hard: {requests.nvidia.com/gpu: "2"}}`, true},
		{"zero is a cap", `{hard: {requests.nvidia.com/gpu: "0"}}`, true},
		{"suffix quantity", `{hard: {requests.nvidia.com/gpu: "1k"}}`, true},
		{"negative", `{hard: {requests.nvidia.com/gpu: "-1"}}`, false},
		{"unreadable", `{hard: {requests.nvidia.com/gpu: "lots"}}`, false},
		{"scoped", `{scopes: [BestEffort], hard: {requests.nvidia.com/gpu: "2"}}`, false},
		{"limits key", `{hard: {limits.nvidia.com/gpu: "2"}}`, false},
		{"bare key", `{hard: {nvidia.com/gpu: "2"}}`, false},
		{"status only", `{}` + "\nstatus: {hard: {requests.nvidia.com/gpu: \"2\"}}", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := 1
			if tt.capped {
				want = 0
			}
			if got := run(t, "GPW-045", gpu+gpuQuota(tt.quota), rules.Options{FromCluster: true}); len(got) != want {
				t.Errorf("GPW-045: want %d, got %+v", want, got)
			}
			if got := run(t, "GPW-052", cq+gpu+gpuQuota(tt.quota), rules.Options{FromCluster: true}); len(got) != want {
				t.Errorf("GPW-052: want %d, got %+v", want, got)
			}
		})
	}
	// GPW-050: a scoped, negative or unreadable DRA quota does not count.
	dra := func(hard string, scoped bool) string {
		spec := "{hard: {" + hard + "}}"
		if scoped {
			spec = "{scopes: [BestEffort], hard: {" + hard + "}}"
		}
		return draTenant + gpuQuota(spec)
	}
	const key = `gpu.nvidia.com.deviceclass.resource.k8s.io/devices`
	for name, c := range map[string]struct {
		hard   string
		scoped bool
		want   int
	}{
		"unscoped":   {key + `: "2"`, false, 0},
		"zero":       {key + `: "0"`, false, 0},
		"scoped":     {key + `: "2"`, true, 1},
		"negative":   {key + `: "-1"`, false, 1},
		"unreadable": {key + `: "lots"`, false, 1},
	} {
		if got := run(t, "GPW-050", dra(c.hard, c.scoped), rules.Options{}); len(got) != c.want {
			t.Errorf("GPW-050 %s: want %d, got %+v", name, c.want, got)
		}
	}
}

const (
	kueueQueueMeta = ", labels: {kueue.x-k8s.io/queue-name: lq}"
	// The ClusterQueue a namespace labelled team=a may use, with a GPU quota.
	kueueCQQuota = "apiVersion: kueue.x-k8s.io/v1beta1\nkind: ClusterQueue\nmetadata: {name: q}\n" +
		"spec:\n  namespaceSelector: {matchLabels: {team: a}}\n  resourceGroups:\n  - coveredResources: [nvidia.com/gpu]\n" +
		"    flavors:\n    - name: default\n      resources:\n      - {name: nvidia.com/gpu, nominalQuota: \"8\"}\n---\n"
)

// cohortCQ is kueueCQQuota in a cohort, with extra added to the GPU resource.
func cohortCQ(field, extra string) string {
	cq := strings.Replace(kueueCQQuota, "spec:\n", "spec:\n  "+field+": shared\n", 1)
	return strings.Replace(cq, `nominalQuota: "8"`, `nominalQuota: "8"`+extra, 1)
}

func ownedGPUPod(ownerRef string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n  namespace: tenant-a\n  uid: pod-uid\n  ownerReferences: [" + ownerRef + "]\n" +
		"spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
}

func gpuJob(meta string) string {
	return "apiVersion: batch/v1\nkind: Job\nmetadata: {name: j, namespace: tenant-a, uid: job-uid" + meta + "}\n" +
		"spec:\n  template:\n    spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
}

// nsAB carries the label the ClusterQueue of kueueCQ selects on.
const nsAB = "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a, labels: {a: b}}\n---\n"

const jobRef = "{apiVersion: batch/v1, kind: Job, name: j, uid: job-uid, controller: true}"

// Kueue puts the queue-name label on the Job. The Pods the Job creates do not
// carry it, so a Pod inherits the verdict of its verified owner (review item 5).
// Assumption to confirm on the lab cluster: Kueue does not copy the label.
func TestKueueOwnerChainGPW052(t *testing.T) {
	tests := []struct {
		name, manifest string
		want           int
	}{
		{"pod of a queued job", kueueCQ + kueueLQ + nsAB + gpuJob(kueueQueueMeta) + ownedGPUPod(jobRef), 0},
		{"the job itself", kueueCQ + kueueLQ + nsAB + gpuJob(kueueQueueMeta), 0},
		{"job without a label", kueueCQ + kueueLQ + nsAB + gpuJob("") + ownedGPUPod(jobRef), 1},
		{"job label names no LocalQueue", kueueCQ + kueueLQ + nsAB + gpuJob(", labels: {kueue.x-k8s.io/queue-name: fake}") + ownedGPUPod(jobRef), 1},
		{"owner uid does not match", kueueCQ + kueueLQ + nsAB + gpuJob(kueueQueueMeta) +
			ownedGPUPod(strings.Replace(jobRef, "job-uid", "other", 1)), 1},
		{"owner kind does not match", kueueCQ + kueueLQ + nsAB + gpuJob(kueueQueueMeta) +
			ownedGPUPod(strings.Replace(jobRef, "kind: Job", "kind: CronJob", 1)), 1},
		{"not a controller reference", kueueCQ + kueueLQ + nsAB + gpuJob(kueueQueueMeta) +
			ownedGPUPod(strings.Replace(jobRef, "controller: true", "controller: false", 1)), 1},
		{"owner not collected", kueueCQ + kueueLQ + nsAB + ownedGPUPod(jobRef), 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := run(t, "GPW-052", tt.manifest, rules.Options{FromCluster: true})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
		})
	}
	// Two levels: Pod, ReplicaSet-like Job owner chain through a CronJob.
	cron := "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: c, namespace: tenant-a, uid: cron-uid" + kueueQueueMeta + "}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
	job := "apiVersion: batch/v1\nkind: Job\nmetadata:\n  name: j\n  namespace: tenant-a\n  uid: job-uid\n  ownerReferences: [{apiVersion: batch/v1, kind: CronJob, name: c, uid: cron-uid, controller: true}]\n" +
		"spec:\n  template:\n    spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
	if got := run(t, "GPW-052", kueueCQ+kueueLQ+nsAB+cron+job+ownedGPUPod(jobRef), rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("two level chain: %+v", got)
	}
}

// GPW-045 accepts Kueue as the limit when the namespace has a valid LocalQueue
// that leads to a collected ClusterQueue with a nominalQuota for the resource.
func TestKueueQuotaGPW045(t *testing.T) {
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a, labels: {kueue.x-k8s.io/queue-name: lq}}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
	gpu := nsA + pod
	unqueued := "apiVersion: v1\nkind: Pod\nmetadata: {name: b, namespace: tenant-a}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n---\n"
	tests := []struct {
		name, manifest string
		want           int
	}{
		{"queue with quota", kueueCQQuota + kueueLQ + gpu, 0},
		{"no LocalQueue in the namespace", kueueCQQuota + gpu, 1},
		{"LocalQueue in another namespace", kueueCQQuota + strings.Replace(kueueLQ, "tenant-a", "tenant-b", 1) + gpu, 1},
		{"ClusterQueue not collected", kueueLQ + gpu, 1},
		{"selector misses the namespace", strings.Replace(kueueCQQuota, "{team: a}", "{team: b}", 1) + kueueLQ + gpu, 1},
		{"no quota for this resource", strings.Replace(kueueCQQuota, "- {name: nvidia.com/gpu, nominalQuota: \"8\"}", "- {name: cpu, nominalQuota: \"8\"}", 1) + kueueLQ + gpu, 1},
		{"unreadable nominalQuota", strings.Replace(kueueCQQuota, `"8"`, `"lots"`, 1) + kueueLQ + gpu, 1},
		{"no Kueue at all", gpu, 1},
		// A ClusterQueue in a cohort can borrow from its peers, so its
		// nominalQuota is no cap unless a borrowingLimit bounds it.
		{"cohort without borrowingLimit", cohortCQ("cohort", "") + kueueLQ + gpu, 1},
		{"cohortName without borrowingLimit", cohortCQ("cohortName", "") + kueueLQ + gpu, 1},
		{"cohort with borrowingLimit", cohortCQ("cohort", `, borrowingLimit: "0"`) + kueueLQ + gpu, 0},
		{"cohortName with borrowingLimit", cohortCQ("cohortName", `, borrowingLimit: "2"`) + kueueLQ + gpu, 0},
		{"cohort with unreadable borrowingLimit", cohortCQ("cohort", `, borrowingLimit: "lots"`) + kueueLQ + gpu, 1},
		{"empty cohort needs no borrowingLimit", strings.Replace(kueueCQQuota, "spec:\n", "spec:\n  cohort: \"\"\n", 1) + kueueLQ + gpu, 0},
		{"one GPU pod not queued", kueueCQQuota + kueueLQ + gpu + unqueued, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := run(t, "GPW-045", tt.manifest, rules.Options{FromCluster: true}); len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
		})
	}
}

// gpuDrivers from the config count as GPU DRA drivers (review item 13).
func TestConfiguredGPUDriverCountsForDRA(t *testing.T) {
	manifest := strings.ReplaceAll(draTenant, "gpu.nvidia.com", "gpu.example.com")
	if got := run(t, "GPW-050", manifest, rules.Options{}); len(got) != 0 {
		t.Fatalf("unknown driver must not be a GPU driver by default: %+v", got)
	}
	got := run(t, "GPW-050", manifest, rules.Options{GPUDrivers: []string{"gpu.example.com"}})
	if len(got) != 1 || !strings.Contains(got[0].Message, "gpu.example.com") {
		t.Fatalf("configured driver: %+v", got)
	}
	// The built-in NVIDIA driver still counts when a list is given.
	if got := run(t, "GPW-050", draTenant, rules.Options{GPUDrivers: []string{"gpu.example.com"}}); len(got) != 1 {
		t.Errorf("built-in driver lost: %+v", got)
	}
}
