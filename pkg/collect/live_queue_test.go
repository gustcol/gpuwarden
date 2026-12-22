// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import "testing"

// Kueue and Volcano are optional: a cluster without them is silent and the
// kinds are not "not collected". A refused list is, and RuntimeClass (core
// Kubernetes) is not optional.
func TestMissingQueueAPIsAreSilent(t *testing.T) {
	missing := func(r string) string { return `ERR:error: the server doesn't have a resource type "` + r + `"` }
	f := &fakeCluster{answers: map[string]string{
		"clusterqueues.kueue.x-k8s.io": missing("clusterqueues"),
		"localqueues.kueue.x-k8s.io":   missing("localqueues"),
		"queues.scheduling.volcano.sh": missing("queues"),
	}}
	res, warn, err := live(t, f, "tenant")
	if err != nil || warn != "" {
		t.Fatalf("err=%v warn=%q", err, warn)
	}
	for _, k := range []string{"ClusterQueue", "LocalQueue", "Queue", "RuntimeClass"} {
		if res.NotCollected[k] {
			t.Errorf("%s must not be not-collected when its API is absent", k)
		}
	}
	for _, sub := range []string{"get clusterqueues.kueue.x-k8s.io -o", "get localqueues.kueue.x-k8s.io -n tenant", "get queues.scheduling.volcano.sh -o", "get runtimeclasses.node.k8s.io -o"} {
		if !f.has(sub) {
			t.Errorf("no call matching %q: %v", sub, f.calls)
		}
	}

	f = &fakeCluster{answers: map[string]string{
		"clusterqueues.kueue.x-k8s.io": `ERR:Error from server (Forbidden): clusterqueues is forbidden`,
		"runtimeclasses.node.k8s.io":   `ERR:Error from server (Forbidden): runtimeclasses is forbidden`,
	}}
	res, _, err = live(t, f, "")
	if err != nil || !res.NotCollected["ClusterQueue"] || !res.NotCollected["RuntimeClass"] || res.NotCollected["Queue"] {
		t.Fatalf("refused lists must be not collected, absent ones not: err=%v %v", err, res.NotCollected)
	}
}

// KubeRay is optional in the same way.
func TestRayClusterCollection(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"rayclusters.ray.io": `ERR:error: the server doesn't have a resource type "rayclusters"`,
	}}
	res, warn, err := live(t, f, "tenant")
	if err != nil || warn != "" || res.NotCollected["RayCluster"] {
		t.Fatalf("absent API: err=%v warn=%q %v", err, warn, res.NotCollected)
	}
	if !f.has("get rayclusters.ray.io -n tenant") {
		t.Errorf("no namespaced get: %v", f.calls)
	}
	f = &fakeCluster{answers: map[string]string{
		"rayclusters.ray.io": `ERR:Error from server (Forbidden): rayclusters is forbidden`,
	}}
	res, _, err = live(t, f, "")
	if err != nil || !res.NotCollected["RayCluster"] {
		t.Fatalf("refused list must be not collected: err=%v %v", err, res.NotCollected)
	}
}
