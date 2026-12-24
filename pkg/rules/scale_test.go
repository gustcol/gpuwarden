// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// syntheticCluster builds pods spread over 50 namespaces. With mixed set it
// adds, per namespace, a Namespace, a default-deny NetworkPolicy, a GPU
// ResourceQuota and a RoleBinding, and one Deployment per four pods.
func syntheticCluster(pods int, mixed bool) []model.Resource {
	out := make([]model.Resource, 0, pods+pods/4+250)
	meta := func(name, ns string) map[string]any {
		m := map[string]any{"name": name}
		if ns != "" {
			m["namespace"] = ns
		}
		return m
	}
	container := func(gpu bool) map[string]any {
		c := map[string]any{"name": "c", "image": "busybox"}
		if gpu {
			c["resources"] = map[string]any{"limits": map[string]any{"nvidia.com/gpu": 1}}
		}
		return c
	}
	for i := 0; i < pods; i++ {
		out = append(out, model.Resource{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": meta(fmt.Sprintf("p%d", i), fmt.Sprintf("ns%d", i%50)),
			"spec":     map[string]any{"containers": []any{container(false)}},
		})
	}
	if !mixed {
		return out
	}
	for k := 0; k < 50; k++ {
		ns := fmt.Sprintf("ns%d", k)
		out = append(out,
			model.Resource{"apiVersion": "v1", "kind": "Namespace", "metadata": meta(ns, "")},
			model.Resource{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta("default", ns)},
			model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": meta("deny", ns),
				"spec": map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress", "Egress"}}},
			model.Resource{"apiVersion": "v1", "kind": "ResourceQuota", "metadata": meta("q", ns),
				"spec": map[string]any{"hard": map[string]any{"requests.nvidia.com/gpu": "4"}}},
			model.Resource{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta("rb", ns),
				"subjects": []any{map[string]any{"kind": "User", "name": "u" + ns}},
				"roleRef":  map[string]any{"kind": "ClusterRole", "name": "edit", "apiGroup": "rbac.authorization.k8s.io"}},
		)
	}
	// SCCs and a binding per namespace that lets the default account use one,
	// so the OpenShift run-as-root and SCC checks have grants to walk.
	for k := 0; k < 10; k++ {
		out = append(out, model.Resource{"apiVersion": "security.openshift.io/v1", "kind": "SecurityContextConstraints",
			"metadata": meta(fmt.Sprintf("scc%d", k), ""), "runAsUser": map[string]any{"type": "MustRunAsRange"}})
	}
	for k := 0; k < 50; k++ {
		ns := fmt.Sprintf("ns%d", k)
		out = append(out, model.Resource{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": meta("scc", ns),
			"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": "default", "namespace": ns}},
			"roleRef":  map[string]any{"kind": "ClusterRole", "name": "system:openshift:scc:scc" + fmt.Sprint(k%10), "apiGroup": "rbac.authorization.k8s.io"}})
	}
	// Nodes, queues and webhooks, and GPU pods placed on the nodes, so the
	// node, queue and admission rules have something to walk.
	for k := 0; k < 200; k++ {
		out = append(out, model.Resource{"apiVersion": "v1", "kind": "Node", "metadata": meta(fmt.Sprintf("node%d", k), ""),
			"status": map[string]any{"allocatable": map[string]any{"nvidia.com/gpu": "8"}}})
	}
	out = append(out,
		model.Resource{"apiVersion": "kueue.x-k8s.io/v1beta1", "kind": "ClusterQueue", "metadata": meta("cq", ""),
			"spec": map[string]any{"namespaceSelector": map[string]any{}}},
		model.Resource{"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingWebhookConfiguration", "metadata": meta("wh", ""),
			"webhooks": []any{map[string]any{"name": "w.example.com", "failurePolicy": "Ignore",
				"clientConfig": map[string]any{"service": map[string]any{"name": "svc", "namespace": "ns1"}}}}},
	)
	for i := 0; i < pods/10; i++ {
		pod := model.Resource{
			"apiVersion": "v1", "kind": "Pod",
			"metadata": meta(fmt.Sprintf("g%d", i), fmt.Sprintf("ns%d", i%50)),
			"spec": map[string]any{"nodeName": fmt.Sprintf("node%d", i%200),
				"containers": []any{container(true)}},
		}
		out = append(out, pod)
	}
	for i := 0; i < pods/4; i++ {
		out = append(out, model.Resource{
			"apiVersion": "apps/v1", "kind": "Deployment",
			"metadata": meta(fmt.Sprintf("d%d", i), fmt.Sprintf("ns%d", i%50)),
			"spec": map[string]any{
				"selector": map[string]any{"matchLabels": map[string]any{"app": fmt.Sprintf("d%d", i)}},
				"template": map[string]any{
					"metadata": map[string]any{"labels": map[string]any{"app": fmt.Sprintf("d%d", i)}},
					"spec":     map[string]any{"containers": []any{container(true)}},
				},
			},
		})
	}
	return out
}

func BenchmarkEvaluate(b *testing.B) {
	rs, err := rules.Default()
	if err != nil {
		b.Fatal(err)
	}
	for _, mixed := range []bool{false, true} {
		for _, n := range []int{4000, 16000, 32000} {
			res := syntheticCluster(n, mixed)
			b.Run(fmt.Sprintf("pods=%d/mixed=%v", n, mixed), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					rules.EvaluateFor(rs, res, rules.PlatformOpenShift)
				}
			})
		}
	}
}

// TestEvaluateScales guards against quadratic behavior: 20,000 pods took
// minutes before the per-scan indexes and take a few seconds now. The bound is
// generous so a slow CI machine does not trip it.
func TestEvaluateScales(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test skipped in -short mode")
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, mixed := range []bool{false, true} {
		res := syntheticCluster(20000, mixed)
		what := fmt.Sprintf("evaluating %d resources, mixed=%v", len(res), mixed)
		costtest.Within(t, what, 15*time.Second, func() { rules.EvaluateFor(rs, res, rules.PlatformOpenShift) })
	}
}

// TestHAMiLookupScales guards the search for HAMi's node annotation, which once
// walked every node again for each container that asks for a GPU.
func TestHAMiLookupScales(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test skipped in -short mode")
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	rs = slices.DeleteFunc(rs, func(r rules.Rule) bool { return r.Check != "vgpu-limits-off" })
	if len(rs) != 1 {
		t.Fatalf("%d rules look at vGPU limits, want 1", len(rs))
	}
	var res []model.Resource
	for i := range 10000 {
		res = append(res, model.Resource{"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": fmt.Sprintf("n%d", i)}},
			model.Resource{"apiVersion": "v1", "kind": "Pod",
				"metadata": map[string]any{"name": fmt.Sprintf("p%d", i), "namespace": "tenant"},
				"spec": map[string]any{"containers": []any{map[string]any{"name": "c",
					"resources": map[string]any{"limits": map[string]any{"nvidia.com/gpu": "1"}},
					"env":       []any{map[string]any{"name": "CUDA_DISABLE_CONTROL", "value": "true"}}}}}})
	}
	costtest.Within(t, "looking for HAMi on 10,000 nodes", 2*time.Second, func() { rules.EvaluateFor(rs, res, "") })
}
