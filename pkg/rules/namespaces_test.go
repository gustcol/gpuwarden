// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

func TestNamespaceFilterKeepsGrantsThatReachEveryTenant(t *testing.T) {
	cases := []struct {
		name string
		f    Finding
		want bool
	}{
		{"pod in the namespace", Finding{Kind: "Pod", Namespace: "tenant-y", Name: "p"}, true},
		{"pod elsewhere", Finding{Kind: "Pod", Namespace: "tenant-x", Name: "p"}, false},
		{"namespace object itself", Finding{Kind: "Namespace", Name: "tenant-y"}, true},
		{"another namespace object", Finding{Kind: "Namespace", Name: "tenant-x"}, false},
		{"grant that names the namespace", Finding{Kind: "SecurityContextConstraints", Name: "s", AffectedNamespace: "tenant-y"}, true},
		{"grant that names another tenant", Finding{Kind: "SecurityContextConstraints", Name: "s", AffectedNamespace: "tenant-x"}, false},
		{"grant to system:authenticated", Finding{Kind: "SecurityContextConstraints", Name: "anyuid"}, true},
		{"cluster role binding to everyone", Finding{Kind: "ClusterRoleBinding", Name: "b"}, true},
	}
	for _, c := range cases {
		if got := inNamespaces(c.f, []string{"tenant-y"}); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRequestedScope(t *testing.T) {
	res := []model.Resource{
		{"kind": "Namespace", "metadata": map[string]any{"name": "a"}},
		{"kind": "Namespace", "metadata": map[string]any{"name": "b"}},
		{"kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "a"}},
		{"kind": "Pod", "metadata": map[string]any{"name": "q", "namespace": "a"}},
		{"kind": "Pod", "metadata": map[string]any{"name": "r", "namespace": "b"}},
		{"kind": "ClusterRoleBinding", "metadata": map[string]any{"name": "c"}},
		{"kind": "SecurityContextConstraints", "metadata": map[string]any{"name": "s"}},
	}
	if got := len(requestedScope(res, nil)); got != 7 {
		t.Errorf("no namespace: want everything (7), got %d", got)
	}
	// Namespace a, its two pods, and the two cluster scoped objects.
	if got := len(requestedScope(res, []string{"a"})); got != 5 {
		t.Errorf("namespace a: want 5, got %d", got)
	}
	if got := len(requestedScope(res, []string{"b"})); got != 4 {
		t.Errorf("namespace b: want 4, got %d", got)
	}
}

func TestNamespaceFilterKeepsClusterWide(t *testing.T) {
	f := Finding{Namespace: "gpu-operator", Kind: "DaemonSet", ClusterWide: true}
	if !inNamespaces(f, []string{"team-a"}) {
		t.Error("a cluster wide finding was dropped by --namespace")
	}
}
