// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestExitCode(t *testing.T) {
	cases := []struct {
		name                     string
		worst, threshold         int
		incomplete, allowSkipped bool
		want                     int
	}{
		{"clean", 0, 3, false, false, 0},
		{"findings fail", 3, 3, false, false, 1},
		{"incomplete is not a pass", 0, 3, true, false, 3},
		{"incomplete but allowed", 0, 3, true, true, 0},
		{"findings win over incomplete", 3, 3, true, false, 1},
	}
	for _, c := range cases {
		if got := exitCode(c.worst, c.threshold, c.incomplete, c.allowSkipped); got != c.want {
			t.Errorf("%s: want %d, got %d", c.name, c.want, got)
		}
	}
}

func TestNamespaceFilterKeepsGrantsThatReachEveryTenant(t *testing.T) {
	cases := []struct {
		name string
		f    rules.Finding
		want bool
	}{
		{"pod in the namespace", rules.Finding{Kind: "Pod", Namespace: "tenant-y", Name: "p"}, true},
		{"pod elsewhere", rules.Finding{Kind: "Pod", Namespace: "tenant-x", Name: "p"}, false},
		{"namespace object itself", rules.Finding{Kind: "Namespace", Name: "tenant-y"}, true},
		{"another namespace object", rules.Finding{Kind: "Namespace", Name: "tenant-x"}, false},
		{"grant that names the namespace", rules.Finding{Kind: "SecurityContextConstraints", Name: "s", AffectedNamespace: "tenant-y"}, true},
		{"grant that names another tenant", rules.Finding{Kind: "SecurityContextConstraints", Name: "s", AffectedNamespace: "tenant-x"}, false},
		{"grant to system:authenticated", rules.Finding{Kind: "SecurityContextConstraints", Name: "anyuid"}, true},
		{"cluster role binding to everyone", rules.Finding{Kind: "ClusterRoleBinding", Name: "b"}, true},
	}
	for _, c := range cases {
		if got := keepForNamespace(c.f, "tenant-y"); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCountInScope(t *testing.T) {
	res := []model.Resource{
		{"kind": "Namespace", "metadata": map[string]any{"name": "a"}},
		{"kind": "Namespace", "metadata": map[string]any{"name": "b"}},
		{"kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "a"}},
		{"kind": "Pod", "metadata": map[string]any{"name": "q", "namespace": "a"}},
		{"kind": "Pod", "metadata": map[string]any{"name": "r", "namespace": "b"}},
		{"kind": "ClusterRoleBinding", "metadata": map[string]any{"name": "c"}},
		{"kind": "SecurityContextConstraints", "metadata": map[string]any{"name": "s"}},
	}
	if got := countInScope(res, ""); got != 7 {
		t.Errorf("no namespace: want everything (7), got %d", got)
	}
	// Namespace a, its two pods, and the two cluster scoped objects.
	if got := countInScope(res, "a"); got != 5 {
		t.Errorf("namespace a: want 5, got %d", got)
	}
	if got := countInScope(res, "b"); got != 4 {
		t.Errorf("namespace b: want 4, got %d", got)
	}
}
