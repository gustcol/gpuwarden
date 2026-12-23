// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"slices"
	"testing"
)

// In a pod without a kubeconfig, kubectl ignores the service account as soon
// as --request-timeout is given.
func TestInClusterArgs(t *testing.T) {
	get := []string{"get", "pods", "-o", "json", "--request-timeout=60s"}
	pod := map[string]string{"KUBERNETES_SERVICE_HOST": "10.0.0.1", "HOME": "/home/a"}
	with := func(k, v string) map[string]string {
		m := map[string]string{k: v}
		for a, b := range pod {
			if a != k {
				m[a] = b
			}
		}
		return m
	}
	for name, c := range map[string]struct {
		env   map[string]string
		files []string
		args  []string
		drops bool
	}{
		"in a pod":                      {pod, []string{tokenFile}, get, true},
		"in a pod, KUBECONFIG missing":  {with("KUBECONFIG", "/none"), []string{tokenFile}, get, true},
		"outside a cluster":             {map[string]string{"HOME": "/home/a"}, []string{tokenFile}, get, false},
		"pod without a token":           {pod, nil, get, false},
		"pod with a kubeconfig":         {with("KUBECONFIG", "/none:/k"), []string{tokenFile, "/k"}, get, false},
		"pod with a default kubeconfig": {pod, []string{tokenFile, "/home/a/.kube/config"}, get, false},
		"--kubeconfig":                  {pod, []string{tokenFile}, append([]string{"--kubeconfig", "/k"}, get...), false},
		"--context=":                    {pod, []string{tokenFile}, append([]string{"--context=c"}, get...), false},
	} {
		before := slices.Clone(c.args)
		got := inClusterArgs(c.args, func(k string) string { return c.env[k] }, func(f string) bool { return slices.Contains(c.files, f) })
		want := c.args
		if c.drops {
			want = []string{"get", "pods", "-o", "json"}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v", name, got)
		}
		if !slices.Equal(before, c.args) {
			t.Errorf("%s: the caller's arguments changed", name)
		}
	}
}
