// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

func TestContainerUsesGPUResolvesOnlyItsOwnClaims(t *testing.T) {
	x := NewDRAIndex([]Resource{
		{"kind": "ResourceClaimTemplate", "metadata": map[string]any{"name": "gpu", "namespace": "t"},
			"spec": map[string]any{"spec": map[string]any{"devices": map[string]any{"requests": []any{
				map[string]any{"name": "g", "exactly": map[string]any{"deviceClassName": "gpu.nvidia.com"}}}}}}},
		{"kind": "ResourceClaimTemplate", "metadata": map[string]any{"name": "nic", "namespace": "t"},
			"spec": map[string]any{"spec": map[string]any{"devices": map[string]any{"requests": []any{
				map[string]any{"name": "n", "exactly": map[string]any{"deviceClassName": "nic.example.com"}}}}}}},
	})
	claims := func(names ...string) map[string]any {
		var l []any
		for _, n := range names {
			l = append(l, map[string]any{"name": n})
		}
		return map[string]any{"resources": map[string]any{"claims": l}}
	}
	spec := map[string]any{"resourceClaims": []any{
		map[string]any{"name": "g", "resourceClaimTemplateName": "gpu"},
		map[string]any{"name": "n", "resourceClaimTemplateName": "nic"},
	}}
	cases := []struct {
		name string
		c    map[string]any
		want bool
	}{
		{"names the GPU claim", claims("g"), true},
		{"names both", claims("n", "g"), true},
		{"names only the NIC claim", claims("n"), false},
		{"names nothing", map[string]any{"name": "c"}, false},
		{"names an undeclared claim", claims("zzz"), false},
	}
	for _, tc := range cases {
		if got := x.ContainerUsesGPU("t", spec, tc.c); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	if x.ContainerUsesGPU("other-ns", spec, claims("g")) {
		t.Error("a claim in another namespace must not resolve")
	}
	var nilIdx *DRAIndex
	if nilIdx.ContainerUsesGPU("t", spec, claims("g")) {
		t.Error("nil index resolves nothing")
	}
}
