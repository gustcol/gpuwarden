// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

func TestAlwaysHolds(t *testing.T) {
	template := func(name string, requests ...any) Resource {
		return Resource{"apiVersion": "resource.k8s.io/v1", "kind": "ResourceClaimTemplate", "metadata": map[string]any{"name": name, "namespace": "t"},
			"spec": map[string]any{"spec": map[string]any{"devices": map[string]any{"requests": requests}}}}
	}
	exactly := func(name, class string) any {
		return map[string]any{"name": name, "exactly": map[string]any{"deviceClassName": class}}
	}
	x := NewDRAIndex([]Resource{template("both", exactly("gpu", "gpu.nvidia.com"), exactly("nic", "nic.example.com"))})
	accept := func(class string) bool { return class == "gpu.nvidia.com" }
	ref := ClaimRef{Template: "both"}
	cases := []struct {
		name, ns, request string
		ref               ClaimRef
		want              bool
	}{
		{"whole claim", "t", "", ref, true},
		{"the GPU request", "t", "gpu", ref, true},
		{"the NIC request", "t", "nic", ref, false},
		{"no such request", "t", "other", ref, false},
		{"another namespace", "u", "", ref, false},
		{"not read", "t", "", ClaimRef{Template: "none"}, false},
		{"claim and template", "t", "", ClaimRef{Claim: "both", Template: "both"}, false},
		{"neither", "t", "", ClaimRef{}, false},
	}
	for _, tc := range cases {
		if got := x.AlwaysHolds(tc.ns, tc.ref, tc.request, true, accept); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	var none *DRAIndex
	if none.AlwaysHolds("t", ref, "", true, accept) {
		t.Error("nil index holds nothing")
	}
}
