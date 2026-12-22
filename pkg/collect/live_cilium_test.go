// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"strings"
	"testing"
)

func TestMissingCiliumAPIIsSilentAndNotASkip(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"ciliumnetworkpolicies.cilium.io":            `ERR:error: the server doesn't have a resource type "ciliumnetworkpolicies"`,
		"ciliumclusterwidenetworkpolicies.cilium.io": `ERR:error: the server doesn't have a resource type "ciliumclusterwidenetworkpolicies"`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil || warn != "" {
		t.Fatalf("err=%v warn=%q", err, warn)
	}
	for _, kind := range []string{"CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy"} {
		if res.NotCollected[kind] {
			t.Errorf("%s must not be not-collected when the API is missing: %v", kind, res.NotCollected)
		}
	}
}

func TestForbiddenCiliumListIsNotCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"ciliumnetworkpolicies.cilium.io": `ERR:Error from server (Forbidden): ciliumnetworkpolicies is forbidden`,
	}}
	res, _, err := live(t, f, "")
	if err != nil || !res.NotCollected["CiliumNetworkPolicy"] || res.NotCollected["CiliumClusterwideNetworkPolicy"] {
		t.Fatalf("err=%v notCollected=%v", err, res.NotCollected)
	}
}

func TestCiliumPoliciesAreCollectedAndNoted(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"ciliumnetworkpolicies.cilium.io":            `{"kind":"List","items":[{"kind":"CiliumNetworkPolicy","metadata":{"name":"c","namespace":"tenant-a"}}]}`,
		"ciliumclusterwidenetworkpolicies.cilium.io": `{"kind":"List","items":[{"kind":"CiliumClusterwideNetworkPolicy","metadata":{"name":"w"}}]}`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range res.Resources {
		seen[r.Kind()] = true
	}
	if !seen["CiliumNetworkPolicy"] || !seen["CiliumClusterwideNetworkPolicy"] {
		t.Errorf("kinds read: %v", seen)
	}
	if !strings.Contains(warn, "does not evaluate Cilium") {
		t.Errorf("want a note about unevaluated Cilium policies, got %q", warn)
	}
	for _, c := range f.calls {
		line := strings.Join(c, " ")
		if strings.Contains(line, "ciliumclusterwide") && (strings.Contains(line, " -n ") || strings.Contains(line, "--all-namespaces")) {
			t.Errorf("clusterwide policies take no namespace flag: %s", line)
		}
	}
}
