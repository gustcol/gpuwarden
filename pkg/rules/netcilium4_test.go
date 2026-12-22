// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Empty peer lists are not peers, and endpoint selectors that reach other
// namespaces without pinning a value are open. 1 means the ingress rule is
// open (no credit), 0 that it is credited.
func TestCiliumEmptyPeersAndLooseSelectors(t *testing.T) {
	in := func(rule string) string {
		return "{endpointSelector: {}, ingress: [" + rule + "], egress: [" + narrowEg + "]}"
	}
	both := []string{"CiliumClusterwideNetworkPolicy", "CiliumNetworkPolicy"}
	cases := []struct {
		name, spec string
		kinds      []string
		n043       int
	}{
		{"empty fromEndpoints next to toPorts is a wildcard", in("{fromEndpoints: [], toPorts: [{ports: [{port: '443'}]}]}"), both, 1},
		{"null fromCIDR next to toPorts is a wildcard", in("{fromCIDR: null, toPorts: [{ports: [{port: '443'}]}]}"), both, 1},
		{"namespace-labels key with Exists is open", in("{fromEndpoints: [{matchExpressions: [{key: 'k8s:io.cilium.k8s.namespace.labels.team', operator: Exists}]}]}"), both, 1},
		{"namespace NotIn is open", in("{fromEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: NotIn, values: [kube-system]}]}]}"), both, 1},
		{"pod label Exists is open cluster wide", in("{fromEndpoints: [{matchExpressions: [{key: app, operator: Exists}]}]}"), []string{"CiliumClusterwideNetworkPolicy"}, 1},
		{"pod label Exists stays in the namespace", in("{fromEndpoints: [{matchExpressions: [{key: app, operator: Exists}]}]}"), []string{"CiliumNetworkPolicy"}, 0},
		{"pinned namespace-labels key is narrow", in("{fromEndpoints: [{matchLabels: {'k8s:io.cilium.k8s.namespace.labels.team': a}}]}"), both, 0},
	}
	for _, c := range cases {
		for _, kind := range c.kinds {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				doc := nsT + ciliumPolicy(kind, c.spec) + netpol("web", weakPolicy)
				if got := evalRule(t, "GPW-043", doc, rules.Options{}); len(got) != c.n043 {
					t.Errorf("GPW-043: got %d findings, want %d: %+v", len(got), c.n043, got)
				}
			})
		}
	}
}
