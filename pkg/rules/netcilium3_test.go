// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

const nsLabel = "k8s:io.kubernetes.pod.namespace"

// Each policy has a narrow rule in the other direction, so only one direction
// is under test: 0 findings means it is credited, 1 means it is not.
func TestCiliumWildcardPeersAndPortExemption(t *testing.T) {
	in := func(rule string) string {
		return "{endpointSelector: {}, ingress: [" + rule + "], egress: [" + narrowEg + "]}"
	}
	eg := func(rule string) string {
		return "{endpointSelector: {}, ingress: [" + narrowIn + "], egress: [" + rule + "]}"
	}
	dns := "toPorts: [{ports: [{port: '53', protocol: UDP}]}]"
	cases := []struct {
		name, spec string
		n043, n044 int
	}{
		// 1. no L3 peer field is a wildcard
		{"ingress with only toPorts is open", in("{toPorts: [{ports: [{port: '443'}]}]}"), 1, 0},
		{"ingress with only icmps is open", in("{icmps: [{fields: [{type: 8}]}]}"), 1, 0},
		{"egress with only icmps is open", eg("{icmps: [{fields: [{type: 8}]}]}"), 0, 1},
		{"egress with only wide toPorts is open", eg("{toPorts: [{ports: [{port: '1', endPort: 2000}]}]}"), 0, 1},
		{"egress with toPorts without ports is open", eg("{toPorts: [{rules: {dns: [{matchPattern: '*'}]}}]}"), 0, 1},
		{"egress with port 0 is open", eg("{toPorts: [{ports: [{port: '0'}]}]}"), 0, 1},
		{"fully empty ingress rule is the default deny idiom", in("{}"), 0, 0},
		{"fully empty egress rule is the default deny idiom", eg("{}"), 0, 0},
		// 3. narrow ports exemption, egress only
		{"egress with only DNS ports is narrow", eg("{" + dns + "}"), 0, 0},
		{"toCIDR everything on DNS is narrow", eg("{toCIDR: [0.0.0.0/0], " + dns + "}"), 0, 0},
		{"toEntities world on DNS is narrow", eg("{toEntities: [world], " + dns + "}"), 0, 0},
		{"toEntities all on DNS is narrow", eg("{toEntities: [all], " + dns + "}"), 0, 0},
		{"toCIDR everything on a wide range is open", eg("{toCIDR: [0.0.0.0/0], toPorts: [{ports: [{port: '1', endPort: 65535}]}]}"), 0, 1},
		{"toCIDR everything with one portless entry is open", eg("{toCIDR: [0.0.0.0/0], toPorts: [{ports: [{port: '53'}]}, {}]}"), 0, 1},
		{"toCIDR everything with no ports is open", eg("{toCIDR: [0.0.0.0/0]}"), 0, 1},
		{"ingress keeps no ports exemption: world", in("{fromEntities: [world], toPorts: [{ports: [{port: '443'}]}]}"), 1, 0},
		{"ingress keeps no ports exemption: fromCIDR", in("{fromCIDR: [0.0.0.0/0], toPorts: [{ports: [{port: '443'}]}]}"), 1, 0},
		{"unjudged peer is not exempted by ports", eg("{toFQDNs: [{matchName: example.com}], " + dns + "}"), 0, 1},
		// 2. namespace-label selectors
		{"fromEndpoints namespace Exists is open", in("{fromEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: Exists}]}]}"), 1, 0},
		{"fromEndpoints namespace NotIn is open", in("{fromEndpoints: [{matchExpressions: [{key: io.kubernetes.pod.namespace, operator: NotIn, values: [kube-system]}]}]}"), 1, 0},
		{"fromEndpoints any: prefix Exists is open", in("{fromEndpoints: [{matchExpressions: [{key: 'any:io.kubernetes.pod.namespace', operator: Exists}]}]}"), 1, 0},
		{"toEndpoints namespace Exists is open", eg("{toEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: Exists}]}]}"), 0, 1},
		{"toEndpoints namespace NotIn is open", eg("{toEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: NotIn, values: [x]}]}]}"), 0, 1},
		{"toEndpoints namespace Exists on DNS is narrow", eg("{toEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: Exists}]}], " + dns + "}"), 0, 0},
		{"namespace In one value is narrow", in("{fromEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: In, values: [t]}]}]}"), 0, 0},
		{"namespace matchLabels is narrow", eg("{toEndpoints: [{matchLabels: {'" + nsLabel + "': other}}]}"), 0, 0},
		{"namespace Exists plus another label is narrow", in("{fromEndpoints: [{matchExpressions: [{key: '" + nsLabel + "', operator: Exists}, {key: app, operator: In, values: [a]}]}]}"), 0, 0},
	}
	for _, kind := range []string{"CiliumClusterwideNetworkPolicy", "CiliumNetworkPolicy"} {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				doc := nsT + ciliumPolicy(kind, c.spec) + netpol("web", weakPolicy)
				if got := evalRule(t, "GPW-043", doc, rules.Options{}); len(got) != c.n043 {
					t.Errorf("GPW-043: got %d findings, want %d: %+v", len(got), c.n043, got)
				}
				if got := evalRule(t, "GPW-044", doc, rules.Options{}); len(got) != c.n044 {
					t.Errorf("GPW-044: got %d findings, want %d: %+v", len(got), c.n044, got)
				}
			})
		}
	}
}
