// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	narrowIn = "{fromEndpoints: [{matchLabels: {role: db}}]}"
	narrowEg = "{toEndpoints: [{matchLabels: {role: db}}]}"
	rfcExcep = "except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]"
)

// Each policy has a narrow rule in the other direction, so only one direction
// is under test: 0 findings means it is credited, 1 means it is not.
func TestCiliumCIDRAndUnknownPeers(t *testing.T) {
	in := func(rule string) string {
		return "{endpointSelector: {}, ingress: [" + rule + "], egress: [" + narrowEg + "]}"
	}
	eg := func(rule string) string {
		return "{endpointSelector: {}, ingress: [" + narrowIn + "], egress: [" + rule + "]}"
	}
	cases := []struct {
		name, spec string
		n043, n044 int
	}{
		{"fromCIDR everything", in("{fromCIDR: [0.0.0.0/0]}"), 1, 0},
		{"fromCIDR IPv6 everything", in("{fromCIDR: ['::/0']}"), 1, 0},
		{"fromCIDRSet internet minus RFC1918 is open for ingress", in("{fromCIDRSet: [{cidr: 0.0.0.0/0, " + rfcExcep + "}]}"), 1, 0},
		{"fromCIDRSet 10/8", in("{fromCIDRSet: [{cidr: 10.0.0.0/8}]}"), 1, 0},
		{"fromCIDR one /24 is narrow", in("{fromCIDR: [10.1.2.0/24]}"), 0, 0},
		{"fromCIDRSet public /16 is narrow", in("{fromCIDRSet: [{cidr: 8.8.0.0/16}]}"), 0, 0},
		{"fromCIDR and fromCIDRSet together cover most of 10/8", in("{fromCIDR: [10.0.0.0/9], fromCIDRSet: [{cidr: 10.128.0.0/10}]}"), 1, 0},
		{"toCIDR everything", eg("{toCIDR: [0.0.0.0/0]}"), 0, 1},
		{"toCIDR IPv6 everything", eg("{toCIDR: ['::/0']}"), 0, 1},
		{"toCIDRSet 10/8", eg("{toCIDRSet: [{cidr: 10.0.0.0/8}]}"), 0, 1},
		{"toCIDRSet everything but one private range", eg("{toCIDRSet: [{cidr: 0.0.0.0/0, except: [10.0.0.0/8]}]}"), 0, 1},
		{"toCIDRSet internet minus RFC1918 stays clean for egress", eg("{toCIDRSet: [{cidr: 0.0.0.0/0, " + rfcExcep + "}]}"), 0, 0},
		{"toCIDR one host is narrow", eg("{toCIDR: [203.0.113.7/32]}"), 0, 0},
		{"bare address is a host", eg("{toCIDR: [203.0.113.7]}"), 0, 0},
		{"unparsable CIDR fails closed", eg("{toCIDR: [nonsense]}"), 0, 1},
		{"cidrGroupRef is not understood", eg("{toCIDRSet: [{cidrGroupRef: partners}]}"), 0, 1},
		{"fromRequires", in("{fromRequires: [{matchLabels: {a: b}}]}"), 1, 0},
		{"fromGroups", in("{fromGroups: [{aws: {securityGroupsIds: [sg-1]}}]}"), 1, 0},
		{"fromNodes", in("{fromNodes: [{matchLabels: {a: b}}]}"), 1, 0},
		{"toFQDNs", eg("{toFQDNs: [{matchName: example.com}]}"), 0, 1},
		{"toServices", eg("{toServices: [{k8sService: {serviceName: s, namespace: n}}]}"), 0, 1},
		{"toGroups", eg("{toGroups: [{aws: {securityGroupsIds: [sg-1]}}]}"), 0, 1},
		{"toNodes", eg("{toNodes: [{matchLabels: {a: b}}]}"), 0, 1},
		{"toRequires", eg("{toRequires: [{matchLabels: {a: b}}]}"), 0, 1},
		{"toPorts next to a narrow peer is fine", eg("{toEndpoints: [{matchLabels: {role: db}}], toPorts: [{ports: [{port: '443'}]}]}"), 0, 0},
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

// An empty endpoint selector means every endpoint of the cluster only in a
// cluster wide policy. In a namespaced policy it means the policy namespace.
func TestCiliumEmptyEndpointSelectorIsClusterWideOnly(t *testing.T) {
	spec := "{endpointSelector: {}, ingress: [{fromEndpoints: [{}]}], egress: [{toEndpoints: [{}]}]}"
	cases := []struct {
		kind       string
		n043, n044 int
	}{
		{"CiliumClusterwideNetworkPolicy", 1, 1},
		{"CiliumNetworkPolicy", 0, 0},
	}
	for _, c := range cases {
		doc := nsT + ciliumPolicy(c.kind, spec) + netpol("web", weakPolicy)
		if got := evalRule(t, "GPW-043", doc, rules.Options{}); len(got) != c.n043 {
			t.Errorf("%s GPW-043: got %d, want %d: %+v", c.kind, len(got), c.n043, got)
		}
		if got := evalRule(t, "GPW-044", doc, rules.Options{}); len(got) != c.n044 {
			t.Errorf("%s GPW-044: got %d, want %d: %+v", c.kind, len(got), c.n044, got)
		}
	}
	// Mixed in with other selectors the empty one still opens the rule.
	mixed := "{endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {a: b}}, {}]}], egress: [" + narrowEg + "]}"
	doc := nsT + ciliumPolicy("CiliumClusterwideNetworkPolicy", mixed) + netpol("web", weakPolicy)
	if got := evalRule(t, "GPW-043", doc, rules.Options{}); len(got) != 1 {
		t.Errorf("mixed empty selector: got %d findings, want 1: %+v", len(got), got)
	}
}
