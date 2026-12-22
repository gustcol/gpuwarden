// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func decodeDoc(t *testing.T, doc string) []model.Resource {
	t.Helper()
	res, err := collect.Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func ciliumPolicy(kind, spec string) string {
	meta := "{name: c}"
	if kind == "CiliumNetworkPolicy" {
		meta = "{name: c, namespace: t}"
	}
	return "---\napiVersion: cilium.io/v2\nkind: " + kind + "\nmetadata: " + meta + "\nspec: " + spec + "\n"
}

// A Kubernetes policy that is not a default deny, so GPW-043 and GPW-044 have
// something to judge.
const weakPolicy = "  podSelector: {matchLabels: {app: web}}\n  policyTypes: [Ingress, Egress]\n"

func TestCiliumIsCreditedPerDirection(t *testing.T) {
	cases := []struct {
		name, spec string
		// findings expected with no Kubernetes policy (GPW-010) and, next to
		// weakPolicy, for GPW-043 (ingress) and GPW-044 (egress)
		n010, n043, n044 int
	}{
		{"review scenario: default deny off, egress-only DNS rule",
			"{endpointSelector: {}, enableDefaultDeny: {ingress: false, egress: false}, egress: [{toEndpoints: [{}], toPorts: [{ports: [{port: '53', protocol: ANY}]}]}]}", 1, 1, 1},
		{"egress rules only guard egress",
			"{endpointSelector: {}, egress: [{toEntities: [kube-apiserver]}]}", 0, 1, 0},
		{"ingress rules only guard ingress",
			"{endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {role: db}}]}]}", 0, 0, 1},
		{"no rules at all guard nothing",
			"{endpointSelector: {}}", 1, 1, 1},
		{"default deny off for ingress only",
			"{endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingress: [{fromEndpoints: [{matchLabels: {role: db}}]}], egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}", 0, 1, 0},
		{"default deny off for egress only",
			"{endpointSelector: {}, enableDefaultDeny: {egress: false}, ingress: [{fromEndpoints: [{matchLabels: {role: db}}]}], egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}", 0, 0, 1},
		{"default deny explicitly on",
			"{endpointSelector: {}, enableDefaultDeny: {ingress: true, egress: true}, ingress: [{fromEndpoints: [{matchLabels: {role: db}}]}], egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}", 0, 0, 0},
		{"fromEntities all opens ingress",
			"{endpointSelector: {}, ingress: [{fromEntities: [all]}]}", 1, 1, 1},
		{"fromEntities cluster opens ingress",
			"{endpointSelector: {}, ingress: [{fromEntities: [host, cluster]}]}", 1, 1, 1},
		{"fromEntities world opens ingress",
			"{endpointSelector: {}, ingress: [{fromEntities: [world]}]}", 1, 1, 1},
		{"fromEntities host is narrow",
			"{endpointSelector: {}, ingress: [{fromEntities: [host]}]}", 0, 0, 1},
		{"toEntities all opens egress",
			"{endpointSelector: {}, egress: [{toEntities: [all]}]}", 1, 1, 1},
		{"toEntities world is internet-only egress and stays clean",
			"{endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {role: db}}]}], egress: [{toEntities: [world]}]}", 0, 0, 0},
		{"toEntities cluster opens egress",
			"{endpointSelector: {}, egress: [{toEntities: [cluster]}]}", 1, 1, 1},
		{"toEntities kube-apiserver is narrow",
			"{endpointSelector: {}, egress: [{toEntities: [kube-apiserver]}]}", 0, 1, 0},
		{"allow-all ingress but a real egress rule",
			"{endpointSelector: {}, ingress: [{fromEntities: [all]}], egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}", 0, 1, 0},
		{"ingressDeny counts as a rule",
			"{endpointSelector: {}, ingressDeny: [{fromEntities: [world]}]}", 0, 0, 1},
		{"egressDeny counts as a rule",
			"{endpointSelector: {}, egressDeny: [{toEntities: [world]}]}", 0, 1, 0},
		{"deny rules do not count when default deny is off",
			"{endpointSelector: {}, enableDefaultDeny: {ingress: false, egress: false}, egressDeny: [{toEntities: [world]}]}", 1, 1, 1},
		{"partial endpointSelector still does not cover",
			"{endpointSelector: {matchLabels: {app: web}}, ingress: [{fromEndpoints: [{matchLabels: {role: db}}]}], egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}", 1, 1, 1},
	}
	for _, kind := range []string{"CiliumClusterwideNetworkPolicy", "CiliumNetworkPolicy"} {
		for _, c := range cases {
			t.Run(kind+"/"+c.name, func(t *testing.T) {
				doc := nsT + ciliumPolicy(kind, c.spec)
				if got := evalRule(t, "GPW-010", doc, rules.Options{}); len(got) != c.n010 {
					t.Errorf("GPW-010: got %d findings, want %d: %+v", len(got), c.n010, got)
				}
				weak := doc + netpol("web", weakPolicy)
				if got := evalRule(t, "GPW-043", weak, rules.Options{}); len(got) != c.n043 {
					t.Errorf("GPW-043: got %d findings, want %d: %+v", len(got), c.n043, got)
				}
				if got := evalRule(t, "GPW-044", weak, rules.Options{}); len(got) != c.n044 {
					t.Errorf("GPW-044: got %d findings, want %d: %+v", len(got), c.n044, got)
				}
			})
		}
	}
}

func TestCiliumNotesFollowTheDirection(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	doc := nsT + ciliumPolicy("CiliumClusterwideNetworkPolicy", "{endpointSelector: {}, egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}") +
		netpol("web", weakPolicy)
	res := decodeDoc(t, doc)
	notes := rules.CiliumNotes(rs, res, rules.Options{})
	if len(notes) != 1 || notes[0].RuleID != "GPW-044" {
		t.Errorf("an egress-only Cilium policy should note GPW-044 only, got %+v", notes)
	}
	doc = nsT + ciliumPolicy("CiliumClusterwideNetworkPolicy", "{endpointSelector: {}, enableDefaultDeny: {ingress: false, egress: false}, egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}")
	if notes := rules.CiliumNotes(rs, decodeDoc(t, doc), rules.Options{}); len(notes) != 0 {
		t.Errorf("a policy with default deny off guards nothing, got notes %+v", notes)
	}
}

func TestEgressAllowAllIsReportedPerPolicy(t *testing.T) {
	allEgress := func(rule string) string {
		return "  podSelector: {}\n  policyTypes: [Egress]\n  egress:\n    - " + rule + "\n"
	}
	cases := []struct {
		name, doc string
		want      int
		contains  string
		absent    string
	}{
		{"deny plus allow-all policy", nsT + netpol("deny", denyAll) + netpol("open", allEgress("{}")), 1, "NetworkPolicy open", "is missing"},
		{"deny plus allow-all for some pods", nsT + netpol("deny", denyAll) +
			netpol("open", "  podSelector: {matchLabels: {app: w}}\n  policyTypes: [Egress]\n  egress:\n    - {}\n"), 1, "for some pods", ""},
		{"deny plus 0.0.0.0/0", nsT + netpol("deny", denyAll) + netpol("open", allEgress("to: [{ipBlock: {cidr: 0.0.0.0/0}}]")), 1, "NetworkPolicy open", ""},
		{"deny plus dns only stays clean", nsT + netpol("deny", denyAll) + netpol("dns", allEgress("ports: [{port: 53, protocol: UDP}]")), 0, "", ""},
		{"open policy without Egress in policyTypes is ignored by Kubernetes",
			nsT + netpol("deny", denyAll) + netpol("open", "  podSelector: {}\n  policyTypes: [Ingress]\n  egress:\n    - {}\n"), 0, "", ""},
		{"allow-all and no deny reports the policy, not a missing deny", nsT + netpol("open", allEgress("{}")), 1, "NetworkPolicy open", "none denies"},
		{"no deny and a partial allow-all reports both",
			nsT + netpol("open", "  podSelector: {matchLabels: {app: w}}\n  policyTypes: [Egress]\n  egress:\n    - {}\n"), 2, "none denies egress", ""},
		{"no deny at all keeps the missing message", nsT + netpol("web", weakPolicy), 1, "none denies egress", ""},
		{"Cilium egress guard still shows an allow-all policy",
			nsT + ciliumPolicy("CiliumNetworkPolicy", "{endpointSelector: {}, egress: [{toEndpoints: [{matchLabels: {role: db}}]}]}") + netpol("open", allEgress("{}")), 1, "NetworkPolicy open", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalRule(t, "GPW-044", c.doc, rules.Options{})
			var msgs []string
			for _, f := range got {
				msgs = append(msgs, f.Message)
			}
			all := strings.Join(msgs, "|")
			if len(got) != c.want {
				t.Fatalf("got %d findings, want %d: %q", len(got), c.want, msgs)
			}
			if c.contains != "" && !strings.Contains(all, c.contains) {
				t.Errorf("messages %q lack %q", msgs, c.contains)
			}
			if c.absent != "" && strings.Contains(all, c.absent) {
				t.Errorf("messages %q should not contain %q", msgs, c.absent)
			}
		})
	}
}

func TestBroadPeersAreRecognized(t *testing.T) {
	in := func(peer string) string {
		return nsT + netpol("deny", denyAll) + netpol("p", "  podSelector: {}\n  policyTypes: [Ingress]\n  ingress:\n    - from:\n        - "+peer+"\n")
	}
	out := func(peer, ports string) string {
		return nsT + netpol("deny", denyAll) + netpol("p", "  podSelector: {}\n  policyTypes: [Egress]\n  egress:\n    - "+ports+"to:\n        - "+peer+"\n")
	}
	exists := "namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: Exists}]}"
	cases := []struct {
		name, doc, id string
		want          int
	}{
		{"ingress from 10.0.0.0/8", in("ipBlock: {cidr: 10.0.0.0/8}"), "GPW-043", 1},
		{"ingress from 172.16.0.0/12", in("ipBlock: {cidr: 172.16.0.0/12}"), "GPW-043", 1},
		{"ingress from 192.168.0.0/16", in("ipBlock: {cidr: 192.168.0.0/16}"), "GPW-043", 1},
		{"ingress from one /24 stays narrow", in("ipBlock: {cidr: 10.0.5.0/24}"), "GPW-043", 0},
		{"egress to 10.0.0.0/8", out("ipBlock: {cidr: 10.0.0.0/8}", ""), "GPW-044", 1},
		{"egress to 10.0.0.0/8 on dns only stays clean", out("ipBlock: {cidr: 10.0.0.0/8}", "ports: [{port: 53, protocol: UDP}]\n      "), "GPW-044", 0},
		{"egress to the internet only (RFC1918 excepted) is clean",
			out("ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]}", ""), "GPW-044", 0},
		{"egress to 0.0.0.0/0 except 10/8 still reaches 172 and 192",
			out("ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}", ""), "GPW-044", 1},
		{"ingress namespaceSelector Exists on the name label", in(exists), "GPW-043", 1},
		{"egress namespaceSelector Exists on the name label", out(exists, ""), "GPW-044", 1},
		{"namespaceSelector NotIn on the name label", in("namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system]}]}"), "GPW-043", 1},
		{"namespaceSelector In on the name label is narrow", in("namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [a]}]}"), "GPW-043", 0},
		{"namespaceSelector Exists on another key is narrow", in("namespaceSelector: {matchExpressions: [{key: team, operator: Exists}]}"), "GPW-043", 0},
		{"Exists on the name label with a pod selector is narrow",
			in("{namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: Exists}]}, podSelector: {matchLabels: {app: a}}}"), "GPW-043", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := evalRule(t, c.id, c.doc, rules.Options{}); len(got) != c.want {
				t.Errorf("%s: got %d findings, want %d: %+v", c.id, len(got), c.want, got)
			}
		})
	}
}
