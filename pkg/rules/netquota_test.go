// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

const nsT = "apiVersion: v1\nkind: Namespace\nmetadata: {name: t}\n"

func netpol(name, spec string) string {
	return "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: " + name + ", namespace: t}\nspec:\n" + spec
}

const denyAll = "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n"

func TestNetworkPolicyStrength(t *testing.T) {
	cilium := "---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: c, namespace: t}\nspec: {endpointSelector: {}, ingress: [{}], egress: [{}]}\n"
	ciliumWide := "---\napiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata: {name: c}\nspec: {endpointSelector: {}, ingress: [{}], egress: [{}]}\n"
	ingressFrom := func(peer string) string {
		return "  podSelector: {}\n  policyTypes: [Ingress]\n  ingress:\n    - from:\n        - " + peer + "\n"
	}
	cases := []struct {
		name, doc string
		// expected finding counts for GPW-010, GPW-043 and GPW-044
		n010, n043, n044 int
		msg043           string
	}{
		{"no policy", nsT, 1, 0, 0, ""},
		{"full default deny", nsT + netpol("deny", denyAll), 0, 0, 0, ""},
		{"deny without policyTypes is ingress only", nsT + netpol("deny", "  podSelector: {}\n"), 0, 0, 1, ""},
		{"ingress only", nsT + netpol("deny", "  podSelector: {}\n  policyTypes: [Ingress]\n"), 0, 0, 1, ""},
		{"egress only", nsT + netpol("deny", "  podSelector: {}\n  policyTypes: [Egress]\n"), 0, 1, 0, "denies ingress by default"},
		{"selective policy only", nsT + netpol("web", "  podSelector: {matchLabels: {app: web}}\n  policyTypes: [Ingress, Egress]\n"), 0, 1, 1, "web"},
		{"empty from", nsT + netpol("deny", denyAll) + netpol("open", "  podSelector: {matchLabels: {app: w}}\n  policyTypes: [Ingress]\n  ingress:\n    - ports: [{port: 80}]\n"), 0, 1, 0, "NetworkPolicy open"},
		{"empty namespaceSelector", nsT + netpol("deny", denyAll) + netpol("open", ingressFrom("namespaceSelector: {}")), 0, 1, 0, "allows every source"},
		{"deny policy that itself allows all", nsT + netpol("deny", "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n  ingress:\n    - {}\n"), 0, 2, 0, "none denies ingress"},
		{"ipBlock everything", nsT + netpol("deny", denyAll) + netpol("open", ingressFrom("ipBlock: {cidr: 0.0.0.0/0}")), 0, 1, 0, ""},
		{"namespaceSelector with labels is narrow", nsT + netpol("deny", denyAll) + netpol("ok", ingressFrom("namespaceSelector: {matchLabels: {team: a}}")), 0, 0, 0, ""},
		{"empty namespaceSelector with pod labels is narrow", nsT + netpol("deny", denyAll) + netpol("ok", ingressFrom("{namespaceSelector: {}, podSelector: {matchLabels: {app: a}}}")), 0, 0, 0, ""},
		{"egress allow-all rule is not a deny", nsT + netpol("deny", "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n  egress:\n    - {}\n"), 0, 0, 1, ""},
		{"dns only egress keeps the deny", nsT + netpol("deny", "  podSelector: {}\n  policyTypes: [Ingress, Egress]\n  egress:\n    - ports: [{port: 53, protocol: UDP}]\n"), 0, 0, 0, ""},
		{"cilium only", nsT + cilium, 0, 0, 0, ""},
		{"cluster wide cilium only", nsT + ciliumWide, 0, 0, 0, ""},
		{"cilium plus weak k8s policy: deny gaps not claimed", nsT + cilium + netpol("web", "  podSelector: {matchLabels: {app: web}}\n  policyTypes: [Ingress]\n"), 0, 0, 0, ""},
		{"cilium plus allow-all is still reported", nsT + cilium + netpol("open", "  podSelector: {}\n  policyTypes: [Ingress]\n  ingress:\n    - {}\n"), 0, 1, 0, "allows every source"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for id, want := range map[string]int{"GPW-010": c.n010, "GPW-043": c.n043, "GPW-044": c.n044} {
				if got := evalRule(t, id, c.doc, rules.Options{}); len(got) != want {
					t.Errorf("%s: got %d findings, want %d: %+v", id, len(got), want, got)
				}
			}
			if c.msg043 != "" {
				var all []string
				for _, f := range evalRule(t, "GPW-043", c.doc, rules.Options{}) {
					all = append(all, f.Message)
				}
				if !strings.Contains(strings.Join(all, "|"), c.msg043) {
					t.Errorf("GPW-043 messages %q lack %q", all, c.msg043)
				}
			}
		})
	}
}

func TestNetworkRulesSkipWhenPoliciesNotCollected(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	skips := rules.Skips(rs, rules.Options{NotCollected: map[string]bool{"CiliumNetworkPolicy": true}})
	got := map[string]bool{}
	for _, s := range skips {
		got[s.RuleID] = true
	}
	for _, id := range []string{"GPW-010", "GPW-043", "GPW-044"} {
		if !got[id] {
			t.Errorf("%s should be skipped when Cilium policies could not be read", id)
		}
	}
}

func quotaGPUPod(resource string) string {
	return "---\napiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: t}\nspec:\n  containers:\n    - name: c\n      resources:\n        limits: {" + resource + ": 1}\n"
}

func nq_quota(hard string) string {
	return "---\napiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: t}\nspec:\n  hard: {" + hard + "}\n"
}

const sharedConfig = `---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: gpu-operator}
data:
  config.yaml: |
    version: v1
    sharing:
      timeSlicing:
        renameByDefault: true
        resources:
          - {name: nvidia.com/gpu, replicas: 4}
---
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: cluster-policy}
spec:
  devicePlugin:
    config: {name: plugin-config, default: config.yaml}
`

func TestGPUQuotaMustNameTheResource(t *testing.T) {
	cases := []struct {
		name, doc string
		want      int
		msg       string
	}{
		{"matching nq_quota", nsT + quotaGPUPod("nvidia.com/gpu") + nq_quota("requests.nvidia.com/gpu: 2"), 0, ""},
		{"no nq_quota", nsT + quotaGPUPod("nvidia.com/gpu"), 1, "no ResourceQuota"},
		{"cpu only nq_quota", nsT + quotaGPUPod("nvidia.com/gpu") + nq_quota("limits.cpu: 8, limits.memory: 8Gi"), 1, "does not cap it"},
		{"nq_quota on whole GPU, pods use shared", nsT + quotaGPUPod("nvidia.com/gpu.shared") + nq_quota("requests.nvidia.com/gpu: 2"), 1, "nvidia.com/gpu.shared"},
		{"nq_quota on shared name", nsT + quotaGPUPod("nvidia.com/gpu.shared") + nq_quota("requests.nvidia.com/gpu.shared: 8"), 0, ""},
		{"no GPU pods, no nq_quota", nsT + "---\napiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: t}\nspec: {containers: [{name: c}]}\n", 0, ""},
		{"amd gpu", nsT + quotaGPUPod("amd.com/gpu") + nq_quota("requests.nvidia.com/gpu: 2"), 1, "amd.com/gpu"},
		{"renamed resource from sharing config", nsT + sharedConfig + quotaGPUPod("nvidia.com/gpu.shared") + nq_quota("requests.nvidia.com/gpu: 2"), 1, "nvidia.com/gpu.shared"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := evalRule(t, "GPW-045", c.doc, rules.Options{})
			if len(got) != c.want {
				t.Fatalf("got %d findings, want %d: %+v", len(got), c.want, got)
			}
			if c.want == 1 && (got[0].Kind != "Namespace" || !strings.Contains(got[0].Message, c.msg)) {
				t.Errorf("finding %+v lacks %q", got[0], c.msg)
			}
		})
	}
}

func TestGPUQuotaCountsWorkloadTemplates(t *testing.T) {
	doc := nsT + `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: d, namespace: t}
spec:
  template:
    spec:
      containers:
        - {name: c, resources: {requests: {nvidia.com/mig-1g.5gb: 1}}}
`
	got := evalRule(t, "GPW-045", doc, rules.Options{})
	if len(got) != 1 || !strings.Contains(got[0].Message, "nvidia.com/mig-1g.5gb") {
		t.Fatalf("got %+v", got)
	}
}

func TestGPUQuotaSkippedWithoutQuotaInput(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rules.Skips(rs, rules.Options{NotCollected: map[string]bool{"ResourceQuota": true}}) {
		if s.RuleID == "GPW-045" {
			return
		}
	}
	t.Error("GPW-045 should be skipped when ResourceQuotas were not collected")
}
