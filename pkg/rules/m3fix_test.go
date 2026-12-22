// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func ccnp(selector string) string {
	return "---\napiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata: {name: w}\nspec: {endpointSelector: " + selector + ", ingress: [{}], egress: [{}]}\n"
}

func cnp(selector string) string {
	return "---\napiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: c, namespace: t}\nspec: {endpointSelector: " + selector + ", ingress: [{}], egress: [{}]}\n"
}

func TestCiliumPolicyCountsOnlyWhenItCoversTheNamespace(t *testing.T) {
	cases := []struct {
		name, doc string
		suppress  bool
	}{
		{"CCNP for another namespace", nsT + ccnp(`{matchLabels: {"k8s:io.kubernetes.pod.namespace": other}}`), false},
		{"CCNP with an app label", nsT + ccnp(`{matchLabels: {app: web}}`), false},
		{"CCNP on namespace and app label is partial", nsT + ccnp(`{matchLabels: {"k8s:io.kubernetes.pod.namespace": t, app: web}}`), false},
		{"CCNP with empty selector", nsT + ccnp(`{}`), true},
		{"CCNP selecting this namespace", nsT + ccnp(`{matchLabels: {"k8s:io.kubernetes.pod.namespace": t}}`), true},
		{"CCNP selecting this namespace, bare key", nsT + ccnp(`{matchLabels: {io.kubernetes.pod.namespace: t}}`), true},
		{"CCNP expression In", nsT + ccnp(`{matchExpressions: [{key: "k8s:io.kubernetes.pod.namespace", operator: In, values: [t, x]}]}`), true},
		{"CCNP expression In another namespace", nsT + ccnp(`{matchExpressions: [{key: "k8s:io.kubernetes.pod.namespace", operator: In, values: [x]}]}`), false},
		{"CCNP with nodeSelector only", nsT + "---\napiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata: {name: w}\nspec: {nodeSelector: {}}\n", false},
		{"CCNP specs entry selects all", nsT + "---\napiVersion: cilium.io/v2\nkind: CiliumClusterwideNetworkPolicy\nmetadata: {name: w}\nspecs: [{endpointSelector: {matchLabels: {app: x}}}, {endpointSelector: {}, ingress: [{}], egress: [{}]}]\n", true},
		{"CNP with empty selector", nsT + cnp(`{}`), true},
		{"CNP with a pod selector", nsT + cnp(`{matchLabels: {app: web}}`), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			want := 1
			if c.suppress {
				want = 0
			}
			if got := evalRule(t, "GPW-010", c.doc, rules.Options{}); len(got) != want {
				t.Errorf("GPW-010: got %d findings, want %d: %+v", len(got), want, got)
			}
			// With a Kubernetes policy that is no default deny, GPW-043 and
			// GPW-044 follow the same rule.
			weak := c.doc + netpol("web", "  podSelector: {matchLabels: {app: web}}\n  policyTypes: [Ingress, Egress]\n")
			for _, id := range []string{"GPW-043", "GPW-044"} {
				if got := evalRule(t, id, weak, rules.Options{}); len(got) != want {
					t.Errorf("%s: got %d findings, want %d: %+v", id, len(got), want, got)
				}
			}
		})
	}
}

func TestCiliumNotesNameTheUnjudgedNamespaces(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(doc string) []rules.Skip {
		res, err := collect.Decode([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return rules.CiliumNotes(rs, res, rules.Options{})
	}
	notes := decode(nsT + ccnp(`{}`))
	if len(notes) != 1 || notes[0].RuleID != "GPW-010" || !notes[0].Partial || notes[0].Reason != rules.SkipCilium ||
		!strings.HasSuffix(notes[0].Detail, ": t") {
		t.Fatalf("want one partial GPW-010 note naming t, got %+v", notes)
	}
	if rules.Incomplete(notes) {
		t.Error("a Cilium note must not mark the scan incomplete")
	}
	if notes := decode(nsT + ccnp(`{matchLabels: {app: web}}`)); len(notes) != 0 {
		t.Errorf("a partial policy is judged normally, got notes %+v", notes)
	}
	notes = decode(nsT + ccnp(`{}`) + netpol("web", "  podSelector: {matchLabels: {app: web}}\n"))
	if len(notes) != 2 || notes[0].RuleID != "GPW-043" || notes[1].RuleID != "GPW-044" {
		t.Errorf("want notes for GPW-043 and GPW-044, got %+v", notes)
	}
}

func roleBindingIn(ns, roleKind, role, subjects string) string {
	return fmt.Sprintf(`
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: rb, namespace: %s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: %s, name: %s}
subjects: %s
`, ns, roleKind, role, subjects)
}

func roleIn(ns, rule string) string {
	return fmt.Sprintf(`
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: r, namespace: %s}
rules: [%s]
`, ns, rule)
}

const secretsRule = `{apiGroups: [""], resources: [secrets], verbs: [get]}`

func TestTenantGrantThroughRoleBinding(t *testing.T) {
	cases := []struct {
		name, doc, sev, contains string
		want                     int
	}{
		{"bound in another tenant namespace", roleBindingIn("tenant-b", "Role", "r", tenantSA) + roleIn("tenant-b", secretsRule), "high", "in namespace tenant-b", 1},
		{"bound in kube-system", roleBindingIn("kube-system", "Role", "r", tenantSA) + roleIn("kube-system", secretsRule), "critical", "in namespace kube-system", 1},
		{"bound in an openshift namespace", roleBindingIn("openshift-monitoring", "Role", "r", tenantSA) + roleIn("openshift-monitoring", secretsRule), "critical", "", 1},
		{"bound in its own namespace", roleBindingIn("tenant-a", "Role", "r", tenantSA) + roleIn("tenant-a", secretsRule), "", "", 0},
		{"ClusterRole through a RoleBinding elsewhere", roleBindingIn("tenant-b", "ClusterRole", "cr", tenantSA) + clusterRoleNamed("cr", secretsRule), "high", "ClusterRole cr", 1},
		{"group form", roleBindingIn("tenant-b", "Role", "r", `[{kind: Group, name: "system:serviceaccounts:tenant-a"}]`) + roleIn("tenant-b", secretsRule), "high", "", 1},
		{"user form", roleBindingIn("tenant-b", "Role", "r", `[{kind: User, name: "system:serviceaccount:tenant-a:build"}]`) + roleIn("tenant-b", secretsRule), "high", "", 1},
		{"harmless role", roleBindingIn("tenant-b", "Role", "r", tenantSA) + roleIn("tenant-b", `{apiGroups: [""], resources: [configmaps], verbs: [get]}`), "", "", 0},
		{"role not collected", roleBindingIn("tenant-b", "Role", "missing", tenantSA), "high", "unreadable", 1},
		{"role not collected in kube-system", roleBindingIn("kube-system", "Role", "missing", tenantSA), "critical", "unreadable", 1},
		{"role of the same name in another namespace does not count", roleBindingIn("tenant-b", "Role", "r", tenantSA) + roleIn("tenant-c", secretsRule), "high", "unreadable", 1},
		{"wildcard role", roleBindingIn("tenant-b", "Role", "r", tenantSA) + roleIn("tenant-b", `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`), "high", "full access to the namespace", 1},
		{"subject that is not a tenant", roleBindingIn("tenant-b", "Role", "r", `[{kind: ServiceAccount, name: x, namespace: kube-system}]`) + roleIn("tenant-b", secretsRule), "", "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := run(t, "GPW-042", c.doc, rules.Options{})
			if len(got) != c.want {
				t.Fatalf("want %d findings, got %+v", c.want, got)
			}
			if c.want == 0 {
				return
			}
			if got[0].Severity != c.sev {
				t.Errorf("severity %s, want %s: %+v", got[0].Severity, c.sev, got[0])
			}
			if !strings.Contains(got[0].Message, c.contains) {
				t.Errorf("message %q lacks %q", got[0].Message, c.contains)
			}
			if got[0].AffectedNamespace != "tenant-a" {
				t.Errorf("affected namespace %q, want tenant-a", got[0].AffectedNamespace)
			}
		})
	}
}

func TestTenantGrantPlatformNamespaceDeclared(t *testing.T) {
	doc := roleBindingIn("ops", "Role", "r", tenantSA) + roleIn("ops", secretsRule)
	got := run(t, "GPW-042", doc, rules.Options{PlatformNamespaces: []string{"ops"}})
	if len(got) != 1 || got[0].Severity != "critical" {
		t.Fatalf("declared platform namespace: want one critical finding, got %+v", got)
	}
}

func TestTenantGrantRoleBindingRuleSkipsWithoutRoles(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"Role", "RoleBinding"} {
		found := false
		for _, s := range rules.Skips(rs, rules.Options{NotCollected: map[string]bool{kind: true}}) {
			found = found || s.RuleID == "GPW-042"
		}
		if !found {
			t.Errorf("GPW-042 should be skipped when %s could not be read", kind)
		}
	}
}

func clusterRoleNamed(name, rule string) string {
	return fmt.Sprintf(`
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: %s}
rules: [%s]
`, name, rule)
}
