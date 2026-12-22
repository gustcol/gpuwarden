// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"sort"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func affected(fs []rules.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.AffectedNamespace)
	}
	sort.Strings(out)
	return out
}

const crbHead = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: b}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects:
`

func TestClusterRoleBindingFindingNamesTheTenantNamespace(t *testing.T) {
	doc := crbHead + "  - {kind: Group, name: \"system:serviceaccounts:tenant-a\", apiGroup: rbac.authorization.k8s.io}\n"
	got := evalRule(t, "GPW-021", doc, rules.Options{})
	if len(got) != 1 || got[0].AffectedNamespace != "tenant-a" || got[0].Namespace != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestSeveralTenantNamespacesGiveOneFindingEach(t *testing.T) {
	doc := crbHead +
		"  - {kind: Group, name: \"system:serviceaccounts:tenant-b\", apiGroup: rbac.authorization.k8s.io}\n" +
		"  - {kind: Group, name: \"system:serviceaccounts:tenant-a\", apiGroup: rbac.authorization.k8s.io}\n"
	got := evalRule(t, "GPW-021", doc, rules.Options{})
	if strings.Join(affected(got), ",") != "tenant-a,tenant-b" {
		t.Fatalf("got %v", affected(got))
	}
	if got[0].Message == "" || got[0].Message == got[1].Message {
		t.Fatalf("each finding should name its own subject: %q / %q", got[0].Message, got[1].Message)
	}
}

func TestBroadSubjectHasNoTenantNamespace(t *testing.T) {
	doc := crbHead + "  - {kind: Group, name: \"system:authenticated\", apiGroup: rbac.authorization.k8s.io}\n"
	got := evalRule(t, "GPW-021", doc, rules.Options{})
	if len(got) != 1 || got[0].AffectedNamespace != "" {
		t.Fatalf("got %+v", got)
	}
}

func TestSystemNamespaceGroupIsNotATenant(t *testing.T) {
	doc := crbHead + "  - {kind: Group, name: \"system:serviceaccounts:kube-system\", apiGroup: rbac.authorization.k8s.io}\n"
	if got := evalRule(t, "GPW-021", doc, rules.Options{}); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

const sccHead = `
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: hostly}
allowHostNetwork: true
runAsUser: {type: RunAsAny}
`

func TestSCCFindingsNameTheTenantsThatCanUseIt(t *testing.T) {
	doc := sccHead + `users:
  - system:serviceaccount:tenant-b:builder
  - system:serviceaccount:tenant-a:builder
groups:
  - system:serviceaccounts:tenant-a
`
	for _, id := range []string{"GPW-025", "GPW-027"} {
		got := evalRule(t, id, doc, rules.Options{Platform: "openshift"})
		if strings.Join(affected(got), ",") != "tenant-a,tenant-b" {
			t.Errorf("%s: got %v", id, affected(got))
		}
	}
}

func TestSCCGrantFindingNamesTheSubjectNamespace(t *testing.T) {
	doc := `
kind: RoleBinding
metadata: {name: g, namespace: tenant-a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:openshift:scc:privileged"}
subjects:
  - {kind: ServiceAccount, name: default, namespace: tenant-c}
`
	got := evalRule(t, "GPW-029", doc, rules.Options{Platform: "openshift"})
	if len(got) != 1 || got[0].AffectedNamespace != "tenant-c" || got[0].Namespace != "tenant-a" {
		t.Fatalf("got %+v", got)
	}
}

func TestSCCWithOnlyBroadGrantHasNoTenantNamespace(t *testing.T) {
	doc := sccHead + "groups:\n  - system:authenticated\n"
	got := evalRule(t, "GPW-026", doc, rules.Options{Platform: "openshift"})
	if len(got) != 1 || got[0].AffectedNamespace != "" {
		t.Fatalf("got %+v", got)
	}
}

// A grant that mixes a broad group with a tenant ServiceAccount is reported
// for the tenant and, separately, as reaching everyone.
func TestMixedBroadAndTenantGrantEmitsTheBroadFindingToo(t *testing.T) {
	doc := sccHead + `users:
  - system:serviceaccount:tenant-a:builder
groups:
  - system:authenticated
`
	got := evalRule(t, "GPW-025", doc, rules.Options{Platform: "openshift"})
	if strings.Join(affected(got), ",") != ",tenant-a" {
		t.Fatalf("want a tenant-a finding and an unattributed one, got %v", affected(got))
	}
	for _, f := range got {
		broadOnly := !strings.Contains(f.Message, "ServiceAccount")
		if (f.AffectedNamespace == "") != broadOnly {
			t.Errorf("namespace %q has message %q", f.AffectedNamespace, f.Message)
		}
	}
}

func TestPerNamespaceMessagesOnlyListThatNamespace(t *testing.T) {
	doc := sccHead + `users:
  - system:serviceaccount:tenant-a:builder
  - system:serviceaccount:tenant-b:builder
`
	for _, f := range evalRule(t, "GPW-025", doc, rules.Options{Platform: "openshift"}) {
		other := "tenant-b"
		if f.AffectedNamespace == "tenant-b" {
			other = "tenant-a"
		}
		if strings.Contains(f.Message, other) {
			t.Errorf("finding for %s mentions %s: %q", f.AffectedNamespace, other, f.Message)
		}
	}
}

func TestMixedBindingEmitsTheBroadFindingToo(t *testing.T) {
	doc := `
kind: RoleBinding
metadata: {name: g, namespace: tenant-a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:openshift:scc:privileged"}
subjects:
  - {kind: ServiceAccount, name: default, namespace: tenant-a}
  - {kind: Group, name: "system:authenticated", apiGroup: rbac.authorization.k8s.io}
`
	got := evalRule(t, "GPW-029", doc, rules.Options{Platform: "openshift"})
	if strings.Join(affected(got), ",") != ",tenant-a" {
		t.Fatalf("got %v", affected(got))
	}
}

func TestFindingsAreOrderedDeterministically(t *testing.T) {
	doc := sccHead + `users:
  - system:serviceaccount:tenant-b:builder
  - system:serviceaccount:tenant-a:builder
groups:
  - system:authenticated
`
	first := evalRule(t, "GPW-025", doc, rules.Options{Platform: "openshift"})
	for i := 0; i < 5; i++ {
		again := evalRule(t, "GPW-025", doc, rules.Options{Platform: "openshift"})
		for j := range first {
			if first[j].AffectedNamespace != again[j].AffectedNamespace || first[j].Message != again[j].Message {
				t.Fatalf("run %d differs at %d", i, j)
			}
		}
	}
}

// The cluster SCC "privileged" is granted to service accounts in several
// namespaces, through the SCC's own users and through RoleBindings. The
// finding for one namespace must name only that namespace's grantees, plus
// the broad groups, never the other tenants' service accounts.
func TestScopedSCCFindingDoesNotNameOtherNamespaces(t *testing.T) {
	doc := `
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: privileged}
allowPrivilegedContainer: true
allowHostNetwork: true
runAsUser: {type: RunAsAny}
users:
  - system:admin
  - system:serviceaccount:openshift-infra:build-controller
  - system:serviceaccount:tenant-a:default
  - system:serviceaccount:gpuwarden-e4:listed
groups:
  - system:cluster-admins
  - system:authenticated
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: gpuwarden-e4-scc-privileged, namespace: gpuwarden-e4}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:openshift:scc:privileged"}
subjects: [{kind: ServiceAccount, name: default, namespace: gpuwarden-e4}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: other-a, namespace: tenant-a}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:openshift:scc:privileged"}
subjects: [{kind: ServiceAccount, name: builder, namespace: tenant-a}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: other-b, namespace: tenant-b}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:openshift:scc:privileged"}
subjects: [{kind: ServiceAccount, name: trainer, namespace: tenant-b}]
`
	for _, id := range []string{"GPW-025", "GPW-027"} {
		var scoped, broadOnly int
		for _, f := range evalRule(t, id, doc, rules.Options{Platform: "openshift"}) {
			switch f.AffectedNamespace {
			case "gpuwarden-e4":
				scoped++
				for _, other := range []string{"tenant-a", "tenant-b", "builder", "trainer"} {
					if strings.Contains(f.Message, other) {
						t.Errorf("%s: gpuwarden-e4 finding names %q: %s", id, other, f.Message)
					}
				}
				for _, want := range []string{"gpuwarden-e4/default", "gpuwarden-e4/listed", "system:authenticated"} {
					if !strings.Contains(f.Message, want) {
						t.Errorf("%s: gpuwarden-e4 finding misses %q: %s", id, want, f.Message)
					}
				}
			case "":
				broadOnly++
				if strings.Contains(f.Message, "ServiceAccount") {
					t.Errorf("%s: the unattributed finding names a service account: %s", id, f.Message)
				}
			}
		}
		if scoped != 1 || broadOnly != 1 {
			t.Errorf("%s: want one gpuwarden-e4 finding and one broad finding, got %d and %d", id, scoped, broadOnly)
		}
	}
}
