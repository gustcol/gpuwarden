// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// What a k3s cluster with our agent binds to users and service accounts, cut
// down to the grants that matter here. The control plane of k3s signs in as
// two users whose names do not start with system:.
const k3sRBAC = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: k3s-cloud-controller-manager}
rules:
- {apiGroups: [coordination.k8s.io], resources: [leases], verbs: [get, create, update]}
- {apiGroups: [''], resources: [nodes], verbs: ['*']}
- {apiGroups: [''], resources: [namespaces], verbs: [create, get]}
- {apiGroups: [apps], resources: [daemonsets], verbs: ['*']}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: k3s-cloud-controller-manager}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: k3s-cloud-controller-manager}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: k3s-cloud-controller-manager, namespace: kube-system}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: 'system:kubelet-api-admin'}
rules:
- {apiGroups: [''], resources: [nodes], verbs: [proxy]}
- {apiGroups: [''], resources: [nodes/log, nodes/metrics, nodes/proxy, nodes/stats], verbs: ['*']}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: kube-apiserver-kubelet-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: 'system:kubelet-api-admin'}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: kube-apiserver}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: extension-apiserver-authentication-reader, namespace: kube-system}
rules: [{apiGroups: [''], resourceNames: [extension-apiserver-authentication], resources: [configmaps], verbs: [get, list, watch]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: k3s-cloud-controller-manager-authentication-reader, namespace: kube-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: extension-apiserver-authentication-reader}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: User, name: k3s-cloud-controller-manager}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: gpuwarden-agent}
rules: [{apiGroups: [''], resources: [pods], verbs: [get, list]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: gpuwarden-agent}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gpuwarden-agent}
subjects: [{kind: ServiceAccount, name: gpuwarden-agent, namespace: gpuwarden-system}]
`

var k3sUsers = []string{"User:kube-apiserver", "User:k3s-cloud-controller-manager"}

func k3sOptions(subjects ...string) rules.Options {
	o := byLabel()
	o.PlatformNamespaces = []string{"gpuwarden-system"}
	o.PlatformSubjects = subjects
	return o
}

func TestTenantLabelPlatformSubjects(t *testing.T) {
	m := labelCluster() + k3sRBAC
	plain := groupingOf(t, m, byLabel())
	for _, want := range []string{
		"--platform-namespaces gpuwarden-system",
		"--platform-subjects User:k3s-cloud-controller-manager,User:kube-apiserver",
		"--tenant-map",
	} {
		if !strings.Contains(plain.LabelNotUsed, want) {
			t.Errorf("no %q in %q", want, plain.LabelNotUsed)
		}
	}
	if g := groupingOf(t, m, k3sOptions(k3sUsers...)); g.JoinedNamespaces != 2 || g.LabelNotUsed != "" || len(g.Apart) != 0 {
		t.Errorf("both declarations: %+v", g)
	}
	for name, subjects := range map[string][]string{
		"none":       nil,
		"one":        {"User:kube-apiserver"},
		"wrong kind": {"Group:kube-apiserver", "Group:k3s-cloud-controller-manager"},
		"wrong case": {"User:Kube-apiserver", "User:k3s-cloud-controller-manager"},
		"a prefix":   {"User:kube", "User:k3s"},
	} {
		if g := groupingOf(t, m, k3sOptions(subjects...)); g.JoinedNamespaces != 0 {
			t.Errorf("%s: %+v", name, g)
		}
	}
	// Other rules do not read the declaration.
	for _, id := range []string{"GPW-021", "GPW-042"} {
		if a, b := run(t, id, m, byLabel()), run(t, id, m, rules.Options{FromCluster: true, TenantLabel: tenantKey, PlatformSubjects: k3sUsers}); len(a) != len(b) {
			t.Errorf("%s: %d findings, %d with users declared", id, len(a), len(b))
		}
	}
}

// Everyone, and every service account, can't be declared away, not even by a
// caller that skips the check.
func TestTenantLabelBroadSubjectStaysUntrusted(t *testing.T) {
	for kind, name := range map[string]string{"Group": "system:authenticated", "User": "system:anonymous"} {
		extra := grant("ClusterRoleBinding", "", "", "pods", "patch", "{kind: "+kind+", name: '"+name+"'}")
		o := byLabel()
		o.PlatformSubjects = []string{kind + ":" + name}
		g := groupingOf(t, labelCluster()+extra, o)
		if g.JoinedNamespaces != 0 || strings.Contains(g.LabelNotUsed, "--platform-subjects") {
			t.Errorf("%s: %+v", name, g)
		}
	}
}

// The advice is something to paste into a shell, so it holds plain names only.
func TestTenantLabelAdviceHoldsPlainNames(t *testing.T) {
	extra := grant("ClusterRoleBinding", "", "", "pods", "patch", "{kind: User, name: 'CN=a, O=$(reboot)'}")
	reason := groupingOf(t, labelCluster()+extra, byLabel()).LabelNotUsed
	advice := reason[strings.LastIndex(reason, ". ")+2:]
	if strings.Contains(advice, "$(") || !strings.Contains(advice, "platformSubjects") {
		t.Errorf("advice: %s", advice)
	}
}

func TestValidPlatformSubject(t *testing.T) {
	for _, ok := range []string{"User:kube-apiserver", "Group:ops", "User:CN=a, O=b", "User:https://issuer.example#alice", "User:a?b", "User:system:kube-scheduler"} {
		if err := rules.ValidPlatformSubject(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "User", "User:", "kube-apiserver", "user:alice", "ServiceAccount:ns/name", "User:*", "Group:ops-*",
		"Group:system:authenticated", "Group:system:authenticated:oauth", "Group:system:unauthenticated", "Group:system:serviceaccounts",
		"Group:system:serviceaccounts:blue", "User:system:serviceaccount:blue:ci", "User:system:anonymous", "User: alice", "User:alice ", "User:a\nb"} {
		if rules.ValidPlatformSubject(bad) == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}
