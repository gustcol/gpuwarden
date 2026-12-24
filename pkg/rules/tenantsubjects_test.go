// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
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

// Where the scan has evidence that a user, group or namespace is a tenant's,
// the refusal never suggests declaring it.
func TestTenantLabelAdviceNeverNamesATenant(t *testing.T) {
	patch := func(subject string) string {
		return grant("ClusterRoleBinding", "", "", "namespaces", "patch", subject)
	}
	bound := func(ns, subject string) string { return grant("RoleBinding", ns, "", "pods", "get", subject) }
	group := "{kind: Group, name: red-devs}"
	inBlue := func(o *rules.Options) { o.TenantMap = map[string]string{"blue": "red"} }
	listed := func(o *rules.Options) { o.TenantNamespaces = []string{"red-*", "blue"} }
	for name, c := range map[string]struct {
		extra  string
		option func(*rules.Options)
	}{
		"group bound in a labelled namespace": {bound("red-1", group) + patch(group), nil},
		"user bound in a mapped namespace":    {bound("blue", userLee) + patch(userLee), inBlue},
		"user bound in a tenant namespace":    {bound("blue", userLee) + patch(userLee), listed},
		"account of a labelled namespace":     {patch("{kind: ServiceAccount, name: ci, namespace: red-1}"), nil},
		"account of a mapped namespace":       {patch(blueSA), inBlue},
		"account of a tenant namespace":       {patch(blueSA), listed},
		"group of a mapped namespace":         {patch("{kind: Group, name: 'system:serviceaccounts:blue'}"), inBlue},
	} {
		o := byLabel()
		if c.option != nil {
			c.option(&o)
		}
		reason := groupingOf(t, labelCluster()+c.extra, o).LabelNotUsed
		if !strings.Contains(reason, "--tenant-map") || strings.Contains(reason, "--platform-") {
			t.Errorf("%s: %s", name, reason)
		}
	}
}

// What the advice names has its grant in the same text, and a user is not
// pushed out of sight by many accounts of one namespace.
func TestTenantLabelAdviceNamesWhatIsShown(t *testing.T) {
	m := labelCluster() + "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: relabel}\nrules: [{apiGroups: [''], resources: [pods], verbs: [patch]}]\n"
	bind := func(i int, subject string) {
		m += bindTo("ClusterRoleBinding", "", "ClusterRole", "relabel", subject)
		m = strings.Replace(m, "name: bound}", fmt.Sprintf("name: b%d}", i), 1)
	}
	for i := range 12 {
		bind(i, fmt.Sprintf("{kind: ServiceAccount, name: sa%02d, namespace: ops}", i))
	}
	bind(12, "{kind: User, name: zed}")
	reason := groupingOf(t, m, byLabel()).LabelNotUsed
	if !strings.Contains(reason, "User zed may patch pods") || !strings.Contains(reason, "--platform-subjects User:zed") {
		t.Errorf("one account a namespace and every user come first: %s", reason)
	}
	for i := range 12 {
		bind(20+i, fmt.Sprintf("{kind: User, name: u%02d}", i))
	}
	reason = groupingOf(t, m, byLabel()).LabelNotUsed
	shown, advice, _ := strings.Cut(reason, ". ")
	_, names, _ := strings.Cut(advice, "--platform-subjects ")
	names, _, _ = strings.Cut(names, ",")
	for _, v := range strings.FieldsFunc(advice, func(r rune) bool { return r == ' ' || r == ',' }) {
		if user, ok := strings.CutPrefix(v, "User:"); ok && !strings.Contains(shown, "User "+user+" may") {
			t.Errorf("%s is suggested without its grant: %s", v, reason)
		}
	}
	if names == "" || !strings.Contains(advice, "scan again") {
		t.Errorf("advice: %s", advice)
	}
}

// A name that neither the flag nor the config file takes leaves only the map.
func TestTenantLabelAdviceForRefusedNames(t *testing.T) {
	for _, name := range []string{"'*'", "a*b", "'eve '"} {
		extra := grant("ClusterRoleBinding", "", "", "pods", "patch", "{kind: User, name: "+name+"}")
		reason := groupingOf(t, labelCluster()+extra, byLabel()).LabelNotUsed
		if strings.Contains(reason, "platformSubjects") || strings.Contains(reason, "--platform-subjects") || !strings.Contains(reason, "--tenant-map") {
			t.Errorf("%s: %s", name, reason)
		}
	}
}
