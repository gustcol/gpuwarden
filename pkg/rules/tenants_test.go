// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// red-1 and red-2 are one team, blue is another.
var redTeam = map[string]string{"red-1": "red", "red-2": "red"}

func mapped() rules.Options { return rules.Options{FromCluster: true, TenantMap: redTeam} }

func teamPod(ns, extra string) string {
	return fmt.Sprintf("---\napiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: %s}\nspec: {%scontainers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n", ns, extra)
}

// sharedCluster is gpuCluster with its two pods replaced by one in each namespace.
func sharedCluster(config string, namespaces ...string) string {
	doc, _, _ := strings.Cut(withConfig(config), "---\napiVersion: v1\nkind: Pod\nmetadata: {name: a,")
	for _, ns := range namespaces {
		doc += teamPod(ns, "")
	}
	return doc
}

func nodeCluster(labels string, namespaces ...string) string {
	doc := "apiVersion: v1\nkind: Node\nmetadata: {name: n1" + labels + "}\nstatus: {allocatable: {nvidia.com/gpu: '4'}}\n"
	for _, ns := range namespaces {
		doc += teamPod(ns, "nodeName: n1, ")
	}
	return doc
}

func hamiPods(namespaces ...string) string {
	doc := ""
	for _, ns := range namespaces {
		doc += fmt.Sprintf("---\napiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: %s}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1, nvidia.com/gpumem: 1000}}}]}\n", ns)
	}
	return doc
}

func segmentPods(namespaces ...string) string {
	doc := multusConfig("kube-system", `{}`) + nad("default", "fast", "", macvlan("ens1f0"))
	for _, ns := range namespaces {
		doc += netPod(ns, "p", "default/fast")
	}
	return doc
}

func TestGroupedRules(t *testing.T) {
	mps := strings.Replace(timeSliced, "timeSlicing", "mps", 1)
	shared := ", labels: {nvidia.com/gpu.replicas: '4'}"
	cases := []struct {
		rule     string
		manifest func(namespaces ...string) string
	}{
		{"GPW-035", func(ns ...string) string { return sharedCluster(timeSliced, ns...) }},
		{"GPW-036", func(ns ...string) string { return sharedCluster(mps, ns...) }},
		{"GPW-037", func(ns ...string) string { return sharedCluster(timeSliced, ns...) }},
		{"GPW-038", func(ns ...string) string { return nodeCluster("", ns...) }},
		{"GPW-048", func(ns ...string) string { return nodeCluster(shared, ns...) }},
		{"GPW-065", hamiPods},
		{"GPW-059", segmentPods},
	}
	for _, c := range cases {
		t.Run(c.rule, func(t *testing.T) {
			two := c.manifest("red-1", "red-2")
			if got := run(t, c.rule, two, rules.Options{FromCluster: true}); len(got) == 0 {
				t.Fatal("without grouping the two namespaces must be reported")
			}
			if got := run(t, c.rule, two, mapped()); len(got) != 0 {
				t.Errorf("one team in two namespaces: %s", describe(got))
			}
			three := c.manifest("red-1", "red-2", "blue")
			got := run(t, c.rule, three, mapped())
			if len(got) == 0 {
				t.Fatal("a third team must still be reported")
			}
			// Grouping changes who is reported, never what a finding says.
			if !reflect.DeepEqual(got, run(t, c.rule, three, rules.Options{FromCluster: true})) {
				t.Errorf("findings differ from the ones without grouping: %s", describe(got))
			}
			affected := map[string]bool{}
			for _, f := range got {
				affected[f.AffectedNamespace] = true
			}
			if !affected["blue"] {
				t.Errorf("blue is not named: %s", describe(got))
			}
		})
	}
}

func TestGroupedCrossNamespaceNetwork(t *testing.T) {
	m := multusConfig("kube-system", `{}`) + nad("red-2", "net", "", macvlan("ens1f0")) + nad("blue", "other", "", macvlan("ens2f0"))
	own := m + netPod("red-1", "p", "red-2/net")
	if got := run(t, "GPW-058", own, rules.Options{FromCluster: true}); len(got) != 1 {
		t.Fatalf("without grouping: %s", describe(got))
	}
	if got := run(t, "GPW-058", own, mapped()); len(got) != 0 {
		t.Errorf("own team's network: %s", describe(got))
	}
	if got := run(t, "GPW-058", m+netPod("red-1", "p", "blue/other"), mapped()); len(got) != 1 {
		t.Errorf("another team's network: %s", describe(got))
	}
}

// Grants stay per namespace: a service account of one namespace with power over
// another one of the same team is still reported.
func TestGroupingLeavesGrantsPerNamespace(t *testing.T) {
	m := `
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: red-2}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: ci, namespace: red-1}]
`
	if got := run(t, "GPW-042", m, mapped()); len(got) != 1 || got[0].AffectedNamespace != "red-1" {
		t.Errorf("got %s", describe(got))
	}
}

// --- the label ---

const tenantKey = "example.com/tenant"

func namespace(name, labels, more string) string {
	return fmt.Sprintf("---\napiVersion: v1\nkind: Namespace\nmetadata: {name: %s, labels: {%s}%s}\n", name, labels, more)
}

func labelled(name, tenant string) string { return namespace(name, tenantKey+": "+tenant, "") }

const adminRBAC = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: cluster-admin}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: Group, name: 'system:masters'}, {kind: Group, name: platform-admins}]
`

func nsWriter(bindingKind, bindingNS, verbs, subject string) string {
	ns := ""
	if bindingNS != "" {
		ns = ", namespace: " + bindingNS
	}
	return fmt.Sprintf(`---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: relabel}
rules: [{apiGroups: [''], resources: [namespaces], verbs: [%s]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: %s
metadata: {name: relabel%s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: relabel}
subjects: [%s]
`, verbs, bindingKind, ns, subject)
}

func byLabel() rules.Options { return rules.Options{FromCluster: true, TenantLabel: tenantKey} }

func labelCluster() string {
	return nodeCluster("", "red-1", "red-2") + labelled("red-1", "red") + labelled("red-2", "red") + adminRBAC
}

func groupingOf(t *testing.T, manifest string, o rules.Options) *rules.Grouping {
	t.Helper()
	return rules.TenantGrouping(decodeObjects(t, manifest), o)
}

func TestTenantLabel(t *testing.T) {
	if got := run(t, "GPW-038", labelCluster(), byLabel()); len(got) != 0 {
		t.Fatalf("one team: %s", describe(got))
	}
	g := groupingOf(t, labelCluster(), byLabel())
	want := &rules.Grouping{Label: tenantKey, JoinedNamespaces: 2, Apart: []rules.ApartNamespace{}, Unmatched: []string{},
		Tenants: []rules.GroupedTenant{{Name: "red", Namespaces: []string{"red-1", "red-2"}}}}
	if !reflect.DeepEqual(g, want) {
		t.Errorf("grouping = %+v", g)
	}
	third := labelCluster() + teamPod("blue", "nodeName: n1, ")
	if got := run(t, "GPW-038", third, byLabel()); len(got) != 3 {
		t.Errorf("an unlabelled namespace is its own tenant: %s", describe(got))
	}
}

// Each case is a cluster where the label must not group anything.
func TestTenantLabelKeptApart(t *testing.T) {
	sa := "{kind: ServiceAccount, name: ci, namespace: blue}"
	cases := []struct {
		name, extra, why string
		change           func(*rules.Options)
	}{
		{name: "files", why: "live scan", change: func(o *rules.Options) { o.FromCluster = false }},
		{name: "namespace scan", why: "limited to namespaces", change: func(o *rules.Options) { o.Namespaces = []string{"red-1"} }},
		{name: "unread input", why: "not read", change: func(o *rules.Options) { o.Unread = true }},
		{name: "no namespaces", why: "Namespace objects", change: func(o *rules.Options) { o.NotCollected = map[string]bool{"Namespace": true} }},
		{name: "bindings refused", why: "ClusterRoleBinding", change: func(o *rules.Options) { o.NotCollected = map[string]bool{"ClusterRoleBinding": true} }},
		{name: "roles partly read", why: "Role objects", change: func(o *rules.Options) { o.PartlyRead = map[string]bool{"Role": true} }},
		{name: "tenant account can patch", extra: nsWriter("ClusterRoleBinding", "", "patch", sa), why: "ServiceAccount blue/ci"},
		{name: "tenant account can create", extra: nsWriter("ClusterRoleBinding", "", "create", sa), why: "ServiceAccount blue/ci"},
		{name: "everyone can update", extra: nsWriter("ClusterRoleBinding", "", "update", "{kind: Group, name: 'system:authenticated'}"), why: "system:authenticated"},
		{name: "an unknown group", extra: nsWriter("ClusterRoleBinding", "", "patch", "{kind: Group, name: leads}"), why: "cannot tell"},
		{name: "a role that is not there", extra: "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: gone}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: gone}\nsubjects: [" + sa + "]\n", why: "ClusterRoleBinding gone"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := byLabel()
			if c.change != nil {
				c.change(&o)
			}
			m := labelCluster() + c.extra
			g := groupingOf(t, m, o)
			if g.JoinedNamespaces != 0 || !strings.Contains(g.LabelNotUsed, c.why) {
				t.Errorf("grouping = %+v", g)
			}
			if len(o.Namespaces) == 0 && o.NotCollected == nil && len(run(t, "GPW-038", m, o)) != 2 {
				t.Error("the two namespaces must stay reported")
			}
		})
	}
	noRBAC := nodeCluster("", "red-1", "red-2") + labelled("red-1", "red") + labelled("red-2", "red")
	if g := groupingOf(t, noRBAC, byLabel()); g.JoinedNamespaces != 0 || g.LabelNotUsed == "" {
		t.Errorf("no RBAC in the input: %+v", g)
	}
}

func TestTenantLabelNamespaceWriter(t *testing.T) {
	// A RoleBinding reaches only the namespace it is in.
	m := labelCluster() + labelled("red-3", "red") +
		nsWriter("RoleBinding", "red-2", "patch", "{kind: User, name: lee}")
	g := groupingOf(t, m, byLabel())
	if g.JoinedNamespaces != 2 || len(g.Apart) != 1 || g.Apart[0].Namespace != "red-2" || !strings.Contains(g.Apart[0].Reason, "User lee") {
		t.Errorf("grouping = %+v", g)
	}
	if got := run(t, "GPW-038", m, byLabel()); len(got) != 2 {
		t.Errorf("red-2 is its own tenant: %s", describe(got))
	}
	// The platform, and a role that only reads, change nothing.
	o := byLabel()
	o.PlatformNamespaces = []string{"argocd"}
	for _, extra := range []string{
		nsWriter("ClusterRoleBinding", "", "patch", "{kind: ServiceAccount, name: c, namespace: kube-system}"),
		nsWriter("ClusterRoleBinding", "", "patch", "{kind: ServiceAccount, name: c, namespace: argocd}"),
		nsWriter("ClusterRoleBinding", "", "get, list, watch", "{kind: Group, name: 'system:authenticated'}"),
		nsWriter("RoleBinding", "red-2", "get", "{kind: User, name: lee}"),
	} {
		if g := groupingOf(t, labelCluster()+extra, o); g.JoinedNamespaces != 2 {
			t.Errorf("grouping = %+v after %s", g, extra)
		}
	}
}

func TestTenantMapAndLabel(t *testing.T) {
	o := byLabel()
	o.TenantMap = map[string]string{"red-1": "red", "red-2": "red", "blue": "blue"}
	// The label disagrees with the map: blue stays apart, also from red.
	m := labelCluster() + labelled("blue", "red") + teamPod("blue", "nodeName: n1, ")
	g := groupingOf(t, m, o)
	if g.JoinedNamespaces != 2 || len(g.Apart) != 1 || g.Apart[0].Namespace != "blue" || !strings.Contains(g.Apart[0].Reason, "tenant map says") {
		t.Errorf("grouping = %+v", g)
	}
	if got := run(t, "GPW-038", m, o); len(got) != 3 {
		t.Errorf("blue must not join red: %s", describe(got))
	}
	// The same holds in files, where the label is not used to group.
	o.FromCluster = false
	if g := groupingOf(t, m, o); g.JoinedNamespaces != 2 || len(g.Apart) != 1 {
		t.Errorf("files: %+v", g)
	}
	// Files: whoever writes a label joins nothing.
	files := nodeCluster("", "red-1", "blue") + labelled("red-1", "red") + labelled("blue", "red") + adminRBAC
	if got := run(t, "GPW-038", files, rules.Options{TenantLabel: tenantKey, TenantMap: map[string]string{"red-1": "red"}}); len(got) != 2 {
		t.Errorf("a label in a file joined a tenant: %s", describe(got))
	}
}

func TestTenantGroupingNames(t *testing.T) {
	// A tenant named like a namespace does not take that namespace in.
	o := rules.Options{FromCluster: true, TenantMap: map[string]string{"red-1": "blue"}}
	if got := run(t, "GPW-038", nodeCluster("", "red-1", "blue"), o); len(got) != 2 {
		t.Errorf("got %s", describe(got))
	}
	if g := rules.TenantGrouping(nil, rules.Options{}); g != nil {
		t.Errorf("no setting, no grouping: %+v", g)
	}
	if g := rules.TenantGrouping(nil, byLabel()); g == nil || g.JoinedNamespaces != 0 {
		t.Errorf("empty input: %+v", g)
	}
	for key, ok := range map[string]bool{"capsule.clastix.io/tenant": true, "team": true, "": false, "a b": false, "a/b/c": false, "/x": false} {
		if rules.ValidLabelKey(key) != ok {
			t.Errorf("ValidLabelKey(%q) = %v", key, !ok)
		}
	}
}

// --- Capsule ---

const capsuleKey = "capsule.clastix.io/tenant"

func capsuleNS(name, tenant, owner string) string {
	more := ""
	if owner != "" {
		more = fmt.Sprintf(", ownerReferences: [{apiVersion: capsule.clastix.io/v1beta2, kind: Tenant, name: %s, uid: u}]", owner)
	}
	return namespace(name, capsuleKey+": "+tenant, more)
}

func capsuleHook(kind, name, more string) string {
	return fmt.Sprintf(`---
apiVersion: admissionregistration.k8s.io/v1
kind: %s
metadata: {name: capsule-dynamic}
webhooks:
  - name: %s
    clientConfig: {service: {name: capsule-webhook-service, namespace: capsule-system}}
    %s
    rules: [{apiGroups: [''], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [namespaces, namespaces/status, namespaces/finalize]}]
`, kind, name, more)
}

func capsuleHooks(validating, mutating string) string {
	return capsuleHook("ValidatingWebhookConfiguration", "namespaces.validating.projectcapsule.dev", validating) +
		capsuleHook("MutatingWebhookConfiguration", "namespaces.mutating.projectcapsule.dev", mutating)
}

func TestCapsuleLabel(t *testing.T) {
	o := capsuleOptions()
	// Capsule lets its users patch namespaces. Its webhooks guard the label.
	pods := nodeCluster("", "red-1", "red-2") + nsWriter("ClusterRoleBinding", "", "create, patch", "{kind: Group, name: projectcapsule.dev}")
	spaces := capsuleNS("red-1", "red", "red") + capsuleNS("red-2", "red", "red")
	const closed = "failurePolicy: Fail"
	if g := groupingOf(t, pods+spaces+capsuleHooks(closed, closed), o); g.JoinedNamespaces != 2 || g.LabelNotUsed != "" {
		t.Fatalf("grouping = %+v", g)
	}
	for name, hooks := range map[string]string{
		"no webhooks":     "",
		"fails open":      capsuleHooks("failurePolicy: Ignore", closed),
		"mutating open":   capsuleHooks(closed, "failurePolicy: Ignore"),
		"policy unset":    capsuleHooks("timeoutSeconds: 5", closed),
		"narrowed":        capsuleHooks(closed+"\n    namespaceSelector: {matchLabels: {a: b}}", closed),
		"object selector": capsuleHooks(closed+"\n    objectSelector: {matchLabels: {a: b}}", closed),
		"match condition": capsuleHooks(closed+"\n    matchConditions: [{name: g, expression: 'false'}]", closed),
		"create only":     strings.Replace(capsuleHooks(closed, closed), "operations: [CREATE, UPDATE]", "operations: [CREATE]", 1),
		"validating only": capsuleHook("ValidatingWebhookConfiguration", "namespaces.validating.projectcapsule.dev", closed),
	} {
		m := pods + spaces + hooks
		if g := groupingOf(t, m, o); g.JoinedNamespaces != 0 || g.LabelNotUsed == "" {
			t.Errorf("%s: grouping = %+v", name, g)
		}
		if got := run(t, "GPW-038", m, o); len(got) != 2 {
			t.Errorf("%s: %s", name, describe(got))
		}
	}
	refused := o
	refused.NotCollected = map[string]bool{"ValidatingWebhookConfiguration": true}
	if g := groupingOf(t, pods+spaces+capsuleHooks(closed, closed), refused); g.JoinedNamespaces != 0 {
		t.Errorf("refused: %+v", g)
	}
	for name, ns2 := range map[string]string{
		"no owner":    capsuleNS("red-2", "red", ""),
		"other owner": capsuleNS("red-2", "red", "blue"),
	} {
		g := groupingOf(t, pods+capsuleNS("red-1", "red", "red")+ns2+capsuleHooks(closed, closed), o)
		if g.JoinedNamespaces != 0 || len(g.Apart) != 1 || g.Apart[0].Namespace != "red-2" {
			t.Errorf("%s: %+v", name, g)
		}
	}
}

func decodeObjects(t *testing.T, manifest string) []model.Resource {
	t.Helper()
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func capsuleOptions() rules.Options {
	return rules.Options{FromCluster: true, TenantLabel: capsuleKey, PlatformNamespaces: []string{"capsule-system"}}
}

// grant is a role with one rule and a binding of it.
func grant(kind, ns, group, resources, verbs, subject string) string {
	n, roleKind := "", "ClusterRole"
	if ns != "" {
		n = ", namespace: " + ns
	}
	if kind == "RoleBinding" {
		roleKind = "Role"
	}
	return fmt.Sprintf("---\napiVersion: rbac.authorization.k8s.io/v1\nkind: %s\nmetadata: {name: zz%s}\nrules: [{apiGroups: ['%s'], resources: [%s], verbs: [%s]}]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: %s\nmetadata: {name: zz%s}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: %s, name: zz}\nsubjects: [%s]\n",
		roleKind, n, group, resources, verbs, kind, n, roleKind, subject)
}

const (
	rbacGroup = "rbac.authorization.k8s.io"
	blueSA    = "{kind: ServiceAccount, name: ci, namespace: blue}"
	userLee   = "{kind: User, name: lee}"
)

// Whoever can get themselves the power to change a namespace can write the
// label: in one namespace, that one stays apart.
func TestTenantLabelEscalationInANamespace(t *testing.T) {
	base := nodeCluster("", "red-1", "blue") + labelled("red-1", "red") + labelled("blue", "red") + adminRBAC
	for name, extra := range map[string]string{
		"all verbs on roles": grant("RoleBinding", "blue", rbacGroup, "roles, rolebindings", "'*'", userLee),
		"escalate":           grant("RoleBinding", "blue", rbacGroup, "roles", "create, escalate", userLee),
		"bind":               grant("RoleBinding", "blue", rbacGroup, "clusterroles", "bind", userLee),
		"status":             grant("RoleBinding", "blue", "", "namespaces/status", "patch", userLee),
		"finalize":           grant("RoleBinding", "blue", "", "namespaces/finalize", "update", userLee),
		"all resources":      grant("RoleBinding", "blue", "", "'*'", "update", userLee),
		"all verbs":          grant("RoleBinding", "blue", "", "namespaces", "'*'", userLee),
	} {
		g := groupingOf(t, base+extra, byLabel())
		if g.JoinedNamespaces != 0 || len(g.Apart) != 1 || g.Apart[0].Namespace != "blue" {
			t.Errorf("%s: %+v", name, g)
		}
		if got := run(t, "GPW-038", base+extra, byLabel()); len(got) != 2 {
			t.Errorf("%s: %s", name, describe(got))
		}
	}
}

// Cluster wide, or in a platform namespace, the label is not used at all.
func TestTenantLabelEscalationClusterWide(t *testing.T) {
	crb := func(group, resources, verbs, subject string) string {
		return grant("ClusterRoleBinding", "", group, resources, verbs, subject)
	}
	cases := map[string]string{
		"impersonate users":          crb("", "users, groups", "impersonate", blueSA),
		"impersonate accounts":       crb("", "serviceaccounts", "impersonate", blueSA),
		"bind clusterroles":          crb(rbacGroup, "clusterroles", "bind", blueSA),
		"escalate clusterroles":      crb(rbacGroup, "clusterroles", "escalate, update", userLee),
		"all of rbac":                crb(rbacGroup, "'*'", "'*'", userLee),
		"tokens":                     crb("", "serviceaccounts/token", "create", blueSA),
		"pods":                       crb("", "pods", "create", blueSA),
		"workloads":                  crb("apps", "deployments", "patch", blueSA),
		"secrets":                    crb("", "secrets", "get", blueSA),
		"exec":                       crb("", "pods/exec", "create", blueSA),
		"mutating webhooks":          crb("admissionregistration.k8s.io", "mutatingwebhookconfigurations", "create", blueSA),
		"admission policies":         crb("admissionregistration.k8s.io", "mutatingadmissionpolicies", "create", blueSA),
		"openshift projects":         crb("project.openshift.io", "projects", "create", blueSA),
		"pods in kube-system":        grant("RoleBinding", "kube-system", "", "pods", "create", blueSA),
		"escalate in kube-system":    grant("RoleBinding", "kube-system", rbacGroup, "roles", "escalate", userLee),
		"status":                     crb("", "namespaces/status", "patch", blueSA),
		"finalize":                   crb("", "namespaces/finalize", "update", blueSA),
		"every resource":             crb("", "'*'", "patch", blueSA),
		"user form of an account":    crb("", "namespaces", "patch", "{kind: User, name: 'system:serviceaccount:blue:ci'}"),
		"group of accounts":          crb("", "namespaces", "patch", "{kind: Group, name: 'system:serviceaccounts:blue'}"),
		"account in kube-public":     crb("", "namespaces", "patch", "{kind: ServiceAccount, name: ci, namespace: kube-public}"),
		"powers without cluster all": crb("*", "secrets", "'*'", userLee),
	}
	for name, extra := range cases {
		m := labelCluster() + extra
		if g := groupingOf(t, m, byLabel()); g.JoinedNamespaces != 0 || g.LabelNotUsed == "" {
			t.Errorf("%s: %+v", name, g)
		}
		if got := run(t, "GPW-038", m, byLabel()); len(got) != 2 {
			t.Errorf("%s: %s", name, describe(got))
		}
	}
	// What cannot lead to a namespace write changes nothing. Changing or
	// patching a project cannot change its labels.
	for name, extra := range map[string]string{
		"project update":   crb("project.openshift.io", "projects", "update, patch", blueSA),
		"project requests": crb("project.openshift.io", "projectrequests", "create", "{kind: Group, name: 'system:authenticated:oauth'}"),
		"reads":            crb("", "nodes, namespaces", "get, list", "{kind: Group, name: 'system:authenticated'}"),
		"system pods":      grant("RoleBinding", "kube-system", "", "pods", "create", "{kind: User, name: 'system:kube-scheduler'}"),
	} {
		if g := groupingOf(t, labelCluster()+extra, byLabel()); g.JoinedNamespaces != 2 {
			t.Errorf("%s: %+v", name, g)
		}
	}
}

// The rules of the default admin and edit ClusterRoles that matter here,
// Kubernetes v1.34.
const defaultAdmin = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: admin}
rules:
- {apiGroups: [''], resources: [pods, pods/attach, pods/exec, pods/portforward, pods/proxy], verbs: [get, list, watch, create, delete, deletecollection, patch, update]}
- {apiGroups: [''], resources: [secrets, configmaps, serviceaccounts], verbs: [get, list, watch, create, delete, deletecollection, patch, update]}
- {apiGroups: [''], resources: [serviceaccounts], verbs: [impersonate]}
- {apiGroups: [''], resources: [serviceaccounts/token], verbs: [create]}
- {apiGroups: [''], resources: [namespaces], verbs: [get, list, watch]}
- {apiGroups: [apps], resources: [deployments, daemonsets, statefulsets, replicasets], verbs: [get, list, watch, create, delete, deletecollection, patch, update]}
- {apiGroups: [rbac.authorization.k8s.io], resources: [rolebindings, roles], verbs: [get, list, watch, create, delete, deletecollection, patch, update]}
`

// A team with the default admin role in its own namespaces cannot change the
// namespace objects and cannot grant what it does not hold, so it is grouped.
func TestTenantLabelDefaultAdminRole(t *testing.T) {
	m := labelCluster() + defaultAdmin
	for _, ns := range []string{"red-1", "red-2"} {
		m += fmt.Sprintf("---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: admin, namespace: %s}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin}\nsubjects: [%s, {kind: ServiceAccount, name: ci, namespace: %s}]\n", ns, userLee, ns)
	}
	if g := groupingOf(t, m, byLabel()); g.JoinedNamespaces != 2 || len(g.Apart) != 0 || g.LabelNotUsed != "" {
		t.Errorf("%+v", g)
	}
	// The same role cluster wide makes pods anywhere.
	wide := m + "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: admin}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin}\nsubjects: [" + userLee + "]\n"
	if g := groupingOf(t, wide, byLabel()); g.JoinedNamespaces != 0 {
		t.Errorf("cluster wide: %+v", g)
	}
}

func TestCapsuleGuards(t *testing.T) {
	const closed = "failurePolicy: Fail"
	pods := nodeCluster("", "red-1", "red-2") + nsWriter("ClusterRoleBinding", "", "create, patch", "{kind: Group, name: projectcapsule.dev}")
	spaces := capsuleNS("red-1", "red", "red") + capsuleNS("red-2", "red", "red")
	hooks := capsuleHooks(closed, closed)
	check := func(name string, m string, o rules.Options, joined int) {
		t.Helper()
		if g := groupingOf(t, m, o); g.JoinedNamespaces != joined {
			t.Errorf("%s: %+v", name, g)
		}
	}
	check("default", pods+spaces+hooks, capsuleOptions(), 2)
	check("scope cluster", pods+spaces+strings.ReplaceAll(hooks, "apiVersions: [v1],", "apiVersions: ['*'], scope: Cluster,"), capsuleOptions(), 2)
	check("scope namespaced", pods+spaces+strings.ReplaceAll(hooks, "apiVersions: [v1],", "apiVersions: [v1], scope: Namespaced,"), capsuleOptions(), 0)
	check("api version", pods+spaces+strings.ReplaceAll(hooks, "apiVersions: [v1],", "apiVersions: [v9],"), capsuleOptions(), 0)
	check("url", pods+spaces+strings.ReplaceAll(hooks, "clientConfig: {service: {name: capsule-webhook-service, namespace: capsule-system}}", "clientConfig: {url: 'https://blue.example/allow'}"), capsuleOptions(), 0)
	check("tenant service", pods+spaces+strings.ReplaceAll(hooks, "namespace: capsule-system", "namespace: blue"), capsuleOptions(), 0)
	check("undeclared", pods+spaces+hooks, rules.Options{FromCluster: true, TenantLabel: capsuleKey}, 0)
	// The webhooks do not stop someone who can act as somebody else.
	for name, extra := range map[string]string{
		"impersonate":        grant("ClusterRoleBinding", "", "", "users", "impersonate", blueSA),
		"tokens":             grant("ClusterRoleBinding", "", "", "serviceaccounts/token", "create", blueSA),
		"pods in its system": grant("RoleBinding", "capsule-system", "", "pods", "create", blueSA),
	} {
		check(name, pods+spaces+hooks+extra, capsuleOptions(), 0)
	}
	for _, kind := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		o := capsuleOptions()
		o.PartlyRead = map[string]bool{kind: true}
		check("partly read "+kind, pods+spaces+hooks, o, 0)
	}
	two := capsuleNS("red-1", "red", "red") + strings.Replace(capsuleNS("red-2", "red", "red"), "uid: u}", "uid: u}, {apiVersion: capsule.clastix.io/v1beta2, kind: Tenant, name: red, uid: v}", 1)
	check("two owners", pods+two+hooks, capsuleOptions(), 0)
}

func TestTenantMapListsWhatItDoesNotFind(t *testing.T) {
	m := nodeCluster("", "red-1", "blue")
	o := rules.Options{FromCluster: true, TenantMap: map[string]string{"red-1": "red", "red_2": "red", "blue*": "red", "kube-system": "red"}}
	g := groupingOf(t, m, o)
	if !reflect.DeepEqual(g.Unmatched, []string{"blue*", "kube-system", "red_2"}) || g.JoinedNamespaces != 0 {
		t.Errorf("%+v", g)
	}
}

func TestTenantLabelTwoValues(t *testing.T) {
	m := labelCluster() + labelled("red-2", "green")
	g := groupingOf(t, m, byLabel())
	if g.JoinedNamespaces != 0 || len(g.Apart) != 1 || !strings.Contains(g.Apart[0].Reason, "twice") {
		t.Errorf("%+v", g)
	}
}

func TestGroupingSaysWhatItRemoved(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	ran := func(m string, o rules.Options) rules.Outcome {
		out, err := rules.Run(t.Context(), rs, decodeObjects(t, m), o)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := ran(labelCluster(), byLabel())
	if got.Grouping.Removed["GPW-038"] != 2 {
		t.Errorf("removed = %v", got.Grouping.Removed)
	}
	plain := ran(labelCluster(), rules.Options{FromCluster: true})
	n := 0
	for _, c := range got.Grouping.Removed {
		n += c
	}
	if len(plain.Findings)-len(got.Findings) != n {
		t.Errorf("removed %v, but %d findings became %d", got.Grouping.Removed, len(plain.Findings), len(got.Findings))
	}
}

// Whatever is not known to be harmless counts, whether or not the scan knows
// what it could lead to.
func TestTenantLabelAllowList(t *testing.T) {
	const (
		adm  = "admissionregistration.k8s.io"
		cert = "certificates.k8s.io"
	)
	named := func(s string) string { return strings.Replace(s, "verbs: [", "resourceNames: [x], verbs: [", 1) }
	crb := func(group, resources, verbs string) string {
		return grant("ClusterRoleBinding", "", group, resources, verbs, blueSA)
	}
	sys := func(group, resources, verbs string) string {
		return grant("RoleBinding", "kube-system", group, resources, verbs, blueSA)
	}
	for name, extra := range map[string]string{
		"invented":                  crb("example.com", "widgets", "frobnicate"),
		"invented read":             crb("example.com", "widgets", "get"),
		"patch pods":                crb("", "pods", "patch"),
		"capsule configuration":     crb("capsule.clastix.io", "capsuleconfigurations", "patch"),
		"openshift groups":          crb("user.openshift.io", "groups", "patch"),
		"cluster policy":            crb("nvidia.com", "clusterpolicies", "patch"),
		"persistent volumes":        crb("", "persistentvolumes", "create"),
		"named nodes proxy":         named(crb("", "nodes/proxy", "get")),
		"named api services":        named(crb("apiregistration.k8s.io", "apiservices", "patch")),
		"sign":                      crb(cert, "signers", "sign"),
		"approve":                   crb(cert, "certificatesigningrequests/approval", "update"),
		"crd":                       crb("apiextensions.k8s.io", "customresourcedefinitions", "patch"),
		"nodes":                     crb("", "nodes", "patch"),
		"attach":                    crb("", "pods/attach", "create"),
		"ephemeral":                 crb("", "pods/ephemeralcontainers", "patch"),
		"oauth tokens":              crb("oauth.openshift.io", "oauthaccesstokens", "list"),
		"mutating policy bindings":  crb(adm, "mutatingadmissionpolicybindings", "create"),
		"invented subresource":      crb("", "nodes/status", "get"),
		"wildcard read":             crb("", "'*'", "get"),
		"wildcard group":            crb("*", "namespaces", "get"),
		"debug url":                 "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: url}\nrules: [{nonResourceURLs: ['/debug/*'], verbs: [get]}]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: url}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: url}\nsubjects: [" + blueSA + "]\n",
		"configmaps in kube-system": sys("", "configmaps", "update"),
		"services in kube-system":   sys("", "services, endpoints", "patch"),
		"secrets in kube-system":    sys("", "secrets", "get"),
	} {
		g := groupingOf(t, labelCluster()+extra, byLabel())
		if g.JoinedNamespaces != 0 || !strings.Contains(g.LabelNotUsed, "--platform-namespaces") || !strings.Contains(g.LabelNotUsed, "--tenant-map") {
			t.Errorf("%s: %+v", name, g)
		}
	}
	// In one tenant namespace, that one stays apart.
	base := nodeCluster("", "red-1", "blue") + labelled("red-1", "red") + labelled("blue", "red") + adminRBAC
	for name, extra := range map[string]string{
		"invented resource": grant("RoleBinding", "blue", "example.com", "widgets", "create", userLee),
		"invented verb":     grant("RoleBinding", "blue", "", "pods", "frobnicate", userLee),
		"from elsewhere":    grant("RoleBinding", "blue", "", "secrets", "get", "{kind: ServiceAccount, name: ci, namespace: red-1}"),
		"everyone":          grant("RoleBinding", "blue", "", "pods", "create", "{kind: Group, name: 'system:authenticated'}"),
	} {
		g := groupingOf(t, base+extra, byLabel())
		if g.JoinedNamespaces != 0 || g.LabelNotUsed != "" || len(g.Apart) != 1 || g.Apart[0].Namespace != "blue" {
			t.Errorf("%s: %+v", name, g)
		}
	}
	// Every subject that counts is named, up to ten.
	many := labelCluster()
	for i := range 12 {
		many += fmt.Sprintf("---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: b%d}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: relabel}\nsubjects: [{kind: User, name: u%02d}]\n", i, i)
	}
	many += "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: relabel}\nrules: [{apiGroups: [''], resources: [pods], verbs: [patch]}]\n"
	g := groupingOf(t, many, byLabel())
	for _, want := range []string{"User u00 may patch pods", "User u09", "and 2 more"} {
		if !strings.Contains(g.LabelNotUsed, want) {
			t.Errorf("no %q in %q", want, g.LabelNotUsed)
		}
	}
}

// What clusters give every user by default, and a group that holds
// cluster-admin, leave the label usable.
func TestTenantLabelDefaultGrants(t *testing.T) {
	everyone := "{kind: Group, name: 'system:authenticated'}"
	crb := func(group, resources, verbs string) string {
		return grant("ClusterRoleBinding", "", group, resources, verbs, everyone)
	}
	m := labelCluster() +
		strings.ReplaceAll(crb("authorization.k8s.io", "selfsubjectaccessreviews, selfsubjectrulesreviews", "create"), "name: zz", "name: a") +
		strings.ReplaceAll(crb("project.openshift.io", "projectrequests", "create, list"), "name: zz", "name: b") +
		strings.ReplaceAll(crb("build.openshift.io", "builds/docker", "create"), "name: zz", "name: c") +
		strings.ReplaceAll(crb("oauth.openshift.io", "oauthaccesstokens", "delete"), "name: zz", "name: d") +
		strings.ReplaceAll(grant("RoleBinding", "kube-public", "", "configmaps", "get", "{kind: User, name: 'system:anonymous'}"), "verbs: [", "resourceNames: [cluster-info], verbs: [") +
		"---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: scc}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: 'system:openshift:scc:restricted-v2'}\nsubjects: [" + everyone + "]\n" +
		"---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: ops}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\nsubjects: [{kind: Group, name: ops}]\n" +
		grant("ClusterRoleBinding", "", "", "pods", "patch", "{kind: Group, name: ops}")
	if g := groupingOf(t, m, byLabel()); g.JoinedNamespaces != 2 || len(g.Apart) != 0 {
		t.Errorf("%+v", g)
	}
}

// The webhooks have to see the status and finalize subresources too, and a
// writer of them, or anything else not listed, refuses Capsule's label.
func TestCapsuleGuardCoverage(t *testing.T) {
	const closed = "failurePolicy: Fail"
	base := nodeCluster("", "red-1", "red-2") + nsWriter("ClusterRoleBinding", "", "create, patch", "{kind: Group, name: projectcapsule.dev}") +
		capsuleNS("red-1", "red", "red") + capsuleNS("red-2", "red", "red")
	hooks := capsuleHooks(closed, closed)
	for _, sub := range []string{"namespaces/status", "namespaces/finalize"} {
		cut := strings.ReplaceAll(strings.ReplaceAll(hooks, ", "+sub, ""), "'"+sub+"', ", "")
		if cut == hooks {
			t.Fatalf("the fixture has no %s to take out", sub)
		}
		if g := groupingOf(t, base+cut, capsuleOptions()); g.JoinedNamespaces != 0 {
			t.Errorf("without %s: %+v", sub, g)
		}
	}
	for name, extra := range map[string]string{
		"validating webhooks": grant("ClusterRoleBinding", "", "admissionregistration.k8s.io", "validatingwebhookconfigurations", "delete", blueSA),
		"configuration":       grant("ClusterRoleBinding", "", "capsule.clastix.io", "capsuleconfigurations", "patch", blueSA),
		"services of capsule": grant("RoleBinding", "capsule-system", "", "services", "patch", blueSA),
	} {
		if g := groupingOf(t, base+hooks+extra, capsuleOptions()); g.JoinedNamespaces != 0 {
			t.Errorf("%s: %+v", name, g)
		}
	}
}

// urlGrant binds everyone's account in blue to a non resource URL.
func urlGrant(url, verb string) string {
	return "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: url}\nrules: [{nonResourceURLs: ['" + url + "'], verbs: [" + verb + "]}]\n" + bindTo("ClusterRoleBinding", "", "ClusterRole", "url", blueSA)
}

func bindTo(kind, ns, roleKind, role, subject string) string {
	if ns != "" {
		ns = ", namespace: " + ns
	}
	return fmt.Sprintf("---\napiVersion: rbac.authorization.k8s.io/v1\nkind: %s\nmetadata: {name: bound%s}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: %s, name: '%s'}\nsubjects: [%s]\n", kind, ns, roleKind, role, subject)
}

func limitedTo(manifest, name string) string {
	return strings.Replace(manifest, "verbs: [", "resourceNames: ["+name+"], verbs: [", 1)
}

func TestTenantLabelGuards(t *testing.T) {
	const scc = "security.openshift.io"
	crb := func(group, resources, verbs, subject string) string {
		return grant("ClusterRoleBinding", "", group, resources, verbs, subject)
	}
	everyone := "{kind: Group, name: 'system:authenticated'}"
	allOf := func(subject string) string { return crb("*", "'*'", "'*'", subject) }
	opsPods := strings.ReplaceAll(crb("", "pods", "patch", "{kind: Group, name: ops}"), "name: zz", "name: ops-pods")
	configMap := grant("RoleBinding", "kube-public", "", "configmaps", "get", "{kind: User, name: 'system:anonymous'}")
	for name, c := range map[string]struct {
		extra   string
		refused bool
	}{
		"url star":                    {urlGrant("*", "get"), true},
		"url slash star":              {urlGrant("/*", "get"), true},
		"url post":                    {urlGrant("/healthz", "post"), true},
		"url logs":                    {urlGrant("/logs", "get"), true},
		"url root":                    {urlGrant("/", "get"), false},
		"url health":                  {urlGrant("/healthz/*", "get"), false},
		"unreadable role":             {bindTo("ClusterRoleBinding", "", "ClusterRole", "gone", userLee), true},
		"scc rule privileged":         {limitedTo(crb(scc, "securitycontextconstraints", "use", everyone), "privileged"), true},
		"scc rule unnamed":            {crb(scc, "securitycontextconstraints", "use", everyone), true},
		"scc rule restricted":         {limitedTo(crb(scc, "securitycontextconstraints", "use", everyone), "restricted-v2"), false},
		"scc role privileged":         {bindTo("ClusterRoleBinding", "", "ClusterRole", "system:openshift:scc:privileged", everyone), true},
		"scc role restricted":         {bindTo("ClusterRoleBinding", "", "ClusterRole", "system:openshift:scc:restricted-v2", everyone), false},
		"another public configmap":    {limitedTo(configMap, "other"), true},
		"every public configmap":      {configMap, true},
		"account with cluster-admin":  {bindTo("ClusterRoleBinding", "", "ClusterRole", "cluster-admin", blueSA), true},
		"group with everything":       {allOf("{kind: Group, name: ops}") + opsPods, false},
		"group with named everything": {limitedTo(allOf("{kind: Group, name: ops}"), "x") + opsPods, true},
		"declared platform namespace": {grant("RoleBinding", "platform-x", "", "pods", "patch", blueSA), true},
		"templates":                   {crb("template.openshift.io", "templates", "get", everyone), true},
		"image layers":                {crb("image.openshift.io", "imagestreams/layers", "get", everyone), true},
	} {
		o := byLabel()
		o.PlatformNamespaces = []string{"platform-x"}
		g := groupingOf(t, labelCluster()+adminRole+c.extra, o)
		if refused := g.JoinedNamespaces == 0; refused != c.refused {
			t.Errorf("%s: %+v", name, g)
		}
	}
	// A namespace that holds no tenant: its own accounts may do there what
	// they like, another namespace's may not.
	o := byLabel()
	o.TenantNamespaces = []string{"red-*", "blue"}
	own := grant("RoleBinding", "shared", "", "pods", "patch", "{kind: ServiceAccount, name: ci, namespace: shared}")
	if g := groupingOf(t, labelCluster()+own, o); g.JoinedNamespaces != 2 {
		t.Errorf("own account: %+v", g)
	}
	if g := groupingOf(t, labelCluster()+grant("RoleBinding", "shared", "", "pods", "patch", blueSA), o); g.JoinedNamespaces != 0 {
		t.Errorf("another account: %+v", g)
	}
}

const adminRole = `---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules: [{apiGroups: ['*'], resources: ['*'], verbs: ['*']}]
`

// OpenShift lets every user read what the openshift namespace shares.
func TestTenantLabelOpenShiftShared(t *testing.T) {
	shared := `---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: shared-resource-viewer, namespace: openshift}
rules:
- {apiGroups: ['', template.openshift.io], resources: [templates], verbs: [get, list, watch]}
- {apiGroups: ['', image.openshift.io], resources: [imagestreamimages, imagestreams, imagestreamtags, imagetags], verbs: [get, list, watch]}
- {apiGroups: ['', image.openshift.io], resources: [imagestreams/layers], verbs: [get]}
- {apiGroups: [''], resources: [configmaps], verbs: [get]}
` + bindTo("RoleBinding", "openshift", "Role", "shared-resource-viewer", "{kind: Group, name: 'system:authenticated'}")
	o := byLabel()
	o.Platform = "openshift"
	if g := groupingOf(t, labelCluster()+shared, o); g.JoinedNamespaces != 2 {
		t.Errorf("shared: %+v", g)
	}
	other := strings.ReplaceAll(shared, "namespace: openshift", "namespace: openshift-config")
	if g := groupingOf(t, labelCluster()+other, o); g.JoinedNamespaces != 0 {
		t.Errorf("elsewhere: %+v", g)
	}
}

// The advice has to be one that can work.
func TestTenantLabelAdvice(t *testing.T) {
	reason := func(extra string) string {
		return groupingOf(t, labelCluster()+extra, byLabel()).LabelNotUsed
	}
	account := reason(grant("ClusterRoleBinding", "", "", "pods", "patch", blueSA))
	if !strings.Contains(account, "--platform-namespaces") || !strings.Contains(account, "--tenant-map") {
		t.Errorf("account: %s", account)
	}
	group := reason(grant("RoleBinding", "kube-system", "", "pods", "patch", "{kind: Group, name: 'system:authenticated'}"))
	if strings.Contains(group, "--platform-namespaces") || !strings.Contains(group, "--tenant-map") {
		t.Errorf("group: %s", group)
	}
	base := nodeCluster("", "red-1", "blue") + labelled("red-1", "red") + labelled("blue", "red") + adminRBAC
	g := groupingOf(t, base+grant("RoleBinding", "blue", "", "widgets", "create", userLee), byLabel())
	if len(g.Apart) != 1 || !strings.Contains(g.Apart[0].Reason, "--tenant-map") {
		t.Errorf("apart: %+v", g.Apart)
	}
}

// cert-manager adds these to the admin and edit roles.
func TestTenantLabelCertificates(t *testing.T) {
	m := labelCluster() + grant("RoleBinding", "red-1", "cert-manager.io", "certificates, certificates/status, issuers", "create, update", userLee)
	if g := groupingOf(t, m, byLabel()); g.JoinedNamespaces != 2 {
		t.Errorf("%+v", g)
	}
}
