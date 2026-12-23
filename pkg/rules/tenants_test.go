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
	want := &rules.Grouping{Label: tenantKey, JoinedNamespaces: 2, Apart: []rules.ApartNamespace{},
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
    %s
    rules: [{apiGroups: [''], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [namespaces, namespaces/status, namespaces/finalize]}]
`, kind, name, more)
}

func capsuleHooks(validating, mutating string) string {
	return capsuleHook("ValidatingWebhookConfiguration", "namespaces.validating.projectcapsule.dev", validating) +
		capsuleHook("MutatingWebhookConfiguration", "namespaces.mutating.projectcapsule.dev", mutating)
}

func TestCapsuleLabel(t *testing.T) {
	o := rules.Options{FromCluster: true, TenantLabel: capsuleKey}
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
