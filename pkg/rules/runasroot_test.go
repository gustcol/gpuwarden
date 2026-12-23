// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// On OpenShift a template that pins no user is fine when no SCC its
// ServiceAccount may use admits an arbitrary UID. The proof comes from SCCs
// and RBAC only: objects a tenant cannot write. Pods prove nothing, because
// a tenant can create a pod that names any owner.

const deploy = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: t, uid: d-1}
spec: {template: {spec: {%s containers: [{name: c}]}}}
`

const restrictedV2 = `
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: restricted-v2}
runAsUser: {type: MustRunAsRange}
groups: [system:authenticated]
`

const anyuidSCC = `
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: anyuid}
runAsUser: {type: RunAsAny}
groups: [system:cluster-admins]
`

// nsDoc is the namespace with the UID range the platform assigns.
const nsDoc = `
---
apiVersion: v1
kind: Namespace
metadata:
  name: t
  annotations: {openshift.io/sa.scc.uid-range: "1000650000/10000"}
`

func deployDoc(sa string) string {
	if sa != "" {
		sa = "serviceAccountName: " + sa + ","
	}
	return strings.Replace(deploy, "%s", sa, 1) + nsDoc
}

func templateFinding(t *testing.T, doc, platform string, notCollected ...string) bool {
	t.Helper()
	opts := rules.Options{FromCluster: true, Platform: platform, NotCollected: map[string]bool{}}
	for _, k := range notCollected {
		opts.NotCollected[k] = true
	}
	for _, f := range evalRule(t, "GPW-012", doc, opts) {
		if f.Kind == "Deployment" {
			return true
		}
	}
	return false
}

func TestOnlyRestrictedSCCDropsTheTemplateFinding(t *testing.T) {
	if templateFinding(t, deployDoc("")+restrictedV2+anyuidSCC, "openshift") {
		t.Fatal("anyuid exists but nobody can use it: the template is fine")
	}
}

func TestSameTemplateOnKubernetesOrUnknownPlatformIsReported(t *testing.T) {
	doc := deployDoc("") + restrictedV2
	for _, p := range []string{"kubernetes", ""} {
		if !templateFinding(t, doc, p) {
			t.Errorf("platform %q: finding must stay", p)
		}
	}
}

const bindAnyuid = `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: %s
metadata: {name: b, namespace: %s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "system:openshift:scc:anyuid"}
subjects:
  - %s
`

func binding(kind, ns, subject string) string {
	s := strings.Replace(bindAnyuid, "%s", kind, 1)
	s = strings.Replace(s, "%s", ns, 1)
	return strings.Replace(s, "%s", subject, 1)
}

func TestServiceAccountBoundToAnyuidKeepsTheFinding(t *testing.T) {
	base := deployDoc("") + restrictedV2 + anyuidSCC
	cases := map[string]string{
		"rolebinding to the SA":                               binding("RoleBinding", "t", "{kind: ServiceAccount, name: default, namespace: t}"),
		"rolebinding, SA namespace defaults to the binding's": binding("RoleBinding", "t", "{kind: ServiceAccount, name: default}"),
		"clusterrolebinding to the SA":                        binding("ClusterRoleBinding", "", "{kind: ServiceAccount, name: default, namespace: t}"),
		"clusterrolebinding to the namespace group":           binding("ClusterRoleBinding", "", "{kind: Group, name: \"system:serviceaccounts:t\"}"),
		"rolebinding to all service accounts":                 binding("RoleBinding", "t", "{kind: Group, name: \"system:serviceaccounts\"}"),
		"rolebinding to every authenticated user":             binding("RoleBinding", "t", "{kind: Group, name: \"system:authenticated\"}"),
		"rolebinding to the SA as a user":                     binding("RoleBinding", "t", "{kind: User, name: \"system:serviceaccount:t:default\"}"),
	}
	for name, extra := range cases {
		if !templateFinding(t, base+extra, "openshift") {
			t.Errorf("%s: finding must stay", name)
		}
	}
}

func TestGrantsThatDoNotReachTheServiceAccountDoNotCount(t *testing.T) {
	base := deployDoc("") + restrictedV2 + anyuidSCC
	cases := map[string]string{
		"rolebinding in another namespace": binding("RoleBinding", "other", "{kind: ServiceAccount, name: default, namespace: t}"),
		"another service account":          binding("RoleBinding", "t", "{kind: ServiceAccount, name: builder, namespace: t}"),
		"group of another namespace":       binding("ClusterRoleBinding", "", "{kind: Group, name: \"system:serviceaccounts:other\"}"),
	}
	for name, extra := range cases {
		if templateFinding(t, base+extra, "openshift") {
			t.Errorf("%s: should not keep the finding", name)
		}
	}
}

func TestTemplateServiceAccountNameIsUsed(t *testing.T) {
	doc := deployDoc("trainer") + restrictedV2 + anyuidSCC +
		binding("RoleBinding", "t", "{kind: ServiceAccount, name: trainer, namespace: t}")
	if !templateFinding(t, doc, "openshift") {
		t.Fatal("trainer may use anyuid")
	}
	doc = deployDoc("") + restrictedV2 + anyuidSCC +
		binding("RoleBinding", "t", "{kind: ServiceAccount, name: trainer, namespace: t}")
	if templateFinding(t, doc, "openshift") {
		t.Fatal("the default SA is what the template uses, and it has no grant")
	}
}

func TestSCCThatListsTheServiceAccountOrItsGroupKeepsTheFinding(t *testing.T) {
	for name, listing := range map[string]string{
		"users":  "users: [\"system:serviceaccount:t:default\"]",
		"group":  "groups: [\"system:serviceaccounts:t\"]",
		"groups": "groups: [\"system:serviceaccounts\"]",
	} {
		scc := "\n---\napiVersion: security.openshift.io/v1\nkind: SecurityContextConstraints\nmetadata: {name: loose}\nrunAsUser: {type: RunAsAny}\n" + listing + "\n"
		if !templateFinding(t, deployDoc("")+restrictedV2+scc, "openshift") {
			t.Errorf("%s: finding must stay", name)
		}
	}
}

func TestSCCsThatAllowRootKeepTheFinding(t *testing.T) {
	for name, runAs := range map[string]string{
		"MustRunAs uid 0":       "{type: MustRunAs, uid: 0}",
		"MustRunAs without uid": "{type: MustRunAs}",
		"range includes 0":      "{type: MustRunAsRange, uidRangeMin: 0, uidRangeMax: 1000}",
		"no type":               "{}",
		"unknown type":          "{type: Whatever}",
	} {
		scc := "\n---\napiVersion: security.openshift.io/v1\nkind: SecurityContextConstraints\nmetadata: {name: rooty}\nrunAsUser: " + runAs + "\ngroups: [system:authenticated]\n"
		if !templateFinding(t, deployDoc("")+scc, "openshift") {
			t.Errorf("%s: finding must stay", name)
		}
	}
	// And the safe variants do not.
	for name, runAs := range map[string]string{
		"MustRunAsNonRoot": "{type: MustRunAsNonRoot}",
		"MustRunAs uid":    "{type: MustRunAs, uid: 1000}",
		"range above 0":    "{type: MustRunAsRange, uidRangeMin: 1000, uidRangeMax: 2000}",
	} {
		scc := "\n---\napiVersion: security.openshift.io/v1\nkind: SecurityContextConstraints\nmetadata: {name: ok}\nrunAsUser: " + runAs + "\ngroups: [system:authenticated]\n"
		if templateFinding(t, deployDoc("")+scc, "openshift") {
			t.Errorf("%s: should drop the finding", name)
		}
	}
}

func TestMissingEvidenceKeepsTheFinding(t *testing.T) {
	good := deployDoc("") + restrictedV2
	if templateFinding(t, good, "openshift") {
		t.Fatal("setup: this should drop the finding")
	}
	for _, kind := range []string{"SecurityContextConstraints", "Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding"} {
		if !templateFinding(t, good, "openshift", kind) {
			t.Errorf("%s not collected: finding must stay", kind)
		}
	}
	// SCCs not in the data at all (a --dir scan without them).
	if !templateFinding(t, deployDoc(""), "openshift") {
		t.Error("no SCC objects: finding must stay")
	}
	// A binding to the SA that points at a role we cannot read.
	unknown := `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: t}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: custom-role}
subjects: [{kind: ServiceAccount, name: default, namespace: t}]
`
	if !templateFinding(t, good+unknown, "openshift") {
		t.Error("an unresolvable role bound to the SA: finding must stay")
	}
}

func TestACustomRoleWithAUseRuleIsFollowed(t *testing.T) {
	doc := deployDoc("") + restrictedV2 + anyuidSCC + `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: scc-user}
rules:
  - {apiGroups: [security.openshift.io], resources: [securitycontextconstraints], resourceNames: [anyuid], verbs: [use]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: t}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: scc-user}
subjects: [{kind: ServiceAccount, name: default, namespace: t}]
`
	if !templateFinding(t, doc, "openshift") {
		t.Fatal("the role grants use of anyuid")
	}
}

// A tenant can create a pod whose controller ownerReference points at the
// ReplicaSet and that runs as non-root. It must change nothing.
func TestForgedNonRootPodChangesNothing(t *testing.T) {
	forged := `
---
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-abc
  namespace: t
  uid: rs-1
  ownerReferences: [{kind: Deployment, name: web, uid: d-1, controller: true}]
spec: {replicas: 1, template: {spec: {containers: [{name: c}]}}}
---
apiVersion: v1
kind: Pod
metadata:
  name: forged
  namespace: t
  ownerReferences: [{kind: ReplicaSet, name: web-abc, uid: rs-1, controller: true}]
spec:
  securityContext: {runAsNonRoot: true}
  containers: [{name: c, securityContext: {runAsUser: 1000650000}}]
`
	// anyuid is usable: the forged pod must not clear the template.
	bound := deployDoc("") + restrictedV2 + anyuidSCC + binding("RoleBinding", "t", "{kind: ServiceAccount, name: default, namespace: t}")
	if !templateFinding(t, bound+forged, "openshift") {
		t.Error("a forged non-root pod dropped the finding")
	}
	// No SCC data: pods are not a substitute for it.
	if !templateFinding(t, deployDoc("")+forged, "openshift") {
		t.Error("a forged non-root pod stood in for missing SCC data")
	}
}

func TestExplicitUIDZeroInTemplateIsNeverSuppressed(t *testing.T) {
	doc := strings.Replace(deployDoc("")+restrictedV2, "containers: [{name: c}]", "containers: [{name: c, securityContext: {runAsUser: 0}}]", 1)
	if !templateFinding(t, doc, "openshift") {
		t.Fatal("runAsUser 0 in the template is root on any platform")
	}
}

func TestPodsAreStillJudgedAsTheyAre(t *testing.T) {
	doc := `
kind: Pod
metadata: {name: p, namespace: t}
spec: {containers: [{name: c}]}
` + restrictedV2
	got := evalRule(t, "GPW-012", doc, rules.Options{Platform: "openshift"})
	if len(got) != 1 || got[0].Kind != "Pod" {
		t.Fatalf("a bare pod with no user set is reported, got %+v", got)
	}
}

func TestGrantNamingAnSCCThatIsNotInTheDataKeepsTheFinding(t *testing.T) {
	// restricted-v2 is there, anyuid is not, and a binding grants anyuid.
	doc := deployDoc("") + restrictedV2 + binding("RoleBinding", "t", "{kind: ServiceAccount, name: default, namespace: t}")
	if !templateFinding(t, doc, "openshift") {
		t.Fatal("a grant of an SCC we cannot read must keep the finding")
	}
}

func TestAggregatedClusterRoleWithoutRulesIsUnreadable(t *testing.T) {
	doc := deployDoc("") + restrictedV2 + `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: aggregated}
aggregationRule: {clusterRoleSelectors: [{matchLabels: {a: b}}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: t}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: aggregated}
subjects: [{kind: ServiceAccount, name: default, namespace: t}]
`
	if !templateFinding(t, doc, "openshift") {
		t.Fatal("an aggregated role with no rules might grant anything")
	}
}

func TestSCCRoleInTheDataIsReadNotTrustedByName(t *testing.T) {
	// A role named like the anyuid role that grants nothing to anyuid.
	emptyRole := `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: "system:openshift:scc:anyuid"}
rules: []
`
	doc := deployDoc("") + restrictedV2 + anyuidSCC + emptyRole +
		binding("RoleBinding", "t", "{kind: ServiceAccount, name: default, namespace: t}")
	if templateFinding(t, doc, "openshift") {
		t.Fatal("the role in the data grants nothing, so anyuid is not usable")
	}
	// And one that really grants it.
	realRole := `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: "system:openshift:scc:anyuid"}
rules:
  - {apiGroups: [security.openshift.io], resources: [securitycontextconstraints], resourceNames: [anyuid], verbs: [use]}
`
	doc = deployDoc("") + restrictedV2 + anyuidSCC + realRole +
		binding("RoleBinding", "t", "{kind: ServiceAccount, name: default, namespace: t}")
	if !templateFinding(t, doc, "openshift") {
		t.Fatal("the role grants anyuid")
	}
}

func rangeDoc(sccRange, nsAnnotation string) string {
	ns := nsDoc
	if nsAnnotation == "-" {
		ns = "\n---\napiVersion: v1\nkind: Namespace\nmetadata: {name: t}\n"
	} else {
		ns = strings.Replace(nsDoc, "1000650000/10000", nsAnnotation, 1)
	}
	scc := "\n---\napiVersion: security.openshift.io/v1\nkind: SecurityContextConstraints\nmetadata: {name: ranged}\nrunAsUser: {type: MustRunAsRange" + sccRange + "}\ngroups: [system:authenticated]\n"
	return strings.Replace(deploy, "%s", "", 1) + ns + scc
}

func TestMustRunAsRangeUsesTheNamespaceRangeWhenBoundsAreMissing(t *testing.T) {
	cases := []struct {
		name, sccRange, annotation string
		keep                       bool
	}{
		{"annotation above 0", "", "1000650000/10000", false},
		{"annotation missing", "", "-", true},
		{"annotation unparseable", "", "banana", true},
		{"annotation starts at 0", "", "0/10000", true},
		{"annotation size zero", "", "1000/0", true},
		{"min without max uses the annotation", ", uidRangeMin: 1000", "1000650000/10000", false},
		{"min without max, no annotation", ", uidRangeMin: 1000", "-", true},
		{"max without min, bad annotation", ", uidRangeMax: 2000", "0/10", true},
		{"both bounds ignore a bad annotation", ", uidRangeMin: 1000, uidRangeMax: 2000", "banana", false},
		{"both bounds from 0", ", uidRangeMin: 0, uidRangeMax: 2000", "1000650000/10000", true},
	}
	for _, c := range cases {
		if got := templateFinding(t, rangeDoc(c.sccRange, c.annotation), "openshift"); got != c.keep {
			t.Errorf("%s: finding kept = %v, want %v", c.name, got, c.keep)
		}
	}
}

// Live pods already carry what restricted-v2 added: a high UID, and no
// runAsNonRoot. An explicit non-zero runAsUser is non-root.
func TestMutatedLivePodIsNotReported(t *testing.T) {
	doc := `
kind: Pod
metadata:
  name: web-abc-x
  namespace: t
  uid: p-1
  annotations: {openshift.io/scc: restricted-v2}
  ownerReferences: [{kind: ReplicaSet, name: web-abc, uid: rs-1, controller: true}]
spec:
  containers:
    - name: c
      securityContext: {runAsUser: 1000650000, allowPrivilegeEscalation: false}
`
	if got := evalRule(t, "GPW-012", doc, rules.Options{Platform: "openshift"}); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}
