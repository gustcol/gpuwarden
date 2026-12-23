// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func decode(t *testing.T, doc string) []rules.Finding {
	t.Helper()
	return evalOpts(t, doc, rules.Options{FromCluster: true})
}

func evalOpts(t *testing.T, doc string, opts rules.Options) []rules.Finding {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	// These tests are about scoping and merging, so they run the original
	// GPW-001..011 rules; the newer ones would only add noise.
	var core []rules.Rule
	for _, r := range rs {
		if r.ID <= "GPW-011" {
			core = append(core, r)
		}
	}
	res, err := collect.Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return rules.EvaluateWith(core, res, opts)
}

const systemPod = `
apiVersion: v1
kind: Pod
metadata: {name: agent, namespace: kube-system}
spec:
  hostNetwork: true
  containers:
    - {name: c, securityContext: {privileged: true}}
`

func TestPodsInSystemNamespacesAreSkippedByDefault(t *testing.T) {
	if f := decode(t, systemPod); len(f) != 0 {
		t.Fatalf("system pod produced findings: %+v", f)
	}
	if f := evalOpts(t, systemPod, rules.Options{FromCluster: true, IncludeSystem: true}); len(f) == 0 {
		t.Fatal("IncludeSystem should bring the findings back")
	}
}

func TestTenantNamespaceStartingWithKubeIsScanned(t *testing.T) {
	doc := "kind: Pod\nmetadata: {name: p, namespace: kube-team-a}\nspec:\n  hostPID: true\n  containers: [{name: c}]\n"
	if f := decode(t, doc); len(f) != 1 || f[0].RuleID != "GPW-002" {
		t.Fatalf("want one GPW-002 finding, got %+v", f)
	}
}

const bareNamespace = "kind: Namespace\nmetadata: {name: tenant-x}\n"

func TestNotCollectedKindsSkipNamespaceRules(t *testing.T) {
	ids := func(fs []rules.Finding) map[string]bool {
		m := map[string]bool{}
		for _, f := range fs {
			m[f.RuleID] = true
		}
		return m
	}
	got := ids(decode(t, bareNamespace))
	if !got["GPW-010"] || !got["GPW-011"] {
		t.Fatalf("baseline should report both rules, got %v", got)
	}
	got = ids(evalOpts(t, bareNamespace, rules.Options{NotCollected: map[string]bool{"NetworkPolicy": true}}))
	if got["GPW-010"] || !got["GPW-011"] {
		t.Fatalf("NetworkPolicy not collected: want only GPW-011, got %v", got)
	}
	got = ids(evalOpts(t, bareNamespace, rules.Options{NotCollected: map[string]bool{"ResourceQuota": true}}))
	if got["GPW-011"] || !got["GPW-010"] {
		t.Fatalf("ResourceQuota not collected: want only GPW-010, got %v", got)
	}
}

func TestSkipsSeparatePlatformFromNotCollected(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{Platform: "kubernetes", NotCollected: map[string]bool{"ResourceQuota": true}})
	byID := map[string]rules.Skip{}
	for _, s := range skips {
		byID[s.RuleID] = s
	}
	if s := byID["GPW-011"]; s.Reason != rules.SkipNotCollected || !strings.Contains(s.Detail, "ResourceQuota") {
		t.Errorf("GPW-011: %+v", s)
	}
	if s := byID["GPW-025"]; s.Reason != rules.SkipPlatform {
		t.Errorf("an OpenShift-only rule on kubernetes should be a platform skip: %+v", s)
	}
	if !rules.Incomplete(skips) {
		t.Error("a not-collected skip makes the scan incomplete")
	}
	if rules.Incomplete(rules.Skips(rs, rules.Options{Platform: "kubernetes"})) {
		t.Error("platform skips alone must not make the scan incomplete")
	}
}

func TestUnreadableRBACKindsSkipOnlyTheRulesThatNeedThem(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{Platform: "openshift", NotCollected: map[string]bool{"ClusterRoleBinding": true}})
	got := map[string]bool{}
	for _, s := range skips {
		if s.Reason == rules.SkipNotCollected {
			got[s.RuleID] = true
		}
	}
	if len(got) == 0 || got["GPW-010"] || got["GPW-001"] {
		t.Fatalf("unexpected not-collected skips: %v", got)
	}
}

func TestEphemeralContainersAreChecked(t *testing.T) {
	doc := "kind: Pod\nmetadata: {name: p, namespace: t}\nspec:\n  containers: [{name: c}]\n  ephemeralContainers: [{name: dbg, securityContext: {privileged: true}}]\n"
	if f := decode(t, doc); len(f) != 1 || f[0].RuleID != "GPW-004" {
		t.Fatalf("want GPW-004 from the ephemeral container, got %+v", f)
	}
}

const chain = `
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: t, uid: d-1}
spec:
  template:
    spec:
      hostPID: true
      containers: [{name: c}]
---
apiVersion: apps/v1
kind: ReplicaSet
metadata:
  name: web-7d9f8c
  namespace: t
  uid: rs-1
  ownerReferences: [{kind: Deployment, name: web, uid: d-1, controller: true}]
spec:
  replicas: 1
  template:
    spec:
      hostPID: true
      containers: [{name: c}]
---
apiVersion: v1
kind: Pod
metadata:
  name: web-7d9f8c-abcde
  namespace: t
  uid: p-1
  ownerReferences: [{kind: ReplicaSet, name: web-7d9f8c, uid: rs-1, controller: true}]
spec:
  hostPID: true
  containers: [{name: c}]
`

func names(fs []rules.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Kind+"/"+f.Name)
	}
	return out
}

func TestVerifiedChainMergesIdenticalFindingsIntoTheWorkload(t *testing.T) {
	got := names(decode(t, chain))
	if len(got) != 1 || got[0] != "Deployment/web" {
		t.Fatalf("want one finding on Deployment/web, got %v", got)
	}
}

func TestBrokenChainKeepsThePodFinding(t *testing.T) {
	// The ReplicaSet is not in the scan, so the chain cannot be verified.
	doc := chain[:strings.Index(chain, "---\napiVersion: apps/v1\nkind: ReplicaSet")] + chain[strings.Index(chain, "---\napiVersion: v1\nkind: Pod"):]
	got := names(decode(t, doc))
	if len(got) != 2 {
		t.Fatalf("want Deployment and Pod findings, got %v", got)
	}
}

func TestWrongUIDKeepsThePodFinding(t *testing.T) {
	doc := strings.Replace(chain, "uid: rs-1, controller: true}]", "uid: forged, controller: true}]", 1)
	got := names(decode(t, doc))
	if len(got) != 2 {
		t.Fatalf("forged uid must not merge, got %v", got)
	}
}

// A pod that claims a clean Deployment as owner but runs privileged.
func TestPodClaimingCleanOwnerIsStillReported(t *testing.T) {
	doc := `
kind: Deployment
metadata: {name: clean, namespace: t, uid: d-2}
spec: {template: {spec: {containers: [{name: c}]}}}
---
kind: ReplicaSet
metadata:
  name: clean-abc
  namespace: t
  uid: rs-2
  ownerReferences: [{kind: Deployment, name: clean, uid: d-2, controller: true}]
spec: {replicas: 1, template: {spec: {containers: [{name: c}]}}}
---
kind: Pod
metadata:
  name: clean-abc-x
  namespace: t
  ownerReferences: [{kind: ReplicaSet, name: clean-abc, uid: rs-2, controller: true}]
spec:
  hostPID: true
  containers: [{name: c, securityContext: {privileged: true}}]
`
	got := decode(t, doc)
	if len(got) != 2 {
		t.Fatalf("want GPW-002 and GPW-004 on the pod, got %+v", got)
	}
	for _, f := range got {
		if f.Kind != "Pod" {
			t.Errorf("unexpected finding on %s", f.Kind)
		}
	}
}

func TestPodWithEphemeralContainersIsNeverMerged(t *testing.T) {
	doc := strings.Replace(chain, "spec:\n  hostPID: true\n  containers: [{name: c}]\n", "spec:\n  hostPID: true\n  containers: [{name: c}]\n  ephemeralContainers: [{name: dbg}]\n", 1)
	// The replace above hits the ReplicaSet-less pod only if it is first; make sure it worked.
	if !strings.Contains(doc, "ephemeralContainers") {
		t.Fatal("test setup failed")
	}
	got := names(decode(t, doc))
	hasPod := false
	for _, n := range got {
		if n == "Pod/web-7d9f8c-abcde" {
			hasPod = true
		}
	}
	if !hasPod {
		t.Fatalf("pod with ephemeral containers must keep its findings, got %v", got)
	}
}

func TestJobPodChainThroughCronJob(t *testing.T) {
	doc := `
kind: CronJob
metadata: {name: nightly, namespace: t, uid: c-1}
spec: {jobTemplate: {spec: {template: {spec: {hostPID: true, containers: [{name: c}]}}}}}
---
kind: Job
metadata:
  name: nightly-29000
  namespace: t
  uid: j-1
  ownerReferences: [{kind: CronJob, name: nightly, uid: c-1, controller: true}]
spec: {template: {spec: {hostPID: true, containers: [{name: c}]}}}
---
kind: Pod
metadata:
  name: nightly-29000-x
  namespace: t
  ownerReferences: [{kind: Job, name: nightly-29000, uid: j-1, controller: true}]
spec: {hostPID: true, containers: [{name: c}]}
`
	got := names(decode(t, doc))
	if len(got) != 1 || got[0] != "CronJob/nightly" {
		t.Fatalf("got %v", got)
	}
}

func TestDefaultNamespaceWorkloadsAreChecked(t *testing.T) {
	doc := "kind: Pod\nmetadata: {name: p, namespace: default}\nspec:\n  hostPID: true\n  containers: [{name: c}]\n"
	if f := decode(t, doc); len(f) != 1 {
		t.Fatalf("pod in default must be checked, got %+v", f)
	}
}

func TestDefaultNamespaceObjectGetsNamespaceRules(t *testing.T) {
	got := map[string]bool{}
	for _, f := range decode(t, "kind: Namespace\nmetadata: {name: default}\n") {
		got[f.RuleID] = true
	}
	if !got["GPW-010"] || !got["GPW-011"] {
		t.Fatalf("default must be checked for policy and quota, got %v", got)
	}
}

func TestSkippedSystemListsNamespaces(t *testing.T) {
	res, err := collect.Decode([]byte(systemPod + "---\nkind: Pod\nmetadata: {name: b, namespace: kube-system}\n---\nkind: Pod\nmetadata: {name: c, namespace: openshift-x}\n---\nkind: Pod\nmetadata: {name: d, namespace: default}\n"))
	if err != nil {
		t.Fatal(err)
	}
	// Plain Kubernetes: openshift-x is a tenant namespace.
	n, ns := rules.SkippedSystem(res, rules.Options{FromCluster: true})
	if n != 2 || strings.Join(ns, ",") != "kube-system" {
		t.Fatalf("kubernetes: got %d in %v", n, ns)
	}
	n, ns = rules.SkippedSystem(res, rules.Options{FromCluster: true, Platform: "openshift"})
	if n != 3 || strings.Join(ns, ",") != "kube-system,openshift-x" {
		t.Fatalf("openshift: got %d in %v", n, ns)
	}
	if n, _ := rules.SkippedSystem(res, rules.Options{FromCluster: true, IncludeSystem: true}); n != 0 {
		t.Fatalf("nothing is skipped with IncludeSystem, got %d", n)
	}
}

const tenantPod = "kind: Pod\nmetadata: {name: p, namespace: %s}\nspec:\n  hostPID: true\n  containers: [{name: c}]\n"

func TestOpenShiftPrefixIsOnlySystemOnOpenShift(t *testing.T) {
	doc := strings.Replace(tenantPod, "%s", "openshift-tenant", 1)
	if f := decode(t, doc); len(f) != 1 {
		t.Fatalf("plain Kubernetes: tenant namespace must be scanned, got %+v", f)
	}
	if f := evalOpts(t, doc, rules.Options{FromCluster: true, Platform: "openshift"}); len(f) != 0 {
		t.Fatalf("OpenShift: openshift-* is system, got %+v", f)
	}
}

func TestGPUOperatorNamespaceIsSystemOnlyWhenItHoldsTheOperator(t *testing.T) {
	pod := strings.Replace(tenantPod, "%s", "gpu-operator", 1)
	if f := decode(t, pod); len(f) != 1 {
		t.Fatalf("a namespace named gpu-operator without the operator is a tenant, got %+v", f)
	}
	ds := `---
kind: DaemonSet
metadata:
  name: nvidia-driver-daemonset
  namespace: gpu-operator
  labels: {app.kubernetes.io/part-of: gpu-operator}
spec: {template: {spec: {containers: [{name: c}]}}}
`
	if f := decode(t, pod+ds); len(f) != 0 {
		t.Fatalf("with the operator present the namespace is system, got %+v", f)
	}
	plugin := "---\nkind: DaemonSet\nmetadata: {name: nvidia-device-plugin-daemonset, namespace: nvidia-gpu-operator}\nspec: {template: {spec: {containers: [{name: c}]}}}\n"
	other := strings.Replace(tenantPod, "%s", "nvidia-gpu-operator", 1)
	if f := decode(t, other+plugin); len(f) != 0 {
		t.Fatalf("device plugin marks the namespace as system, got %+v", f)
	}
}

func TestExplicitNamespaceIsEvaluatedEvenIfSystem(t *testing.T) {
	if f := evalOpts(t, systemPod, rules.Options{FromCluster: true, Namespaces: []string{"kube-system"}}); len(f) == 0 {
		t.Fatal("an explicitly named namespace must be scanned")
	}
	if f := evalOpts(t, systemPod, rules.Options{FromCluster: true, Namespaces: []string{"other"}}); len(f) != 0 {
		t.Fatal("other system namespaces stay skipped")
	}
}

// Two objects share a uid, so the uid no longer says which one an owner
// reference means. The pod finding must be kept.
func TestDuplicateUIDsMakeTheChainUnverifiable(t *testing.T) {
	doc := `
kind: Deployment
metadata: {name: web, namespace: t, uid: same}
spec: {template: {spec: {hostPID: true, containers: [{name: c}]}}}
---
kind: Deployment
metadata: {name: web, namespace: t, uid: same}
spec: {template: {spec: {containers: [{name: c}]}}}
---
kind: Pod
metadata:
  name: web-x
  namespace: t
  ownerReferences: [{kind: Deployment, name: web, uid: same, controller: true}]
spec: {hostPID: true, containers: [{name: c}]}
`
	got := names(decode(t, doc))
	if len(got) != 2 {
		t.Fatalf("want the Deployment and the Pod finding, got %v", got)
	}
}

func TestSubjectWithDuplicateUIDIsKept(t *testing.T) {
	doc := `
kind: Deployment
metadata: {name: web, namespace: t, uid: d}
spec: {template: {spec: {hostPID: true, containers: [{name: c}]}}}
---
kind: Pod
metadata:
  name: p1
  namespace: t
  uid: dup
  ownerReferences: [{kind: Deployment, name: web, uid: d, controller: true}]
spec: {hostPID: true, containers: [{name: c}]}
---
kind: Pod
metadata: {name: p2, namespace: t, uid: dup}
spec: {containers: [{name: c}]}
`
	got := names(decode(t, doc))
	if len(got) != 2 {
		t.Fatalf("p1 shares a uid and must keep its finding, got %v", got)
	}
}
