// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"sort"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func load(t *testing.T, dir string) []rules.Finding {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatalf("default catalogue: %v", err)
	}
	res, err := collect.FromDir(dir)
	if err != nil {
		t.Fatalf("collect %s: %v", dir, err)
	}
	if len(res) == 0 {
		t.Fatalf("no resources in %s", dir)
	}
	// The fixtures declare one confidential namespace, as a scan config would.
	return rules.EvaluateWith(rs, res, rules.Options{ConfidentialNamespaces: []string{"tenant-cc"}})
}

// Without any claim of confidential computing the claim based rules stay quiet,
// however unusual the cluster is.
func TestNoClaimFixtureHasNoConfidentialFinding(t *testing.T) {
	rs, _ := rules.Default()
	res, err := collect.FromDir("../../test/fixtures/noclaim")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rules.Evaluate(rs, res) {
		t.Errorf("unexpected finding %s on %s/%s: %s", f.RuleID, f.Namespace, f.Name, f.Message)
	}
	said := map[string]bool{}
	for _, s := range rules.WithSettingNotes(rules.Skips(rs, rules.Options{}), rs, res, rules.Options{}) {
		said[s.RuleID] = said[s.RuleID] || s.Reason == rules.SkipNoClaim
	}
	for _, id := range confidentialIDs {
		if !said[id] {
			t.Errorf("%s is not listed as no-claim", id)
		}
	}
}

// A correctly isolated tenant must produce no findings at all.
func TestGoodFixturesAreClean(t *testing.T) {
	for _, f := range load(t, "../../test/fixtures/good") {
		t.Errorf("unexpected finding %s on %s/%s: %s", f.RuleID, f.Namespace, f.Name, f.Message)
	}
}

// The broken tenant must trigger every rule in the catalogue, so a rule that
// silently stops working fails this test.
func TestBadFixturesTriggerEveryRule(t *testing.T) {
	rs, _ := rules.Default()
	hit := map[string]bool{}
	for _, f := range load(t, "../../test/fixtures/bad") {
		hit[f.RuleID] = true
	}
	var missing []string
	for _, r := range rs {
		if !hit[r.ID] {
			missing = append(missing, r.ID)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("rules not triggered by bad fixtures: %v", missing)
	}
}

func TestFindingsPointAtTheRightObject(t *testing.T) {
	want := map[string]string{
		"GPW-001": "host-namespaces",
		"GPW-004": "privileged",
		"GPW-007": "host-shm",
		"GPW-008": "gpu-device",
		"GPW-009": "gpu-env",
		"GPW-010": "tenant-bad",
		"GPW-012": "hardening-gaps",
		"GPW-014": "hardening-gaps",
		"GPW-015": "proc-seccomp",
		"GPW-016": "proc-seccomp",
		"GPW-018": "runtime-socket",
		"GPW-019": "gpu-shared-env",
		"GPW-020": "gpu-shared-env",
		"GPW-021": "everyone-is-admin",
		"GPW-022": "tenant-bad",
		"GPW-023": "tenant-psa-privileged",
		"GPW-024": "tenant-psa-baseline",
		"GPW-025": "tenant-gpu-host",
		"GPW-026": "shared-hostmount",
		"GPW-027": "tenant-gpu-host",
		"GPW-028": "restricted-v2",
		"GPW-029": "scc-user-binding",
		"GPW-030": "policy-fail-open",
		"GPW-031": "defaults-fail-open",
		"GPW-032": "policy-opt-in-by-pod-label",
		"GPW-033": "policy-ignores-labelled-namespaces",
		"GPW-041": "defaults-opt-in-by-pod-label",
		"GPW-042": "tenant-reads-secrets",
		"GPW-034": "injector-in-tenant-namespace",
		"GPW-035": "gpu-cluster-policy",
		"GPW-036": "gpu-cluster-policy",
		"GPW-037": "gpu-cluster-policy",
		"GPW-038": "gpu-node-1",
		"GPW-046": "gpu-policy-toolkit",
		"GPW-047": "nvidia-runtime-no-gpu",
		"GPW-052": "gpu-no-queue",
		"GPW-048": "gpu-node-1",
		"GPW-049": "gpu-node-2",
		"GPW-050": "tenant-dra",
		"GPW-051": "inspect-all-gpus",
		"GPW-062": "vgpu-limits-off",
		"GPW-063": "inline-nfs",
		"GPW-064": "vllm-dev",
		"GPW-065": "vgpu-neighbor",
		"GPW-066": "vllm-open",
	}
	got := map[string]bool{}
	for _, f := range load(t, "../../test/fixtures/bad") {
		got[f.RuleID+"/"+f.Name] = true
	}
	for _, key := range []string{"GPW-009/made-up-gpu", "GPW-047/made-up-gpu", "GPW-009/device-list-mount", "GPW-009/dra-takes-nic", "GPW-009/dra-gpu-or-nic"} {
		if !got[key] {
			t.Errorf("want a finding %s", key)
		}
	}
	for id, name := range want {
		if !got[id+"/"+name] {
			t.Errorf("%s: want a finding on %q", id, name)
		}
	}
}

// Rules that name a platform must not run on the other one.
func TestPlatformFilter(t *testing.T) {
	rs, _ := rules.Default()
	res, err := collect.FromDir("../../test/fixtures/bad")
	if err != nil {
		t.Fatal(err)
	}
	ids := func(platform string) map[string]bool {
		m := map[string]bool{}
		for _, f := range rules.EvaluateFor(rs, res, platform) {
			m[f.RuleID] = true
		}
		return m
	}
	k8s, ocp, all := ids("kubernetes"), ids("openshift"), ids("")
	if k8s["GPW-025"] || !k8s["GPW-022"] {
		t.Errorf("kubernetes run: GPW-025=%v GPW-022=%v", k8s["GPW-025"], k8s["GPW-022"])
	}
	if ocp["GPW-022"] || !ocp["GPW-025"] || !ocp["GPW-023"] {
		t.Errorf("openshift run: GPW-022=%v GPW-025=%v GPW-023=%v", ocp["GPW-022"], ocp["GPW-025"], ocp["GPW-023"])
	}
	if !all["GPW-022"] || !all["GPW-025"] {
		t.Error("unknown platform should run every rule")
	}
	if got := rules.DetectPlatform(res); got != "openshift" {
		t.Errorf("DetectPlatform(bad) = %q", got)
	}
}

func TestLoadRejectsBadCatalogues(t *testing.T) {
	cases := map[string]string{
		"unknown check":    "rules:\n  - {id: X-1, title: t, severity: high, check: nope}\n",
		"unknown severity": "rules:\n  - {id: X-1, title: t, severity: urgent, check: host-ipc}\n",
		"duplicate id":     "rules:\n  - {id: X-1, title: t, severity: high, check: host-ipc}\n  - {id: X-1, title: t, severity: high, check: host-pid}\n",
		"unknown platform": "rules:\n  - {id: X-1, title: t, severity: high, check: host-ipc, platforms: [nomad]}\n",
		"missing id":       "rules:\n  - {title: t, severity: high, check: host-ipc}\n",
	}
	for name, data := range cases {
		if _, err := rules.Load([]byte(data)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSystemNamespacesAreSkipped(t *testing.T) {
	rs, _ := rules.Default()
	res, err := collect.Decode([]byte("apiVersion: v1\nkind: Namespace\nmetadata: {name: openshift-monitoring}\n---\napiVersion: v1\nkind: Namespace\nmetadata: {name: kube-system}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if f := rules.EvaluateWith(rs, res, rules.Options{FromCluster: true, Platform: "openshift"}); len(f) != 0 {
		t.Errorf("system namespaces produced findings: %+v", f)
	}
}

func findingsFor(t *testing.T, manifest string) map[string]bool {
	t.Helper()
	rs, _ := rules.Default()
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range rules.Evaluate(rs, res) {
		got[f.RuleID+"/"+f.Name] = true
	}
	return got
}

// A default SCC edited to allow privileged containers must be judged by its
// fields, not skipped because of its name.
func TestSCCJudgedByFieldsNotName(t *testing.T) {
	got := findingsFor(t, `
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: restricted-v2}
allowPrivilegedContainer: true
runAsUser: {type: MustRunAsRange}
groups: [system:authenticated]
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: nonroot-v2}
allowHostPID: true
runAsUser: {type: MustRunAsNonRoot}
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: hostnetwork-v2}
allowHostNetwork: true
allowHostPorts: true
runAsUser: {type: MustRunAsRange}
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: nonroot-v3}
allowPrivilegedContainer: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: use-nonroot-v3, namespace: tenant-x}
roleRef: {kind: ClusterRole, name: "system:openshift:scc:nonroot-v3"}
subjects: [{kind: ServiceAccount, name: sa, namespace: tenant-x}]
`)
	for _, want := range []string{"GPW-028/restricted-v2", "GPW-028/nonroot-v2", "GPW-025/restricted-v2",
		"GPW-029/use-nonroot-v3", "GPW-025/nonroot-v3"} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
	if got["GPW-028/hostnetwork-v2"] {
		t.Error("hostnetwork-v2 with its expected settings should not count as drift")
	}
}

// system:anonymous is as broad as system:unauthenticated, in bindings and in
// the users list of an SCC.
func TestAnonymousUserIsBroad(t *testing.T) {
	got := findingsFor(t, `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: anon-anyuid}
roleRef: {kind: ClusterRole, name: "system:openshift:scc:anyuid"}
subjects: [{kind: User, name: system:anonymous}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: anon-admin}
roleRef: {kind: ClusterRole, name: cluster-admin}
subjects: [{kind: User, name: system:anonymous}]
---
apiVersion: security.openshift.io/v1
kind: SecurityContextConstraints
metadata: {name: anon-scc}
allowPrivilegedContainer: true
users: [system:anonymous]
`)
	for _, want := range []string{"GPW-029/anon-anyuid", "GPW-021/anon-admin", "GPW-025/anon-scc"} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
}

// A tenant can put OpenShift looking annotations or apiVersions on its own
// objects. None of that may change the platform.
func TestPlatformIgnoresTenantControlledSignals(t *testing.T) {
	res, err := collect.Decode([]byte(`
apiVersion: v1
kind: Namespace
metadata:
  name: tenant-x
  annotations: {openshift.io/sa.scc.uid-range: "1000/10"}
---
apiVersion: route.openshift.io/v1
kind: Route
metadata: {name: r, namespace: tenant-x}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got := rules.DetectPlatform(res); got != "" {
		t.Errorf("DetectPlatform = %q, want unknown", got)
	}
	if p, why := rules.ResolvePlatform("auto", true, false, res); p != "kubernetes" || why != "no-scc-api" {
		t.Errorf("live auto = %q (%s)", p, why)
	}
	if p, why := rules.ResolvePlatform("auto", false, false, res); p != "" || why != "undetermined" {
		t.Errorf("dir auto = %q (%s)", p, why)
	}
	if p, why := rules.ResolvePlatform("openshift", true, false, res); p != "openshift" || why != "flag" {
		t.Errorf("flag = %q (%s)", p, why)
	}
	rs, _ := rules.Default()
	if skipped := rules.SkippedForPlatform(rs, "kubernetes"); len(skipped) == 0 || skipped[0].ID != "GPW-025" {
		t.Errorf("kubernetes should skip the SCC rules, got %v", skipped)
	}
	scc, _ := collect.Decode([]byte("apiVersion: security.openshift.io/v1\nkind: SecurityContextConstraints\nmetadata: {name: x}\n"))
	if p, why := rules.ResolvePlatform("auto", true, false, scc); p != "openshift" || why != "scc-objects" {
		t.Errorf("live with SCC = %q (%s)", p, why)
	}
	// Anyone who can change a file can add an SCC to it.
	if p, why := rules.ResolvePlatform("auto", false, false, scc); p != "" || why != "undetermined" {
		t.Errorf("dir with SCC = %q (%s)", p, why)
	}
}

func TestResolvePlatformUsesDiscoveryOnLiveScans(t *testing.T) {
	if p, why := rules.ResolvePlatform("auto", true, true, nil); p != "openshift" || why != "api-discovery" {
		t.Errorf("discovered live: got %q, %q", p, why)
	}
	// Discovery is a live-only signal; a flag still wins.
	if p, why := rules.ResolvePlatform("kubernetes", true, true, nil); p != "kubernetes" || why != "flag" {
		t.Errorf("flag must win: got %q, %q", p, why)
	}
	if p, _ := rules.ResolvePlatform("auto", false, true, nil); p != "" {
		t.Errorf("dir scans do not use discovery: got %q", p)
	}
}
