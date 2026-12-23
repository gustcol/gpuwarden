// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Regression tests for false negatives in GPW-030 to GPW-038. Each one fails
// on the code before the fix.

const twoGPUTenants = `
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a}
spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}
`

// standalonePlugin is a helm style install: a DaemonSet in kube-system that
// mounts a ConfigMap of its own namespace. %CMNS% is where the ConfigMap is.
const standalonePlugin = `
apiVersion: apps/v1
kind: DaemonSet
metadata: {name: nvdp-nvidia-device-plugin, namespace: kube-system}
spec:
  template:
    spec:
      containers: [{name: p}]
      volumes: [{name: cfg, configMap: {name: plugin-config}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-config, namespace: %CMNS%}
data:
  config.yaml: |
    version: v1
    sharing:
      timeSlicing:
        resources:
          - {name: nvidia.com/gpu, replicas: 4}
` + twoGPUTenants

func TestStandalonePluginInSystemNamespaceIsEvaluated(t *testing.T) {
	manifest := strings.Replace(standalonePlugin, "%CMNS%", "kube-system", 1)
	for _, id := range []string{"GPW-035", "GPW-037"} {
		got := run(t, id, manifest, rules.Options{})
		if len(got) != 2 || got[0].Kind != "DaemonSet" || got[0].Namespace != "kube-system" ||
			got[0].AffectedNamespace != "tenant-a" || got[1].AffectedNamespace != "tenant-b" {
			t.Errorf("%s: want one finding per tenant on the DaemonSet, got %+v", id, got)
		}
	}
	mps := strings.Replace(manifest, "timeSlicing", "mps", 1)
	if got := run(t, "GPW-036", mps, rules.Options{}); len(got) != 2 {
		t.Errorf("GPW-036: %+v", got)
	}
	// With system namespaces included the DaemonSet is a target already: one finding each, not two.
	if got := run(t, "GPW-035", manifest, rules.Options{IncludeSystem: true}); len(got) != 2 {
		t.Errorf("--include-system: %+v", got)
	}
	// The DaemonSet is not a target for any other rule.
	rs, _ := rules.Default()
	for _, f := range evalAll(t, rs, manifest) {
		if f.Kind == "DaemonSet" && !strings.HasPrefix(f.RuleID, "GPW-03") {
			t.Errorf("platform DaemonSet reported by %s", f.RuleID)
		}
	}
}

func TestSharingConfigInTenantNamespaceStaysUntrusted(t *testing.T) {
	// The DaemonSet is in kube-system and mounts plugin-config from its own
	// namespace. A ConfigMap of that name in a tenant namespace changes nothing.
	manifest := strings.Replace(standalonePlugin, "%CMNS%", "tenant-a", 1)
	if got := run(t, "GPW-035", manifest, rules.Options{}); len(got) != 0 {
		t.Errorf("tenant ConfigMap was trusted: %+v", got)
	}
}

func TestGPUResourceNamesAreNotOnlyNvidiaGPU(t *testing.T) {
	// A pod that asks for the renamed shared resource is a GPU pod.
	config := `
version: v1
sharing:
  timeSlicing:
    resources:
      - {name: nvidia.com/gpu, replicas: 4, rename: example.com/slice}
`
	manifest := strings.Replace(withConfig(config), "nvidia.com/gpu: 1", "example.com/slice: 1", 2)
	if got := run(t, "GPW-035", manifest, rules.Options{}); len(got) != 2 {
		t.Errorf("renamed resource requested by two tenants: %+v", got)
	}
	// name.shared, AMD and Intel GPUs count as well.
	for _, key := range []string{"nvidia.com/gpu.shared", "amd.com/gpu", "gpu.intel.com/i915"} {
		m := strings.Replace(withConfig(timeSliced), "nvidia.com/gpu: 1", key+": 1", 2)
		if got := run(t, "GPW-035", m, rules.Options{}); len(got) != 2 {
			t.Errorf("%s: %+v", key, got)
		}
	}
	// A node whose allocatable carries only the renamed resource is a GPU node.
	node := `
---
apiVersion: v1
kind: Node
metadata: {name: n1}
status: {allocatable: {example.com/slice: "8"}}
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a}
spec: {nodeName: n1, containers: [{name: c}]}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec: {nodeName: n1, containers: [{name: c}]}
`
	if got := run(t, "GPW-038", withConfig(config)+node, rules.Options{}); len(got) != 2 {
		t.Errorf("node with a renamed GPU resource: %+v", got)
	}
	plain := strings.Replace(node, "example.com/slice", "example.com/other", 1)
	if got := run(t, "GPW-038", withConfig(config)+plain, rules.Options{}); len(got) != 0 {
		t.Errorf("not a GPU resource: %+v", got)
	}
	amd := strings.Replace(node, "example.com/slice", "amd.com/gpu", 1)
	if got := run(t, "GPW-038", amd, rules.Options{}); len(got) != 2 {
		t.Errorf("amd node: %+v", got)
	}
}

func TestDuplicateKeysInPluginConfigDoNotHideSharing(t *testing.T) {
	// The plugin keeps the last of a repeated key: here 4 replicas.
	dup := `
version: v1
sharing:
  timeSlicing:
    resources:
      - {name: nvidia.com/gpu, replicas: 1}
  timeSlicing:
    resources:
      - {name: nvidia.com/gpu, replicas: 4}
`
	if got := run(t, "GPW-035", withConfig(dup), rules.Options{}); len(got) != 2 || !strings.Contains(got[0].Message, "4 replicas") {
		t.Errorf("duplicate key: %+v", got)
	}
	// Last wins both ways: a later single replica turns sharing off.
	off := strings.Replace(dup, "replicas: 4", "replicas: 1", 1)
	if got := run(t, "GPW-035", withConfig(off), rules.Options{}); len(got) != 0 {
		t.Errorf("last key says one replica: %+v", got)
	}
}

func TestUnparsableSharingConfigIsAssumedShared(t *testing.T) {
	broken := "sharing:\n  timeSlicing: [unclosed\n"
	for _, id := range []string{"GPW-035", "GPW-037"} {
		got := run(t, id, withConfig(broken), rules.Options{})
		if len(got) != 2 || !strings.Contains(got[0].Message, "sharing config could not be parsed; assumed shared") {
			t.Errorf("%s: %+v", id, got)
		}
	}
	// It names timeSlicing only, so it is not an MPS finding.
	if got := run(t, "GPW-036", withConfig(broken), rules.Options{}); len(got) != 0 {
		t.Errorf("GPW-036: %+v", got)
	}
	mps := "sharing:\n  mps: {{\n"
	if got := run(t, "GPW-036", withConfig(mps), rules.Options{}); len(got) != 2 {
		t.Errorf("mps: %+v", got)
	}
}

func TestRenameToTheSameNameIsNotARename(t *testing.T) {
	same := strings.Replace(timeSliced, "replicas: 4}", "replicas: 4, rename: nvidia.com/gpu}", 1)
	if got := run(t, "GPW-037", withConfig(same), rules.Options{}); len(got) != 2 {
		t.Errorf("rename equal to name: %+v", got)
	}
	// An explicit rename wins over renameByDefault, so this one is not renamed either.
	both := strings.Replace(same, "timeSlicing:", "timeSlicing:\n    renameByDefault: true", 1)
	if got := run(t, "GPW-037", withConfig(both), rules.Options{}); len(got) != 2 {
		t.Errorf("explicit same-name rename with renameByDefault: %+v", got)
	}
}

func TestNamespaceSelectorOnNameLabelMustCoverTenants(t *testing.T) {
	namespaces := `---
apiVersion: v1
kind: Namespace
metadata: {name: tenant-a}
---
apiVersion: v1
kind: Namespace
metadata: {name: tenant-b}
`
	hook := func(sel string) string {
		return webhook("ValidatingWebhookConfiguration", v1, "    namespaceSelector: "+sel+"\n", "") + namespaces
	}
	excluded := hook("{matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [tenant-a]}]}")
	got := run(t, "GPW-039", excluded, rules.Options{})
	if len(got) != 1 || got[0].AffectedNamespace != "tenant-a" || !strings.Contains(got[0].Message, "tenant-a") {
		t.Errorf("NotIn [tenant-a]: %+v", got)
	}
	only := hook("{matchLabels: {kubernetes.io/metadata.name: kube-system}}")
	if got := run(t, "GPW-039", only, rules.Options{}); len(got) != 2 {
		t.Errorf("matchLabels only kube-system: %+v", got)
	}
	// Covered, or no selector: nothing.
	for name, sel := range map[string]string{
		"not kube-system": "{matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system]}]}",
		"in both":         "{matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [tenant-a, tenant-b]}]}",
		"empty":           "{}",
	} {
		if got := run(t, "GPW-039", hook(sel), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A tenant label that makes the selector match does not hide GPW-033.
	labelled := hook("{matchLabels: {policy: enabled}}")
	labelled = strings.Replace(labelled, "metadata: {name: tenant-a}", "metadata: {name: tenant-a, labels: {policy: enabled}}", 1)
	if got := run(t, "GPW-033", labelled, rules.Options{}); len(got) != 1 {
		t.Errorf("GPW-033 with a matching label: %+v", got)
	}
	if got := run(t, "GPW-039", labelled, rules.Options{}); len(got) != 1 || got[0].AffectedNamespace != "tenant-b" {
		t.Errorf("only tenant-b lacks the label: %+v", got)
	}
	// Platform namespaces are not tenants.
	sys := hook("{matchLabels: {kubernetes.io/metadata.name: tenant-a}}") + "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: kube-system}\n"
	if got := run(t, "GPW-039", sys, rules.Options{}); len(got) != 1 || got[0].AffectedNamespace != "tenant-b" {
		t.Errorf("kube-system is not a tenant: %+v", got)
	}
}

func TestNamespaceCoverageNeedsNamespaces(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{NotCollected: map[string]bool{"Namespace": true}})
	for _, s := range skips {
		if s.RuleID == "GPW-039" && s.Reason == rules.SkipNotCollected && !s.Partial {
			return
		}
	}
	t.Errorf("GPW-039 should be skipped when Namespaces were not read: %+v", skips)
}

func TestMatchConditionsSkipTheWebhook(t *testing.T) {
	conds := "    matchConditions:\n      - {name: not-tenant, expression: \"!object.metadata.name.startsWith('x')\"}\n      - {name: other, expression: \"true\"}\n"
	for kind, id := range map[string]string{"ValidatingWebhookConfiguration": "GPW-032", "MutatingWebhookConfiguration": "GPW-041"} {
		got := run(t, id, webhook(kind, v1, conds, ""), rules.Options{})
		if len(got) != 1 || !strings.Contains(got[0].Message, `"not-tenant"`) || !strings.Contains(got[0].Message, `"other"`) {
			t.Errorf("%s: %+v", kind, got)
		}
	}
	// Not about pods: nothing.
	other := webhook("ValidatingWebhookConfiguration", v1, conds, `{apiGroups: [""], operations: [CREATE], resources: [configmaps]}`)
	if got := run(t, "GPW-032", other, rules.Options{}); len(got) != 0 {
		t.Errorf("configmaps: %+v", got)
	}
}

func TestMutatingWebhookObjectSelectorIsFlagged(t *testing.T) {
	m := webhook("MutatingWebhookConfiguration", v1, "    objectSelector: {matchLabels: {a: b}}\n", "")
	if got := run(t, "GPW-041", m, rules.Options{}); len(got) != 1 || got[0].Severity != "low" {
		t.Errorf("mutating objectSelector: %+v", got)
	}
}

func TestWebhookLoopbackURLIsNotFlaggedAsIP(t *testing.T) {
	hook := func(u string) string {
		return "apiVersion: " + v1 + "\nkind: ValidatingWebhookConfiguration\nmetadata: {name: cfg}\nwebhooks:\n  - name: h\n    clientConfig: {url: \"" + u + "\"}\n" +
			"    rules: [{apiGroups: [apps], operations: [CREATE], resources: [deployments]}]\n"
	}
	for _, u := range []string{
		"https://127.0.0.1:9743/x", "https://127.1.2.3/x", "https://[::1]:9743/x", "https://localhost:9743/x",
		"https://LOCALHOST./x", "https://[::1%25lo0]/x", "https://[::ffff:127.0.0.1]/x",
	} {
		if got := run(t, "GPW-040", hook(u), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", u, got)
		}
	}
	for _, u := range []string{
		"https://10.0.3.7/x", "https://[::ffff:10.0.0.1]/x", "https://169.254.1.1/x", "https://0.0.0.0/x",
		"https://[fe80::1%25eth0]/x", "https://[::]/x", "https://2130706433/x",
	} {
		if got := run(t, "GPW-040", hook(u), rules.Options{}); len(got) != 1 {
			t.Errorf("%s: want a finding, got %+v", u, got)
		}
	}
}

func TestWebhookURLIsJudgedLikeAService(t *testing.T) {
	hook := func(u string) string {
		return "apiVersion: " + v1 + "\nkind: MutatingWebhookConfiguration\nmetadata: {name: cfg}\nwebhooks:\n  - name: h\n    clientConfig: {url: \"" + u + "\"}\n" +
			"    rules: [{apiGroups: [apps], operations: [CREATE], resources: [deployments]}]\n"
	}
	for _, u := range []string{
		"https://injector.tenant-a.svc/mutate",
		"https://injector.tenant-a.svc:8443/mutate",
		"https://injector.tenant-a.svc.cluster.local/mutate",
		"https://Injector.Tenant-A.svc.example.org./mutate",
	} {
		got := run(t, "GPW-034", hook(u), rules.Options{})
		if len(got) != 1 || got[0].AffectedNamespace != "tenant-a" {
			t.Errorf("%s: %+v", u, got)
		}
	}
	for _, u := range []string{
		"https://injector.kube-system.svc/mutate",
		"https://hook.example.com/mutate",
		"https://a.b.c.svc/mutate",
	} {
		if got := run(t, "GPW-034", hook(u), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", u, got)
		}
		if got := run(t, "GPW-040", hook(u), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", u, got)
		}
	}
	for _, u := range []string{"https://10.1.2.3:8443/x", "https://[fd00::1]/x", "https://167772161/x"} {
		got := run(t, "GPW-040", hook(u), rules.Options{})
		if len(got) != 1 || !strings.Contains(got[0].Message, "calls an IP address; location unverified") {
			t.Errorf("%s: %+v", u, got)
		}
		if got := run(t, "GPW-034", hook(u), rules.Options{}); len(got) != 0 {
			t.Errorf("%s under GPW-034: %+v", u, got)
		}
	}
}

func TestWebhookRulesNeedPodsForTheGPURules(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{NotCollected: map[string]bool{"Pod": true}})
	got := map[string]bool{}
	for _, s := range skips {
		if s.Reason == rules.SkipNotCollected && !s.Partial {
			got[s.RuleID] = true
		}
	}
	for _, id := range []string{"GPW-035", "GPW-036", "GPW-037", "GPW-038"} {
		if !got[id] {
			t.Errorf("%s must be skipped as not collected when pods were not read cluster-wide", id)
		}
	}
}

// evalAll returns the findings of every rule for a manifest.
func evalAll(t *testing.T, rs []rules.Rule, manifest string) []rules.Finding {
	t.Helper()
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	return rules.EvaluateWith(rs, res, rules.Options{FromCluster: true})
}

// Several webhooks of one configuration that trip a rule the same way give one
// finding that lists them (a policy engine registers dozens).
func TestWebhooksOfOneConfigurationAreGrouped(t *testing.T) {
	cfg := func(kind, extra string, n int) string {
		out := "apiVersion: " + v1 + "\nkind: " + kind + "\nmetadata: {name: kyverno}\nwebhooks:\n"
		for i := 0; i < n; i++ {
			out += "  - name: hook" + string(rune('a'+i)) + ".example.com\n" +
				"    clientConfig: {service: {namespace: kyverno, name: svc" + string(rune('a'+i%2)) + "}}\n" +
				"    rules: [{apiGroups: [\"\"], operations: [CREATE], resources: [pods]}]\n" + extra
		}
		return out
	}
	for _, kind := range []string{"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"} {
		got := run(t, "GPW-034", cfg(kind, "", 5), rules.Options{})
		if len(got) != 1 || !strings.Contains(got[0].Message, "hooka.example.com, hookb.example.com") ||
			!strings.Contains(got[0].Message, "Services svca, svcb") || got[0].AffectedNamespace != "kyverno" {
			t.Errorf("%s GPW-034: %+v", kind, got)
		}
	}
	open := "    failurePolicy: Ignore\n"
	if got := run(t, "GPW-030", cfg("ValidatingWebhookConfiguration", open, 4), rules.Options{}); len(got) != 1 || !strings.Contains(got[0].Message, "webhooks hooka") {
		t.Errorf("GPW-030: %+v", got)
	}
	if got := run(t, "GPW-031", cfg("MutatingWebhookConfiguration", open, 4), rules.Options{}); len(got) != 1 {
		t.Errorf("GPW-031: %+v", got)
	}
	if got := run(t, "GPW-032", cfg("ValidatingWebhookConfiguration", "    objectSelector: {matchLabels: {a: b}}\n", 3), rules.Options{}); len(got) != 1 {
		t.Errorf("GPW-032: %+v", got)
	}
	if got := run(t, "GPW-033", cfg("ValidatingWebhookConfiguration", "    namespaceSelector: {matchLabels: {a: b}}\n", 3), rules.Options{}); len(got) != 1 {
		t.Errorf("GPW-033: %+v", got)
	}
	// Different selector keys are different findings.
	mixed := cfg("ValidatingWebhookConfiguration", "    objectSelector: {matchLabels: {a: b}}\n", 1) +
		"  - name: other.example.com\n    clientConfig: {service: {namespace: kube-system, name: s}}\n" +
		"    rules: [{apiGroups: [\"\"], operations: [CREATE], resources: [pods]}]\n    objectSelector: {matchLabels: {c: d}}\n"
	if got := run(t, "GPW-032", mixed, rules.Options{}); len(got) != 2 {
		t.Errorf("different keys: %+v", got)
	}
}

func TestDeclaredPlatformNamespacesAreNotTenants(t *testing.T) {
	opts := rules.Options{PlatformNamespaces: []string{"kyverno"}}
	hook := "apiVersion: " + v1 + "\nkind: ValidatingWebhookConfiguration\nmetadata: {name: kyverno}\nwebhooks:\n" +
		"  - name: h.example.com\n    clientConfig: {service: {namespace: kyverno, name: svc}}\n" +
		"    namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: tenant-a}}\n" +
		"    rules: [{apiGroups: [\"\"], operations: [CREATE], resources: [pods]}]\n" +
		"---\napiVersion: v1\nkind: Namespace\nmetadata: {name: kyverno}\n---\napiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n"
	if got := run(t, "GPW-034", hook, rules.Options{}); len(got) != 1 {
		t.Fatalf("fail-closed without the flag: %+v", got)
	}
	if got := run(t, "GPW-034", hook, opts); len(got) != 0 {
		t.Errorf("GPW-034 on a declared namespace: %+v", got)
	}
	// Coverage: kyverno is not a tenant, so only tenant-a counts and it is covered.
	if got := run(t, "GPW-039", hook, rules.Options{}); len(got) != 1 || got[0].AffectedNamespace != "kyverno" {
		t.Errorf("GPW-039 without the flag: %+v", got)
	}
	if got := run(t, "GPW-039", hook, opts); len(got) != 0 {
		t.Errorf("GPW-039 with kyverno declared: %+v", got)
	}
	// Tenant counting: a GPU pod in a declared namespace is not a second tenant.
	gpu := strings.Replace(withConfig(timeSliced), "namespace: tenant-b", "namespace: kyverno", 1)
	if got := run(t, "GPW-035", gpu, rules.Options{}); len(got) != 2 {
		t.Fatalf("two tenants without the flag: %+v", got)
	}
	if got := run(t, "GPW-035", gpu, opts); len(got) != 0 {
		t.Errorf("declared namespace counted as a tenant: %+v", got)
	}
	// It is still scanned like any other namespace.
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: kyverno}\nspec: {hostNetwork: true, containers: [{name: c}]}\n"
	if got := run(t, "GPW-003", pod, opts); len(got) != 1 {
		t.Errorf("declared namespace must still be scanned: %+v", got)
	}
}
