// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// run evaluates a manifest and returns the findings of one rule.
func run(t *testing.T, ruleID, manifest string, opts rules.Options) []rules.Finding {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	var out []rules.Finding
	for _, f := range rules.EvaluateWith(rs, res, opts) {
		if f.RuleID == ruleID {
			out = append(out, f)
		}
	}
	return out
}

// webhook builds one validating or mutating configuration with a single
// webhook. extra is added to the webhook (a selector, a failurePolicy).
func webhook(kind, apiVersion, extra, rule string) string {
	if rule == "" {
		rule = `{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}`
	}
	return "apiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata: {name: cfg}\nwebhooks:\n" +
		"  - name: hook.example.com\n" +
		"    clientConfig: {service: {namespace: kube-system, name: svc}}\n" +
		"    rules: [" + rule + "]\n" + extra
}

const v1 = "admissionregistration.k8s.io/v1"

func TestFailOpenWebhooksOnPods(t *testing.T) {
	cases := []struct {
		name, ruleID, manifest string
		want                   int
	}{
		{"validating Ignore", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n", ""), 1},
		{"mutating Ignore", "GPW-031", webhook("MutatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n", ""), 1},
		{"validating Fail", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Fail\n", ""), 0},
		{"v1 default is Fail", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "", ""), 0},
		{"v1beta1 default is Ignore", "GPW-030", webhook("ValidatingWebhookConfiguration", "admissionregistration.k8s.io/v1beta1", "", ""), 1},
		{"v1beta1 Fail", "GPW-030", webhook("ValidatingWebhookConfiguration", "admissionregistration.k8s.io/v1beta1", "    failurePolicy: Fail\n", ""), 0},
		{"wildcards cover pods", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n",
			`{apiGroups: ["*"], operations: ["*"], resources: ["*"]}`), 1},
		{"not about pods", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n",
			`{apiGroups: [""], operations: [CREATE], resources: [configmaps]}`), 0},
		{"update only", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n",
			`{apiGroups: [""], operations: [UPDATE], resources: [pods]}`), 0},
		{"other api group", "GPW-030", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n",
			`{apiGroups: [apps], operations: [CREATE], resources: [pods]}`), 0},
		{"validating is not mutating", "GPW-031", webhook("ValidatingWebhookConfiguration", v1, "    failurePolicy: Ignore\n", ""), 0},
	}
	for _, c := range cases {
		if got := run(t, c.ruleID, c.manifest, rules.Options{}); len(got) != c.want {
			t.Errorf("%s: %d findings, want %d: %+v", c.name, len(got), c.want, got)
		}
	}
}

func TestObjectSelectorOnPodsIsFlaggedWhateverItSays(t *testing.T) {
	for name, sel := range map[string]string{
		"matchLabels":     "    objectSelector: {matchLabels: {enforce: \"true\"}}\n",
		"exists":          "    objectSelector: {matchExpressions: [{key: enforce, operator: Exists}]}\n",
		"exclusion":       "    objectSelector: {matchExpressions: [{key: skip-policy, operator: DoesNotExist}]}\n",
		"exclusion NotIn": "    objectSelector: {matchExpressions: [{key: policy, operator: NotIn, values: [off]}]}\n",
	} {
		if got := run(t, "GPW-032", webhook("ValidatingWebhookConfiguration", v1, sel, ""), rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %d findings: %+v", name, len(got), got)
		}
	}
	for name, extra := range map[string]string{
		"no selector":    "",
		"empty selector": "    objectSelector: {}\n",
	} {
		if got := run(t, "GPW-032", webhook("ValidatingWebhookConfiguration", v1, extra, ""), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: unexpected %+v", name, got)
		}
	}
	// A mutating webhook is GPW-041, not GPW-032.
	mut := webhook("MutatingWebhookConfiguration", v1, "    objectSelector: {matchLabels: {a: b}}\n", "")
	if got := run(t, "GPW-032", mut, rules.Options{}); len(got) != 0 {
		t.Errorf("mutating webhook under GPW-032: %+v", got)
	}
	if got := run(t, "GPW-041", mut, rules.Options{}); len(got) != 1 {
		t.Errorf("mutating webhook under GPW-041: %+v", got)
	}
	if got := run(t, "GPW-041", webhook("ValidatingWebhookConfiguration", v1, "    objectSelector: {matchLabels: {a: b}}\n", ""), rules.Options{}); len(got) != 0 {
		t.Errorf("validating webhook under GPW-041: %+v", got)
	}
}

func TestNamespaceSelectorJudgedByTheLabelKeyOnly(t *testing.T) {
	flagged := map[string]string{
		"label opt-out": "    namespaceSelector: {matchExpressions: [{key: policy.example.com/ignore, operator: DoesNotExist}]}\n",
		"label opt-in":  "    namespaceSelector: {matchLabels: {policy: enabled}}\n",
		"mixed":         "    namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system]}, {key: x, operator: Exists}]}\n",
	}
	for name, sel := range flagged {
		if got := run(t, "GPW-033", webhook("ValidatingWebhookConfiguration", v1, sel, ""), rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %d findings: %+v", name, len(got), got)
		}
	}
	fine := map[string]string{
		"none":          "",
		"empty":         "    namespaceSelector: {}\n",
		"immutable key": "    namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system, kube-public]}]}\n",
	}
	for name, sel := range fine {
		if got := run(t, "GPW-033", webhook("ValidatingWebhookConfiguration", v1, sel, ""), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: unexpected %+v", name, got)
		}
	}
}

// Labels on tenant namespaces and pods must never make a webhook finding go
// away: the scanner judges the selector, not what the tenant put on its objects.
func TestTenantLabelsDoNotSuppressWebhookFindings(t *testing.T) {
	manifest := webhook("ValidatingWebhookConfiguration", v1,
		"    failurePolicy: Ignore\n    namespaceSelector: {matchExpressions: [{key: policy/ignore, operator: DoesNotExist}]}\n    objectSelector: {matchLabels: {enforce: \"true\"}}\n", "") + `---
apiVersion: v1
kind: Namespace
metadata:
  name: tenant-a
  labels: {policy/ignore: "false", enforce: "true", kubernetes.io/metadata.name: tenant-a}
  annotations: {gpuwarden.brainiacs.io/ignore: "true"}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: tenant-a, labels: {enforce: "true"}}
spec: {containers: [{name: c}]}
`
	for _, id := range []string{"GPW-030", "GPW-032", "GPW-033"} {
		if got := run(t, id, manifest, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %d findings with tenant labels present", id, len(got))
		}
	}
}

func TestWebhookServedFromTenantNamespace(t *testing.T) {
	svc := func(kind, ns string) string {
		return "apiVersion: " + v1 + "\nkind: " + kind + "\nmetadata: {name: cfg}\nwebhooks:\n" +
			"  - name: hook.example.com\n    clientConfig: {service: {namespace: " + ns + ", name: backend}}\n" +
			"    rules: [{apiGroups: [apps], operations: [CREATE], resources: [deployments]}]\n"
	}
	for _, kind := range []string{"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"} {
		got := run(t, "GPW-034", svc(kind, "tenant-a"), rules.Options{})
		if len(got) != 1 || got[0].AffectedNamespace != "tenant-a" || got[0].Namespace != "" {
			t.Errorf("%s from a tenant namespace: %+v", kind, got)
		}
		if got := run(t, "GPW-034", svc(kind, "kube-system"), rules.Options{}); len(got) != 0 {
			t.Errorf("%s from kube-system: %+v", kind, got)
		}
	}
	// openshift-* is a platform namespace on OpenShift only.
	manifest := svc("MutatingWebhookConfiguration", "openshift-cloud-credential-operator")
	if got := run(t, "GPW-034", manifest, rules.Options{Platform: "openshift"}); len(got) != 0 {
		t.Errorf("openshift namespace on openshift: %+v", got)
	}
	if got := run(t, "GPW-034", manifest, rules.Options{Platform: "kubernetes"}); len(got) != 1 {
		t.Errorf("openshift-* on plain Kubernetes is a namespace anyone can create: %+v", got)
	}
	// A webhook with an outside URL has no Service to look at.
	url := "apiVersion: " + v1 + "\nkind: MutatingWebhookConfiguration\nmetadata: {name: cfg}\nwebhooks:\n  - name: h\n    clientConfig: {url: \"https://hook.example.com\"}\n"
	if got := run(t, "GPW-034", url, rules.Options{}); len(got) != 0 {
		t.Errorf("url webhook: %+v", got)
	}
}

func TestWebhookRulesSkipWhenTheirKindWasNotRead(t *testing.T) {
	rs, _ := rules.Default()
	skips := rules.Skips(rs, rules.Options{NotCollected: map[string]bool{"MutatingWebhookConfiguration": true}})
	got := map[string]rules.Skip{}
	for _, s := range skips {
		got[s.RuleID] = s
	}
	if s := got["GPW-031"]; s.Reason != rules.SkipNotCollected || s.Partial {
		t.Errorf("GPW-031 should be skipped: %+v", s)
	}
	// GPW-034 covers both kinds: it still runs on the one it has, and the
	// scan is marked incomplete.
	if s, ok := got["GPW-034"]; !ok || !s.Partial || !strings.Contains(s.Detail, "MutatingWebhookConfiguration") {
		t.Errorf("GPW-034 should run partially: %+v", s)
	}
	if s := got["GPW-041"]; s.Reason != rules.SkipNotCollected || s.Partial {
		t.Errorf("GPW-041 should be skipped: %+v", s)
	}
	if _, ok := got["GPW-032"]; ok {
		t.Error("GPW-032 judges validating webhooks only")
	}
	// GPW-040 looks at both kinds, like GPW-034.
	if s, ok := got["GPW-040"]; !ok || !s.Partial {
		t.Errorf("GPW-040 should run partially: %+v", s)
	}
	for _, id := range []string{"GPW-030", "GPW-033", "GPW-035", "GPW-038"} {
		if _, ok := got[id]; ok {
			t.Errorf("%s needs none of the kinds that were not read", id)
		}
	}
	if !rules.Incomplete(skips) {
		t.Error("an unread kind must make the scan incomplete")
	}
}
