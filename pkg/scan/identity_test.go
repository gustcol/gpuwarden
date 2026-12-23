// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

// one returns the fingerprints of a rule's findings by affected namespace.
func one(t *testing.T, rule, manifest string) map[string]string {
	t.Helper()
	r, err := scan.Run(context.Background(), text(manifest), scan.Options{Platform: "kubernetes", Rules: []string{rule}})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range r.Findings {
		if out[f.Namespace] != "" {
			t.Fatalf("%s: two findings for namespace %q", rule, f.Namespace)
		}
		out[f.Namespace] = f.Fingerprint
	}
	if len(out) == 0 {
		t.Fatalf("%s: no finding", rule)
	}
	return out
}

func gpuPod(ns, node string) string {
	return `---
{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: ` + ns + `}, spec: {nodeName: ` + node + `, containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}
`
}

func sharing(resource, replicas, strategy string) string {
	return `---
{apiVersion: nvidia.com/v1, kind: ClusterPolicy, metadata: {name: cp}, spec: {devicePlugin: {config: {name: cfg}}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg, namespace: gpu-operator}
data:
  any: |
    sharing: {` + strategy + `: {resources: [{name: ` + resource + `, replicas: ` + replicas + `}]}}
`
}

const (
	twoTenants   = "\n---\n{apiVersion: v1, kind: Namespace, metadata: {name: a}}\n"
	sharedNode   = "---\n{apiVersion: v1, kind: Node, metadata: {name: n1, labels: {nvidia.com/gpu.replicas: '4', nvidia.com/gpu.sharing-strategy: time-slicing, nvidia.com/mig.config.state: failed, nvidia.com/mig.config: all-1g}}, status: {allocatable: {nvidia.com/gpu: 4}}}\n"
	dsPlugin     = "---\n{apiVersion: apps/v1, kind: DaemonSet, metadata: {name: %s, namespace: gpu-operator, labels: {app.kubernetes.io/part-of: gpu-operator}}, spec: {template: {spec: {containers: [{name: c, image: 'nvcr.io/nvidia/k8s/container-toolkit:%s'}]}}}}\n"
	policyOpen   = "---\n{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: %s, namespace: a}, spec: {podSelector: {matchLabels: {x: y}}, policyTypes: [Ingress, Egress]}}\n"
	quota        = "---\n{apiVersion: v1, kind: ResourceQuota, metadata: {name: %s, namespace: a}, spec: {hard: {pods: 1}}}\n"
	deviceClass  = "---\n{apiVersion: resource.k8s.io/v1, kind: DeviceClass, metadata: {name: %s}, spec: {selectors: [{cel: {expression: 'device.driver == \"gpu.nvidia.com\"'}}]}}\n"
	clusterGrant = "---\n{apiVersion: rbac.authorization.k8s.io/v1, kind: ClusterRoleBinding, metadata: {name: b}, roleRef: {kind: ClusterRole, name: cluster-admin}, subjects: [%s]}\n"
)

const (
	kueuePod = `---
{apiVersion: kueue.x-k8s.io/v1beta1, kind: ClusterQueue, metadata: {name: q}, spec: {namespaceSelector: {matchLabels: {x: y}}}}
---
{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: a}, spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}
`
	ray      = "---\n{apiVersion: ray.io/v1, kind: RayCluster, metadata: {name: r, namespace: a}, spec: {headGroupSpec: {template: {spec: {containers: [{name: h, image: 'rayproject/ray:%s'}]}}, serviceType: %s}}}\n"
	tokenPod = "---\n{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: a}, spec: {serviceAccountName: s, containers: [{name: c}]}}\n"
)

// The network of tenant b, which other tenants attach.
const (
	nets     = "\n---\n{apiVersion: k8s.cni.cncf.io/v1, kind: NetworkAttachmentDefinition, metadata: {name: net, namespace: b}, spec: {config: '{\"cniVersion\": \"0.3.1\", \"type\": \"macvlan\", \"master\": \"eth1\", \"ipam\": {\"type\": \"whereabouts\", \"range\": \"10.0.0.0/24\"}}'}}\n"
	multusOn = "---\n{apiVersion: v1, kind: ConfigMap, metadata: {name: multus-daemon-config, namespace: kube-system}, data: {daemon-config.json: '{\"namespaceIsolation\": true}'}}\n"
)

func netPod(name, ns string) string {
	return "---\n{apiVersion: v1, kind: Pod, metadata: {name: " + name + ", namespace: " + ns + ", annotations: {k8s.v1.cni.cncf.io/networks: b/net}}, spec: {containers: [{name: c}]}}\n"
}

func webhooks(first, second, cond1, cond2 string) string {
	hook := func(name string) string {
		return "{name: " + name + ", failurePolicy: Ignore, objectSelector: {matchLabels: {l: m}}, matchConditions: [{name: " + cond1 + ", expression: 'true'}, {name: " + cond2 + ", expression: 'true'}], " +
			"clientConfig: {service: {name: s, namespace: kube-system}}, rules: [{apiGroups: [''], apiVersions: [v1], operations: [CREATE], resources: [pods]}]}"
	}
	return "---\n{apiVersion: admissionregistration.k8s.io/v1, kind: ValidatingWebhookConfiguration, metadata: {name: w}, webhooks: [" + hook(first) + ", " + hook(second) + "]}\n"
}

func fill(s string, args ...string) string {
	for _, a := range args {
		s = strings.Replace(s, "%s", a, 1)
	}
	return s
}

// Text that changes while the problem stays the same must not make a stored
// finding look new.
func TestFingerprintSurvivesChangingDetails(t *testing.T) {
	tenants := gpuPod("a", "n1") + gpuPod("b", "n1")
	for name, c := range map[string]struct{ rule, before, after string }{
		"a third tenant on a node":           {"GPW-038", sharedNode + tenants, sharedNode + tenants + gpuPod("c", "n1")},
		"a third tenant on a shared node":    {"GPW-048", sharedNode + tenants, sharedNode + tenants + gpuPod("c", "n1")},
		"more replicas on a node":            {"GPW-048", sharedNode + tenants, strings.Replace(sharedNode, "'4'", "'8'", 1) + tenants},
		"a third tenant, MIG not applied":    {"GPW-049", sharedNode + tenants, sharedNode + tenants + gpuPod("c", "n1")},
		"a third tenant with time-slicing":   {"GPW-035", sharing("nvidia.com/gpu", "2", "timeSlicing") + tenants, sharing("nvidia.com/gpu", "2", "timeSlicing") + tenants + gpuPod("c", "n1")},
		"more replicas with time-slicing":    {"GPW-035", sharing("nvidia.com/gpu", "2", "timeSlicing") + tenants, sharing("nvidia.com/gpu", "4", "timeSlicing") + tenants},
		"more replicas with MPS":             {"GPW-036", sharing("nvidia.com/gpu", "2", "mps") + tenants, sharing("nvidia.com/gpu", "4", "mps") + tenants},
		"more replicas, not renamed":         {"GPW-037", sharing("nvidia.com/gpu", "2", "timeSlicing") + tenants, sharing("nvidia.com/gpu", "4", "timeSlicing") + tenants},
		"another policy that denies nothing": {"GPW-043", twoTenants + fill(policyOpen, "p1"), twoTenants + fill(policyOpen, "p1") + fill(policyOpen, "p2")},
		"the same for egress":                {"GPW-044", twoTenants + fill(policyOpen, "p1"), twoTenants + fill(policyOpen, "p1") + fill(policyOpen, "p2")},
		"a quota for something else":         {"GPW-045", twoTenants + gpuPod("a", "n1"), twoTenants + gpuPod("a", "n1") + fill(quota, "q")},
		"another device class":               {"GPW-050", twoTenants + gpuPod("a", "n1") + fill(deviceClass, "x"), twoTenants + gpuPod("a", "n1") + fill(deviceClass, "x") + fill(deviceClass, "z")},
		"Volcano next to Kueue":              {"GPW-052", kueuePod, kueuePod + "---\n{apiVersion: scheduling.volcano.sh/v1beta1, kind: Queue, metadata: {name: default}}\n"},
		"a patch of Ray":                     {"GPW-053", fill(ray, "2.9.0", "ClusterIP"), fill(ray, "2.9.1", "ClusterIP")},
		"the ServiceAccount was found":       {"GPW-017", tokenPod, tokenPod + "---\n{apiVersion: v1, kind: ServiceAccount, metadata: {name: s, namespace: a}, automountServiceAccountToken: true}\n"},
		"a third tenant on the network":      {"GPW-059", nets + netPod("p", "a") + netPod("p", "b"), nets + netPod("p", "a") + netPod("p", "b") + netPod("p", "c")},
		"a second pod on the network":        {"GPW-061", nets + netPod("p", "a"), nets + netPod("p", "a") + netPod("q", "a")},
		"a network defined twice":            {"GPW-061", nets + netPod("p", "a"), nets + nets + netPod("p", "a")},
		"a Multus setting in a file":         {"GPW-058", nets + netPod("p", "a"), nets + netPod("p", "a") + multusOn},
		"the version on another object":      {"GPW-056", fill(dsPlugin, "z", "v1.14.0"), fill(dsPlugin, "a", "v1.14.0-ubi8") + fill(dsPlugin, "z", "v1.14.0")},
	} {
		before, after := one(t, c.rule, c.before), one(t, c.rule, c.after)
		for ns, f := range before {
			if after[ns] != f {
				t.Errorf("%s: the fingerprint of %s changed", name, c.rule)
			}
		}
	}
}

// Accepting one finding must not hide another one.
func TestFingerprintSeesAnotherProblem(t *testing.T) {
	tenants := gpuPod("a", "n1") + gpuPod("b", "n1")
	sa := "{kind: ServiceAccount, name: %s, namespace: a}"
	for name, c := range map[string]struct{ rule, before, after string }{
		"another node":               {"GPW-038", sharedNode + tenants, strings.ReplaceAll(sharedNode+tenants, "n1", "n2")},
		"another strategy":           {"GPW-048", sharedNode + tenants, strings.Replace(sharedNode, "time-slicing", "mps", 1) + tenants},
		"another MIG layout":         {"GPW-049", sharedNode + tenants, strings.Replace(sharedNode, "all-1g", "all-2g", 1) + tenants},
		"another shared resource":    {"GPW-035", sharing("nvidia.com/gpu", "2", "timeSlicing") + tenants, sharing("nvidia.com/mig-1g.5gb", "2", "timeSlicing") + tenants},
		"another config":             {"GPW-037", sharing("nvidia.com/gpu", "2", "timeSlicing") + tenants, strings.ReplaceAll(sharing("nvidia.com/gpu", "2", "timeSlicing"), "cfg", "cfg2") + tenants},
		"another resource, no quota": {"GPW-045", twoTenants + gpuPod("a", "n1"), twoTenants + strings.Replace(gpuPod("a", "n1"), "nvidia.com/gpu", "nvidia.com/mig-1g.5gb", 1)},
		"another version":            {"GPW-056", fill(dsPlugin, "z", "v1.14.0"), fill(dsPlugin, "z", "v1.14.1")},
		"another component":          {"GPW-056", fill(dsPlugin, "z", "v1.14.0"), strings.Replace(fill(dsPlugin, "z", "v1.14.0"), "container-toolkit", "gpu-operator", 1)},
		"Ray outside the cluster":    {"GPW-053", fill(ray, "2.9.0", "ClusterIP"), fill(ray, "2.9.0", "LoadBalancer")},
		// Accepting "may run without" does not accept that somebody turned it off.
		"Ray login turned off":   {"GPW-053", fill(ray, "2.61.0", "ClusterIP"), fill(ray, "2.61.0", "ClusterIP") + "---\n{apiVersion: v1, kind: Pod, metadata: {name: h, namespace: a, labels: {ray.io/cluster: r}}, spec: {containers: [{name: h, env: [{name: RAY_AUTH_MODE, value: disabled}]}]}}\n"},
		"another network":        {"GPW-058", nets + netPod("p", "a"), strings.Replace(nets, "name: net", "name: other", 1) + strings.Replace(netPod("p", "a"), "b/net", "b/other", 1)},
		"another ServiceAccount": {"GPW-017", tokenPod, strings.Replace(tokenPod, "serviceAccountName: s", "serviceAccountName: admin", 1)},
		"another webhook":        {"GPW-030", webhooks("a.x.io", "b.x.io", "c1", "c2"), webhooks("a.x.io", "c.x.io", "c1", "c2")},
		"another grantee":        {"GPW-042", fill(clusterGrant, fill(sa, "x")), fill(clusterGrant, fill(sa, "x")+", "+fill(sa, "y"))},
	} {
		before, after := one(t, c.rule, c.before), one(t, c.rule, c.after)
		for ns, f := range before {
			if after[ns] == f {
				t.Errorf("%s: %s has the same fingerprint", name, c.rule)
			}
		}
	}
}

// The names in the library's JSON are those of the report.
func TestResultJSON(t *testing.T) {
	r, err := scan.Run(context.Background(), scan.Input{Dir: badDir, NotCollected: []string{"ServiceAccount"}}, scan.Options{})
	if !errors.Is(err, scan.ErrIncomplete) {
		t.Fatal(err)
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Complete           *bool
		Findings           []map[string]any
		Gaps, Rules, Notes []map[string]any
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string][]map[string]any{
		"fingerprint ruleId severity title message namespace resource remediation controls unconfirmed evidence": got.Findings,
		"ruleId input reason detail":      got.Gaps,
		"id title severity status detail": got.Rules,
	}
	for names, list := range want {
		if len(list) == 0 {
			t.Fatalf("nothing with %s", names)
		}
		keys := strings.Fields(names)
		for _, k := range keys {
			if _, ok := list[0][k]; !ok {
				t.Errorf("%q is not in %v", k, list[0])
			}
		}
		if len(list[0]) != len(keys) {
			t.Errorf("%d fields, want %d: %v", len(list[0]), len(keys), list[0])
		}
	}
	for _, k := range []string{"kind", "namespace", "name", "apiVersion"} {
		if res, _ := got.Findings[0]["resource"].(map[string]any); res[k] == nil {
			t.Errorf("resource has no %s", k)
		}
	}
	// Empty lists are lists, as in the report.
	empty, err := json.Marshal(mustRun(t, text(service), scan.Options{}))
	if err != nil || strings.Contains(string(empty), "null") {
		t.Errorf("%s, %v", empty, err)
	}
}

// The order inside a webhook configuration means nothing.
func TestFingerprintIgnoresTheOrderOfWebhooks(t *testing.T) {
	o := scan.Options{Platform: "kubernetes"}
	want := fingerprints(mustRun(t, text(webhooks("a.x.io", "b.x.io", "c1", "c2")), o))
	if len(want) < 3 {
		t.Fatalf("only %d findings", len(want))
	}
	for _, other := range []string{webhooks("b.x.io", "a.x.io", "c1", "c2"), webhooks("a.x.io", "b.x.io", "c2", "c1")} {
		if got := fingerprints(mustRun(t, text(other), o)); !slices.Equal(got, want) {
			t.Errorf("got %v\nwant %v", got, want)
		}
	}
}

// The same pod, once with its ServiceAccount and once when none could be read.
func TestFingerprintSurvivesAMissingServiceAccount(t *testing.T) {
	in := text(tokenPod)
	o := scan.Options{Platform: "kubernetes", Rules: []string{"GPW-017"}}
	before := mustRun(t, in, o)
	in.NotCollected = []string{"serviceaccounts"}
	after, _ := scan.Run(context.Background(), in, o)
	if len(before.Findings) != 1 || len(after.Findings) != 1 || before.Findings[0].Fingerprint != after.Findings[0].Fingerprint {
		t.Errorf("%+v\n%+v", before.Findings, after.Findings)
	}
}
