// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	a100     = "nvidia.com/GA100_A100_PCIE_40GB"
	external = "{pciVendorSelector: '10DE:20F1', resourceName: " + a100 + ", externalResourceProvider: true}"
	internal = "{pciVendorSelector: '10DE:20F1', resourceName: " + a100 + "}"
)

func kubevirtCR(pci, version string) string {
	s := "apiVersion: kubevirt.io/v1\nkind: KubeVirt\nmetadata: {name: kubevirt, namespace: kubevirt}\nspec:\n  configuration:\n    permittedHostDevices:\n      pciHostDevices: [" + pci + "]\n"
	if version != "" {
		s += "status: {observedKubeVirtVersion: " + version + "}\n"
	}
	return s + "---\n"
}

func kvNS(name string) string {
	return "apiVersion: v1\nkind: Namespace\nmetadata: {name: " + name + "}\n---\n"
}

func quotaDoc(ns, spec string) string {
	return "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: " + ns + "}\nspec: " + spec + "\n---\n"
}

func capped(ns, value string) string {
	return quotaDoc(ns, "{hard: {requests."+a100+": '"+value+"'}}")
}

func TestKubeVirtPassthroughFires(t *testing.T) {
	cases := map[string]struct{ manifest, say string }{
		"external":                 {kubevirtCR(external, "v1.9.1") + kvNS("tenant-a"), "externalResourceProvider"},
		"external, version unread": {kubevirtCR(external, "") + kvNS("tenant-a"), "externalResourceProvider"},
		"external, newer KubeVirt": {kubevirtCR(external, "v1.11.0") + kvNS("tenant-a"), "externalResourceProvider"},
		"1.9 has no guard":         {kubevirtCR(internal, "v1.9.1") + kvNS("tenant-a"), "v1.9.1"},
		"1.10 has no guard":        {kubevirtCR(internal, "v1.10.0") + kvNS("tenant-a"), "v1.10.0"},
		"cap above zero":           {kubevirtCR(external, "") + kvNS("tenant-a") + capped("tenant-a", "1"), "externalResourceProvider"},
		"cap unreadable":           {kubevirtCR(external, "") + kvNS("tenant-a") + capped("tenant-a", "none"), "externalResourceProvider"},
		"scoped zero":              {kubevirtCR(external, "") + kvNS("tenant-a") + quotaDoc("tenant-a", "{scopes: [BestEffort], hard: {requests."+a100+": '0'}}"), "externalResourceProvider"},
		"zero on another name":     {kubevirtCR(external, "") + kvNS("tenant-a") + quotaDoc("tenant-a", "{hard: {requests.nvidia.com/gpu: '0'}}"), "externalResourceProvider"},
		"vendor selector only": {kubevirtCR("{pciVendorSelector: '10de:20f1', resourceName: example.com/a100, externalResourceProvider: true}", "") +
			kvNS("tenant-a"), "example.com/a100"},
		"mediated": {"apiVersion: kubevirt.io/v1\nkind: KubeVirt\nmetadata: {name: kv, namespace: kubevirt}\nspec: {configuration: {permittedHostDevices: {mediatedDevices: [{mdevNameSelector: 'GRID T4-1Q', resourceName: nvidia.com/GRID_T4-1Q, externalResourceProvider: true}]}}}\n---\n" +
			kvNS("tenant-a"), "GRID_T4-1Q"},
		// A file often has no Namespace object for where its pods are.
		"only a system Namespace object": {kubevirtCR(external, "") + kvNS("kube-system") +
			"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: tenant-a}\nspec: {containers: [{name: c}]}\n", "a pod can"},
		"a namespace without its object": {kubevirtCR(external, "") + kvNS("tenant-b") + capped("tenant-b", "0") +
			"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: tenant-a}\nspec: {containers: [{name: c}]}\n", "a pod can"},
		"no namespace at all": {kubevirtCR(external, ""), "a pod"},
	}
	for name, c := range cases {
		got := run(t, "GPW-082", c.manifest, rules.Options{})
		if len(got) != 1 || got[0].Severity != "high" || got[0].Kind != "KubeVirt" || got[0].Key == "" || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// One finding for each permitted device, however many namespaces could use it.
func TestKubeVirtPassthroughOncePerDevice(t *testing.T) {
	m := kubevirtCR(external, "") + kvNS("tenant-a") + kvNS("tenant-b") + kvNS("tenant-c") + kvNS("kube-system") + capped("tenant-b", "0")
	got := run(t, "GPW-082", m, rules.Options{})
	if len(got) != 1 || got[0].AffectedNamespace != "" || !strings.Contains(got[0].Message, "2 tenant namespaces (tenant-a, tenant-c)") {
		t.Errorf("%+v", got)
	}
	if got = run(t, "GPW-082", m, rules.Options{FromCluster: true, Namespaces: []string{"tenant-a"}}); len(got) != 1 {
		t.Errorf("--namespace: %+v", got)
	}
}

// KubeVirt's and CDI's namespaces are told by cluster scoped bindings of their
// controllers, which only a live scan can trust.
func TestKubeVirtPassthroughOwnNamespaces(t *testing.T) {
	binding := func(name, ns string) string {
		return "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: " + name + "}\nroleRef: {kind: ClusterRole, name: " + name +
			"}\nsubjects: [{kind: ServiceAccount, name: " + name + ", namespace: " + ns + "}]\n---\n"
	}
	m := kubevirtCR(external, "") + kvNS("kubevirt") + kvNS("cdi") + binding("kubevirt-controller", "kubevirt") + binding("cdi-sa", "cdi")
	if got := run(t, "GPW-082", m, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("live: %+v", got)
	}
	got := run(t, "GPW-082", m, rules.Options{})
	if len(got) != 1 || !strings.Contains(got[0].Message, "cdi, kubevirt") {
		t.Errorf("files: %+v", got)
	}
	// A KubeVirt object alone does not take its namespace out.
	got = run(t, "GPW-082", kubevirtCR(external, "")+kvNS("kubevirt"), rules.Options{FromCluster: true})
	if len(got) != 1 {
		t.Errorf("no binding: %+v", got)
	}
}

func TestKubeVirtPassthroughClean(t *testing.T) {
	ns := kvNS("tenant-a")
	device := func(selector, name string) string {
		return kubevirtCR("{pciVendorSelector: '"+selector+"', resourceName: "+name+", externalResourceProvider: true}", "") + ns
	}
	cases := map[string]string{
		"capped at zero":          kubevirtCR(external, "") + ns + capped("tenant-a", "0"),
		"not a GPU":               device("8086:6F54", "intel.com/qat"),
		"NVSwitch":                device("10DE:22A3", "nvidia.com/H100_NVSwitch"),
		"audio function":          device("10DE:1AEF", "nvidia.com/GA100_AUDIO"),
		"USB controller":          device("10DE:1AD8", "nvidia.com/TU104_USB_3_1_HOST_CONTROLLER"),
		"NVIDIA network card":     device("15B3:101E", "nvidia.com/ConnectX_VF"),
		"no extended resource":    device("10DE:20F1", "gpu"),
		"no permitted devices":    "apiVersion: kubevirt.io/v1\nkind: KubeVirt\nmetadata: {name: kv}\nspec: {}\n---\n" + ns,
		"another KubeVirt kind":   strings.Replace(kubevirtCR(external, ""), "kubevirt.io/v1", "example.com/v1", 1) + ns,
		"internal, newer release": kubevirtCR(internal, "v1.11.0") + ns,
		"internal, unread":        kubevirtCR(internal, "") + ns,
		"hostile types":           "apiVersion: kubevirt.io/v1\nkind: KubeVirt\nmetadata: {name: kv}\nspec: {configuration: {permittedHostDevices: {pciHostDevices: x, mediatedDevices: [1, {resourceName: 5}]}}}\nstatus: x\n---\n" + ns,
		"empty":                   "",
	}
	for name, m := range cases {
		if got := run(t, "GPW-082", m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	live := kubevirtCR(external, "") + kvNS("kube-system")
	if got := run(t, "GPW-082", live, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("system namespaces only: %+v", got)
	}
}

// An entry that only the version can judge is said, not passed over.
func TestKubeVirtPassthroughNotJudged(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for version, want := range map[string]int{"": 1, "v1.11.0": 1, "sha256:abc": 1, "v1.9.1": 0, "v1.10.0": 0} {
		res, err := collect.Decode([]byte(kubevirtCR(internal, version) + kvNS("tenant-a")))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range rules.WithSettingNotes(nil, rs, res, rules.Options{}) {
			if s.RuleID == "GPW-082" && s.Partial {
				n++
			}
		}
		if n != want {
			t.Errorf("version %q: %d notes", version, n)
		}
	}
}

func TestKubeVirtPassthroughNotCollected(t *testing.T) {
	m := kubevirtCR(external, "") + kvNS("tenant-a")
	for _, k := range []string{"KubeVirt", "Namespace", "ResourceQuota"} {
		wantNotCollected(t, "GPW-082", m, k)
	}
}
