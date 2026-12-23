// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Multus reads a config as a list only when it has no top level type.
func TestTopLevelTypeWinsOverPlugins(t *testing.T) {
	mv := `{"type":"macvlan","master":"ens1f0","plugins":[{"type":"tuning"}]}`
	if got := run(t, ruleSegment, pair("", mv, "", mv), rules.Options{}); len(got) != 2 {
		t.Errorf("macvlan:%s", describe(got))
	}
	vf := `{"type":"sriov","vlan":5,"trust":"on","ipam":{"type":"host-local"},"plugins":[{"type":"tuning"}]}`
	m := nad("team-a", "net", "r", vf) + netPod("team-a", "a", "net")
	for _, id := range []string{ruleVF, ruleNoMNP} {
		if got := run(t, id, m, rules.Options{}); len(got) != 1 {
			t.Errorf("%s:%s", id, describe(got))
		}
	}
}

// sriov-cni turns spoof checking off for any value other than "on".
func TestSpoofCheckValues(t *testing.T) {
	for value, want := range map[string]int{"off": 1, "Off": 1, "On": 1, "false": 1, "disable": 1, "on": 0, "": 0} {
		got := run(t, ruleVF, nad("team-a", "net", "r", fmt.Sprintf(`{"type":"sriov","spoofchk":%q}`, value)), rules.Options{})
		if len(got) != want {
			t.Errorf("%q: got %d%s", value, len(got), describe(got))
		} else if want == 1 && !strings.Contains(got[0].Message, fmt.Sprintf("%q", value)) {
			t.Errorf("%q: value not printed%s", value, describe(got))
		}
	}
}

func TestMultiNetworkPolicyMustCoverThePod(t *testing.T) {
	net := nad("team-a", "net", "", macvlan("ens1f0.101")) +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: team-a, labels: {app: train}, annotations: {k8s.v1.cni.cncf.io/networks: net}}\nspec: {containers: [{name: c}]}\n---\n"
	pol := func(name, spec string) string {
		return fmt.Sprintf("apiVersion: k8s.cni.cncf.io/v1beta1\nkind: MultiNetworkPolicy\nmetadata: {name: %s, namespace: team-a, annotations: {k8s.v1.cni.cncf.io/policy-for: net}}\nspec: %s\n---\n", name, spec)
	}
	deny := pol("deny", `{podSelector: {}, policyTypes: [Ingress]}`)
	allow := pol("allow", `{podSelector: {}, policyTypes: [Ingress], ingress: [{}]}`)
	for name, c := range map[string]struct {
		policies string
		want     int
	}{
		"selects no pod":            {pol("x", `{podSelector: {matchLabels: {no: such}}, policyTypes: [Ingress]}`), 1},
		"selects the pod":           {pol("x", `{podSelector: {matchLabels: {app: train}}, policyTypes: [Ingress]}`), 0},
		"allows everything":         {allow, 1},
		"allow all beside deny":     {deny + allow, 1},
		"egress only":               {pol("x", `{podSelector: {}, policyTypes: [Egress]}`), 1},
		"default deny":              {deny, 0},
		"types left out is ingress": {pol("x", `{podSelector: {}}`), 0},
	} {
		if got := run(t, ruleNoMNP, net+c.policies, rules.Options{}); len(got) != c.want {
			t.Errorf("%s: got %d, want %d%s", name, len(got), c.want, describe(got))
		}
	}
}

func TestMultusConfigInDeclaredNamespace(t *testing.T) {
	cfg := netPod("team-a", "p", "team-b/net") + multusConfig("netops", `{"namespaceIsolation":true}`)
	got := run(t, ruleCrossNet, cfg, rules.Options{PlatformNamespaces: []string{"netops"}})
	if len(got) != 1 || got[0].Severity != "low" {
		t.Errorf("declared:%s", describe(got))
	}
	if got := run(t, ruleCrossNet, cfg, rules.Options{}); len(got) != 1 || got[0].Severity != "high" {
		t.Errorf("not declared is a tenant:%s", describe(got))
	}
}

func TestUnqualifiedDefaultNetwork(t *testing.T) {
	const ann = "v1.multus-cni.io/default-network"
	pods := annotatedPod("team-a", "a", ann, "fast") + annotatedPod("team-b", "b", ann, "fast")
	for ns, config := range map[string]string{
		"kube-system": "",
		"netops":      multusConfig("kube-system", `{"multusNamespace":"netops","namespaceIsolation":true}`),
	} {
		got := run(t, ruleSegment, nad(ns, "fast", "", macvlan("ens1f0"))+pods+config, rules.Options{PlatformNamespaces: []string{"netops"}})
		if len(got) != 2 || got[0].Namespace != ns || got[0].Severity != "medium" {
			t.Errorf("%s:%s", ns, describe(got))
		}
	}
	got := run(t, ruleSegment, annotatedPod("team-a", "a", ann, "fast"), rules.Options{})
	if len(got) != 1 || !strings.Contains(got[0].Message, "kube-system/fast") || !strings.Contains(got[0].Message, "not judged") {
		t.Errorf("missing:%s", describe(got))
	}
}

func TestOtherCNITypes(t *testing.T) {
	vlan := func(master string, id int) string {
		return fmt.Sprintf(`{"type":"vlan","master":%q,"vlanId":%d}`, master, id)
	}
	got := run(t, ruleSegment, pair("", vlan("ens1f0", 100), "", vlan("ens1f0", 100)), rules.Options{})
	if len(got) != 2 || got[0].Severity != "high" || !strings.Contains(got[0].Message, "VLAN 100") {
		t.Errorf("same vlan:%s", describe(got))
	}
	if got := run(t, ruleSegment, pair("", vlan("ens1f0", 100), "", vlan("ens1f0", 101)), rules.Options{}); len(got) != 0 {
		t.Errorf("one vlan each:%s", describe(got))
	}
	for _, typ := range []string{"host-device", "bridge", "bond"} {
		m := nad("team-a", "net", "", `{"type":"`+typ+`"}`)
		got := run(t, ruleSegment, m, rules.Options{})
		if len(got) != 1 || got[0].Severity != "low" || !strings.Contains(got[0].Message, "not judged") || !strings.Contains(got[0].Message, typ) {
			t.Errorf("%s:%s", typ, describe(got))
		}
	}
	// A default OpenShift: platform networks nobody attaches, and tenant
	// networks of the cluster network plugin.
	quiet := nad("openshift-multus", "a", "", `{"type":"bridge"}`) + nad("openshift-sriov-network-operator", "b", "", `{"type":"host-device"}`) +
		nad("team-a", "udn", "", `{"type":"ovn-k8s-cni-overlay"}`)
	if got := run(t, ruleSegment, quiet, rules.Options{Platform: "openshift"}); len(got) != 0 {
		t.Errorf("default openshift:%s", describe(got))
	}
}

func TestFinishedJobIsNotAttached(t *testing.T) {
	job := func(condition string) string {
		return nad("default", "net", "", macvlan("ens1f0")) + netPod("team-a", "a", "default/net") +
			"apiVersion: batch/v1\nkind: Job\nmetadata: {name: j, namespace: team-b}\nspec: {template: {metadata: {annotations: {k8s.v1.cni.cncf.io/networks: default/net}}, spec: {containers: [{name: c}]}}}\n" +
			"status: {conditions: [{type: " + condition + ", status: 'True'}]}\n"
	}
	for _, c := range []string{"Complete", "Failed"} {
		if got := run(t, ruleSegment, job(c), rules.Options{}); len(got) != 0 {
			t.Errorf("%s:%s", c, describe(got))
		}
	}
	if got := run(t, ruleSegment, job("Suspended"), rules.Options{}); len(got) != 2 {
		t.Errorf("unfinished:%s", describe(got))
	}
}

func TestNoPolicyOncePerNamespaceAndNetwork(t *testing.T) {
	m := nad("default", "net", "", macvlan("ens1f0"))
	for i := 0; i < 30; i++ {
		m += netPod("team-a", fmt.Sprintf("p%d", i), "default/net") + netPod("team-b", fmt.Sprintf("p%d", i), "default/net")
	}
	got := run(t, ruleNoMNP, m, rules.Options{})
	if len(got) != 2 || got[0].AffectedNamespace != "team-a" || got[1].AffectedNamespace != "team-b" || !strings.Contains(got[0].Message, "30 pods") {
		t.Errorf("got%s", describe(got))
	}
}

func TestInfiniBandPartitionAnnotation(t *testing.T) {
	ib := func(ns, annotation, config string) string {
		return fmt.Sprintf("apiVersion: k8s.cni.cncf.io/v1\nkind: NetworkAttachmentDefinition\nmetadata: {name: ib, namespace: %s, annotations: {mellanox.infiniband.pkey: %q}}\nspec: {config: %q}\n---\n", ns, annotation, config)
	}
	cfg := `{"type":"ib-sriov","ibKubernetesEnabled":true}`
	if got := run(t, ruleSegment, ib("team-a", "0x5", cfg)+ib("team-b", "0x6", cfg), rules.Options{}); len(got) != 0 {
		t.Errorf("different:%s", describe(got))
	}
	got := run(t, ruleSegment, ib("team-a", "0x5", cfg)+ib("team-b", "0x5", cfg), rules.Options{})
	if len(got) != 2 || got[0].Severity != "high" || !strings.Contains(got[0].Message, "0x5") {
		t.Errorf("same:%s", describe(got))
	}
}

func TestChainedMacvlanUsesDefaultRoute(t *testing.T) {
	c := `{"plugins":[{"type":"tuning"},{"type":"macvlan"}]}`
	got := run(t, ruleSegment, pair("", c, "", c), rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "default route") {
		t.Errorf("got%s", describe(got))
	}
}

func TestSegmentWordingSaysWhoAttaches(t *testing.T) {
	defs := nad("team-a", "n", "", macvlan("ens1f0")) + nad("team-b", "n", "", macvlan("ens1f0"))
	got := run(t, ruleSegment, defs, rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "define networks for 2 tenant namespaces") {
		t.Errorf("unattached:%s", describe(got))
	}
	got = run(t, ruleSegment, defs+netPod("team-a", "a", "n")+netPod("team-b", "b", "n"), rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "put 2 tenant namespaces") {
		t.Errorf("attached:%s", describe(got))
	}
}

func TestNoPolicySkipsSriovWithoutAddresses(t *testing.T) {
	for config, want := range map[string]int{
		`{"type":"sriov","vlan":5,"ipam":{}}`:                    0,
		`{"type":"sriov","vlan":5}`:                              0,
		`{"type":"sriov","vlan":5,"ipam":{"type":"host-local"}}`: 1,
	} {
		if got := run(t, ruleNoMNP, nad("team-a", "net", "r", config)+netPod("team-a", "a", "net"), rules.Options{}); len(got) != want {
			t.Errorf("%s: got %d%s", config, len(got), describe(got))
		}
	}
}
