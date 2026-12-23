// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func secnetNotes(t *testing.T, manifest string, opts rules.Options) []rules.Skip {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	return rules.SecondaryNetworkNotes(rs, res, opts)
}

// noteOf joins the note details of one rule.
func noteOf(notes []rules.Skip, id string) string {
	var out []string
	for _, n := range notes {
		if n.RuleID == id {
			out = append(out, n.Detail)
		}
	}
	return strings.Join(out, "\n")
}

func TestSecondDefinitionDoesNotHideTheFirst(t *testing.T) {
	trusted := nad("team-a", "net", "r", `{"type":"sriov","vlan":5,"trust":"on","ipam":{"type":"host-local"}}`)
	plain := nad("team-a", "net", "r", `{"type":"sriov","vlan":5}`)
	for _, m := range []string{trusted + plain, plain + trusted, trusted + trusted} {
		if got := run(t, ruleVF, m, rules.Options{}); len(got) != 1 {
			t.Errorf("want one finding:%s", describe(got))
		}
		if got := run(t, ruleNoMNP, m+netPod("team-a", "a", "net"), rules.Options{}); len(got) != 1 {
			t.Errorf("no policy, want one:%s", describe(got))
		}
	}
	// Both wires count.
	m := nad("team-a", "net", "", macvlan("ens1f0")) + nad("team-a", "net", "", macvlan("ens9")) +
		nad("team-b", "net", "", macvlan("ens1f0"))
	got := run(t, ruleSegment, m, rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "ens1f0") {
		t.Errorf("segments:%s", describe(got))
	}
}

func TestIgnoredFieldsDoNotHideTheConfig(t *testing.T) {
	mv := `{"type":"macvlan","master":"ens1f0","vlan":"x","pkey":1,"trust":true}`
	if got := run(t, ruleSegment, pair("", mv, "", mv), rules.Options{}); len(got) != 2 || !strings.Contains(got[0].Message, "ens1f0") {
		t.Errorf("macvlan:%s", describe(got))
	}
	for _, extra := range []string{`"linkInContainer":"no"`, `"pkey":1`, `"master":7`, `"vlanId":"3"`} {
		m := nad("team-a", "net", "r", `{"type":"sriov","vlan":5,"trust":"on",`+extra+`}`)
		if got := run(t, ruleVF, m, rules.Options{}); len(got) != 1 {
			t.Errorf("sriov with %s:%s", extra, describe(got))
		}
	}
	vlan := `{"type":"vlan","master":"ens1f0","vlanId":5,"vlan":"x","trust":1}`
	if got := run(t, ruleSegment, pair("", vlan, "", vlan), rules.Options{}); len(got) != 2 || got[0].Severity != "high" {
		t.Errorf("vlan:%s", describe(got))
	}
}

func TestPartitionAnnotationNeedsIBKubernetes(t *testing.T) {
	ib := func(ns, config string) string {
		return fmt.Sprintf("apiVersion: k8s.cni.cncf.io/v1\nkind: NetworkAttachmentDefinition\nmetadata: {name: ib, namespace: %s, annotations: {mellanox.infiniband.pkey: '0x5'}}\nspec: {config: %q}\n---\n", ns, config)
	}
	plain := nad("team-b", "ib", "", `{"type":"ib-sriov"}`)
	got := run(t, ruleSegment, ib("team-a", `{"type":"ib-sriov"}`)+plain, rules.Options{})
	if len(got) != 2 || !strings.Contains(got[0].Message, "default partition") {
		t.Errorf("without ibKubernetesEnabled:%s", describe(got))
	}
	if got := run(t, ruleSegment, ib("team-a", `{"type":"ib-sriov","ibKubernetesEnabled":true}`)+plain, rules.Options{}); len(got) != 0 {
		t.Errorf("with ibKubernetesEnabled:%s", describe(got))
	}
}

func plainPod(ns, name string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s}\nspec: {containers: [{name: c}]}\n---\n", name, ns)
}

func TestMultusDefaultNetworks(t *testing.T) {
	cfg := multusConfig("kube-system", `{"clusterNetwork":"ovn","defaultNetworks":["fast"]}`)
	fast := nad("kube-system", "fast", "", macvlan("ens1f0"))
	m := cfg + fast + plainPod("team-a", "a") + plainPod("team-b", "b")
	if got := run(t, ruleSegment, m, rules.Options{}); len(got) != 2 || !strings.Contains(got[0].Message, "put 2 tenant namespaces") {
		t.Errorf("segment:%s", describe(got))
	}
	if got := run(t, ruleNoMNP, m, rules.Options{}); len(got) != 2 {
		t.Errorf("no policy:%s", describe(got))
	}
	if got := run(t, ruleCrossNet, m, rules.Options{}); len(got) != 0 {
		t.Errorf("not a cross namespace request:%s", describe(got))
	}
	// Pods in systemNamespaces and host network pods get none of them.
	listed := multusConfig("kube-system", `{"clusterNetwork":"ovn","defaultNetworks":["fast"],"systemNamespaces":["team-a","team-b"]}`)
	if got := run(t, ruleNoMNP, listed+fast+plainPod("team-a", "a")+plainPod("team-b", "b"), rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("systemNamespaces:%s", describe(got))
	}
	host := "apiVersion: v1\nkind: Pod\nmetadata: {name: h, namespace: team-a}\nspec: {hostNetwork: true, containers: [{name: c}]}\n"
	if got := run(t, ruleNoMNP, cfg+fast+host, rules.Options{}); len(got) != 0 {
		t.Errorf("host network:%s", describe(got))
	}
	// What cannot be followed is said.
	for name, c := range map[string]struct{ manifest, contains string }{
		"file on the node":       {cfg + plainPod("team-a", "a"), "fast"},
		"path":                   {multusConfig("kube-system", `{"clusterNetwork":"ovn","defaultNetworks":["/etc/cni/x.conf"]}`), "/etc/cni/x.conf"},
		"no clusterNetwork":      {multusConfig("kube-system", `{"defaultNetworks":["fast"]}`) + fast, "clusterNetwork"},
		"unreadable config file": {multusConfig("kube-system", `{`), "cannot be read"},
	} {
		notes := secnetNotes(t, c.manifest, rules.Options{})
		if got := noteOf(notes, ruleSegment); !strings.Contains(got, c.contains) {
			t.Errorf("%s: note %q", name, got)
		}
		for _, n := range notes {
			if n.Reason != rules.SkipNotJudged || !n.Partial {
				t.Errorf("%s: %+v", name, n)
			}
		}
		if rules.Incomplete(notes) {
			t.Errorf("%s: must not make the scan incomplete", name)
		}
	}
}

func TestOneUnreadableMultusConfigIsUnknown(t *testing.T) {
	m := netPod("team-a", "p", "team-b/net") + nad("team-b", "net", "", macvlan("ens1f0"))
	for _, other := range []string{`{"namespaceIsolation":true}`, `{"namespaceIsolation":false}`} {
		for _, order := range [][2]string{{other, `{`}, {`{`, other}} {
			got := run(t, ruleCrossNet, m+multusConfig("kube-system", order[0])+multusConfig("openshift-multus", order[1]),
				rules.Options{Platform: "openshift"})
			if len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Message, "cannot see") {
				t.Errorf("%v:%s", order, describe(got))
			}
		}
	}
}

func TestPhaseCountsOnPodsOnly(t *testing.T) {
	m := nad("team-b", "net", "", macvlan("ens1f0")) +
		"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: team-a}\nspec: {template: {metadata: {annotations: {k8s.v1.cni.cncf.io/networks: team-b/net}}, spec: {containers: [{name: c}]}}}\nstatus: {phase: Succeeded}\n"
	if got := run(t, ruleCrossNet, m, rules.Options{FromCluster: true}); len(got) != 1 {
		t.Errorf("deployment:%s", describe(got))
	}
}

func TestUnmodeledCNITypesAreNotJudged(t *testing.T) {
	for _, config := range []string{
		`{"type":"ovs","bridge":"br1","vlan":100}`,
		`{"type":"cnv-bridge","bridge":"br1"}`,
		`{"type":"ovn-k8s-cni-overlay","topology":"localnet","vlanID":33}`,
		`{"type":"ovn-k8s-cni-overlay","topology":"layer2"}`,
		`{"type":"host-device"}`,
		`{"type":"some-l2"}`,
		`{"plugins":[{"type":"ovs"},{"type":"tuning"}]}`,
	} {
		m := pair("", config, "", config)
		for _, id := range []string{ruleSegment, ruleVF} {
			if got := run(t, id, m, rules.Options{}); len(got) != 0 {
				t.Errorf("%s: %s must not be a finding:%s", config, id, describe(got))
			}
		}
		notes := secnetNotes(t, m, rules.Options{})
		for _, id := range []string{ruleSegment, ruleVF, ruleNoMNP} {
			if got := noteOf(notes, id); !strings.Contains(got, "team-a/net") || !strings.Contains(got, "team-b/net") {
				t.Errorf("%s: %s note %q", config, id, got)
			}
		}
		if rules.Incomplete(notes) {
			t.Errorf("%s: must not make the scan incomplete", config)
		}
	}
	// Chain plugins that add nobody to a wire, and the cluster network itself.
	quiet := `{"plugins":[{"type":"macvlan","master":"ens1f0"},{"type":"tuning"},{"type":"bandwidth"},{"type":"portmap"},{"type":"firewall"},{"type":"sbr"},{"type":"vrf"},{"type":"route-override"}]}`
	for _, m := range []string{
		nad("team-a", "net", "", quiet),
		nad("team-a", "udn", "", `{"type":"ovn-k8s-cni-overlay"}`),
		nad("openshift-multus", "unused", "", `{"type":"ovs"}`),
	} {
		if notes := secnetNotes(t, m, rules.Options{Platform: "openshift"}); len(notes) != 0 {
			t.Errorf("%s: %+v", m, notes)
		}
	}
	// --namespace keeps the notes of that namespace's networks.
	m := nad("team-a", "x", "", `{"type":"ovs"}`) + nad("team-b", "y", "", `{"type":"ovs"}`)
	got := noteOf(secnetNotes(t, m, rules.Options{Namespaces: []string{"team-a"}}), ruleSegment)
	if !strings.Contains(got, "team-a/x") || strings.Contains(got, "team-b/y") {
		t.Errorf("namespace: %q", got)
	}
}

func TestNetworkWithoutNamespaceInAFile(t *testing.T) {
	m := "apiVersion: k8s.cni.cncf.io/v1\nkind: NetworkAttachmentDefinition\nmetadata: {name: net1, annotations: {k8s.v1.cni.cncf.io/resourceName: r}}\nspec: {config: '{\"type\":\"sriov\",\"vlan\":5,\"trust\":\"on\"}'}\n"
	if got := run(t, ruleVF, m, rules.Options{}); len(got) != 1 {
		t.Errorf("trust:%s", describe(got))
	}
	if got := noteOf(secnetNotes(t, m, rules.Options{}), ruleSegment); !strings.Contains(got, "no namespace") {
		t.Errorf("note: %q", got)
	}
}

func TestSecondaryNetworkRulesArePartialWithoutTheKindsTheyRead(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"Deployment", "Job", "CronJob", "DeploymentConfig", "ConfigMap"} {
		var said []string
		for _, s := range rules.Skips(rs, rules.Options{Platform: "openshift", NotCollected: map[string]bool{kind: true}}) {
			if s.Reason == rules.SkipNotCollected && s.Partial {
				said = append(said, s.RuleID)
			}
		}
		for _, id := range []string{ruleCrossNet, ruleSegment, ruleVF, ruleNoMNP} {
			if !slices.Contains(said, id) {
				t.Errorf("%s does not say it lacks %s", id, kind)
			}
		}
	}
}
