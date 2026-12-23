// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

var fromCluster = rules.Options{FromCluster: true}

func TestStatusInAFileDoesNotEndAWorkload(t *testing.T) {
	net := nad("team-b", "net", "", macvlan("ens1f0"))
	done := map[string]string{
		"pod": "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team-a, annotations: {k8s.v1.cni.cncf.io/networks: team-b/net}}\nspec: {containers: [{name: c}]}\nstatus: {phase: Succeeded}\n",
		"job": "apiVersion: batch/v1\nkind: Job\nmetadata: {name: j, namespace: team-a}\nspec: {template: {metadata: {annotations: {k8s.v1.cni.cncf.io/networks: team-b/net}}, spec: {containers: [{name: c}]}}}\nstatus: {conditions: [{type: Complete, status: 'True'}]}\n",
	}
	for name, w := range done {
		if got := run(t, ruleCrossNet, net+w, rules.Options{}); len(got) != 1 {
			t.Errorf("%s in a file:%s", name, describe(got))
		}
		if got := run(t, ruleCrossNet, net+w, fromCluster); len(got) != 0 {
			t.Errorf("%s from a cluster:%s", name, describe(got))
		}
	}
}

func TestMultusConfigInAFileExemptsNothing(t *testing.T) {
	m := netPod("team-a", "p", "team-b/net") + nad("team-b", "net", "", macvlan("ens1f0"))
	for _, body := range []string{`{"namespaceIsolation":true}`, `{"namespaceIsolation":true,"globalNamespaces":"team-b"}`} {
		got := run(t, ruleCrossNet, m+multusConfig("kube-system", body), rules.Options{})
		if len(got) != 1 || got[0].Severity != "high" || !strings.Contains(got[0].Message, "cannot see") {
			t.Errorf("%s:%s", body, describe(got))
		}
	}

	const dn = "v1.multus-cni.io/default-network"
	two := annotatedPod("team-a", "a", dn, "fast") + annotatedPod("team-b", "b", dn, "fast")
	moved := multusConfig("kube-system", `{}`) + multusConfig("netops", `{"multusNamespace":"netops"}`)
	declared := rules.Options{PlatformNamespaces: []string{"netops"}}
	for _, where := range []string{"kube-system", "netops"} {
		got := run(t, ruleSegment, two+nad(where, "fast", "", macvlan("ens1f0"))+moved, declared)
		if len(got) != 2 {
			t.Errorf("default network in %s:%s", where, describe(got))
		}
	}
	// One file moving the namespace does not drop the default one.
	only := multusConfig("kube-system", `{"multusNamespace":"netops"}`)
	if got := run(t, ruleSegment, two+nad("kube-system", "fast", "", macvlan("ens1f0"))+only, rules.Options{}); len(got) != 2 {
		t.Errorf("moved away:%s", describe(got))
	}

	listed := multusConfig("kube-system", `{"clusterNetwork":"x","defaultNetworks":["fast"],"systemNamespaces":["team-a","team-b"]}`) +
		nad("kube-system", "fast", "", macvlan("ens1f0")) + plainPod("team-a", "a") + plainPod("team-b", "b")
	if got := run(t, ruleNoMNP, listed, rules.Options{}); len(got) != 2 {
		t.Errorf("systemNamespaces in a file:%s", describe(got))
	}
}

func TestLiveSharesOnlyWhatEveryConfigShares(t *testing.T) {
	m := netPod("team-a", "p", "shared/net") + nad("shared", "net", "", macvlan("ens1f0"))
	with := multusConfig("kube-system", `{"namespaceIsolation":true,"globalNamespaces":"default,shared"}`)
	for body, want := range map[string]int{
		`{"namespaceIsolation":true}`:                             1,
		`{"namespaceIsolation":true,"globalNamespaces":"shared"}`: 0,
		`{"namespaceIsolation":true,"globalNamespaces":"other"}`:  1,
	} {
		for _, order := range []string{with + multusConfig("netops", body), multusConfig("netops", body) + with} {
			got := run(t, ruleCrossNet, m+order, rules.Options{FromCluster: true, PlatformNamespaces: []string{"netops"}})
			if len(got) != want {
				t.Errorf("%s: got %d, want %d%s", body, len(got), want, describe(got))
			}
		}
	}
}

func TestAutoConfigSetsTheClusterNetwork(t *testing.T) {
	rest := nad("kube-system", "fast", "", macvlan("ens1f0")) + plainPod("team-a", "a") + plainPod("team-b", "b")
	auto := multusConfig("kube-system", `{"multusConfigFile":"auto","defaultNetworks":["fast"]}`) + rest
	for _, o := range []rules.Options{{}, fromCluster} {
		if got := run(t, ruleNoMNP, auto, o); len(got) != 2 {
			t.Errorf("auto:%s", describe(got))
		}
		if got := noteOf(secnetNotes(t, auto, o), ruleSegment); got != "" {
			t.Errorf("auto: note %q", got)
		}
	}
	other := multusConfig("kube-system", `{"multusConfigFile":"/etc/cni/net.d/00-multus.conf","defaultNetworks":["fast"]}`) + rest
	if got := noteOf(secnetNotes(t, other, rules.Options{}), ruleSegment); !strings.Contains(got, "clusterNetwork") {
		t.Errorf("other file: note %q", got)
	}
}

func TestOpenShiftMultusConfigWithoutThePlatformIsSaid(t *testing.T) {
	m := netPod("team-a", "p", "team-b/net") + multusConfig("openshift-multus", `{"namespaceIsolation":true}`)
	for _, id := range []string{ruleCrossNet, ruleSegment} {
		if got := noteOf(secnetNotes(t, m, rules.Options{}), id); !strings.Contains(got, "--platform openshift") {
			t.Errorf("%s: %q", id, got)
		}
	}
	if got := secnetNotes(t, m, rules.Options{Platform: "openshift"}); strings.Contains(noteOf(got, ruleCrossNet), "--platform") {
		t.Errorf("with the platform: %+v", got)
	}
}

func TestFindingSaysItRestsOnSeveralDefinitions(t *testing.T) {
	vf := nad("team-a", "net", "r", `{"type":"sriov","vlan":5,"trust":"on","ipam":{"type":"x"}}`)
	m := vf + nad("team-a", "net", "r", `{"type":"sriov","vlan":6}`) + nad("team-b", "net", "r", `{"type":"sriov","vlan":6}`) + netPod("team-a", "a", "net")
	for _, id := range []string{ruleSegment, ruleVF, ruleNoMNP} {
		found := false
		for _, f := range run(t, id, m, rules.Options{}) {
			if f.Namespace == "team-a" {
				found = strings.Contains(f.Message, "2 definitions of team-a/net")
			}
		}
		if !found {
			t.Errorf("%s does not say it:%s", id, describe(run(t, id, m, rules.Options{})))
		}
	}
	if got := run(t, ruleVF, vf, rules.Options{}); len(got) != 1 || strings.Contains(got[0].Message, "definitions") {
		t.Errorf("one definition:%s", describe(got))
	}
}

func TestRDMAChainAndEmptyTopologyAreQuiet(t *testing.T) {
	for _, config := range []string{
		`{"plugins":[{"type":"sriov","vlan":5},{"type":"rdma"}]}`,
		`{"type":"ovn-k8s-cni-overlay","topology":""}`,
		`{"type":"ovn-k8s-cni-overlay","topology":null}`,
	} {
		if got := secnetNotes(t, nad("team-a", "net", "r", config), rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", config, got)
		}
	}
}

func TestOddTypeNamesAreQuotedInNotes(t *testing.T) {
	got := noteOf(secnetNotes(t, nad("team-a", "net", "", `{"type":"a\nHIGH b, c"}`), rules.Options{}), ruleSegment)
	if strings.Contains(got, "\n") || !strings.Contains(got, `"a\nHIGH b, c"`) {
		t.Errorf("note %q", got)
	}
}

func TestTwoRulesOfOneCheckBothReport(t *testing.T) {
	rs, err := rules.Load([]byte("rules:\n  - {id: GPW-901, title: a, severity: high, check: secnet-vf, controls: [x], remediation: y}\n  - {id: GPW-902, title: b, severity: low, check: secnet-vf, controls: [x], remediation: y}\n"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(nad("team-a", "net", "r", `{"type":"sriov","vlan":5,"trust":"on"}`)))
	if err != nil {
		t.Fatal(err)
	}
	if got := rules.EvaluateWith(rs, res, rules.Options{}); len(got) != 2 {
		t.Errorf("got%s", describe(got))
	}
}
