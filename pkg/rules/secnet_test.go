// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	ruleCrossNet = "GPW-058"
	ruleSegment  = "GPW-059"
	ruleVF       = "GPW-060"
	ruleNoMNP    = "GPW-061"
)

// nad is a NetworkAttachmentDefinition with the given CNI config text. An
// empty resource leaves the resourceName annotation out.
func nad(ns, name, resource, config string) string {
	ann := ""
	if resource != "" {
		ann = fmt.Sprintf(", annotations: {k8s.v1.cni.cncf.io/resourceName: %q}", resource)
	}
	spec := ""
	if config != "" {
		spec = fmt.Sprintf("spec: {config: %q}\n", config)
	}
	return fmt.Sprintf("apiVersion: k8s.cni.cncf.io/v1\nkind: NetworkAttachmentDefinition\nmetadata: {name: %s, namespace: %s%s}\n%s---\n", name, ns, ann, spec)
}

func netPod(ns, name, networks string) string {
	return annotatedPod(ns, name, "k8s.v1.cni.cncf.io/networks", networks)
}

func annotatedPod(ns, name, key, value string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: %s, annotations: {%q: %q}}\nspec: {containers: [{name: c, image: i}]}\n---\n", name, ns, key, value)
}

func multusConfig(ns, body string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: multus-daemon-config, namespace: %s}\ndata: {daemon-config.json: %q}\n---\n", ns, body)
}

func mnp(ns, name, policyFor string) string {
	return fmt.Sprintf("apiVersion: k8s.cni.cncf.io/v1beta1\nkind: MultiNetworkPolicy\nmetadata: {name: %s, namespace: %s, annotations: {k8s.v1.cni.cncf.io/policy-for: %q}}\nspec: {podSelector: {}, policyTypes: [Ingress]}\n---\n", name, ns, policyFor)
}

func macvlan(master string) string {
	return fmt.Sprintf(`{"cniVersion":"0.3.1","type":"macvlan","master":%q,"mode":"bridge"}`, master)
}

func describe(fs []rules.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "\n  %s %s %s %s/%s [%s]: %s", f.RuleID, f.Severity, f.Kind, f.Namespace, f.Name, f.AffectedNamespace, f.Message)
	}
	return b.String()
}

func TestCrossNamespaceNetworkForms(t *testing.T) {
	cases := []struct {
		name, manifest string
		opts           rules.Options
		want           int
		severity       string
		contains       string
	}{
		{"short form", netPod("team-a", "p", "team-b/net"), rules.Options{}, 1, "high", "team-b/net"},
		{"short form list with interface name", netPod("team-a", "p", "net, team-b/net@net2"), rules.Options{}, 1, "high", "team-b/net"},
		{"json form", netPod("team-a", "p", `[{"name":"net","namespace":"team-b","interface":"net1"}]`), rules.Options{}, 1, "high", "team-b/net"},
		{"json form without namespace means own", netPod("team-a", "p", `[{"name":"net"}]`), rules.Options{}, 0, "", ""},
		{"short form without namespace means own", netPod("team-a", "p", "net,other"), rules.Options{}, 0, "", ""},
		{"own namespace spelled out", netPod("team-a", "p", "team-a/net"), rules.Options{}, 0, "", ""},
		{"shared default namespace", netPod("team-a", "p", "default/storage"), rules.Options{}, 0, "", ""},
		{"system namespace", netPod("team-a", "p", "kube-system/storage"), rules.Options{}, 0, "", ""},
		{"openshift namespace", netPod("team-a", "p", "openshift-sriov-network-operator/net"), rules.Options{Platform: "openshift"}, 0, "", ""},
		{"declared platform target", netPod("team-a", "p", "netops/storage"), rules.Options{PlatformNamespaces: []string{"netops"}}, 0, "", ""},
		{"declared platform pod", netPod("netops", "p", "team-b/net"), rules.Options{PlatformNamespaces: []string{"netops"}}, 0, "", ""},
		{"target is not a tenant", netPod("team-a", "p", "infra/net"), rules.Options{TenantNamespaces: []string{"team-*"}}, 0, "", ""},
		{"pod is not a tenant", netPod("infra", "p", "team-b/net"), rules.Options{TenantNamespaces: []string{"team-*"}}, 0, "", ""},
		{"host network ignores the annotation", "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team-a, annotations: {k8s.v1.cni.cncf.io/networks: team-b/net}}\nspec: {hostNetwork: true, containers: [{name: c}]}\n", rules.Options{}, 0, "", ""},
		{"deployment template", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: team-a}\nspec: {template: {metadata: {annotations: {k8s.v1.cni.cncf.io/networks: team-b/net}}, spec: {containers: [{name: c}]}}}\n", rules.Options{}, 1, "high", "team-b/net"},
		{"cronjob template", "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: j, namespace: team-a}\nspec: {jobTemplate: {spec: {template: {metadata: {annotations: {k8s.v1.cni.cncf.io/networks: team-b/net}}, spec: {containers: [{name: c}]}}}}}\n", rules.Options{}, 1, "high", "team-b/net"},
		{"setting not visible is said", netPod("team-a", "p", "team-b/net"), rules.Options{}, 1, "high", "cannot see"},
		{"isolation off is said", netPod("team-a", "p", "team-b/net") + multusConfig("kube-system", `{"namespaceIsolation":false}`), rules.Options{}, 1, "high", "namespaceIsolation off"},
		{"isolation on lowers it", netPod("team-a", "p", "team-b/net") + multusConfig("kube-system", `{"namespaceIsolation":true}`), rules.Options{FromCluster: true}, 1, "low", "should refuse"},
		{"isolation on openshift", netPod("team-a", "p", "team-b/net") + multusConfig("openshift-multus", `{"namespaceIsolation":true,"globalNamespaces":"default,openshift-multus"}`), rules.Options{Platform: "openshift", FromCluster: true}, 1, "low", "should refuse"},
		{"global namespace is shared", netPod("team-a", "p", "shared/net") + multusConfig("kube-system", `{"namespaceIsolation":true,"globalNamespaces":"default, shared"}`), rules.Options{FromCluster: true}, 0, "", ""},
		{"tenant configmap is not trusted", netPod("team-a", "p", "team-b/net") + multusConfig("team-a", `{"namespaceIsolation":true}`), rules.Options{}, 1, "high", "cannot see"},
		{"unreadable multus config", netPod("team-a", "p", "team-b/net") + multusConfig("kube-system", `{`), rules.Options{}, 1, "high", "cannot see"},
		{"default network annotation skips isolation", annotatedPod("team-a", "p", "v1.multus-cni.io/default-network", "team-b/net") + multusConfig("kube-system", `{"namespaceIsolation":true}`), rules.Options{}, 1, "high", "default-network"},
		{"default network in own namespace", annotatedPod("team-a", "p", "v1.multus-cni.io/default-network", "team-a/net"), rules.Options{}, 0, "", ""},
		{"default network without namespace is the multus one", annotatedPod("team-a", "p", "v1.multus-cni.io/default-network", "net"), rules.Options{}, 0, "", ""},
	}
	for _, c := range cases {
		got := run(t, ruleCrossNet, c.manifest, c.opts)
		if len(got) != c.want {
			t.Errorf("%s: got %d findings, want %d%s", c.name, len(got), c.want, describe(got))
			continue
		}
		if c.want == 1 && (got[0].Severity != c.severity || !strings.Contains(got[0].Message, c.contains)) {
			t.Errorf("%s: want %s containing %q%s", c.name, c.severity, c.contains, describe(got))
		}
	}
}

// Two tenants, each with its own network, attached by a pod.
func pair(resA, cfgA, resB, cfgB string) string {
	return nad("team-a", "net", resA, cfgA) + nad("team-b", "net", resB, cfgB) +
		netPod("team-a", "a", "net") + netPod("team-b", "b", "net")
}

func TestSharedSegment(t *testing.T) {
	const (
		vlan0   = `{"type":"sriov","vlan":0}`
		vlan100 = `{"type":"sriov","vlan":100}`
		vlan101 = `{"type":"sriov","vlan":101}`
		ib      = `{"type":"ib-sriov"}`
	)
	pk := func(k string) string { return fmt.Sprintf(`{"type":"ib-sriov","pkey":%q}`, k) }
	cases := []struct {
		name, manifest string
		want           int // findings on the two networks
		severity       string
		contains       string
	}{
		{"same macvlan master", pair("", macvlan("ens1f0"), "", macvlan("ens1f0")), 2, "medium", "ens1f0"},
		{"macvlan and ipvlan on one master", pair("", macvlan("ens1f0"), "", `{"type":"ipvlan","master":"ens1f0"}`), 2, "medium", "ens1f0"},
		{"no master means the default route interface", pair("", `{"type":"macvlan"}`, "", `{"type":"ipvlan"}`), 2, "medium", "default route"},
		{"vlan sub-interfaces", pair("", macvlan("ens1f0.101"), "", macvlan("ens1f0.102")), 0, "", ""},
		{"different masters", pair("", macvlan("ens1f0"), "", macvlan("ens2f0")), 0, "", ""},
		{"conflist", pair("", `{"cniVersion":"0.3.1","plugins":[{"type":"macvlan","master":"ens1f0"},{"type":"tuning"}]}`, "", macvlan("ens1f0")), 2, "medium", "ens1f0"},
		{"sriov untagged", pair("openshift.io/pool", vlan0, "openshift.io/pool", `{"type":"sriov"}`), 2, "medium", "without a VLAN"},
		{"sriov same vlan", pair("openshift.io/pool", vlan100, "openshift.io/pool", vlan100), 2, "high", "VLAN 100"},
		{"sriov one vlan each", pair("openshift.io/pool", vlan100, "openshift.io/pool", vlan101), 0, "", ""},
		{"sriov different pools", pair("openshift.io/a", vlan0, "openshift.io/b", vlan0), 0, "", ""},
		{"ib without pkey", pair("nvidia.com/a", ib, "nvidia.com/b", ib), 2, "medium", "default partition"},
		{"ib default pkey spellings", pair("r", pk("0x7fff"), "r", pk("0xFFFF")), 2, "medium", "default partition"},
		{"ib same pkey", pair("r", pk("0x8001"), "r", pk("0x0001")), 2, "high", "0x1"},
		{"ib one pkey each", pair("r", pk("0x1"), "r", pk("0x2")), 0, "", ""},
		{"ipoib same parent", pair("", `{"type":"ipoib","master":"ib0"}`, "", `{"type":"ipoib","master":"ib0"}`), 2, "medium", "ib0"},
		{"ipoib partition sub-interfaces", pair("", `{"type":"ipoib","master":"ib0.8001"}`, "", `{"type":"ipoib","master":"ib0.8002"}`), 0, "", ""},
		{"unmodelled type is left alone", pair("", `{"type":"ovn-k8s-cni-overlay"}`, "", `{"type":"ovn-k8s-cni-overlay"}`), 0, "", ""},
	}
	for _, c := range cases {
		got := run(t, ruleSegment, c.manifest, rules.Options{})
		if len(got) != c.want {
			t.Errorf("%s: got %d findings, want %d%s", c.name, len(got), c.want, describe(got))
			continue
		}
		for _, f := range got {
			if f.Severity != c.severity || !strings.Contains(f.Message, c.contains) || !strings.Contains(f.Message, "team-a, team-b") {
				t.Errorf("%s: want %s containing %q%s", c.name, c.severity, c.contains, describe(got))
				break
			}
		}
	}
}

func TestSharedSegmentNotJudged(t *testing.T) {
	use := netPod("team-a", "a", "net")
	cases := map[string]struct{ manifest, contains string }{
		"malformed":                  {nad("team-a", "net", "", `{"type":`) + use, "not valid JSON"},
		"config on the node":         {nad("team-a", "net", "", "") + use, "file on the node"},
		"config is not a string":     {"apiVersion: k8s.cni.cncf.io/v1\nkind: NetworkAttachmentDefinition\nmetadata: {name: net, namespace: team-a}\nspec: {config: {type: macvlan}}\n", "not a string"},
		"spec is not a map":          {"apiVersion: k8s.cni.cncf.io/v1\nkind: NetworkAttachmentDefinition\nmetadata: {name: net, namespace: team-a}\nspec: [a]\n", "not a map"},
		"type is a number":           {nad("team-a", "net", "", `{"type":5}`), "not a string"},
		"plugin type is a number":    {nad("team-a", "net", "", `{"plugins":[{"type":5}]}`), "not a string"},
		"topology is a number":       {nad("team-a", "net", "", `{"type":"ovn-k8s-cni-overlay","topology":5}`), "not a string"},
		"resource name is a number":  {strings.Replace(nad("team-a", "net", "NAME", `{"type":"sriov","vlan":100}`), `"NAME"`, "5", 1), "not a string"},
		"annotation is a list":       {strings.Replace(netPod("team-a", "a", "net"), `: "net"}`, ": [net]}", 1), "annotation"},
		"no type":                    {nad("team-a", "net", "", `{"name":"x"}`), "no plugin type"},
		"empty plugin list":          {nad("team-a", "net", "", `{"plugins":[]}`), "no plugin type"},
		"plugins not a list":         {nad("team-a", "net", "", `{"plugins":{}}`), "not a list"},
		"wrong field type":           {nad("team-a", "net", "r", `{"type":"sriov","vlan":"100"}`), "cannot be read"},
		"sriov without a resource":   {nad("team-a", "net", "", `{"type":"sriov","vlan":100}`), "resourceName"},
		"bad pkey":                   {nad("team-a", "net", "r", `{"type":"ib-sriov","pkey":"12"}`), "pkey"},
		"master in the container":    {nad("team-a", "net", "", `{"type":"macvlan","master":"net1","linkInContainer":true}`), "inside the container"},
		"missing network":            {use, "not in the scanned objects"},
		"unreadable annotation":      {netPod("team-a", "a", `[{"name":`), "annotation"},
		"annotation object, no list": {netPod("team-a", "a", `{"name":"net"}`), "annotation"},
		"invalid short form":         {netPod("team-a", "a", "a/b/c"), "annotation"},
	}
	for name, c := range cases {
		if got := run(t, ruleSegment, c.manifest, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: must not be a finding%s", name, describe(got))
		}
		notes := secnetNotes(t, c.manifest, rules.Options{})
		if got := noteOf(notes, ruleSegment); !strings.Contains(got, c.contains) || !strings.Contains(got, "not judged") {
			t.Errorf("%s: want a note containing %q, got %q", name, c.contains, got)
		}
		// What cannot be read must not close an alert. In a cluster it stays a
		// note: any tenant can store such a config there.
		wrong := slices.Contains([]string{"malformed", "config is not a string", "spec is not a map", "plugins not a list",
			"type is a number", "plugin type is a number", "topology is a number", "wrong field type", "resource name is a number",
			"unreadable annotation", "annotation object, no list", "annotation is a list"}, name)
		if rules.Incomplete(notes) != wrong {
			t.Errorf("%s: incomplete = %v, want %v", name, !wrong, wrong)
		}
		if rules.Incomplete(secnetNotes(t, c.manifest, rules.Options{FromCluster: true})) {
			t.Errorf("%s: a tenant could keep a live scan incomplete", name)
		}
	}
}

func TestSharedSegmentFalseAlarms(t *testing.T) {
	cases := map[string]struct {
		manifest string
		opts     rules.Options
	}{
		"one tenant, several networks and pods": {nad("team-a", "n1", "", macvlan("ens1f0")) + nad("team-a", "n2", "", macvlan("ens1f0")) +
			netPod("team-a", "a", "n1,n2") + netPod("team-a", "b", "n1"), rules.Options{}},
		"shared network used by one tenant":  {nad("default", "net", "", macvlan("ens1f0")) + netPod("team-a", "a", "default/net"), rules.Options{}},
		"network in default nobody attaches": {nad("default", "net", "", macvlan("ens1f0")) + nad("team-a", "net", "", macvlan("ens1f0")), rules.Options{}},
		"platform networks only": {nad("kube-system", "net", "", macvlan("ens1f0")) + nad("team-a", "net", "", macvlan("ens1f0")) +
			netPod("kube-system", "p", "net"), rules.Options{}},
		"declared platform namespace": {pair("", macvlan("ens1f0"), "", macvlan("ens1f0")), rules.Options{PlatformNamespaces: []string{"team-b"}}},
		"outside the tenant patterns": {pair("", macvlan("ens1f0"), "", macvlan("ens1f0")), rules.Options{TenantNamespaces: []string{"team-a"}}},
		"finished pod": {nad("default", "net", "", macvlan("ens1f0")) + netPod("team-a", "a", "default/net") +
			"apiVersion: v1\nkind: Pod\nmetadata: {name: b, namespace: team-b, annotations: {k8s.v1.cni.cncf.io/networks: default/net}}\nspec: {containers: [{name: c}]}\nstatus: {phase: Succeeded}\n", rules.Options{FromCluster: true}},
		"attachment that multus refuses": {nad("team-a", "net", "", macvlan("ens1f0")) + netPod("team-b", "b", "team-a/net") +
			multusConfig("kube-system", `{"namespaceIsolation":true}`), rules.Options{FromCluster: true}},
		"pod without annotation": {"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team-a}\nspec: {containers: [{name: c}]}\n", rules.Options{}},
	}
	for name, c := range cases {
		if got := run(t, ruleSegment, c.manifest, c.opts); len(got) != 0 {
			t.Errorf("%s: unexpected%s", name, describe(got))
		}
	}
}

// A network published in a shared or platform namespace counts through the
// pods that attach it, and the finding names those tenants.
func TestSharedPublishedNetwork(t *testing.T) {
	for _, ns := range []string{"default", "kube-system"} {
		m := nad(ns, "storage", "", macvlan("ens1f0")) + netPod("team-a", "a", ns+"/storage") + netPod("team-b", "b", ns+"/storage")
		got := run(t, ruleSegment, m, rules.Options{})
		var affected []string
		for _, f := range got {
			if f.Namespace != ns || f.Name != "storage" {
				t.Errorf("%s: finding on the wrong object%s", ns, describe(got))
			}
			affected = append(affected, f.AffectedNamespace)
		}
		if strings.Join(affected, ",") != "team-a,team-b" {
			t.Errorf("%s: affected = %v%s", ns, affected, describe(got))
		}
	}
}

func TestVirtualFunctionSettings(t *testing.T) {
	cases := []struct {
		name, config string
		want         []string
	}{
		{"trust on", `{"type":"sriov","vlan":100,"trust":"on"}`, []string{"high"}},
		{"spoof check off", `{"type":"sriov","vlan":100,"spoofchk":"off"}`, []string{"medium"}},
		{"both", `{"type":"sriov","trust":"on","spoofchk":"off"}`, []string{"high", "medium"}},
		{"both safe", `{"type":"sriov","trust":"off","spoofchk":"on"}`, nil},
		{"unset", `{"type":"sriov"}`, nil},
		{"conflist", `{"plugins":[{"type":"sriov","trust":"on"},{"type":"rdma"}]}`, []string{"high"}},
		{"other plugin", `{"type":"macvlan","trust":"on"}`, nil},
	}
	for _, c := range cases {
		got := run(t, ruleVF, nad("team-a", "net", "r", c.config), rules.Options{})
		var sev []string
		for _, f := range got {
			sev = append(sev, f.Severity)
		}
		if strings.Join(sev, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: severities %v, want %v%s", c.name, sev, c.want, describe(got))
		}
	}
	// A platform network is judged only when a tenant attaches it.
	platform := nad("kube-system", "net", "r", `{"type":"sriov","trust":"on"}`)
	if got := run(t, ruleVF, platform, rules.Options{}); len(got) != 0 {
		t.Errorf("unattached platform network:%s", describe(got))
	}
	if got := run(t, ruleVF, platform+netPod("team-a", "a", "kube-system/net"), rules.Options{}); len(got) != 1 || got[0].AffectedNamespace != "team-a" {
		t.Errorf("attached platform network:%s", describe(got))
	}
}

func TestNoMultiNetworkPolicy(t *testing.T) {
	net := nad("team-a", "net", "", macvlan("ens1f0.101")) + netPod("team-a", "a", "net")
	cases := map[string]struct {
		manifest string
		want     int
	}{
		"no policy":                       {net, 1},
		"policy by short name":            {net + mnp("team-a", "deny", "net"), 0},
		"policy by full name in a list":   {net + mnp("team-a", "deny", "other, team-a/net"), 0},
		"policy in another namespace":     {net + mnp("team-b", "deny", "team-a/net"), 1},
		"policy for another network":      {net + mnp("team-a", "deny", "other"), 1},
		"infiniband is out of scope":      {nad("team-a", "net", "r", `{"type":"ib-sriov","pkey":"0x1"}`) + netPod("team-a", "a", "net"), 0},
		"unmodelled type is out of scope": {nad("team-a", "net", "", `{"type":"ovn-k8s-cni-overlay"}`) + netPod("team-a", "a", "net"), 0},
		"unattached network":              {nad("team-a", "net", "", macvlan("ens1f0")), 0},
	}
	for name, c := range cases {
		got := run(t, ruleNoMNP, c.manifest, rules.Options{})
		if len(got) != c.want {
			t.Errorf("%s: got %d, want %d%s", name, len(got), c.want, describe(got))
		}
	}
}

func TestSecondaryNetworkRulesNeedTheirKinds(t *testing.T) {
	m := pair("r", `{"type":"sriov","trust":"on"}`, "r", `{"type":"sriov"}`)
	wantNotCollected(t, ruleSegment, m, "NetworkAttachmentDefinition")
	wantNotCollected(t, ruleVF, m, "NetworkAttachmentDefinition")
	wantNotCollected(t, ruleNoMNP, m, "NetworkAttachmentDefinition")
	wantNotCollected(t, ruleNoMNP, m, "MultiNetworkPolicy")
	rs, _ := rules.Default()
	if !rules.NeedsClusterView(rs) {
		t.Error("the segment rules compare tenants and need a cluster view")
	}
}

func TestFabricDevicePaths(t *testing.T) {
	cases := []struct {
		path, severity, contains string
	}{
		{"/dev/infiniband", "high", "InfiniBand"},
		{"/dev/infiniband/umad0", "high", "InfiniBand"},
		{"/dev//infiniband/", "high", "InfiniBand"},
		{"/dev/ipmi0", "critical", "IPMI"},
		{"/dev/ipmi/0", "critical", "IPMI"},
		{"/dev/ipmidev/0", "critical", "IPMI"},
		{"/dev/nvidia-caps-imex-channels", "critical", "IMEX"},
		{"/dev/nvidia-caps-imex-channels/channel0", "critical", "IMEX"},
		{"/dev", "critical", "GPU device path"},
		{"/dev/shm", "", ""},
		{"/dev/infinibandx", "", ""},
		{"/dev/ipmitool.log", "", ""},
		{"/sys/class/infiniband", "", ""},
	}
	for _, c := range cases {
		m := fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team-a}\nspec: {containers: [{name: c}], volumes: [{name: v, hostPath: {path: %q}}]}\n", c.path)
		got := run(t, "GPW-008", m, rules.Options{})
		if c.severity == "" {
			if len(got) != 0 {
				t.Errorf("%s: unexpected%s", c.path, describe(got))
			}
			continue
		}
		if len(got) != 1 || got[0].Severity != c.severity || !strings.Contains(got[0].Message, c.contains) {
			t.Errorf("%s: want %s containing %q%s", c.path, c.severity, c.contains, describe(got))
		}
	}
}

// RDMA through a device plugin is the normal way. The pod asks for a
// resource and mounts nothing, and the shared RDMA plugin itself, in a
// platform namespace, is not reported.
func TestRDMADevicePluginIsNotFlagged(t *testing.T) {
	consumer := "apiVersion: v1\nkind: Pod\nmetadata: {name: train, namespace: team-a}\nspec:\n  containers:\n    - name: c\n      resources: {limits: {rdma/rdma_shared_device_a: 1}}\n"
	plugin := "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: rdma-shared-dp-ds, namespace: kube-system}\nspec: {template: {spec: {containers: [{name: c, securityContext: {privileged: true}}], volumes: [{name: devs, hostPath: {path: /dev/}}, {name: dp, hostPath: {path: /var/lib/kubelet/device-plugins}}]}}}\n"
	if got := run(t, "GPW-008", consumer+"---\n"+plugin, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("unexpected%s", describe(got))
	}
}

// Thousands of tenants on one segment must not cost quadratic time or output.
func TestSecondaryNetworkScale(t *testing.T) {
	const tenants = 3000
	var res []model.Resource
	meta := func(name, ns string, ann map[string]any) map[string]any {
		return map[string]any{"name": name, "namespace": ns, "annotations": ann}
	}
	mkNAD := func(ns, name string) model.Resource {
		return model.Resource{"apiVersion": "k8s.cni.cncf.io/v1", "kind": "NetworkAttachmentDefinition",
			"metadata": meta(name, ns, nil), "spec": map[string]any{"config": macvlan("ens1f0")}}
	}
	res = append(res, mkNAD("default", "published"))
	for i := 0; i < tenants; i++ {
		ns := fmt.Sprintf("t%d", i)
		res = append(res, mkNAD(ns, "own"))
		for j := 0; j < 4; j++ {
			res = append(res, model.Resource{"apiVersion": "v1", "kind": "Pod",
				"metadata": meta(fmt.Sprintf("p%d", j), ns, map[string]any{"k8s.v1.cni.cncf.io/networks": "own, default/published"}),
				"spec":     map[string]any{"containers": []any{map[string]any{"name": "c"}}}})
		}
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	costtest.Within(t, "evaluate", 20*time.Second, func() {
		for _, f := range rules.Evaluate(rs, res) {
			if f.RuleID == ruleSegment {
				n++
				if len(f.Message) > 600 {
					t.Fatalf("message grows with the tenant count: %d bytes", len(f.Message))
				}
			}
		}
	})
	// One per tenant network, and one per tenant for the published one.
	if n != 2*tenants {
		t.Errorf("findings = %d, want %d", n, 2*tenants)
	}
}
