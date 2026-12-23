// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Secondary networks (GPW-058 to GPW-061). Facts these checks rest on:
//
//   - Multus reads the annotation k8s.v1.cni.cncf.io/networks, as a comma
//     list of [namespace/]name[@interface] or as a JSON list, and resolves a
//     missing namespace to the pod's own (multus-cni pkg/k8sclient);
//   - namespaceIsolation is false by default. When true, a pod may still use
//     the namespaces in globalNamespaces, which is "default" when unset and
//     replaces it when set (multus-cni pkg/types/conf.go). The check is not
//     applied to the annotation v1.multus-cni.io/default-network;
//   - a config is a list only when it has no top level type (multus-cni
//     pkg/types LoadDelegateNetConf);
//   - an unqualified default-network is looked up in multusNamespace, which
//     is kube-system by default;
//   - sriov-cni turns spoof checking off for any non-empty value but "on";
//   - ib-kubernetes keeps the P_Key of a partition it manages in the NAD
//     annotation mellanox.infiniband.pkey, used with ibKubernetesEnabled;
//   - with a clusterNetwork set, every pod outside systemNamespaces
//     (kube-system when unset) also gets the defaultNetworks, each looked up
//     as a NetworkAttachmentDefinition in multusNamespace and then as a file
//     on the node (multus-cni pkg/k8sclient GetDefaultNetworks);
//   - an empty spec means the CNI configuration is a file on the node
//     (network-attachment-definition-client);
//   - macvlan and ipvlan use the default route interface without a master
//     (containernetworking/plugins), and only ipvlan takes the previous
//     plugin's interface in a chain; vlan requires a master; the keys of
//     sriov (vlan, trust,
//     spoofchk) and ib-sriov (pkey) are from those projects' types;
//   - a MultiNetworkPolicy applies to pods of its own namespace and names
//     networks in the policy-for annotation (multi-networkpolicy-iptables).
const (
	kindNetDef          = "NetworkAttachmentDefinition"
	kindMultiNetPolicy  = "MultiNetworkPolicy"
	cniAPIGroup         = "k8s.cni.cncf.io/"
	annNetworks         = "k8s.v1.cni.cncf.io/networks"
	annDefaultNetwork   = "v1.multus-cni.io/default-network"
	annResourceName     = "k8s.v1.cni.cncf.io/resourceName"
	annPolicyFor        = "k8s.v1.cni.cncf.io/policy-for"
	annIBPartitionKey   = "mellanox.infiniband.pkey"
	multusConfigMapName = "multus-daemon-config"
)

// SkipNotJudged marks what could not be judged and was not claimed. It
// does not make the scan incomplete.
const SkipNotJudged = "not-judged"

// SecondaryNetworkNotes lists what GPW-058 to GPW-061 did not judge and
// cannot turn into a finding about one object: CNI types that are not modeled,
// Multus settings that cannot be followed and networks without a namespace.
// The entries are Partial and the scan is not incomplete for them.
func SecondaryNetworkNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	sc := &scope{system: platformSystem(resources, o), platform: o.Platform,
		tenantPatterns: o.TenantNamespaces, declared: map[string]bool{}}
	for _, ns := range o.PlatformNamespaces {
		sc.declared[ns] = true
	}
	ix := sc.secnetIndex(resources)

	// Network notes, only for networks that tenants can use.
	byType := map[string]map[string]bool{}
	nameless := map[string]bool{}
	for key, d := range ix.defs {
		ns, name, _ := strings.Cut(key, "/")
		attachers := ix.attachers[key]
		if o.Explicit != "" && ns != o.Explicit && !attachers[o.Explicit] {
			continue
		}
		if ns == "" {
			nameless[name] = true
		} else if len(attachers) == 0 && !sc.workload(ns) {
			continue
		}
		for _, typ := range d.unmodeled {
			if byType[typ] == nil {
				byType[typ] = map[string]bool{}
			}
			byType[typ][strings.TrimPrefix(key, "/")] = true
		}
	}

	type gap struct {
		checks []string
		text   string
	}
	var gaps []gap
	if len(byType) > 0 {
		types := make([]string, 0, len(byType))
		for typ := range byType {
			types = append(types, typ)
		}
		sort.Strings(types)
		var parts []string
		for _, typ := range types {
			parts = append(parts, fmt.Sprintf("%s (%s)", typ, shortList(sortedKeys(byType[typ]))))
		}
		gaps = append(gaps, gap{[]string{"secnet-shared-segment", "secnet-vf", "secnet-no-policy"},
			"tenant isolation is not judged on networks of CNI types GPUWarden does not model: " + strings.Join(parts, ", ")})
	}
	if len(nameless) > 0 {
		gaps = append(gaps, gap{[]string{"secnet-shared-segment", "secnet-no-policy"},
			"networks with no namespace in the file, so tenants are not compared on them: " + shortList(sortedKeys(nameless))})
	}
	for _, text := range sortedKeys(ix.unreadableConfig) {
		gaps = append(gaps, gap{[]string{"secnet-cross-namespace", "secnet-shared-segment", "secnet-no-policy"},
			text + " cannot be read, so its isolation setting and default networks are not judged"})
	}
	for _, text := range sortedKeys(ix.unfollowed) {
		gaps = append(gaps, gap{[]string{"secnet-shared-segment", "secnet-vf", "secnet-no-policy"}, text})
	}

	var out []Skip
	for _, r := range rs {
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		for _, g := range gaps {
			if slices.Contains(g.checks, r.Check) {
				out = append(out, Skip{RuleID: r.ID, Reason: SkipNotJudged, Partial: true, Detail: g.text})
			}
		}
	}
	return out
}

// secnetChecks are the checks that compare networks and the pods that use
// them across namespaces.
var secnetChecks = map[string]bool{"secnet-shared-segment": true, "secnet-vf": true, "secnet-no-policy": true}

// segment is one thing that, as far as the objects say, puts the networks
// that name it on the same wire.
type segment struct {
	key, label string
	// tagged means the objects declare the same VLAN or partition key, not
	// only the same untagged interface.
	tagged bool
}

type netDef struct {
	problems  []string // why the config, or part of it, is not judged
	unmodeled []string // CNI types whose wiring is not worked out
	segments  []segment
	vfs       []virtualFunction
	ip        bool // carries IP traffic that a MultiNetworkPolicy could filter
}

func (d *netDef) problem(text string) {
	if !slices.Contains(d.problems, text) {
		d.problems = append(d.problems, text)
	}
}

// merge adds another definition of the same network. A scan of files cannot
// tell which of two is applied, so what either allows counts.
func (d *netDef) merge(o *netDef) {
	for _, p := range o.problems {
		d.problem(p)
	}
	d.unmodeled = append(d.unmodeled, o.unmodeled...)
	slices.Sort(d.unmodeled)
	d.unmodeled = slices.Compact(d.unmodeled)
	d.segments = append(d.segments, o.segments...)
	d.vfs = append(d.vfs, o.vfs...)
	d.ip = d.ip || o.ip
}

// chainPlugins change an interface another plugin made and put no pod on a
// wire (containernetworking/plugins plugins/meta, openshift/route-override-cni).
var chainPlugins = map[string]bool{"tuning": true, "bandwidth": true, "portmap": true,
	"firewall": true, "sbr": true, "vrf": true, "route-override": true}

// cniKeys are the keys read from the configuration of each modeled type. A
// plugin ignores the others, whatever they hold.
var cniKeys = map[string][]string{
	"macvlan":  {"master", "linkInContainer"},
	"ipvlan":   {"master", "linkInContainer"},
	"vlan":     {"master", "vlanId", "linkInContainer"},
	"sriov":    {"vlan", "trust", "spoofchk", "ipam"},
	"ib-sriov": {"pkey", "ibKubernetesEnabled"},
	"ipoib":    {"master"},
}

func decodePlugin(body json.RawMessage, keys []string) (p cniPlugin, ok bool) {
	var all map[string]json.RawMessage
	if json.Unmarshal(body, &all) != nil {
		return p, false
	}
	for k := range all {
		// encoding/json, which the plugins use, matches keys without case.
		if !slices.ContainsFunc(keys, func(want string) bool { return strings.EqualFold(k, want) }) {
			delete(all, k)
		}
	}
	read, err := json.Marshal(all)
	return p, err == nil && json.Unmarshal(read, &p) == nil
}

type virtualFunction struct{ trust, spoofChk string }

type netRef struct{ ns, name string }

func (r netRef) key() string { return r.ns + "/" + r.name }

var netNamePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// parseNetworks reads a Multus network selection annotation the way Multus
// does. defaultNS is used for entries without a namespace. ok is false when
// Multus would refuse the value.
func parseNetworks(value, defaultNS string) (refs []netRef, ok bool) {
	if value == "" {
		return nil, true
	}
	if strings.ContainsAny(value, "[{\"") {
		var list []struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		}
		if json.Unmarshal([]byte(value), &list) != nil {
			return nil, false
		}
		for _, e := range list {
			if e.Name == "" {
				return nil, false
			}
			if e.Namespace == "" {
				e.Namespace = defaultNS
			}
			refs = append(refs, netRef{e.Namespace, e.Name})
		}
		return refs, true
	}
	for _, item := range strings.Split(value, ",") {
		parts := strings.Split(strings.TrimSpace(item), "/")
		ns, name := defaultNS, parts[len(parts)-1]
		switch len(parts) {
		case 1:
		case 2:
			if p := strings.TrimSpace(parts[0]); p != "" {
				if !netNamePattern.MatchString(p) {
					return nil, false
				}
				ns = p
			}
		default:
			return nil, false
		}
		name, _, _ = strings.Cut(name, "@")
		name = strings.TrimSpace(name)
		if !netNamePattern.MatchString(name) {
			return nil, false
		}
		refs = append(refs, netRef{ns, name})
	}
	return refs, true
}

// podNetRefs is what one pod or workload template asks Multus for.
type podNetRefs struct {
	extra      []netRef // from the networks annotation
	primary    []netRef // from the default-network annotation
	byDefault  []netRef // from the defaultNetworks of the Multus ConfigMap
	unreadable []string // annotations Multus would refuse
}

// attached returns every network Multus would attach to a pod of podNS, once.
// Isolation applies to the networks annotation and not to the default network.
func (p podNetRefs) attached(ix *secnetIndex, podNS string) []netRef {
	seen := map[netRef]bool{}
	var out []netRef
	add := func(r netRef) {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	for _, r := range p.extra {
		if !ix.refused(podNS, r) {
			add(r)
		}
	}
	for _, r := range slices.Concat(p.primary, p.byDefault) {
		add(r)
	}
	return out
}

func templateAnnotations(res model.Resource) map[string]any {
	switch res.Kind() {
	case "Pod":
		return model.Map(res, "metadata", "annotations")
	case "CronJob":
		return model.Map(res, "spec", "jobTemplate", "spec", "template", "metadata", "annotations")
	}
	return model.Map(res, "spec", "template", "metadata", "annotations")
}

// finished reports whether a pod or Job has run to its end. Other workloads
// have no end, whatever their status says.
func finished(res model.Resource) bool {
	if res.Kind() == "Pod" {
		p := model.Str(res, "status", "phase")
		return p == "Succeeded" || p == "Failed"
	}
	if res.Kind() != "Job" {
		return false
	}
	for _, c := range model.Slice(res, "status", "conditions") {
		if t := model.Str(c, "type"); (t == "Complete" || t == "Failed") && model.Str(c, "status") == "True" {
			return true
		}
	}
	return false
}

// networksOf reads what Multus would attach to a tenant workload. Finished workloads and host network pods have no attachments.
func (sc *scope) networksOf(res model.Resource, ix *secnetIndex) (podNetRefs, bool) {
	var out podNetRefs
	spec, ok := model.PodSpec(res)
	if !ok || !sc.workload(res.Namespace()) || model.Bool(spec, "hostNetwork") {
		return out, false
	}
	if finished(res) {
		return out, false
	}
	for _, d := range ix.defaults {
		if !slices.Contains(d.exempt, res.Namespace()) {
			out.byDefault = append(out.byDefault, d.ref)
		}
	}
	ann := templateAnnotations(res)
	for _, key := range []string{annNetworks, annDefaultNetwork} {
		raw, set := ann[key]
		if !set {
			continue
		}
		text, isText := raw.(string)
		// An unqualified default network lives in the Multus namespace.
		def := res.Namespace()
		if key == annDefaultNetwork {
			def = ix.multusNS
		}
		refs, parsed := parseNetworks(text, def)
		if !isText || !parsed {
			out.unreadable = append(out.unreadable, key)
			continue
		}
		if key == annDefaultNetwork {
			out.primary = refs
		} else {
			out.extra = refs
		}
	}
	return out, len(out.extra)+len(out.primary)+len(out.byDefault)+len(out.unreadable) > 0
}

type cniPlugin struct {
	Type   string `json:"type"`
	Master string `json:"master"`
	Vlan   *int   `json:"vlan"`
	VlanID int    `json:"vlanId"`
	IPAM   struct {
		Type string `json:"type"`
	} `json:"ipam"`
	PKey         string `json:"pkey"`
	Trust        string `json:"trust"`
	SpoofChk     string `json:"spoofchk"`
	InContainer  bool   `json:"linkInContainer"`
	IBKubernetes bool   `json:"ibKubernetesEnabled"`
}

// parseNetDef reads the CNI configuration of a NetworkAttachmentDefinition.
// macvlan, ipvlan, vlan, sriov, ib-sriov and ipoib are modeled.
func parseNetDef(res model.Resource) *netDef {
	d := &netDef{}
	raw, set := model.Map(res, "spec")["config"]
	text, isText := raw.(string)
	switch {
	case set && raw != nil && !isText:
		d.problem("spec.config is not a string")
		return d
	case text == "":
		d.problem("there is no spec.config, so the configuration is a file on the node")
		return d
	}
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &top) != nil || top == nil {
		d.problem("spec.config is not valid JSON")
		return d
	}
	var head struct {
		Type    string          `json:"type"`
		Plugins json.RawMessage `json:"plugins"`
	}
	if json.Unmarshal([]byte(text), &head) != nil {
		d.problem("the type field of spec.config is not a string")
		return d
	}
	var plugins []json.RawMessage
	switch {
	case head.Type != "": // one plugin, whatever else the object holds
		plugins = []json.RawMessage{json.RawMessage(text)}
	case head.Plugins != nil:
		if json.Unmarshal(head.Plugins, &plugins) != nil {
			d.problem("the plugins field of spec.config is not a list")
			return d
		}
	}
	if len(plugins) == 0 {
		d.problem("spec.config names no plugin type")
		return d
	}
	ann := model.Map(res, "metadata", "annotations")
	resource, _ := ann[annResourceName].(string)
	partition, _ := ann[annIBPartitionKey].(string)
	for i, body := range plugins {
		var head struct {
			Type     string          `json:"type"`
			Topology json.RawMessage `json:"topology"`
		}
		if json.Unmarshal(body, &head) != nil || head.Type == "" {
			d.problem("spec.config names no plugin type")
			continue
		}
		keys, modeled := cniKeys[head.Type]
		if !modeled {
			var topology string
			_ = json.Unmarshal(head.Topology, &topology)
			switch {
			case chainPlugins[head.Type] || head.Type == "loopback":
			case head.Type == "ovn-k8s-cni-overlay" && head.Topology == nil: // the cluster network
			case head.Type == "ovn-k8s-cni-overlay" && topology != "":
				d.unmodeled = append(d.unmodeled, head.Type+" "+topology)
			default:
				d.unmodeled = append(d.unmodeled, head.Type)
			}
			continue
		}
		p, ok := decodePlugin(body, keys)
		if !ok {
			d.problem("the " + head.Type + " configuration cannot be read (a field has the wrong type)")
			continue
		}
		p.Type = head.Type
		if p.Type == "ib-sriov" && p.IBKubernetes && partition != "" {
			p.PKey = partition
		}
		d.add(p, resource, i == 0)
	}
	return d
}

func (d *netDef) add(p cniPlugin, resource string, first bool) {
	switch p.Type {
	case "macvlan", "ipvlan":
		d.ip = true
		switch {
		case p.InContainer:
			d.problem("the master interface is inside the container")
		case p.Master == "" && p.Type == "ipvlan" && !first:
			d.problem("the master interface comes from the previous plugin")
		case p.Master == "":
			d.segments = append(d.segments, segment{key: "host|", label: "macvlan or ipvlan on the host's default route interface"})
		default:
			d.segments = append(d.segments, segment{key: "host|" + p.Master, label: "macvlan or ipvlan on host interface " + p.Master})
		}
	case "vlan":
		switch {
		case p.InContainer:
			d.problem("the master interface is inside the container")
		case p.Master == "":
			d.problem("the vlan network names no master interface")
		default:
			d.segments = append(d.segments, segment{key: fmt.Sprintf("vlan|%s|%d", p.Master, p.VlanID),
				label: fmt.Sprintf("VLAN %d on host interface %s", p.VlanID, p.Master), tagged: p.VlanID != 0})
		}
	case "sriov":
		// Without IPAM (RDMA only, DPDK) there is no address to filter on.
		d.ip = d.ip || p.IPAM.Type != ""
		d.vfs = append(d.vfs, virtualFunction{trust: p.Trust, spoofChk: p.SpoofChk})
		switch {
		case resource == "":
			d.problem("the SR-IOV network has no " + annResourceName + " annotation")
		case p.Vlan == nil || *p.Vlan == 0:
			d.segments = append(d.segments, segment{key: "sriov|" + resource + "|0", label: "SR-IOV resource " + resource + " without a VLAN"})
		default:
			d.segments = append(d.segments, segment{key: fmt.Sprintf("sriov|%s|%d", resource, *p.Vlan),
				label: fmt.Sprintf("SR-IOV resource %s with VLAN %d", resource, *p.Vlan), tagged: true})
		}
	case "ib-sriov":
		key, ok := partitionKey(p.PKey)
		switch {
		case !ok:
			d.problem("the pkey is not a partition key such as 0x8001")
		case key == defaultPartition:
			d.segments = append(d.segments, segment{key: "ib|default", label: "InfiniBand default partition (no pkey, or 0x7fff)"})
		default:
			d.segments = append(d.segments, segment{key: fmt.Sprintf("ib|%#x", key), label: fmt.Sprintf("InfiniBand partition %#x", key), tagged: true})
		}
	case "ipoib":
		if p.Master == "" {
			d.problem("the IPoIB network names no master interface")
			return
		}
		d.segments = append(d.segments, segment{key: "ipoib|" + p.Master, label: "IPoIB on host interface " + p.Master})
	}
}

func partitionKey(s string) (uint64, bool) {
	if s == "" {
		return defaultPartition, true
	}
	hex, ok := strings.CutPrefix(strings.ToLower(s), "0x")
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseUint(hex, 16, 16)
	if err != nil || v&defaultPartition == 0 {
		return 0, false
	}
	return v & defaultPartition, true
}

type isolationState int

const (
	isolationUnknown isolationState = iota
	isolationOff
	isolationOn
)

type secnetIndex struct {
	isolation isolationState
	// configFrom names the ConfigMap the isolation setting comes from.
	configFrom string
	// shared namespaces publish networks to every pod.
	shared map[string]bool
	defs   map[string]*netDef
	// defaults are the networks Multus adds to every pod by itself.
	defaults []defaultNet
	// unreadableConfig and unfollowed hold what of the Multus ConfigMaps
	// cannot be judged.
	unreadableConfig map[string]bool
	unfollowed       map[string]bool
	// reported keeps two definitions of a network from saying the same twice.
	reported  map[string]bool
	attachers map[string]map[string]bool // network -> tenant namespaces
	members   map[string]map[string]bool // segment -> tenant namespaces
	summary   map[string]string          // segment -> "3 tenant namespaces (a, b, c)"
	// attachedSegments holds, per segment, the tenants that attach it with a
	// pod or template, not only define a network for it.
	attachedSegments map[string]map[string]bool
	multusNS         string
	policies         map[string][]model.Resource     // "pod namespace|network"
	uncovered        map[string]map[string]*podCount // network -> pod namespace
}

// defaultNet is one of the defaultNetworks of a Multus ConfigMap.
type defaultNet struct {
	ref    netRef
	exempt []string // its systemNamespaces
}

// first reports whether check has not yet spoken about the network.
func (ix *secnetIndex) first(check string, res model.Resource) bool {
	key := check + "|" + res.Namespace() + "/" + res.Name()
	said := ix.reported[key]
	ix.reported[key] = true
	return !said
}

type podCount struct{ pods, templates int }

func (c podCount) String() string {
	n, what := c.pods, "pod"
	if n == 0 {
		n, what = c.templates, "workload template"
	}
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// covers reports whether the policies of a namespace that name the network
// filter what reaches the pod. Policies add up, so one selected policy that
// allows every source leaves it open.
func covers(policies []model.Resource, labels map[string]string) bool {
	filtered := false
	for _, p := range policies {
		if in, _ := policyTypes(p); !in || !selectorMatches(model.Map(p, "spec", "podSelector"), labels) {
			continue
		}
		if ingressAllowAll(p) {
			return false
		}
		filtered = true
	}
	return filtered
}

func templateLabelSet(res model.Resource) map[string]string {
	meta := model.Map(res, "spec", "template", "metadata", "labels")
	switch res.Kind() {
	case "Pod":
		meta = model.Map(res, "metadata", "labels")
	case "CronJob":
		meta = model.Map(res, "spec", "jobTemplate", "spec", "template", "metadata", "labels")
	}
	out := make(map[string]string, len(meta))
	for k, v := range meta {
		out[k] = fmt.Sprint(v)
	}
	return out
}

// refused reports whether Multus keeps a pod of podNS from the network.
func (ix *secnetIndex) refused(podNS string, r netRef) bool {
	return ix.isolation == isolationOn && r.ns != podNS && !ix.shared[r.ns]
}

// multusConfig is what is read from a daemon-config.json.
type multusConfig struct {
	NamespaceIsolation bool     `json:"namespaceIsolation"`
	GlobalNamespaces   string   `json:"globalNamespaces"`
	MultusNamespace    string   `json:"multusNamespace"`
	ClusterNetwork     string   `json:"clusterNetwork"`
	DefaultNetworks    []string `json:"defaultNetworks"`
	SystemNamespaces   []string `json:"systemNamespaces"`
}

type readConfig struct {
	multusConfig
	from string
}

// readMultusConfig takes the settings from the thick plugin's ConfigMaps. Only
// platform namespaces, found or declared, count: a tenant can create a
// ConfigMap of that name in its own. Isolation that any of them leaves off is
// off, and one that cannot be read makes it unknown.
func (ix *secnetIndex) readMultusConfig(all []model.Resource, sc *scope) []readConfig {
	ix.shared = map[string]bool{"default": true}
	ix.multusNS = "kube-system"
	var read []readConfig
	for _, cm := range sc.ofKind(all, "ConfigMap") {
		if cm.Name() != multusConfigMapName || !(sc.system(cm.Namespace()) || sc.declared[cm.Namespace()]) {
			continue
		}
		c := readConfig{from: "ConfigMap " + cm.Namespace() + "/" + cm.Name()}
		text, _ := model.Map(cm, "data")["daemon-config.json"].(string)
		if json.Unmarshal([]byte(text), &c.multusConfig) != nil {
			ix.unreadableConfig[c.from] = true
			continue
		}
		read = append(read, c)
		if c.MultusNamespace != "" {
			ix.multusNS = c.MultusNamespace
		}
	}
	off := slices.IndexFunc(read, func(c readConfig) bool { return !c.NamespaceIsolation })
	switch {
	case len(ix.unreadableConfig) > 0 || len(read) == 0:
	case off >= 0:
		ix.isolation, ix.configFrom = isolationOff, read[off].from
	default:
		last := read[len(read)-1]
		ix.isolation, ix.configFrom = isolationOn, last.from
		if last.GlobalNamespaces != "" {
			ix.shared = map[string]bool{}
			for _, ns := range strings.Split(last.GlobalNamespaces, ",") {
				ix.shared[strings.TrimSpace(ns)] = true
			}
		}
	}
	return read
}

// followDefaultNetworks finds the definitions behind defaultNetworks and notes
// the ones it cannot follow.
func (ix *secnetIndex) followDefaultNetworks(configs []readConfig) {
	for _, c := range configs {
		if len(c.DefaultNetworks) == 0 {
			continue
		}
		if c.ClusterNetwork == "" {
			ix.unfollowed[c.from+" sets defaultNetworks without a clusterNetwork, so whether Multus attaches them is not judged"] = true
			continue
		}
		exempt := c.SystemNamespaces
		if exempt == nil {
			exempt = []string{"kube-system"}
		}
		ns := c.MultusNamespace
		if ns == "" {
			ns = "kube-system"
		}
		var missing []string
		for _, name := range c.DefaultNetworks {
			ref := netRef{ns, name}
			if ix.defs[ref.key()] == nil {
				missing = append(missing, fmt.Sprintf("%.80q", name))
				continue
			}
			ix.defaults = append(ix.defaults, defaultNet{ref, exempt})
		}
		if len(missing) > 0 {
			ix.unfollowed[fmt.Sprintf("%s attaches default networks that are not in the scanned objects (a file on the node, or not read), so they are not judged: %s",
				c.from, shortList(missing))] = true
		}
	}
}

func (sc *scope) secnetIndex(all []model.Resource) *secnetIndex {
	if sc.secnet != nil {
		return sc.secnet
	}
	ix := &secnetIndex{defs: map[string]*netDef{}, attachers: map[string]map[string]bool{},
		members: map[string]map[string]bool{}, attachedSegments: map[string]map[string]bool{}, summary: map[string]string{},
		policies: map[string][]model.Resource{}, uncovered: map[string]map[string]*podCount{},
		unreadableConfig: map[string]bool{}, unfollowed: map[string]bool{}, reported: map[string]bool{}}
	sc.secnet = ix
	configs := ix.readMultusConfig(all, sc)
	add := func(m map[string]map[string]bool, key, ns string) {
		if m[key] == nil {
			m[key] = map[string]bool{}
		}
		m[key][ns] = true
	}
	for _, r := range sc.ofKind(all, kindNetDef) {
		if strings.HasPrefix(r.APIVersion(), cniAPIGroup) {
			key := r.Namespace() + "/" + r.Name()
			if d := ix.defs[key]; d != nil {
				d.merge(parseNetDef(r))
			} else {
				ix.defs[key] = parseNetDef(r)
			}
		}
	}
	ix.followDefaultNetworks(configs)
	for _, p := range sc.ofKind(all, kindMultiNetPolicy) {
		if !strings.HasPrefix(p.APIVersion(), cniAPIGroup) {
			continue
		}
		list, _ := model.Map(p, "metadata", "annotations")[annPolicyFor].(string)
		for _, n := range strings.Split(strings.ReplaceAll(list, " ", ""), ",") {
			if !strings.Contains(n, "/") {
				n = p.Namespace() + "/" + n
			}
			key := p.Namespace() + "|" + n
			ix.policies[key] = append(ix.policies[key], p)
		}
	}
	for _, r := range all {
		refs, ok := sc.networksOf(r, ix)
		if !ok {
			continue
		}
		ns := r.Namespace()
		var labels map[string]string
		for _, ref := range refs.attached(ix, ns) {
			key := ref.key()
			add(ix.attachers, key, ns)
			d := ix.defs[key]
			if d == nil || !d.ip {
				continue
			}
			if labels == nil {
				labels = templateLabelSet(r)
			}
			if covers(ix.policies[ns+"|"+key], labels) {
				continue
			}
			if ix.uncovered[key] == nil {
				ix.uncovered[key] = map[string]*podCount{}
			}
			if ix.uncovered[key][ns] == nil {
				ix.uncovered[key][ns] = &podCount{}
			}
			if r.Kind() == "Pod" {
				ix.uncovered[key][ns].pods++
			} else {
				ix.uncovered[key][ns].templates++
			}
		}
	}
	for key, d := range ix.defs {
		defNS, _, _ := strings.Cut(key, "/")
		for _, s := range d.segments {
			// A tenant can attach what is defined in its own namespace. A
			// network in a shared namespace counts only through its pods.
			if sc.workload(defNS) && !ix.shared[defNS] {
				add(ix.members, s.key, defNS)
			}
			for ns := range ix.attachers[key] {
				add(ix.members, s.key, ns)
				add(ix.attachedSegments, s.key, ns)
			}
		}
	}
	for key, set := range ix.members {
		if len(set) < 2 {
			continue
		}
		verb := "define or attach networks for"
		switch attached := len(ix.attachedSegments[key]); {
		case attached == 0:
			verb = "define networks for"
		case attached > 1:
			verb = "put"
		}
		ix.summary[key] = fmt.Sprintf("%s %d tenant namespaces (%s)", verb, len(set), shortList(sortedKeys(set)))
	}
	return ix
}

// tenantNetDef returns the parsed network of res when tenants can use it: it
// sits in a tenant namespace, or a tenant pod attaches it.
func (sc *scope) tenantNetDef(res model.Resource, all []model.Resource) (*netDef, []string) {
	if res.Kind() != kindNetDef {
		return nil, nil
	}
	ix := sc.secnetIndex(all)
	key := res.Namespace() + "/" + res.Name()
	others := false
	for ns := range ix.attachers[key] {
		others = others || ns != res.Namespace()
	}
	// A network with no namespace, as files often have it, may be applied to
	// any tenant's.
	if len(ix.attachers[key]) == 0 && !sc.workload(res.Namespace()) && res.Namespace() != "" {
		return nil, nil
	}
	// Only when another namespace attaches the network does a finding need to
	// name the tenants: otherwise the object's own namespace says it.
	if !others {
		return ix.defs[key], nil
	}
	affected := sortedKeys(ix.attachers[key])
	if sc.workload(res.Namespace()) && !ix.shared[res.Namespace()] {
		affected = append(affected, res.Namespace())
	}
	return ix.defs[key], affected
}

// checkCrossNamespaceNetwork (GPW-058) flags a tenant pod that attaches a
// network defined in another tenant's namespace.
func checkCrossNamespaceNetwork(res model.Resource, all []model.Resource, sc *scope) []string {
	ix := sc.secnetIndex(all)
	refs, ok := sc.networksOf(res, ix)
	if !ok {
		return nil
	}
	foreign := func(r netRef) bool {
		return r.ns != res.Namespace() && sc.workload(r.ns) && !ix.shared[r.ns]
	}
	var out []string
	seen := map[netRef]bool{}
	for _, r := range refs.extra {
		if !foreign(r) || seen[r] {
			continue
		}
		seen[r] = true
		msg := fmt.Sprintf("pod attaches network %s, defined in another tenant's namespace", r.key())
		switch ix.isolation {
		case isolationOn:
			out = append(out, sc.severity(fmt.Sprintf("%s; %s turns namespaceIsolation on, so Multus should refuse the pod", msg, ix.configFrom), "low"))
		case isolationOff:
			out = append(out, fmt.Sprintf("%s; %s leaves namespaceIsolation off, so Multus allows it", msg, ix.configFrom))
		default:
			why := ""
			if len(ix.unreadableConfig) > 0 {
				why = " (" + shortList(sortedKeys(ix.unreadableConfig)) + " cannot be read)"
			}
			out = append(out, msg+"; the scan cannot see the Multus namespaceIsolation setting"+why+", which is off by default. If it is on, Multus refuses this pod")
		}
	}
	for _, r := range refs.primary {
		if foreign(r) {
			out = append(out, fmt.Sprintf("pod takes its default network from %s (annotation %s), in another tenant's namespace; Multus namespaceIsolation does not cover this annotation",
				r.key(), annDefaultNetwork))
		}
	}
	return out
}

// checkSharedSegment (GPW-059) flags networks that, going by the Kubernetes
// objects, put several tenants on one segment, and says what it cannot judge.
func checkSharedSegment(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != kindNetDef {
		return sc.unjudgedAttachments(res, all)
	}
	d, affected := sc.tenantNetDef(res, all)
	if d == nil {
		return nil
	}
	ix := sc.secnetIndex(all)
	if !ix.first("secnet-shared-segment", res) {
		return nil
	}
	var out []string
	for _, p := range d.problems {
		out = append(out, sc.affects(sc.severity("tenant isolation on this network is not judged: "+p, "low"), affected...))
	}
	// A network in a shared namespace that no tenant attaches adds nobody to
	// a segment.
	if ix.shared[res.Namespace()] && len(ix.attachers[res.Namespace()+"/"+res.Name()]) == 0 {
		return out
	}
	seen := map[string]bool{}
	for _, s := range d.segments {
		who, several := ix.summary[s.key]
		if !several || seen[s.key] {
			continue
		}
		seen[s.key] = true
		msg := fmt.Sprintf("%s: the Kubernetes objects %s on this segment. They do not show switch port VLANs, an overlay on a DPU or subnet manager partitions, so confirm on the fabric whether these tenants can reach each other",
			s.label, who)
		if s.tagged {
			msg = sc.severity(msg, "high")
		}
		out = append(out, sc.affects(msg, affected...))
	}
	return out
}

// unjudgedAttachments reports the attachments of a tenant pod that no rule
// can look into, so they do not pass for clean.
func (sc *scope) unjudgedAttachments(res model.Resource, all []model.Resource) []string {
	ix := sc.secnetIndex(all)
	refs, ok := sc.networksOf(res, ix)
	if !ok {
		return nil
	}
	var out []string
	for _, key := range refs.unreadable {
		out = append(out, sc.severity(fmt.Sprintf("annotation %s cannot be read, so the networks it names are not judged", key), "low"))
	}
	for _, r := range refs.attached(ix, res.Namespace()) {
		if ix.defs[r.key()] == nil {
			out = append(out, sc.severity(fmt.Sprintf("network %s is not in the scanned objects, so tenant isolation on it is not judged", r.key()), "low"))
		}
	}
	return out
}

// checkVirtualFunction (GPW-060) flags SR-IOV networks that give tenants a
// trusted virtual function or one without spoof checking.
func checkVirtualFunction(res model.Resource, all []model.Resource, sc *scope) []string {
	d, affected := sc.tenantNetDef(res, all)
	if d == nil || !sc.secnetIndex(all).first("secnet-vf", res) {
		return nil
	}
	var out []string
	seen := map[virtualFunction]bool{}
	trusted := false
	for _, vf := range d.vfs {
		if seen[vf] {
			continue
		}
		seen[vf] = true
		if vf.trust == "on" && !trusted {
			trusted = true
			out = append(out, sc.affects("SR-IOV network sets trust on: a tenant's virtual function may enter promiscuous mode and change its MAC address", affected...))
		}
		if vf.spoofChk != "" && vf.spoofChk != "on" {
			msg := fmt.Sprintf("SR-IOV network sets spoofchk to %.20q, which sriov-cni treats as off: a tenant can send frames with any source MAC address", vf.spoofChk)
			out = append(out, sc.affects(sc.severity(msg, "medium"), affected...))
		}
	}
	return out
}

// checkNoMultiNetworkPolicy (GPW-061) flags an IP secondary network that the
// pods of a tenant namespace attach without a MultiNetworkPolicy filtering
// them. It reports once per network and namespace, on the network.
func checkNoMultiNetworkPolicy(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != kindNetDef {
		return nil
	}
	key := res.Namespace() + "/" + res.Name()
	ix := sc.secnetIndex(all)
	byNS := ix.uncovered[key]
	if !ix.first("secnet-no-policy", res) {
		return nil
	}
	namespaces := make([]string, 0, len(byNS))
	for ns := range byNS {
		namespaces = append(namespaces, ns)
	}
	sort.Strings(namespaces)
	var out []string
	for _, ns := range namespaces {
		msg := fmt.Sprintf("network %s has no MultiNetworkPolicy that limits ingress for %s attaching it in namespace %s; NetworkPolicy does not filter secondary interfaces",
			key, *byNS[ns], ns)
		out = append(out, sc.affects(msg, ns))
	}
	return out
}

// secnetAnchors returns the networks in platform namespaces that tenant pods
// attach. They are not targets for other rules, but the tenants use them.
func secnetAnchors(resources []model.Resource, opts Options, sc *scope) []model.Resource {
	isSystem := systemFilter(resources, opts)
	ix := sc.secnetIndex(resources)
	var out []model.Resource
	for _, r := range sc.ofKind(resources, kindNetDef) {
		if isSystem(r.Namespace()) && len(ix.attachers[r.Namespace()+"/"+r.Name()]) > 0 {
			out = append(out, r)
		}
	}
	return out
}
