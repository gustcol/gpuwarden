// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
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
//   - an empty spec means the CNI configuration is a file on the node
//     (network-attachment-definition-client);
//   - macvlan and ipvlan use the default route interface without a master
//     (containernetworking/plugins); the keys of sriov (vlan, trust,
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
	multusConfigMapName = "multus-daemon-config"
)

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
	problem  string // why the config, or part of it, is not judged
	segments []segment
	vfs      []virtualFunction
	ip       bool // carries IP traffic that a MultiNetworkPolicy could filter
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
	unreadable []string // annotations Multus would refuse
}

// all returns every referenced network once.
func (p podNetRefs) all() []netRef {
	seen := map[netRef]bool{}
	var out []netRef
	for _, r := range append(append([]netRef(nil), p.extra...), p.primary...) {
		if !seen[r] && r.ns != "" {
			seen[r] = true
			out = append(out, r)
		}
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

// networksOf reads the network annotations of a tenant workload that Multus
// would act on. Finished pods and host network pods have no attachments.
func (sc *scope) networksOf(res model.Resource) (podNetRefs, bool) {
	var out podNetRefs
	spec, ok := model.PodSpec(res)
	if !ok || !sc.workload(res.Namespace()) || model.Bool(spec, "hostNetwork") {
		return out, false
	}
	if p := model.Str(res, "status", "phase"); p == "Succeeded" || p == "Failed" {
		return out, false
	}
	ann := templateAnnotations(res)
	for _, key := range []string{annNetworks, annDefaultNetwork} {
		raw, set := ann[key]
		if !set {
			continue
		}
		text, isText := raw.(string)
		// An unqualified default network lives in the Multus namespace,
		// which belongs to the platform, so it stays without a namespace.
		def := res.Namespace()
		if key == annDefaultNetwork {
			def = ""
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
	return out, len(out.extra)+len(out.primary)+len(out.unreadable) > 0
}

type cniPlugin struct {
	Type        string `json:"type"`
	Master      string `json:"master"`
	Vlan        *int   `json:"vlan"`
	PKey        string `json:"pkey"`
	Trust       string `json:"trust"`
	SpoofChk    string `json:"spoofchk"`
	InContainer bool   `json:"linkInContainer"`
}

// parseNetDef reads the CNI configuration of a NetworkAttachmentDefinition.
// Only macvlan, ipvlan, sriov, ib-sriov and ipoib are modeled.
func parseNetDef(res model.Resource) *netDef {
	d := &netDef{}
	raw, set := model.Map(res, "spec")["config"]
	text, isText := raw.(string)
	switch {
	case set && raw != nil && !isText:
		d.problem = "spec.config is not a string"
		return d
	case text == "":
		d.problem = "there is no spec.config, so the configuration is a file on the node"
		return d
	}
	var top map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &top) != nil || top == nil {
		d.problem = "spec.config is not valid JSON"
		return d
	}
	plugins := []json.RawMessage{json.RawMessage(text)}
	if list, ok := top["plugins"]; ok {
		plugins = nil
		if json.Unmarshal(list, &plugins) != nil {
			d.problem = "the plugins field of spec.config is not a list"
			return d
		}
	}
	if len(plugins) == 0 {
		d.problem = "spec.config names no plugin type"
		return d
	}
	resource, _ := model.Map(res, "metadata", "annotations")[annResourceName].(string)
	for i, body := range plugins {
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(body, &head) != nil || head.Type == "" {
			d.problem = "spec.config names no plugin type"
			continue
		}
		switch head.Type {
		case "macvlan", "ipvlan", "sriov", "ib-sriov", "ipoib":
		default:
			continue
		}
		var p cniPlugin
		if json.Unmarshal(body, &p) != nil {
			d.problem = "the " + head.Type + " configuration cannot be read (a field has the wrong type)"
			continue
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
			d.problem = "the master interface is inside the container"
		case p.Master == "" && !first:
			d.problem = "the master interface comes from the previous plugin"
		case p.Master == "":
			d.segments = append(d.segments, segment{key: "host|", label: "macvlan or ipvlan on the host's default route interface"})
		default:
			d.segments = append(d.segments, segment{key: "host|" + p.Master, label: "macvlan or ipvlan on host interface " + p.Master})
		}
	case "sriov":
		d.ip = true
		d.vfs = append(d.vfs, virtualFunction{trust: p.Trust, spoofChk: p.SpoofChk})
		switch {
		case resource == "":
			d.problem = "the SR-IOV network has no " + annResourceName + " annotation"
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
			d.problem = "the pkey is not a partition key such as 0x8001"
		case key == defaultPartition:
			d.segments = append(d.segments, segment{key: "ib|default", label: "InfiniBand default partition (no pkey, or 0x7fff)"})
		default:
			d.segments = append(d.segments, segment{key: fmt.Sprintf("ib|%#x", key), label: fmt.Sprintf("InfiniBand partition %#x", key), tagged: true})
		}
	case "ipoib":
		if p.Master == "" {
			d.problem = "the IPoIB network names no master interface"
			return
		}
		d.segments = append(d.segments, segment{key: "ipoib|" + p.Master, label: "IPoIB on host interface " + p.Master})
	}
}

// defaultPartition is the P_Key every port belongs to. The top bit of a
// P_Key is the membership type, so 0x7fff and 0xffff are the same partition.
const defaultPartition = 0x7fff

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
	shared    map[string]bool
	defs      map[string]*netDef
	attachers map[string]map[string]bool // network -> tenant namespaces
	members   map[string]map[string]bool // segment -> tenant namespaces
	summary   map[string]string          // segment -> "3 tenant namespaces (a, b, c)"
	policed   map[string]bool            // "pod namespace|network"
}

// refused reports whether Multus keeps a pod of podNS from the network.
func (ix *secnetIndex) refused(podNS string, r netRef) bool {
	return ix.isolation == isolationOn && r.ns != podNS && !ix.shared[r.ns]
}

// readMultusConfig takes the isolation setting from the thick plugin's
// ConfigMap. Only platform namespaces count: a tenant can create a ConfigMap
// of that name in its own.
func (ix *secnetIndex) readMultusConfig(all []model.Resource, sc *scope) {
	ix.shared = map[string]bool{"default": true}
	for _, cm := range sc.ofKind(all, "ConfigMap") {
		if cm.Name() != multusConfigMapName || !sc.system(cm.Namespace()) {
			continue
		}
		text, _ := model.Map(cm, "data")["daemon-config.json"].(string)
		var cfg struct {
			NamespaceIsolation bool   `json:"namespaceIsolation"`
			GlobalNamespaces   string `json:"globalNamespaces"`
		}
		if json.Unmarshal([]byte(text), &cfg) != nil {
			continue
		}
		ix.configFrom = "ConfigMap " + cm.Namespace() + "/" + cm.Name()
		if !cfg.NamespaceIsolation {
			ix.isolation = isolationOff
			ix.shared = map[string]bool{"default": true}
			return // one config with it off is enough
		}
		ix.isolation = isolationOn
		if cfg.GlobalNamespaces != "" {
			ix.shared = map[string]bool{}
			for _, ns := range strings.Split(cfg.GlobalNamespaces, ",") {
				ix.shared[strings.TrimSpace(ns)] = true
			}
		}
	}
}

func (sc *scope) secnetIndex(all []model.Resource) *secnetIndex {
	if sc.secnet != nil {
		return sc.secnet
	}
	ix := &secnetIndex{defs: map[string]*netDef{}, attachers: map[string]map[string]bool{},
		members: map[string]map[string]bool{}, summary: map[string]string{}, policed: map[string]bool{}}
	sc.secnet = ix
	ix.readMultusConfig(all, sc)
	add := func(m map[string]map[string]bool, key, ns string) {
		if m[key] == nil {
			m[key] = map[string]bool{}
		}
		m[key][ns] = true
	}
	for _, r := range all {
		refs, ok := sc.networksOf(r)
		if !ok {
			continue
		}
		for _, ref := range refs.extra {
			if !ix.refused(r.Namespace(), ref) {
				add(ix.attachers, ref.key(), r.Namespace())
			}
		}
		for _, ref := range refs.primary {
			if ref.ns != "" {
				add(ix.attachers, ref.key(), r.Namespace())
			}
		}
	}
	for _, r := range sc.ofKind(all, kindNetDef) {
		if !strings.HasPrefix(r.APIVersion(), cniAPIGroup) {
			continue
		}
		key := r.Namespace() + "/" + r.Name()
		d := parseNetDef(r)
		ix.defs[key] = d
		for _, s := range d.segments {
			// A tenant can attach what is defined in its own namespace. A
			// network in a shared namespace counts only through its pods.
			if ns := r.Namespace(); sc.workload(ns) && !ix.shared[ns] {
				add(ix.members, s.key, ns)
			}
			for ns := range ix.attachers[key] {
				add(ix.members, s.key, ns)
			}
		}
	}
	for key, set := range ix.members {
		if len(set) > 1 {
			ix.summary[key] = fmt.Sprintf("%d tenant namespaces (%s)", len(set), shortList(sortedKeys(set)))
		}
	}
	for _, p := range sc.ofKind(all, kindMultiNetPolicy) {
		if !strings.HasPrefix(p.APIVersion(), cniAPIGroup) {
			continue
		}
		list, _ := model.Map(p, "metadata", "annotations")[annPolicyFor].(string)
		for _, n := range strings.Split(strings.ReplaceAll(list, " ", ""), ",") {
			if !strings.Contains(n, "/") {
				n = p.Namespace() + "/" + n
			}
			ix.policed[p.Namespace()+"|"+n] = true
		}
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
	if len(ix.attachers[key]) == 0 && !sc.workload(res.Namespace()) {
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
	refs, ok := sc.networksOf(res)
	if !ok {
		return nil
	}
	ix := sc.secnetIndex(all)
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
			out = append(out, msg+"; the scan cannot see the Multus namespaceIsolation setting, which is off by default. If it is on, Multus refuses this pod")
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
	var out []string
	if d.problem != "" {
		out = append(out, sc.affects(sc.severity("tenant isolation on this network is not judged: "+d.problem, "low"), affected...))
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
		msg := fmt.Sprintf("%s: the Kubernetes objects put %s on this segment. They do not show switch port VLANs, an overlay on a DPU or subnet manager partitions, so confirm on the fabric whether these tenants can reach each other",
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
	refs, ok := sc.networksOf(res)
	if !ok {
		return nil
	}
	ix := sc.secnetIndex(all)
	var out []string
	for _, key := range refs.unreadable {
		out = append(out, sc.severity(fmt.Sprintf("annotation %s cannot be read, so the networks it names are not judged", key), "low"))
	}
	for _, r := range refs.all() {
		if ix.defs[r.key()] == nil && !ix.refused(res.Namespace(), r) {
			out = append(out, sc.severity(fmt.Sprintf("network %s is not in the scanned objects, so tenant isolation on it is not judged", r.key()), "low"))
		}
	}
	return out
}

// checkVirtualFunction (GPW-060) flags SR-IOV networks that give tenants a
// trusted virtual function or one without spoof checking.
func checkVirtualFunction(res model.Resource, all []model.Resource, sc *scope) []string {
	d, affected := sc.tenantNetDef(res, all)
	if d == nil {
		return nil
	}
	var out []string
	for _, vf := range d.vfs {
		if vf.trust == "on" {
			out = append(out, sc.affects("SR-IOV network sets trust on: a tenant's virtual function may enter promiscuous mode and change its MAC address", affected...))
		}
		if vf.spoofChk == "off" {
			out = append(out, sc.affects(sc.severity("SR-IOV network sets spoofchk off: a tenant can send frames with any source MAC address", "medium"), affected...))
		}
	}
	return out
}

// checkNoMultiNetworkPolicy (GPW-061) flags tenant pods on an IP secondary
// network that no MultiNetworkPolicy of their namespace names.
func checkNoMultiNetworkPolicy(res model.Resource, all []model.Resource, sc *scope) []string {
	refs, ok := sc.networksOf(res)
	if !ok {
		return nil
	}
	ix := sc.secnetIndex(all)
	var out []string
	for _, r := range refs.all() {
		d := ix.defs[r.key()]
		if d == nil || !d.ip || ix.refused(res.Namespace(), r) || ix.policed[res.Namespace()+"|"+r.key()] {
			continue
		}
		out = append(out, fmt.Sprintf("no MultiNetworkPolicy in namespace %s names network %s, and NetworkPolicy does not filter secondary interfaces", res.Namespace(), r.key()))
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
