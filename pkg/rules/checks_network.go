// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	kindCiliumPolicy     = "CiliumNetworkPolicy"
	kindCiliumClusterPol = "CiliumClusterwideNetworkPolicy"
)

// netPolicies returns the Kubernetes NetworkPolicies of a namespace, in a
// stable order.
func netPolicies(ns string, ix *resIndex) []model.Resource {
	out := append([]model.Resource(nil), ix.byKindNS["NetworkPolicy"][ns]...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// ciliumNamespaceLabel is the endpoint label Cilium sets from a pod's
// namespace. It may be written with a source prefix (k8s: or any:).
const ciliumNamespaceLabel = "io.kubernetes.pod.namespace"

func ciliumLabelKey(k string) string {
	k = strings.TrimPrefix(k, "k8s:")
	return strings.TrimPrefix(k, "any:")
}

// ciliumSelects reports whether an endpointSelector selects every pod of the
// namespace. An empty selector does. For a cluster wide policy a selector
// whose only conditions are on the namespace label and that name this
// namespace does too. Any other label condition makes the policy partial: it
// may cover some pods, so it does not count as a guard for the namespace.
func ciliumSelects(sel map[string]any, ns string, clusterWide bool) bool {
	labels := model.Map(sel, "matchLabels")
	exprs := model.Slice(sel, "matchExpressions")
	if len(labels) == 0 && len(exprs) == 0 {
		return true
	}
	if !clusterWide {
		return false
	}
	for k, v := range labels {
		if s, ok := v.(string); ciliumLabelKey(k) != ciliumNamespaceLabel || !ok || s != ns {
			return false
		}
	}
	for _, e := range exprs {
		if ciliumLabelKey(model.Str(e, "key")) != ciliumNamespaceLabel {
			return false
		}
		switch model.Str(e, "operator") {
		case "Exists":
		case "In":
			if !hasString(model.Strings(e, "values"), ns) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ciliumOpenEntities are the entities that let a rule reach or accept every
// peer for this check's purpose, per direction. Ingress from the world is
// open: the internet reaches tenant pods. Egress to the world is internet-only
// egress, which stays clean, consistent with the ipBlock egress logic
// (0.0.0.0/0 except the private ranges). Only all and cluster reach the pod
// network on egress.
var ciliumOpenEntities = map[string]map[string]bool{
	"ingress": {"all": true, "cluster": true, "world": true},
	"egress":  {"all": true, "cluster": true},
}

// ciliumPeerKeys are the peer fields of a Cilium rule that GPUWarden judges,
// per direction. Any other field named from* or to* (fromRequires, fromGroups,
// fromNodes, toFQDNs, toServices, toGroups, toNodes, toRequires, or a
// future one) may allow peers GPUWarden cannot see, so a rule that uses one is
// not credited. toPorts is a port filter, not a peer.
var ciliumPeerKeys = map[string]map[string]bool{
	"ingress": {"fromEndpoints": true, "fromCIDR": true, "fromCIDRSet": true, "fromEntities": true},
	"egress":  {"toEndpoints": true, "toCIDR": true, "toCIDRSet": true, "toEntities": true, "toPorts": true},
}

// ciliumCIDRPeers turns the CIDR fields of a rule (fromCIDR, fromCIDRSet, or
// the to forms) into ipBlock peers, so they share the coverage logic of
// NetworkPolicy. ok is false when an entry has a shape that is not understood
// (a cidrGroupRef, for one), which the caller treats as open. A bare address
// is a host; an unparsable string is kept so it counts as everything.
func ciliumCIDRPeers(rule map[string]any, prefix string) (peers []map[string]any, ok bool) {
	ok = true
	for _, c := range model.Strings(rule, prefix+"CIDR") {
		c = strings.TrimSpace(c)
		if a, err := netip.ParseAddr(c); err == nil {
			c = netip.PrefixFrom(a, a.BitLen()).String()
		}
		peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": c}})
	}
	for _, e := range model.Slice(rule, prefix+"CIDRSet") {
		cidr := model.Str(e, "cidr")
		if cidr == "" {
			ok = false
			continue
		}
		ex := []any{}
		for _, x := range model.Strings(e, "except") {
			ex = append(ex, x)
		}
		peers = append(peers, map[string]any{"ipBlock": map[string]any{"cidr": cidr, "except": ex}})
	}
	return peers, ok
}

// ciliumRuleOpen reports whether one allow rule opens its direction, or uses
// something this check cannot judge (so it must not be credited). A rule is
// open when it names an open entity, has an endpoint selector that reaches
// beyond the policy's namespace (see ciliumSelectorOpen), its CIDRs together
// are broad in that direction (see ipBlocksCoverAll), or it has other filters
// (toPorts, icmps) but no L3 peer field, which Cilium reads as every peer. An
// egress rule that is broad only in that way but limits toPorts to a few ports
// is not open, as in GPW-044 for NetworkPolicy; ingress has no such exemption,
// as in GPW-043.
func ciliumRuleOpen(rule map[string]any, dir string, clusterWide bool) bool {
	prefix, entities, endpoints := "from", "fromEntities", "fromEndpoints"
	if dir == "egress" {
		prefix, entities, endpoints = "to", "toEntities", "toEndpoints"
	}
	hasPeer := false
	for k := range rule {
		if strings.HasPrefix(k, prefix) && k != "toPorts" {
			if !ciliumPeerKeys[dir][k] {
				return true
			}
			// An empty or null peer list says nothing; treat the field as
			// absent rather than as a peer that narrows the rule.
			if ciliumFieldSet(rule[k]) {
				hasPeer = true
			}
		}
	}
	// No L3 peer field next to some other filter (toPorts, icmps) is a
	// wildcard in Cilium: every peer. A fully empty rule, `- {}`, is the
	// documented default deny idiom and allows nothing.
	broad := !hasPeer && len(rule) > 0
	for _, e := range model.Strings(rule, entities) {
		if ciliumOpenEntities[dir][strings.ToLower(strings.TrimSpace(e))] {
			broad = true
		}
	}
	for _, sel := range model.Slice(rule, endpoints) {
		if ciliumSelectorOpen(sel, clusterWide) {
			broad = true
		}
	}
	peers, ok := ciliumCIDRPeers(rule, prefix)
	if !ok {
		return true
	}
	if len(peers) > 0 && ipBlocksCoverAll(peers, dir) {
		broad = true
	}
	if !broad {
		return false
	}
	// Egress to a broad peer on a few ports (DNS anywhere) is the usual
	// default deny shape, as in GPW-044 for NetworkPolicy. Ingress has no
	// ports exemption, as in GPW-043.
	return dir != "egress" || !ciliumPortsNarrow(rule)
}

// ciliumSelectorOpen reports whether an endpoint selector in a peer field
// reaches beyond the policy's own namespace. An empty selector does in a
// cluster wide policy only. A selector whose every condition is on the
// namespace label and that matches all namespaces (Exists, or NotIn) is open
// in both policy kinds.
func ciliumSelectorOpen(sel map[string]any, clusterWide bool) bool {
	labels := model.Map(sel, "matchLabels")
	exprs := model.Slice(sel, "matchExpressions")
	// narrows: a condition that pins a value (matchLabels, or In).
	// nsTouched: any condition on a namespace key, which in a namespaced
	// policy lifts the implicit "own namespace only" limit.
	narrows, nsTouched := len(labels) > 0, false
	for k := range labels {
		if ciliumNamespaceKey(k) {
			nsTouched = true
		}
	}
	for _, e := range exprs {
		ns := ciliumNamespaceKey(model.Str(e, "key"))
		if ns {
			nsTouched = true
		}
		if model.Str(e, "operator") == "In" && len(model.Strings(e, "values")) > 0 {
			narrows = true
		}
	}
	if clusterWide {
		// Every namespace is in reach: only a pinned value keeps it narrow.
		// Exists, NotIn or DoesNotExist alone match pods everywhere.
		return !narrows
	}
	// A namespaced policy reaches only its own namespace unless the selector
	// names a namespace key; once it does, it is judged like a cluster wide
	// one: a pinned value (a namespace, or a pod label) keeps it narrow.
	return nsTouched && !narrows
}

// ciliumFieldSet reports whether a peer field holds at least one entry.
func ciliumFieldSet(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	case string:
		return t != ""
	}
	return true
}

// ciliumNamespaceKey reports whether a selector key is about the namespace:
// the pod namespace label, or a namespace label Cilium copies onto pods.
func ciliumNamespaceKey(k string) bool {
	k = ciliumLabelKey(k)
	return k == ciliumNamespaceLabel || strings.HasPrefix(k, "io.cilium.k8s.namespace.labels.")
}

// ciliumPortsNarrow reports whether a rule's toPorts limit it to a few ports.
// Every entry must name ports (an entry without ports, or port 0, covers all
// of them) and the total, counting endPort ranges, must stay under wideRange.
func ciliumPortsNarrow(rule map[string]any) bool {
	entries := model.Slice(rule, "toPorts")
	if len(entries) == 0 {
		return false
	}
	total := 0.0
	for _, entry := range entries {
		ports := model.Slice(entry, "ports")
		if len(ports) == 0 {
			return false
		}
		for _, p := range ports {
			start, ok := ciliumPortNumber(p["port"])
			if !ok {
				return false
			}
			count := 1.0
			if end, has := p["endPort"]; has {
				e, ok := ciliumPortNumber(end)
				if !ok || e < start {
					return false
				}
				count = e - start + 1
			}
			total += count
			if total >= wideRange {
				return false
			}
		}
	}
	return true
}

// ciliumPortNumber reads a Cilium port, written as a string or a number. A
// port name counts as one port (-1). Missing, empty or 0 (any) is not usable.
func ciliumPortNumber(v any) (float64, bool) {
	switch x := v.(type) {
	case int:
		return float64(x), x != 0
	case int64:
		return float64(x), x != 0
	case float64:
		return x, x != 0
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0, false
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return -1, true
		}
		return float64(n), n != 0
	}
	return 0, false
}

// ciliumDirection reports whether one rule set (a spec, or an entry of specs)
// isolates a direction. It does when it has rules in that direction (allow or
// deny), default deny is not switched off for it with enableDefaultDeny, and no
// allow rule opens it (see ciliumRuleOpen). A policy without rules in a
// direction does nothing there.
func ciliumDirection(entry map[string]any, dir string, clusterWide bool) bool {
	allow := model.Slice(entry, dir)
	deny := model.Slice(entry, dir+"Deny")
	if len(allow) == 0 && len(deny) == 0 {
		return false
	}
	if v, ok := model.Map(entry, "enableDefaultDeny")[dir].(bool); ok && !v {
		return false
	}
	for _, rule := range allow {
		if ciliumRuleOpen(rule, dir, clusterWide) {
			return false
		}
	}
	return true
}

// ciliumCovers reports, per direction, whether a Cilium policy guards every
// pod of the namespace: one of its rule sets (spec, or an entry of specs) has
// an endpointSelector that selects them all and isolates that direction (see
// ciliumDirection). Policies that select by node, or only some pods, do not.
func ciliumCovers(r model.Resource, ns string) (ingress, egress bool) {
	clusterWide := r.Kind() == kindCiliumClusterPol
	if !clusterWide && r.Namespace() != ns {
		return false, false
	}
	entries := model.Slice(r, "specs")
	if spec := model.Map(r, "spec"); spec != nil {
		entries = append(entries, spec)
	}
	for _, e := range entries {
		sel, ok := e["endpointSelector"].(map[string]any)
		if !ok || !ciliumSelects(sel, ns, clusterWide) {
			continue
		}
		ingress = ingress || ciliumDirection(e, "ingress", clusterWide)
		egress = egress || ciliumDirection(e, "egress", clusterWide)
	}
	return ingress, egress
}

// ciliumGuards reports whether Cilium policies isolate the whole namespace in
// a direction ("ingress" or "egress"; "" means either). GPUWarden does not
// evaluate them, so such a namespace is never told it lacks a default deny. A
// policy that selects only some pods, has no rules in the direction, turns
// default deny off for it, or opens it to all entities does not count, and the
// namespace is judged as if it had none.
func ciliumGuards(ns string, ix *resIndex, dir string) bool {
	for _, list := range [][]model.Resource{ix.byKindNS[kindCiliumPolicy][ns], ix.byKind[kindCiliumClusterPol]} {
		for _, r := range list {
			in, eg := ciliumCovers(r, ns)
			if (dir != "egress" && in) || (dir != "ingress" && eg) {
				return true
			}
		}
	}
	return false
}

// hasCilium reports whether Cilium policies guard the namespace in any
// direction (see ciliumGuards).
func hasCilium(ns string, ix *resIndex) bool { return ciliumGuards(ns, ix, "") }

// SkipCilium marks a rule that ran but did not judge some namespaces, because
// Cilium policies guard them and GPUWarden does not evaluate those.
const SkipCilium = "cilium-not-evaluated"

// CiliumNotes lists, for GPW-010, GPW-043 and GPW-044, the namespaces those
// rules did not judge because a Cilium policy covers them. The rules still ran,
// so the entries are Partial and the scan is not incomplete.
func CiliumNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	return ciliumNotes(context.Background(), rs, resources, o)
}

func ciliumNotes(ctx context.Context, rs []Rule, resources []model.Resource, o Options) []Skip {
	ns010, nsIn, nsEg := map[string]bool{}, map[string]bool{}, map[string]bool{}
	ix := newResIndex(resources)
	for _, r := range inScope(resources, o) {
		if ctx.Err() != nil {
			return nil
		}
		if !isNamespaceKind(r) {
			continue
		}
		name := r.Name()
		if len(netPolicies(name, ix)) == 0 {
			if hasCilium(name, ix) {
				ns010[name] = true
			}
			continue
		}
		if ciliumGuards(name, ix, "ingress") {
			nsIn[name] = true
		}
		if ciliumGuards(name, ix, "egress") {
			nsEg[name] = true
		}
	}
	var out []Skip
	for _, r := range rs {
		var set map[string]bool
		switch r.Check {
		case "ns-no-networkpolicy":
			set = ns010
		case "netpol-ingress":
			set = nsIn
		case "netpol-egress":
			set = nsEg
		}
		if len(set) == 0 {
			continue
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		names := make([]string, 0, len(set))
		for n := range set {
			names = append(names, n)
		}
		sort.Strings(names)
		out = append(out, Skip{RuleID: r.ID, Reason: SkipCilium, Partial: true,
			Detail: "not evaluated for namespaces guarded by Cilium policies: " + strings.Join(names, ", ")})
	}
	return out
}

func isNamespaceKind(res model.Resource) bool {
	return res.Kind() == "Namespace" || res.Kind() == "Project"
}

// policyTypes returns the effective policyTypes of a NetworkPolicy. When the
// field is absent Kubernetes always applies Ingress, and Egress only when the
// policy has egress rules.
func policyTypes(p model.Resource) (ingress, egress bool) {
	types := model.Strings(p, "spec", "policyTypes")
	if len(types) == 0 {
		return true, len(model.Slice(p, "spec", "egress")) > 0
	}
	for _, t := range types {
		switch t {
		case "Ingress":
			ingress = true
		case "Egress":
			egress = true
		}
	}
	return ingress, egress
}

// selectsAllPods reports whether the policy's podSelector is empty.
func selectsAllPods(p model.Resource) bool {
	sel := model.Map(p, "spec", "podSelector")
	return len(model.Map(sel, "matchLabels")) == 0 && len(model.Slice(sel, "matchExpressions")) == 0
}

// emptySelector reports whether a label selector is present and empty, which
// selects everything.
func emptySelector(peer map[string]any, key string) bool {
	v, ok := peer[key]
	if !ok {
		return false
	}
	sel, ok := v.(map[string]any)
	if !ok {
		return v == nil // `namespaceSelector:` with no value decodes to nil
	}
	return len(model.Map(sel, "matchLabels")) == 0 && len(model.Slice(sel, "matchExpressions")) == 0
}

// metadataNameLabel is set by Kubernetes on every namespace, so a selector that
// only asks for it to exist (or not to be one of some names) picks nearly all.
const metadataNameLabel = "kubernetes.io/metadata.name"

// namespacesAreEverything reports whether a peer's namespaceSelector selects
// every namespace: an empty one, or one without matchLabels whose expressions
// are all on the metadata name label with operator Exists, or NotIn (which
// leaves out a few names at most).
func namespacesAreEverything(peer map[string]any) bool {
	if emptySelector(peer, "namespaceSelector") {
		return true
	}
	sel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok || len(model.Map(sel, "matchLabels")) > 0 {
		return false
	}
	exprs := model.Slice(sel, "matchExpressions")
	for _, e := range exprs {
		if model.Str(e, "key") != metadataNameLabel {
			return false
		}
		if op := model.Str(e, "operator"); op != "Exists" && op != "NotIn" {
			return false
		}
	}
	return len(exprs) > 0
}

// peerIsEverything reports whether one from/to entry matches every source or
// destination through selectors: an empty namespaceSelector without a
// narrowing podSelector. ipBlock peers are judged per rule by
// ipBlocksCoverAll, because several blocks can cover the whole space together.
func peerIsEverything(peer map[string]any) bool {
	if _, ok := peer["ipBlock"]; ok {
		return false
	}
	if !namespacesAreEverything(peer) {
		return false
	}
	_, hasPod := peer["podSelector"]
	return !hasPod || emptySelector(peer, "podSelector")
}

// broadCoverage is the share of an address family above which a set of
// ipBlocks counts as "everything". Carving out a metadata address or a few
// private ranges still leaves the rule open to almost every destination.
const broadCoverage = 0.99

// span is a half-open range [lo, hi) over the top 64 bits of an address,
// scaled so IPv4 and IPv6 use the same arithmetic.
type span struct{ lo, hi float64 }

func prefixSpan(p netip.Prefix) (span, bool) {
	p = p.Masked()
	bits := p.Addr().BitLen()
	b := p.Addr().AsSlice()
	var top uint64
	for i := 0; i < 8 && i < len(b); i++ {
		top = top<<8 | uint64(b[i])
	}
	width := 64
	if bits == 32 {
		width = 32
	}
	free := bits - p.Bits()
	if bits == 128 {
		free = 64 - p.Bits()
		if free < 0 {
			free = 0
		}
	}
	size := 1.0
	for i := 0; i < free; i++ {
		size *= 2
	}
	total := 1.0
	for i := 0; i < width; i++ {
		total *= 2
	}
	return span{float64(top) / total, (float64(top) + size) / total}, true
}

func mergeSpans(in []span) []span {
	in = append([]span(nil), in...)
	sort.Slice(in, func(i, j int) bool { return in[i].lo < in[j].lo })
	var out []span
	for _, s := range in {
		if n := len(out); n > 0 && s.lo <= out[n-1].hi {
			if s.hi > out[n-1].hi {
				out[n-1].hi = s.hi
			}
			continue
		}
		out = append(out, s)
	}
	return out
}

// subtract removes the excepts from one block and returns what is left.
func subtract(block span, excepts []span) []span {
	left := []span{block}
	for _, e := range mergeSpans(excepts) {
		var next []span
		for _, x := range left {
			if e.hi <= x.lo || e.lo >= x.hi {
				next = append(next, x)
				continue
			}
			if e.lo > x.lo {
				next = append(next, span{x.lo, e.lo})
			}
			if e.hi < x.hi {
				next = append(next, span{e.hi, x.hi})
			}
		}
		left = next
	}
	return left
}

// unmapPrefix turns an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/n) into the
// IPv4 prefix it covers, so it is judged with the IPv4 blocks.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() {
		return netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
	}
	return p
}

// privateCoverage is the share of the combined private space (rfc1918 plus
// 100.64.0.0/10) above which a set of ipBlocks counts as open to the pod
// network. Per-supernet 99% alone is easy to evade: 98% of 10.0.0.0/8 plus
// most of 172.16.0.0/12 reaches nearly every private address and slips under
// it. Half is a deliberate middle: 10.0.0.0/9 alone (38%) or with 172.16.0.0/12
// (43%) stays below it, as a rule that names a few real subnets should, while
// a block that takes most of 10.0.0.0/8, the usual pod and service range, is
// over it. The measure is by address count, so 10/8 weighs about 76% of the
// space, 100.64/10 about 19%, 172.16/12 about 5% and 192.168/16 about 0.3%.
const privateCoverage = 0.5

// privateSpace is rfc1918 plus the carrier-grade NAT range, which many
// clusters use for pod networks. It counts only toward the combined share:
// reaching 100.64.0.0/10 on its own is not treated as open.
var privateSpace = func() []span {
	out := append([]span(nil), rfc1918...)
	s, _ := prefixSpan(netip.MustParsePrefix("100.64.0.0/10"))
	return append(out, s)
}()

// privateBroad reports whether merged IPv4 spans reach a private supernet at
// broadCoverage, or the combined private space at privateCoverage.
func privateBroad(merged []span) bool {
	for _, super := range rfc1918 {
		if covered(merged, super) >= broadCoverage {
			return true
		}
	}
	got, size := 0.0, 0.0
	for _, super := range privateSpace {
		w := super.hi - super.lo
		got += covered(merged, super) * w
		size += w
	}
	return got/size >= privateCoverage
}

// ipBlocksCoverAll reports whether the ipBlock peers of one rule, taken
// together, are open in the given direction ("ingress" or "egress"). Each
// peer's excepts apply to that peer's block only; the remainders are then
// merged across peers. An unparsable CIDR counts as everything, so a typo
// cannot hide an open rule.
//
// IPv4 and IPv6 both depend on who is on the other side. For egress, open means open to the pod network, so
// only private space counts (privateBroad) and 0.0.0.0/0 except the private
// ranges (internet-only egress) stays clean. For ingress, the other side is
// the internet reaching tenant pods, so broad is total coverage at
// broadCoverage as well as any private reach.
func ipBlocksCoverAll(list []map[string]any, dir string) bool {
	fam := map[int][]span{}
	for _, peer := range list {
		if _, ok := peer["ipBlock"]; !ok {
			continue
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(model.Str(peer, "ipBlock", "cidr")))
		if err != nil {
			return true
		}
		pfx = unmapPrefix(pfx)
		bits := pfx.Addr().BitLen()
		block, _ := prefixSpan(pfx)
		var excepts []span
		for _, e := range model.Strings(peer, "ipBlock", "except") {
			ep, err := netip.ParsePrefix(strings.TrimSpace(e))
			if err != nil {
				continue
			}
			ep = unmapPrefix(ep)
			if ep.Addr().BitLen() == bits {
				es, _ := prefixSpan(ep)
				excepts = append(excepts, es)
			}
		}
		fam[bits] = append(fam[bits], subtract(block, excepts)...)
	}
	for bits, parts := range fam {
		merged := mergeSpans(parts)
		total := 0.0
		for _, s := range merged {
			total += s.hi - s.lo
		}
		if bits == 32 {
			if privateBroad(merged) || (dir == "ingress" && total >= broadCoverage) {
				return true
			}
			continue
		}
		// IPv6 stays stricter than IPv4 in both directions. Many dual-stack
		// clusters give pods global unicast IPv6 addresses, so there is no
		// private IPv6 range to carve out: ::/0 except fc00::/7 can still
		// reach other tenants' pods. It is broad when it covers the family
		// (fail closed), and also when it reaches most of fc00::/7, fe80::/10
		// or the mapped range ::ffff:0:0/96.
		if total >= broadCoverage || ipv6InternalBroad(merged) {
			return true
		}
	}
	return false
}

// rfc1918 are the private IPv4 supernets that pod and service networks are
// carved from on most clusters.
var rfc1918 = func() []span {
	var out []span
	for _, c := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
		s, _ := prefixSpan(netip.MustParsePrefix(c))
		out = append(out, s)
	}
	return out
}()

// ipv6Internal are the IPv6 ranges that are internal by definition: unique
// local fc00::/7, link-local fe80::/10 and IPv4-mapped ::ffff:0:0/96.
var ipv6Internal = func() []span {
	var out []span
	for _, c := range []string{"fc00::/7", "fe80::/10", "::ffff:0:0/96"} {
		s, _ := prefixSpan(netip.MustParsePrefix(c))
		out = append(out, s)
	}
	return out
}()

// ipv6InternalBroad reports whether merged IPv6 spans reach most of one of
// the internal ranges.
func ipv6InternalBroad(merged []span) bool {
	for _, r := range ipv6Internal {
		if covered(merged, r) >= privateCoverage {
			return true
		}
	}
	return false
}

// covered returns the share of target that the merged spans cover.
func covered(merged []span, target span) float64 {
	got := 0.0
	for _, s := range merged {
		lo, hi := max(s.lo, target.lo), min(s.hi, target.hi)
		if hi > lo {
			got += hi - lo
		}
	}
	return got / (target.hi - target.lo)
}

// ruleAllowsAll reports whether one ingress or egress rule lets every peer
// through. peers is "from" for ingress and "to" for egress.
func ruleAllowsAll(rule map[string]any, peers string) bool {
	list := model.Slice(rule, peers)
	if len(list) == 0 {
		return true
	}
	for _, p := range list {
		if peerIsEverything(p) {
			return true
		}
	}
	dir := "ingress"
	if peers == "to" {
		dir = "egress"
	}
	return ipBlocksCoverAll(list, dir)
}

// wideRange is the size of an endPort range treated as "every port".
const wideRange = 1024

// portsAreNarrow reports whether a rule's ports list limits traffic to a few
// ports. An entry with no port, a malformed range, or wideRange ports or more
// in total across the entries, opens every port in practice.
func portsAreNarrow(rule map[string]any) bool {
	ports := model.Slice(rule, "ports")
	if len(ports) == 0 {
		return false
	}
	total := 0.0
	for _, p := range ports {
		if _, ok := p["port"]; !ok {
			return false
		}
		count := 1.0
		if end, ok := model.Num(p, "endPort"); ok {
			start, ok := model.Num(p, "port")
			if !ok || end < start {
				return false
			}
			count = end - start + 1
		}
		total += count
		if total >= wideRange {
			return false
		}
	}
	return true
}

// ingressAllowAll says whether any ingress rule of the policy accepts every
// source, whatever the ports. A public service on one port is still open to
// every namespace in the cluster, which is what this rule is about.
func ingressAllowAll(p model.Resource) bool {
	for _, rule := range model.Slice(p, "spec", "ingress") {
		if ruleAllowsAll(rule, "from") {
			return true
		}
	}
	return false
}

// egressAllowAll says whether any egress rule reaches every destination on
// every port. A rule limited to a few ports (DNS to anywhere on 53) is not
// counted: a default deny that only opens DNS is the usual shape and should
// stay clean. A ports entry without a port, or a wide endPort range, is not a
// limit.
func egressAllowAll(p model.Resource) bool {
	for _, rule := range model.Slice(p, "spec", "egress") {
		if !portsAreNarrow(rule) && ruleAllowsAll(rule, "to") {
			return true
		}
	}
	return false
}

func isDefaultDenyIngress(p model.Resource) bool {
	in, _ := policyTypes(p)
	return in && selectsAllPods(p) && !ingressAllowAll(p)
}

func isDefaultDenyEgress(p model.Resource) bool {
	_, eg := policyTypes(p)
	return eg && selectsAllPods(p) && !egressAllowAll(p)
}

// checkNoNetworkPolicy (GPW-010) means no policy at all. A Cilium policy in
// that selects every pod of the namespace counts as a policy: GPUWarden does not
// evaluate Cilium policies, but it must not claim there are none.
func checkNoNetworkPolicy(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isNamespaceKind(res) {
		return nil
	}
	if len(netPolicies(res.Name(), sc.index(all))) > 0 || hasCilium(res.Name(), sc.index(all)) {
		return nil
	}
	return []string{sc.absent("namespace has no NetworkPolicy", policyKinds...)}
}

// checkNetpolIngress (GPW-043) judges the policies of a namespace that has
// some. No policies at all is GPW-010, and a missing default deny is not
// reported for a namespace that has Cilium policies: those are not evaluated.
// An allow-all rule is reported either way, since it is visible on its own.
func checkNetpolIngress(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isNamespaceKind(res) {
		return nil
	}
	policies := netPolicies(res.Name(), sc.index(all))
	if len(policies) == 0 {
		return nil
	}
	var out []string
	denied := false
	for _, p := range policies {
		if isDefaultDenyIngress(p) {
			denied = true
		}
		if ingressAllowAll(p) {
			out = append(out, fmt.Sprintf("NetworkPolicy %s has an ingress rule that allows every source", p.Name()))
		}
	}
	if !denied && !ciliumGuards(res.Name(), sc.index(all), "ingress") {
		msg := fmt.Sprintf("namespace has %d NetworkPolicy object(s) (%s) but none denies ingress by default: "+
			"a policy with an empty podSelector and Ingress in policyTypes is missing",
			len(policies), policyNames(policies))
		out = append(out, sc.absent(sc.key(msg, "ingress not denied by default"), policyKinds...))
	}
	return out
}

// checkNetpolEgress (GPW-044) is the egress side of GPW-043. Policies are
// additive, so an egress rule that reaches every destination on every port is
// reported on its own policy even when a default deny egress exists next to
// it: the deny does not take away what the other policy opens. The missing
// default deny is not reported for a namespace that Cilium policies isolate
// for egress, nor when a policy that selects every pod already opens egress
// completely (that finding says it better).
func checkNetpolEgress(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isNamespaceKind(res) {
		return nil
	}
	policies := netPolicies(res.Name(), sc.index(all))
	if len(policies) == 0 {
		return nil
	}
	var out []string
	denied, openAll := false, false
	for _, p := range policies {
		if isDefaultDenyEgress(p) {
			denied = true
		}
		if _, eg := policyTypes(p); !eg || !egressAllowAll(p) {
			continue
		}
		who := "some pods"
		if selectsAllPods(p) {
			who = "every pod"
			openAll = true
		}
		out = append(out, fmt.Sprintf("NetworkPolicy %s has an egress rule that allows every destination on every port for %s of the namespace", p.Name(), who))
	}
	if !denied && !openAll && !ciliumGuards(res.Name(), sc.index(all), "egress") {
		msg := fmt.Sprintf("namespace has %d NetworkPolicy object(s) (%s) but none denies egress by default: "+
			"a policy with an empty podSelector and Egress in policyTypes is missing",
			len(policies), policyNames(policies))
		out = append(out, sc.absent(sc.key(msg, "egress not denied by default"), policyKinds...))
	}
	return out
}

// policyKinds are the kinds that can hold a missing policy.
var policyKinds = []string{"NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol}

func policyNames(ps []model.Resource) string {
	names := make([]string, 0, len(ps))
	for _, p := range ps {
		names = append(names, p.Name())
	}
	return strings.Join(names, ", ")
}

// quotaCovers reports whether a ResourceQuota hard limit caps the resource.
// Kubernetes quotas extended resources (GPUs) only through the requests.
// prefix, so that is the only form accepted.
func quotaCovers(hardKey, resource string) bool {
	return hardKey == "requests."+resource
}

// quotaIsScoped reports whether a ResourceQuota only applies to some pods
// (scopes or scopeSelector). Such a quota may not cover the GPU pods at all,
// so it does not count as a GPU cap.
func quotaIsScoped(r model.Resource) bool {
	return len(model.Strings(r, "spec", "scopes")) > 0 || len(model.Map(r, "spec", "scopeSelector")) > 0
}

// checkGPUNoQuota (GPW-045) flags a tenant namespace that runs workloads
// asking for a GPU resource while no ResourceQuota caps that exact resource.
// A quota on nvidia.com/gpu says nothing about nvidia.com/gpu.shared, which is
// a different resource name to the scheduler.
func checkGPUNoQuota(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isNamespaceKind(res) {
		return nil
	}
	ns := res.Name()
	if sc.slurm[ns] {
		return nil
	}
	names := sc.gpuResources(all)
	used := map[string]bool{}
	ix := sc.index(all)
	for _, r := range ix.inNS[ns] {
		spec, ok := model.PodSpec(r)
		if !ok {
			continue
		}
		if sc.finished(r) {
			continue
		}
		for _, c := range model.Containers(spec) {
			for _, key := range model.ContainerGPUResourcesOrUnreadable(c, names) {
				used[key] = true
			}
		}
	}
	if len(used) == 0 {
		return nil
	}
	caps := unscopedQuotaLimits(ns, ix)
	var quotas []string
	for _, r := range ix.byKindNS["ResourceQuota"][ns] {
		quotas = append(quotas, r.Name())
	}
	var out []string
	for _, resource := range sortedKeys(used) {
		if _, covered := caps["requests."+resource]; covered {
			continue
		}
		// Kueue may be what limits the namespace: a LocalQueue here that
		// leads to a ClusterQueue with a nominalQuota for the resource, and
		// every workload asking for it goes through a queue.
		if kueueCapsResource(ns, resource, all, sc) {
			continue
		}
		have := "the namespace has no ResourceQuota"
		if len(quotas) > 0 {
			have = "ResourceQuota " + strings.Join(quotas, ", ") + " does not cap it"
		}
		msg := fmt.Sprintf("workloads request %s but no ResourceQuota sets requests.%s; %s", resource, resource, have)
		out = append(out, sc.absent(sc.key(msg, "no quota for "+resource), gpuLimitKinds...))
	}
	return out
}
