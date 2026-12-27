// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The budgets. A tenant that writes more than these only leaves its own
// containers, pods or namespace not judged: none is shared between namespaces.
const (
	maxCommandBytes   = 64 << 10
	maxPodSteps       = 200_000
	maxNamespaceSteps = 2_000_000
)

const (
	overBudget = "it has more launches, command text or NetworkPolicy work than is judged"
	overShared = "the pods and NetworkPolicies of its namespace are more work than is judged for one namespace"
)

// podView is what NetworkPolicy sees of a pod, with what is worked out about
// it. Pods of a namespace that look the same share one.
type podView struct {
	labels      map[string]string
	hostNetwork bool
	template    bool
	// named are the numbers of the named TCP ports.
	named map[string][]int

	steps int
	// over says why no more is worked out.
	over string

	// prepared is set once the policies of the pod are known.
	prepared      bool
	selected      []*policyGroup
	controller    string
	cilium, admin unevaluated
	reaches       map[int]reach
}

// spend counts work, and reports that there is budget left.
func (p *podView) spend(sc *scope, ns string, n int) bool {
	cache := sc.openCache()
	p.steps += n
	cache.read += n
	cache.spent[ns] += n
	switch {
	case p.over != "":
	case p.steps > maxPodSteps:
		p.over = overBudget
	case cache.spent[ns] > maxNamespaceSteps:
		p.over = overShared
	}
	return p.over == ""
}

// sharedView returns the view worked out for a pod that looks the same.
func sharedView(res model.Resource, spec map[string]any, sc *scope) *podView {
	p := viewPod(res, spec)
	key, _ := json.Marshal([]any{res.Namespace(), p.template, p.hostNetwork, p.labels, p.named})
	cache := sc.openCache()
	if old, ok := cache.views[string(key)]; ok {
		return old
	}
	cache.views[string(key)] = p
	return p
}

func viewPod(res model.Resource, spec map[string]any) *podView {
	var meta map[string]any
	switch res.Kind() {
	case "Pod":
		meta = model.Map(res, "metadata")
	case "CronJob":
		meta = model.Map(res, "spec", "jobTemplate", "spec", "template", "metadata")
	default:
		meta = model.Map(res, "spec", "template", "metadata")
	}
	p := &podView{labels: map[string]string{}, template: res.Kind() != "Pod", hostNetwork: model.Bool(spec, "hostNetwork"),
		named: map[string][]int{}, reaches: map[int]reach{}}
	for k, v := range model.Map(meta, "labels") {
		p.labels[k] = fmt.Sprint(v)
	}
	for _, c := range model.Containers(spec) {
		for _, port := range model.Slice(c, "ports") {
			name, proto := model.Str(port, "name"), model.Str(port, "protocol")
			if n, ok := model.Num(port, "containerPort"); ok && name != "" && (proto == "" || proto == "TCP") && n >= 1 && n <= 65535 {
				if number := int(n); !slices.Contains(p.named[name], number) && len(p.named[name]) < maxLaunches {
					p.named[name] = append(p.named[name], number)
				}
			}
		}
	}
	return p
}

// policyProblem is what keeps a NetworkPolicy from being evaluated: a value of
// the wrong type, or one of a kind that is not known.
type policyProblem struct {
	wrongType, unknown string
}

// shape checks the types of everything evaluation reads.
func shape(p model.Resource) policyProblem {
	var out policyProblem
	wrong := func(where string) {
		if out.wrongType == "" {
			out.wrongType = where
		}
	}
	object := func(v any, where string) map[string]any {
		m, ok := v.(map[string]any)
		if v != nil && !ok {
			wrong(where)
		}
		return m
	}
	list := func(v any, where string) []any {
		l, ok := v.([]any)
		if v != nil && !ok {
			wrong(where)
		}
		return l
	}
	text := func(v any, where string) string {
		s, ok := v.(string)
		if v != nil && !ok {
			wrong(where)
		}
		return s
	}
	number := func(v any, where string) {
		switch v.(type) {
		case nil, int, int64, uint64, float64:
		default:
			wrong(where)
		}
	}
	selector := func(v any, where string) {
		m := object(v, where)
		for _, value := range object(m["matchLabels"], where+".matchLabels") {
			text(value, where+".matchLabels")
		}
		for _, item := range list(m["matchExpressions"], where+".matchExpressions") {
			e := object(item, where+".matchExpressions[]")
			text(e["key"], where+".matchExpressions[].key")
			for _, value := range list(e["values"], where+".matchExpressions[].values") {
				text(value, where+".matchExpressions[].values")
			}
			switch op := text(e["operator"], where+".matchExpressions[].operator"); op {
			case "In", "NotIn", "Exists", "DoesNotExist":
			default:
				out.unknown = "selector operator " + op
			}
		}
	}
	spec := object(p["spec"], "spec")
	selector(spec["podSelector"], "spec.podSelector")
	for _, t := range list(spec["policyTypes"], "spec.policyTypes") {
		if s := text(t, "spec.policyTypes"); s != "Ingress" && s != "Egress" {
			out.unknown = "policy type " + s
		}
	}
	for _, item := range list(spec["ingress"], "spec.ingress") {
		rule := object(item, "spec.ingress[]")
		for _, v := range list(rule["ports"], "spec.ingress[].ports") {
			port := object(v, "spec.ingress[].ports[]")
			switch text(port["protocol"], "spec.ingress[].ports[].protocol") {
			case "", "TCP", "UDP", "SCTP":
			default:
				out.unknown = "port protocol"
			}
			if _, name := port["port"].(string); !name {
				number(port["port"], "spec.ingress[].ports[].port")
			}
			number(port["endPort"], "spec.ingress[].ports[].endPort")
		}
		for _, v := range list(rule["from"], "spec.ingress[].from") {
			peer := object(v, "spec.ingress[].from[]")
			selector(peer["podSelector"], "spec.ingress[].from[].podSelector")
			selector(peer["namespaceSelector"], "spec.ingress[].from[].namespaceSelector")
			block := object(peer["ipBlock"], "spec.ingress[].from[].ipBlock")
			text(block["cidr"], "spec.ingress[].from[].ipBlock.cidr")
			for _, e := range list(block["except"], "spec.ingress[].from[].ipBlock.except") {
				text(e, "spec.ingress[].from[].ipBlock.except")
			}
		}
	}
	return out
}

// admitsOtherNamespaces reports that a rule lets pods of other tenants in. A
// pod selector next to a selector of every namespace limits nothing: any
// tenant can set the label on its own pod.
func admitsOtherNamespaces(rule map[string]any) bool {
	return ruleAllowsAll(rule, "from") || slices.ContainsFunc(model.Slice(rule, "from"), func(peer map[string]any) bool {
		_, block := peer["ipBlock"]
		return !block && (namespacesAreEverything(peer) || namespacesOnlyExcluded(peer))
	})
}

// namespacesOnlyExcluded reports a namespace selector that only says what a
// namespace must not have. A tenant namespace without the label gets in.
func namespacesOnlyExcluded(peer map[string]any) bool {
	sel, ok := peer["namespaceSelector"].(map[string]any)
	if !ok || len(model.Map(sel, "matchLabels")) > 0 {
		return false
	}
	exprs := model.Slice(sel, "matchExpressions")
	return len(exprs) > 0 && !slices.ContainsFunc(exprs, func(e map[string]any) bool {
		op := model.Str(e, "operator")
		return op != "NotIn" && (op != "DoesNotExist" || model.Str(e, "key") == metadataNameLabel)
	})
}

// podRanges are the private ranges that pod addresses come from.
var podRanges = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("fc00::/7")}

// widePrivateBlock reports a rule with an address block wide enough to hold
// the pods of other namespaces.
func widePrivateBlock(rule map[string]any) bool {
	return slices.ContainsFunc(model.Slice(rule, "from"), func(peer map[string]any) bool {
		block, err := netip.ParsePrefix(model.Str(peer, "ipBlock", "cidr"))
		if err != nil {
			return false
		}
		wide := 16
		if block.Addr().Is6() {
			wide = 64
		}
		return block.Bits() <= wide && slices.ContainsFunc(podRanges, block.Overlaps)
	})
}

// ingressRules are the rules as the API server reads them: a null rule is an
// empty one, and a null field of a peer is absent.
func ingressRules(p model.Resource) (out []map[string]any) {
	spec, _ := p["spec"].(map[string]any)
	list, _ := spec["ingress"].([]any)
	for _, item := range list {
		rule, ok := item.(map[string]any)
		if !ok && item != nil {
			continue
		}
		clean := map[string]any{}
		for k, v := range rule {
			clean[k] = v
		}
		if from, ok := rule["from"].([]any); ok {
			var peers []any
			for _, v := range from {
				peer, _ := v.(map[string]any)
				kept := map[string]any{}
				for k, value := range peer {
					if value != nil {
						kept[k] = value
					}
				}
				peers = append(peers, kept)
			}
			clean["from"] = peers
		}
		out = append(out, clean)
	}
	return out
}

// portIndex finds the policy that allows a TCP port.
type portIndex struct {
	// all is the policy that allows every port.
	all   string
	named map[string]string
	// spans are sorted by their start, and widest[i] is the one of the first
	// i+1 that reaches furthest.
	spans, widest []portSpan
}

type portSpan struct {
	from, to float64
	policy   string
}

func (x *portIndex) add(policy string, rule map[string]any) {
	ports := model.Slice(rule, "ports")
	if len(ports) == 0 {
		x.all = first(x.all, policy)
		return
	}
	for _, p := range ports {
		if proto := model.Str(p, "protocol"); proto != "" && proto != "TCP" {
			continue
		}
		if p["port"] == nil {
			x.all = first(x.all, policy)
			continue
		}
		if name, ok := p["port"].(string); ok {
			if x.named == nil {
				x.named = map[string]string{}
			}
			x.named[name] = first(x.named[name], policy)
			continue
		}
		from, ok := model.Num(p, "port")
		if !ok {
			continue
		}
		to := from
		if end, ok := model.Num(p, "endPort"); ok {
			to = end
		}
		x.spans = append(x.spans, portSpan{from, to, policy})
	}
}

func (x *portIndex) seal() {
	slices.SortStableFunc(x.spans, func(a, b portSpan) int { return cmp.Compare(a.from, b.from) })
	x.widest = make([]portSpan, len(x.spans))
	var best portSpan
	for i, s := range x.spans {
		if i == 0 || s.to > best.to {
			best = s
		}
		x.widest[i] = best
	}
}

// match returns a policy that allows the port of the pod. unsure means a rule
// names ports and the port is not known.
func (x *portIndex) match(port int, pod *podView) (policy string, unsure bool) {
	if x.all != "" {
		return x.all, false
	}
	if port == 0 {
		return "", len(x.named)+len(x.spans) > 0
	}
	n := float64(port)
	i := sort.Search(len(x.spans), func(i int) bool { return x.spans[i].from > n })
	if i > 0 && x.widest[i-1].to >= n {
		return x.widest[i-1].policy, false
	}
	// The first by name, so that the message does not change between scans.
	name := ""
	for n, numbers := range pod.named {
		if x.named[n] != "" && slices.Contains(numbers, port) && (name == "" || n < name) {
			name = n
		}
	}
	return x.named[name], false
}

// reach is whether another tenant gets to one port of a pod.
type reach struct {
	open bool
	// why ends the sentence of a finding. absent: it says a policy is missing.
	// unconfirmed: a policy that is not evaluated might still close it.
	why                 string
	absent, unconfirmed bool
	// notJudged and wrongType say why the answer is not known.
	notJudged, wrongType string
}

// policyGroup are the NetworkPolicies of a namespace that select the same pods.
type policyGroup struct {
	name     string
	selector map[string]any
	// controller: the selector names a label that a controller adds.
	controller bool
	cost       int
	// open are the ports that other namespaces get to, blocks those open to a
	// wide private address block.
	open, blocks portIndex
}

// namespacePolicies are the policies of a namespace, read once.
type namespacePolicies struct {
	count              int
	wrongType, unknown string
	groups             []*policyGroup
}

// openCache keeps what GPW-066 reads again for every pod. The counters tell a
// test how much work was done.
type openCache struct {
	policies map[string]*namespacePolicies
	admin    map[string][]model.Resource
	views    map[string]*podView
	// callers and named are what GPW-092 has read, and its work.
	callers      map[callerKey]callers
	named        map[string]int
	spent        map[string]int
	shaped, read int
}

func (sc *scope) openCache() *openCache {
	if sc.open == nil {
		sc.open = &openCache{policies: map[string]*namespacePolicies{}, admin: map[string][]model.Resource{},
			views: map[string]*podView{}, spent: map[string]int{},
			callers: map[callerKey]callers{}, named: map[string]int{}}
	}
	return sc.open
}

func selectorCost(sel map[string]any) int {
	n := 1 + len(model.Map(sel, "matchLabels"))
	for _, e := range model.Slice(sel, "matchExpressions") {
		values, _ := e["values"].([]any)
		n += 1 + len(values)
	}
	return n
}

// ingressPolicies groups the NetworkPolicies of the namespace that bear on
// ingress, and remembers one that could not be read.
func (sc *scope) ingressPolicies(all []model.Resource, ns string) *namespacePolicies {
	cache := sc.openCache()
	if out, ok := cache.policies[ns]; ok {
		return out
	}
	out := &namespacePolicies{}
	bySelector := map[string]*policyGroup{}
	for _, p := range netPolicies(ns, sc.index(all)) {
		if !kubernetesPolicy(p) {
			continue
		}
		out.count++
		cache.shaped++
		switch problem := shape(p); {
		case problem.wrongType != "":
			out.wrongType = "NetworkPolicy " + ns + "/" + p.Name() + " " + problem.wrongType
			continue
		case problem.unknown != "":
			out.unknown = "NetworkPolicy " + p.Name() + " has an unknown " + problem.unknown
			continue
		}
		if ingress, _ := policyTypes(p); !ingress {
			continue
		}
		selector := model.Map(p, "spec", "podSelector")
		key, _ := json.Marshal(selector)
		group := bySelector[string(key)]
		if group == nil {
			group = &policyGroup{name: p.Name(), selector: selector, controller: namesControllerLabel(selector),
				cost: selectorCost(selector)}
			bySelector[string(key)] = group
			out.groups = append(out.groups, group)
		}
		for _, rule := range ingressRules(p) {
			switch {
			case admitsOtherNamespaces(rule):
				group.open.add(p.Name(), rule)
			case widePrivateBlock(rule):
				group.blocks.add(p.Name(), rule)
			}
		}
	}
	for _, g := range out.groups {
		g.open.seal()
		g.blocks.seal()
	}
	cache.policies[ns] = out
	return out
}

// selectorExcludes reports that a label selector clearly does not select an
// object with these labels. later names labels that may still be added.
func selectorExcludes(sel map[string]any, labels map[string]string, later bool) bool {
	return sel != nil && !(later && namesControllerLabel(sel)) && !selectorMatches(sel, labels)
}

// namespaceExcluded reports a selector that names other namespaces. Only the
// name label is certain.
func namespaceExcluded(sel map[string]any, ns string) bool {
	if v, ok := model.Map(sel, "matchLabels")[metadataNameLabel]; ok && fmt.Sprint(v) != ns {
		return true
	}
	return slices.ContainsFunc(model.Slice(sel, "matchExpressions"), func(e map[string]any) bool {
		if model.Str(e, "key") != metadataNameLabel {
			return false
		}
		named := slices.Contains(model.Strings(e, "values"), ns)
		op := model.Str(e, "operator")
		return op == "In" && !named || op == "NotIn" && named || op == "DoesNotExist"
	})
}

// ciliumExcludes reports an endpointSelector that clearly selects other pods.
func ciliumExcludes(sel map[string]any, ns string, pod *podView) bool {
	for k, v := range model.Map(sel, "matchLabels") {
		key := ciliumLabelKey(k)
		switch {
		case key == ciliumNamespaceLabel:
			if fmt.Sprint(v) != ns {
				return true
			}
		case strings.Contains(key, "io.cilium") || strings.HasPrefix(key, "reserved:") || pod.template && slices.Contains(controllerLabels, key):
		case pod.labels[key] != fmt.Sprint(v):
			return true
		}
	}
	return false
}

// unevaluated says what policies that are not evaluated might do to a pod.
type unevaluated struct{ opens, blocks bool }

func ciliumIngress(ns string, pod *podView, ix *resIndex, sc *scope) (out unevaluated) {
	for _, list := range [][]model.Resource{ix.byKindNS[kindCiliumPolicy][ns], ix.byKind[kindCiliumClusterPol]} {
		for _, r := range list {
			clusterWide := r.Kind() == kindCiliumClusterPol
			entries := model.Slice(r, "specs")
			if spec := model.Map(r, "spec"); spec != nil {
				entries = append(entries, spec)
			}
			for _, e := range entries {
				rules, _ := e["ingress"].([]any)
				if !pod.spend(sc, ns, 1+len(rules)) {
					return out
				}
				sel, ok := e["endpointSelector"].(map[string]any)
				allow, deny := model.Slice(e, "ingress"), model.Slice(e, "ingressDeny")
				if !ok || len(allow)+len(deny) == 0 || ciliumExcludes(sel, ns, pod) {
					continue
				}
				// A policy that selects a pod closes it to all it does not allow.
				out.blocks = true
				for _, rule := range allow {
					out.opens = out.opens || ciliumRuleOpen(rule, "ingress", clusterWide)
				}
			}
		}
	}
	return out
}

// adminIngress says what cluster wide policies, and namespaced ones of other
// makers, might do. A baseline policy counts only where no NetworkPolicy does.
func adminIngress(all []model.Resource, ns string, pod *podView, isolated bool, sc *scope) (out unevaluated) {
	cache := sc.openCache()
	list, ok := cache.admin[ns]
	if !ok {
		for _, kind := range adminPolicyKinds {
			list = append(list, sc.ofKind(all, kind)...)
		}
		// Calico and others also call their namespaced policy NetworkPolicy.
		for _, p := range sc.ofKindIn(all, "NetworkPolicy", ns) {
			if !kubernetesPolicy(p) {
				list = append(list, p)
			}
		}
		cache.admin[ns] = list
	}
	for _, p := range list {
		rules := model.Slice(p, "spec", "ingress")
		if !pod.spend(sc, ns, 1+len(rules)) {
			return out
		}
		if len(rules) == 0 || isolated && p.Kind() == "BaselineAdminNetworkPolicy" {
			continue
		}
		subject := model.Map(p, "spec", "subject")
		pods := model.Map(subject, "pods")
		if namespaceExcluded(model.Map(subject, "namespaces"), ns) || namespaceExcluded(model.Map(pods, "namespaceSelector"), ns) ||
			selectorExcludes(model.Map(pods, "podSelector"), pod.labels, pod.template) {
			continue
		}
		// The selectors of other makers are not read.
		other := subject == nil
		for _, rule := range rules {
			switch model.Str(rule, "action") {
			case "Allow", "Accept":
				out.opens = true
				out.blocks = out.blocks || other
			case "Deny":
				out.blocks = true
			default:
				out.blocks = out.blocks || other
			}
		}
	}
	return out
}

func kubernetesPolicy(p model.Resource) bool {
	v := p.APIVersion()
	return strings.HasPrefix(v, "networking.k8s.io/") || strings.HasPrefix(v, "extensions/")
}

// prepare works out once which policies bear on the pod.
func prepare(all []model.Resource, ns string, pod *podView, sc *scope) {
	if pod.prepared {
		return
	}
	pod.prepared = true
	for _, g := range sc.ingressPolicies(all, ns).groups {
		if !pod.spend(sc, ns, g.cost) {
			return
		}
		switch {
		case pod.template && g.controller:
			pod.controller = "NetworkPolicy " + g.name + " selects by a label that a controller adds to the pod"
		case selectorMatches(g.selector, pod.labels):
			pod.selected = append(pod.selected, g)
		}
	}
	pod.cilium = ciliumIngress(ns, pod, sc.index(all), sc)
	pod.admin = adminIngress(all, ns, pod, len(pod.selected) > 0, sc)
}

// reachable evaluates the NetworkPolicies of the namespace for one port, as
// Kubernetes does: a pod no policy selects for ingress takes everything, and
// otherwise the rules of all policies that select it add up.
func reachable(all []model.Resource, ns string, pod *podView, port int, sc *scope) reach {
	if pod.hostNetwork {
		return reach{open: true, why: "hostNetwork is set, so NetworkPolicy does not limit who can reach it"}
	}
	if out, ok := pod.reaches[port]; ok {
		return out
	}
	if pod.over == "" {
		out := evaluateReach(all, ns, pod, port, sc)
		if pod.over == "" {
			pod.reaches[port] = out
			return out
		}
	}
	return reach{notJudged: pod.over}
}

func evaluateReach(all []model.Resource, ns string, pod *podView, port int, sc *scope) reach {
	prepare(all, ns, pod, sc)
	ix := sc.index(all)
	policies := sc.ingressPolicies(all, ns)
	isolated, byPolicy, byBlock := len(pod.selected) > 0, "", ""
	portUnknown := false
	for _, g := range pod.selected {
		// A port may have many names, each one looked at.
		if !pod.spend(sc, ns, 1+len(pod.named)) {
			break
		}
		name, unsure := g.open.match(port, pod)
		portUnknown = portUnknown || unsure
		if name != "" {
			byPolicy = name
			break
		}
		if byBlock == "" {
			name, unsure = g.blocks.match(port, pod)
			if byBlock = name; byBlock == "" && unsure {
				byBlock = g.name
			}
		}
	}
	out := reach{wrongType: policies.wrongType, notJudged: first(policies.unknown, pod.controller)}
	const unread = "Cilium or other policies that are not evaluated may change who can reach it"
	blocks := pod.cilium.blocks || pod.admin.blocks
	switch {
	case byPolicy != "":
		return reach{open: true, unconfirmed: blocks, why: "NetworkPolicy " + byPolicy + " lets callers from other namespaces reach it", wrongType: out.wrongType}
	case out.wrongType != "" || out.notJudged != "":
		return out
	case portUnknown:
		return reach{notJudged: "its port is not known and NetworkPolicies allow only some ports"}
	case isolated && byBlock != "":
		return reach{notJudged: "NetworkPolicy " + byBlock + " allows an address block that may hold pods of other namespaces"}
	case isolated:
		if pod.cilium.opens || pod.admin.opens {
			return reach{notJudged: unread}
		}
		return reach{}
	case !sc.fromCluster && ix.nsObject[ns] == nil && policies.count == 0:
		return reach{notJudged: "the input holds neither the Namespace nor a NetworkPolicy of it, so it may leave the policies out"}
	}
	why := "the namespace has no NetworkPolicy"
	if policies.count > 0 {
		why = "no NetworkPolicy selects the pod for ingress"
	}
	return reach{open: true, absent: true, unconfirmed: blocks, why: why}
}

func namesControllerLabel(sel map[string]any) bool {
	for k := range model.Map(sel, "matchLabels") {
		if slices.Contains(controllerLabels, k) {
			return true
		}
	}
	return slices.ContainsFunc(model.Slice(sel, "matchExpressions"), func(e map[string]any) bool {
		return slices.Contains(controllerLabels, model.Str(e, "key"))
	})
}

// outcomeKind is one of the four answers GPW-066 has about a server.
type outcomeKind int

const (
	// outcomeNone is not an answer: judgeContainer never returns it.
	outcomeNone outcomeKind = iota
	outcomeFinding
	outcomeNote
	outcomeLimited
	outcomeNotServer
)

// outcome is what GPW-066 says about one server of one container.
type outcome struct {
	kind              outcomeKind
	container, server string
	// reason says why it is limited, not a server, or not judged. wrongType
	// names a value of the wrong type instead.
	reason, wrongType string
	// The parts of a finding.
	ports, auth         []string
	why                 string
	absent, unconfirmed bool
}

// judgeContainer answers for every container that has a known server image or
// a command that starts a server, and returns nothing for any other.
func judgeContainer(all []model.Resource, ns string, pod *podView, spec, c map[string]any, ends bool, sc *scope) []outcome {
	image, _ := serverImage(model.Str(c, "image"))
	cc := readContainer(c)
	found, unknown, more := cc.launches(image)
	server := image
	if len(found) > 0 {
		server = found[0].server
	}
	server = first(server, cc.hidden)
	hook := hookServer(c)
	if server == "" && hook == "" {
		return nil
	}
	name := cname(c)
	server = first(server, hook)
	if ends {
		return []outcome{{kind: outcomeNotServer, container: name, server: server, reason: "an init container ends before the pod serves"}}
	}
	var out []outcome
	add := func(o outcome) {
		o.container = name
		if o.kind == outcomeFinding {
			for i := range out {
				if out[i].kind != outcomeFinding || out[i].server != o.server {
					continue
				}
				for _, p := range o.ports {
					if !slices.Contains(out[i].ports, p) {
						out[i].ports = append(out[i].ports, p)
					}
				}
				for _, a := range o.auth {
					if !slices.Contains(out[i].auth, a) {
						out[i].auth = append(out[i].auth, a)
					}
				}
				return
			}
		}
		out = append(out, o)
	}
	for _, l := range found {
		for _, o := range judgeNetwork(all, ns, pod, spec, name, l.server, cc.judgeLaunch(l), sc) {
			add(o)
		}
	}
	// A command that is not understood may start a server of its own.
	covered := slices.ContainsFunc(out, func(o outcome) bool { return o.kind == outcomeFinding || o.kind == outcomeNote })
	if hook != "" {
		for _, o := range judgeNetwork(all, ns, pod, spec, name, hook, verdict{listeners: []listener{{}}, unread: "a postStart hook starts a server"}, sc) {
			add(o)
		}
	}
	// A container that is only known by its hook runs something else.
	if image == "" && len(found) == 0 && cc.hidden == "" {
		return out
	}
	if more && len(found) == maxLaunches {
		return append(out, outcome{kind: outcomeNote, container: name, server: server, reason: overBudget})
	}
	unread, notServer := cc.commandGap(c, image, server, found, unknown, more)
	switch {
	case covered:
		unread = ""
	case notServer != "":
		return append(out, outcome{kind: outcomeNotServer, container: name, server: server, reason: notServer})
	}
	if unread != "" {
		// Which port it would use is not known.
		for _, o := range judgeNetwork(all, ns, pod, spec, name, server, verdict{listeners: []listener{{}}, unread: unread}, sc) {
			add(o)
		}
	}
	return out
}

// commandGap says what of the command of a container is not read, or why it
// starts no server at all.
func (cc *containerCommand) commandGap(c map[string]any, image, server string, found []launched, unknown, more bool) (unread, notServer string) {
	switch {
	case len(found) > 0 && (unknown || more || cc.unread):
		return "part of the command is not understood and may start another server", ""
	case unknown || more || cc.unread:
		return notInCommand(server), ""
	case len(found) > 0:
		return "", ""
	case len(cc.segments) > 0 && len(model.Strings(c, "command")) > 0:
		return "", "its command starts no server"
	case len(cc.segments) > 0 && !slices.ContainsFunc(cc.segments, func(s shellSegment) bool { return !harmless(cc.words[s.from:s.to]) }):
		return "", "its arguments start no server"
	case cc.impliedHarmless(image):
		return "", "its arguments start no server"
	}
	return notInCommand(server), ""
}

func notInCommand(server string) string {
	return "what the " + strings.TrimPrefix(server, "the ") + " image runs here is not in the command, or is a script or program that is not read"
}

// hookServer says which server a postStart hook starts.
func hookServer(c map[string]any) string {
	hook := model.Strings(c, "lifecycle", "postStart", "exec", "command")
	if len(hook) == 0 {
		return ""
	}
	words, _, _ := commandSegments(map[string]any{"command": model.Map(c, "lifecycle", "postStart", "exec")["command"]})
	for i := range words {
		if s := serverLaunch(words, i); s != "" {
			return s
		}
	}
	return ""
}

// judgeNetwork puts what the command shows next to who can reach the pod.
func judgeNetwork(all []model.Resource, ns string, pod *podView, spec map[string]any, name, server string, v verdict, sc *scope) []outcome {
	one := func(kind outcomeKind, reason string) []outcome {
		return []outcome{{kind: kind, server: server, reason: reason}}
	}
	// unless gives a note unless no other namespace can reach any of the ports.
	unless := func(cause string, ports ...int) []outcome {
		for _, port := range ports {
			switch r := reachable(all, ns, pod, port, sc); {
			case r.wrongType != "":
				return []outcome{{kind: outcomeNote, server: server, reason: cause, wrongType: r.wrongType}}
			case r.open || r.notJudged != "":
				return one(outcomeNote, cause)
			}
		}
		return one(outcomeLimited, "NetworkPolicy lets no other namespace reach it")
	}
	switch {
	case v.notServer != "":
		return one(outcomeNotServer, v.notServer)
	case v.limited != "":
		return one(outcomeLimited, v.limited)
	case v.loopback:
		ports, others := otherPorts(spec, name)
		if !others {
			return one(outcomeLimited, "it listens on loopback")
		}
		out := unless(server+" listens on loopback, and what the other container that serves in front of it requires is not read", ports...)
		if out[0].kind == outcomeLimited {
			out[0].reason = "it listens on loopback"
		}
		return out
	case v.unread != "":
		return unless(v.unread, 0)
	}
	found := outcome{kind: outcomeFinding, server: server, unconfirmed: true}
	var note, wrongType string
	for _, l := range v.listeners {
		r := reachable(all, ns, pod, l.port, sc)
		note, wrongType = first(r.notJudged, note), first(r.wrongType, wrongType)
		if !r.open {
			continue
		}
		text := "a port that is not read"
		if l.port != 0 {
			text = "port " + strconv.Itoa(l.port)
		}
		found.ports = append(found.ports, strings.TrimSpace(l.protocol+" "+text))
		if !slices.Contains(found.auth, l.auth) {
			found.auth = append(found.auth, l.auth)
		}
		found.why, found.absent = r.why, r.absent
		found.unconfirmed = found.unconfirmed && r.unconfirmed
	}
	var out []outcome
	if len(found.ports) > 0 {
		out = append(out, found)
		note = ""
	}
	if note != "" || wrongType != "" {
		out = append(out, outcome{kind: outcomeNote, server: server, reason: note, wrongType: wrongType})
	}
	if len(out) == 0 {
		return one(outcomeLimited, "NetworkPolicy lets no other namespace reach it")
	}
	return out
}

// otherPorts lists the ports that the containers next to the server declare,
// with 0 for one that declares none. others is false when there is none.
func otherPorts(spec map[string]any, server string) (ports []int, others bool) {
	ends := endingContainers(spec)
	for _, c := range model.Containers(spec) {
		if cname(c) == server || ends[cname(c)] {
			continue
		}
		others = true
		declared := false
		for _, p := range model.Slice(c, "ports") {
			if n, ok := model.Num(p, "containerPort"); ok && n >= 1 && n <= 65535 {
				ports, declared = append(ports, int(n)), true
			}
		}
		if !declared {
			ports = append(ports, 0)
		}
	}
	slices.Sort(ports)
	ports = slices.Compact(ports)
	// A port that is not known stands for more than are looked at.
	if len(ports) > maxLaunches {
		ports = []int{0}
	}
	return ports, others
}

// endingContainers are the init containers that end before the pod serves.
func endingContainers(spec map[string]any) map[string]bool {
	out := map[string]bool{}
	for _, c := range model.Slice(spec, "initContainers") {
		if model.Str(c, "restartPolicy") != "Always" {
			out[cname(c)] = true
		}
	}
	return out
}

// commandBytes is how much command text a container has.
func commandBytes(c map[string]any) (n int) {
	for _, list := range [][]string{model.Strings(c, "command"), model.Strings(c, "args"),
		model.Strings(c, "lifecycle", "postStart", "exec", "command")} {
		for _, s := range list {
			n += len(s) + 1
		}
	}
	return n
}

// openServers answers for the containers of a pod.
func openServers(res model.Resource, spec map[string]any, all []model.Resource, sc *scope) []outcome {
	ns := res.Namespace()
	pod := sharedView(res, spec, sc)
	ends := endingContainers(spec)
	var out []outcome
	for _, c := range model.Containers(spec) {
		if commandBytes(c) > maxCommandBytes {
			out = append(out, outcome{kind: outcomeNote, container: cname(c), reason: overBudget})
			continue
		}
		out = append(out, judgeContainer(all, ns, pod, spec, c, ends[cname(c)], sc)...)
	}
	return out
}

// checkOpenServer (GPW-066) flags a tenant's inference server that asks no
// caller for a key or a certificate and that no NetworkPolicy keeps other
// namespaces from.
func checkOpenServer(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	ns := res.Namespace()
	if !ok || !sc.workload(ns) || sc.finished(res) {
		return nil
	}
	var out []string
	for _, o := range openServers(res, spec, all, sc) {
		if o.kind != outcomeFinding {
			continue
		}
		text := fmt.Sprintf("container %s serves %s on %s with %s, and %s",
			o.container, o.server, strings.Join(o.ports, " and "), strings.Join(o.auth, " and "), o.why)
		if slices.ContainsFunc(model.Containers(spec), func(c map[string]any) bool { return cname(c) == o.container && sharesCache(spec, c, o.server, o.ports) }) {
			text += ". Those callers also share one prompt cache, so response times can show one what another sent"
		}
		if o.unconfirmed {
			text += ". Unconfirmed: a Cilium or other policy that is not evaluated might block those callers"
		}
		msg := sc.key(text, "container "+o.container+" open "+o.server)
		// Ollama's one port also pulls, creates and deletes models.
		if o.server == serverOllama {
			msg = sc.severity(msg, "high")
		}
		if o.absent {
			msg = sc.absent(msg, append(slices.Clone(policyKinds), adminPolicyKinds...)...)
		}
		out = append(out, sc.affects(msg, ns))
	}
	return out
}

// OpenServerNotes lists what GPW-066 could not judge: a setting it could not
// read is a note, a value of the wrong type leaves the scan incomplete.
func OpenServerNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, "inference-open-server")
	if id == "" {
		return nil
	}
	sc := newScope(resources, o)
	notJudged, wrong := map[string][]string{}, map[string][]string{}
	o.tenantPods(resources, func(res model.Resource, spec map[string]any, place string) {
		if sc.finished(res) {
			return
		}
		for _, s := range openServers(res, spec, resources, sc) {
			if s.kind != outcomeNote {
				continue
			}
			where := place
			if s.container != "" {
				where += " container " + s.container
			}
			if s.reason != "" {
				notJudged[s.reason] = append(notJudged[s.reason], where)
			}
			if s.wrongType != "" {
				wrong[s.wrongType] = append(wrong[s.wrongType], where)
			}
		}
	})
	var out []Skip
	add := func(reason, format string, by map[string][]string) {
		var causes []string
		for cause := range by {
			causes = append(causes, cause)
		}
		sort.Strings(causes)
		for _, cause := range causes {
			places := by[cause]
			sort.Strings(places)
			out = append(out, Skip{RuleID: id, Reason: reason, Partial: true,
				Detail: fmt.Sprintf(format, shortList(slices.Compact(places)), cause)})
		}
	}
	add(SkipNotJudged, "inference server not judged (%s): %s", notJudged)
	add(SkipSetting, "not judged (%s): %s is of the wrong type", wrong)
	return out
}
