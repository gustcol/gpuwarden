// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// podView is what NetworkPolicy sees of a pod.
type podView struct {
	labels      map[string]string
	hostNetwork bool
	template    bool
	ports       []map[string]any
}

func viewPod(res model.Resource, spec map[string]any) podView {
	var meta map[string]any
	switch res.Kind() {
	case "Pod":
		meta = model.Map(res, "metadata")
	case "CronJob":
		meta = model.Map(res, "spec", "jobTemplate", "spec", "template", "metadata")
	default:
		meta = model.Map(res, "spec", "template", "metadata")
	}
	p := podView{labels: map[string]string{}, template: res.Kind() != "Pod", hostNetwork: model.Bool(spec, "hostNetwork")}
	for k, v := range model.Map(meta, "labels") {
		p.labels[k] = fmt.Sprint(v)
	}
	for _, c := range model.Containers(spec) {
		p.ports = append(p.ports, model.Slice(c, "ports")...)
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
		return !block && namespacesAreEverything(peer)
	})
}

// portAllowed reports whether a rule covers a TCP port of the pod. unknown
// means the port of the server is not known and the rule names ports.
func portAllowed(rule map[string]any, port int, pod podView) (yes, unknown bool) {
	ports := model.Slice(rule, "ports")
	if len(ports) == 0 {
		return true, false
	}
	for _, p := range ports {
		if proto := model.Str(p, "protocol"); proto != "" && proto != "TCP" {
			continue
		}
		if p["port"] == nil {
			return true, false
		}
		if port == 0 {
			return false, true
		}
		if name, ok := p["port"].(string); ok {
			for _, cp := range pod.ports {
				proto := model.Str(cp, "protocol")
				n, has := model.Num(cp, "containerPort")
				if model.Str(cp, "name") == name && (proto == "" || proto == "TCP") && has && n == float64(port) {
					return true, false
				}
			}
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
		if float64(port) >= from && float64(port) <= to {
			return true, false
		}
	}
	return false, false
}

// reach is whether another tenant gets to one port of a pod.
type reach struct {
	open bool
	// why ends the sentence of a finding. absent: it says a policy is missing.
	why    string
	absent bool
	// notJudged and wrongType say why the answer is not known.
	notJudged, wrongType string
}

// ciliumIngress says what Cilium policies that could apply to the namespace do
// about ingress. They are not evaluated.
func ciliumIngress(ns string, ix *resIndex) (some, opens, denies bool) {
	for _, list := range [][]model.Resource{ix.byKindNS[kindCiliumPolicy][ns], ix.byKind[kindCiliumClusterPol]} {
		for _, r := range list {
			clusterWide := r.Kind() == kindCiliumClusterPol
			entries := model.Slice(r, "specs")
			if spec := model.Map(r, "spec"); spec != nil {
				entries = append(entries, spec)
			}
			for _, e := range entries {
				sel, ok := e["endpointSelector"].(map[string]any)
				allow, deny := model.Slice(e, "ingress"), model.Slice(e, "ingressDeny")
				if !ok || len(allow)+len(deny) == 0 || (clusterWide && otherNamespaceOnly(sel, ns)) {
					continue
				}
				some = true
				denies = denies || len(deny) > 0
				for _, rule := range allow {
					opens = opens || ciliumRuleOpen(rule, "ingress", clusterWide)
				}
			}
		}
	}
	return some, opens, denies
}

// otherNamespaceOnly reports a selector that pins another namespace.
func otherNamespaceOnly(sel map[string]any, ns string) bool {
	for k, v := range model.Map(sel, "matchLabels") {
		if ciliumLabelKey(k) == ciliumNamespaceLabel && fmt.Sprint(v) != ns {
			return true
		}
	}
	return false
}

// adminIngress says what cluster wide policies that are not evaluated do about
// ingress.
func adminIngress(all []model.Resource, ns string, sc *scope) (some, opens bool) {
	var list []model.Resource
	for _, kind := range adminPolicyKinds {
		list = append(list, sc.ofKind(all, kind)...)
	}
	// Calico and others also call their namespaced policy NetworkPolicy.
	for _, p := range sc.ofKindIn(all, "NetworkPolicy", ns) {
		if !kubernetesPolicy(p) {
			list = append(list, p)
		}
	}
	for _, p := range list {
		rules := model.Slice(p, "spec", "ingress")
		if len(rules) == 0 {
			continue
		}
		some = true
		for _, rule := range rules {
			if a := model.Str(rule, "action"); a == "Allow" || a == "Accept" {
				opens = true
			}
		}
	}
	return some, opens
}

func kubernetesPolicy(p model.Resource) bool {
	v := p.APIVersion()
	return strings.HasPrefix(v, "networking.k8s.io/") || strings.HasPrefix(v, "extensions/")
}

// reachable evaluates the NetworkPolicies of the namespace for one port, as
// Kubernetes does: a pod no policy selects for ingress takes everything, and
// otherwise the rules of all policies that select it add up.
func reachable(all []model.Resource, ns string, pod podView, port int, sc *scope) reach {
	if pod.hostNetwork {
		return reach{open: true, why: "hostNetwork is set, so NetworkPolicy does not limit who can reach it"}
	}
	ix := sc.index(all)
	policies := netPolicies(ns, ix)
	policies = slices.DeleteFunc(policies, func(p model.Resource) bool { return !kubernetesPolicy(p) })
	isolated, byPolicy := false, ""
	var out reach
	portUnknown := false
	for _, p := range policies {
		problem := shape(p)
		if problem.wrongType != "" {
			out.wrongType = "NetworkPolicy " + ns + "/" + p.Name() + " " + problem.wrongType
			continue
		}
		if problem.unknown != "" {
			out.notJudged = "NetworkPolicy " + p.Name() + " has an unknown " + problem.unknown
			continue
		}
		if ingress, _ := policyTypes(p); !ingress {
			continue
		}
		sel := model.Map(p, "spec", "podSelector")
		if pod.template && namesControllerLabel(sel) {
			out.notJudged = "NetworkPolicy " + p.Name() + " selects by a label that a controller adds to the pod"
			continue
		}
		if !selectorMatches(sel, pod.labels) {
			continue
		}
		isolated = true
		for _, rule := range model.Slice(p, "spec", "ingress") {
			if !admitsOtherNamespaces(rule) {
				continue
			}
			yes, unknown := portAllowed(rule, port, pod)
			portUnknown = portUnknown || unknown
			if yes && byPolicy == "" {
				byPolicy = p.Name()
			}
		}
	}
	cilium, ciliumOpens, ciliumDenies := ciliumIngress(ns, ix)
	admin, adminOpens := adminIngress(all, ns, sc)
	const unevaluated = "Cilium or other policies that are not evaluated may change who can reach it"
	switch {
	case byPolicy != "":
		if ciliumDenies || admin {
			return reach{notJudged: unevaluated}
		}
		return reach{open: true, why: "NetworkPolicy " + byPolicy + " lets callers from other namespaces reach it", wrongType: out.wrongType}
	case out.wrongType != "" || out.notJudged != "":
		return out
	case portUnknown:
		return reach{notJudged: "its port is not known and NetworkPolicies allow only some ports"}
	case isolated:
		if ciliumOpens || adminOpens {
			return reach{notJudged: unevaluated}
		}
		return reach{}
	case cilium || admin:
		return reach{notJudged: unevaluated}
	case !sc.fromCluster && ix.nsObject[ns] == nil && len(policies) == 0:
		return reach{notJudged: "the input holds neither the Namespace nor a NetworkPolicy of it, so it may leave the policies out"}
	}
	why := "the namespace has no NetworkPolicy"
	if len(policies) > 0 {
		why = "no NetworkPolicy selects the pod for ingress"
	}
	return reach{open: true, absent: true, why: why}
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

// openServer is what GPW-066 says about one server of one container.
type openServer struct {
	container, server, message string
	absent                     bool
	// notJudged and wrongType say why there is no message, or what is left out.
	notJudged, wrongType string
}

func openServers(res model.Resource, spec map[string]any, all []model.Resource, sc *scope) []openServer {
	ns := res.Namespace()
	pod := viewPod(res, spec)
	skip := map[string]bool{}
	for _, c := range model.Slice(spec, "initContainers") {
		if model.Str(c, "restartPolicy") != "Always" {
			skip[cname(c)] = true
		}
	}
	var out []openServer
	for _, c := range model.Containers(spec) {
		if skip[cname(c)] {
			continue
		}
		found, script := servers(c)
		if script != "" {
			// Which port it would use is not known.
			if r := reachable(all, ns, pod, 0, sc); r.open {
				out = append(out, openServer{container: cname(c), server: script,
					notJudged: "what the " + strings.TrimPrefix(script, "the ") + " image runs here is not in the command, or is a script or program that is not read"})
			}
		}
		for _, l := range found {
			o := openServer{container: cname(c), server: l.server}
			v := judgeServer(c, l)
			switch {
			case v.limited:
				continue
			case v.loopback:
				if !proxyReachable(all, ns, pod, spec, cname(c), sc) {
					continue
				}
				o.notJudged = l.server + " listens on loopback, and what the other container that serves in front of it requires is not read"
				out = append(out, o)
				continue
			}
			var ports []string
			var why reach
			for _, listen := range v.listeners {
				r := reachable(all, ns, pod, listen.port, sc)
				if r.wrongType != "" {
					o.wrongType = r.wrongType
				}
				if r.notJudged != "" {
					o.notJudged = r.notJudged
				}
				if !r.open {
					continue
				}
				why = r
				text := "a port that a variable sets"
				if listen.port != 0 {
					text = "port " + strconv.Itoa(listen.port)
				}
				ports = append(ports, strings.TrimSpace(listen.protocol+" "+text))
			}
			switch {
			case len(ports) == 0:
				if o.notJudged == "" && o.wrongType == "" {
					continue
				}
			case v.unread != "":
				o.notJudged = v.unread
			default:
				o.notJudged = ""
				o.message = fmt.Sprintf("container %s serves %s on %s with %s, and %s",
					cname(c), l.server, strings.Join(ports, " and "), v.auth, why.why)
				o.absent = why.absent
			}
			out = append(out, o)
		}
	}
	return out
}

// proxyReachable reports that another container of the pod declares a port
// that other tenants reach.
func proxyReachable(all []model.Resource, ns string, pod podView, spec map[string]any, server string, sc *scope) bool {
	for _, c := range model.Containers(spec) {
		if cname(c) == server {
			continue
		}
		for _, p := range model.Slice(c, "ports") {
			if n, ok := model.Num(p, "containerPort"); ok && n >= 1 && n <= 65535 && reachable(all, ns, pod, int(n), sc).open {
				return true
			}
		}
	}
	return false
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
		if o.message == "" {
			continue
		}
		msg := sc.key(o.message, "container "+o.container+" open "+o.server)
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
			where := place + " container " + s.container
			if s.notJudged != "" {
				notJudged[s.notJudged] = append(notJudged[s.notJudged], where)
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
