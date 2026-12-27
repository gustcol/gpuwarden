// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

// Facts behind GPW-092. A server reuses the KV cache of a prompt that starts
// the same, whoever sent it, so response times tell a caller what others sent:
// https://github.com/vllm-project/vllm/security/advisories/GHSA-4qjh-9fv9-r85r
// vLLM: docs/usage/security.md (no isolation between tenants of one server, and
// cache_salt "is not an isolation boundary"). Prefix caching by release, from
// vllm/engine/arg_utils.py: off before 0.6.6; 0.6.6 and 0.7 turn it on with
// VLLM_USE_V1=1; from 0.8.0 on with the V1 engine, the default; from 0.12.0 by
// model, on for text generation. From 0.8 to 0.10 some options make it fall
// back to the V0 engine, which leaves the cache off (_is_v1_supported_oracle).
// --enable-prefix-caching and --no-enable-prefix-caching set it.
// SGLang: on unless --disable-radix-cache (server_args.py in 0.4.6 to 0.5.5,
// arg_groups/fields/memory.py in 0.5.21 and 1.0.1). A decode server of a
// disaggregated pair turns it off unless
// --disaggregation-decode-enable-radix-cache, and --enable-mis, deterministic
// inference and the dual_chunk_flash_attn backend may turn it off
// (server_args.py, arg_groups/pd_disaggregation_hook.py, attention_hook.py).

type cacheState int

const (
	cacheOff cacheState = iota
	cacheOn
	cacheMaybe
)

// lastSwitch says which of two switches a command gives last: 1 for on, -1
// for off, 0 for neither. argparse takes a shortened option, so a word that is
// the start of a switch counts from its shortest form on.
func lastSwitch(args []string, on, shortOn, off, shortOff string) (out int) {
	for _, w := range args {
		name, _, _ := strings.Cut(w, "=")
		name = strings.ReplaceAll(name, "_", "-")
		switch {
		case on != "" && strings.HasPrefix(name, shortOn) && strings.HasPrefix(on, name):
			out = 1
		case strings.HasPrefix(name, shortOff) && strings.HasPrefix(off, name):
			out = -1
		}
	}
	return out
}

// switched reports a switch without a value that a command gives, shortened
// or not.
func switched(args []string, flag, shortest string) bool {
	return lastSwitch(args, "", "", flag, shortest) != 0
}

// v0Fallbacks are the options that make vLLM 0.8 to 0.10 use the V0 engine.
var v0Fallbacks = []string{"--logits-processor-pattern", "--preemption-mode", "--disable-async-output-proc",
	"--scheduling-policy", "--num-scheduler-steps", "--scheduler-delay-factor", "--guided-decoding-backend",
	"--kv-cache-dtype", "--enable-prompt-adapter", "--enable-prompt-embeds", "--max-num-partial-prefills",
	"--max-long-partial-prefills", "--otlp-traces-endpoint", "--collect-detailed-traces", "--speculative-config",
	"--speculative-model", "--pipeline-parallel-size"}

// otherEngine reports an option or a variable that may select the V0 engine.
func (cc *containerCommand) otherEngine(l launched) bool {
	value := func(flag string) string { return cc.option(l, flag, "", "").value }
	switch value("--load-format") {
	case "tensorizer", "sharded_state":
		return true
	}
	switch value("--dtype") {
	case "", "auto", "bfloat16", "float16", "half":
	default:
		return true
	}
	backend := cc.envSetting(l, "VLLM_ATTENTION_BACKEND")
	return value("--quantization") == "gguf" || backend.set || backend.unknown != "" ||
		slices.ContainsFunc(v0Fallbacks, func(flag string) bool { return len(flagValue(l.args, flag, "")) > 0 })
}

// promptCache says whether the server of a launch reuses prompts. why says
// what keeps that from being known.
func (cc *containerCommand) promptCache(l launched) (state cacheState, why string) {
	set := 0
	if l.server == serverVLLM {
		set = lastSwitch(l.args, "--enable-prefix-caching", "--enable-pref", "--no-enable-prefix-caching", "--no-enable-pref")
	} else {
		set = lastSwitch(l.args, "", "", "--disable-radix-cache", "--disable-radix")
	}
	mode := cc.option(l, "--disaggregation-mode", "--disaggregation-mo", "")
	switch unread := cc.commandUnread(l); {
	case unread != "":
		return cacheMaybe, unread
	case set < 0:
		return cacheOff, ""
	case cc.option(l, "--config", "", "").set:
		return cacheMaybe, "--config names a file that may set it"
	case l.server == serverSGLang && mode.value == "decode" &&
		!switched(l.args, "--disaggregation-decode-enable-radix-cache", "--disaggregation-decode-enable-r"):
		return cacheOff, ""
	case l.server == serverSGLang && mode.unknown != "":
		return cacheMaybe, "--disaggregation-mode is not read, and a decode server has it off"
	case l.server == serverSGLang && (switched(l.args, "--enable-mis", "--enable-mis") ||
		switched(l.args, "--enable-deterministic-inference", "--enable-det") ||
		cc.option(l, "--attention-backend", "", "").value == "dual_chunk_flash_attn"):
		return cacheMaybe, "an option may turn it off"
	case set > 0:
		return cacheOn, ""
	}
	repo, tag, _ := advisory.SplitImage(model.Str(cc.c, "image"))
	component, release := officialImage(repo, tag)
	version, ok := advisory.ParseVersion(release)
	official := component == advisory.VLLM && l.server == serverVLLM || component == advisory.SGLang && l.server == serverSGLang
	if !official || !ok || len(version.Parts) < 2 {
		return cacheMaybe, "the image tag does not show the release"
	}
	major, minor := version.Parts[0], version.Parts[1]
	if l.server == serverSGLang {
		if major == 0 && minor < 4 {
			return cacheMaybe, "the default of this SGLang release was not checked"
		}
		return cacheOn, ""
	}
	engine := cc.envSetting(l, "VLLM_USE_V1")
	switch {
	case major == 0 && minor < 6:
		return cacheOff, ""
	case major == 0 && minor == 6 && (len(version.Parts) < 3 || version.Parts[2] < 6):
		if engine.value == "1" || engine.unknown != "" {
			return cacheMaybe, "VLLM_USE_V1 may turn it on in this release"
		}
		return cacheOff, ""
	case major == 0 && minor <= 7:
		if engine.value == "1" {
			return cacheOn, ""
		}
		if engine.unknown != "" {
			return cacheMaybe, engine.unknown
		}
		return cacheOff, ""
	case major == 0 && minor < 12 && (engine.value == "0" || engine.unknown != ""):
		return cacheMaybe, "VLLM_USE_V1 may select the engine without it"
	case major == 0 && minor >= 8 && minor <= 10 && cc.otherEngine(l):
		return cacheMaybe, "an option may make vLLM use the engine without it"
	case major == 0 && minor < 12 && !slices.Contains([]string{"", "generate"}, cc.option(l, "--task", "", "").value):
		return cacheMaybe, "whether a pooling model reuses prompts depends on the model"
	case cc.option(l, "--runner", "", "").value == "pooling" || cc.option(l, "--convert", "", "").set:
		return cacheMaybe, "whether a pooling model reuses prompts depends on the model"
	}
	return cacheOn, ""
}

// cachingLaunch is one vLLM or SGLang server of a container.
type cachingLaunch struct {
	server string
	ports  []int
	state  cacheState
	why    string
}

// several reports that a container runs more than one server of a kind, each
// judged with its own port.
func several(launches []cachingLaunch, server string) bool {
	n := 0
	for _, l := range launches {
		if l.server == server {
			n++
		}
	}
	return n > 1
}

// onPort reports that one of the listeners GPW-066 names is on a port of the
// server.
func (l cachingLaunch) onPort(listeners []string) bool {
	return slices.ContainsFunc(l.ports, func(p int) bool {
		return slices.ContainsFunc(listeners, func(s string) bool { return strings.HasSuffix(s, "port "+strconv.Itoa(p)) })
	})
}

// cachingLaunches are the servers of a container that callers outside the pod
// get to, directly or through another container.
func cachingLaunches(spec, c map[string]any) (out []cachingLaunch) {
	image, _ := serverImage(model.Str(c, "image"))
	cc := readContainer(c)
	found, _, _ := cc.launches(image)
	for _, l := range found {
		if l.server != serverVLLM && l.server != serverSGLang {
			continue
		}
		v := cc.judgeLaunch(l)
		if v.notServer != "" || l.server == serverVLLM && cc.option(l, "--uds", "", "").set {
			continue
		}
		fallback := 8000
		host := cc.option(l, "--host", "", "")
		// SGLang listens on loopback unless it is told otherwise.
		unset := l.server == serverSGLang && host.from == "" && !cc.option(l, "--config", "", "").set
		if l.server == serverSGLang {
			fallback = 30000
		}
		state, why := cc.promptCache(l)
		ports := []int{portNumber(cc.option(l, "--port", "", ""), fallback)}
		if v.loopback || local(host) || unset {
			others, ok := otherPorts(spec, cname(c))
			if !ok {
				continue
			}
			ports = others
			if state == cacheOn {
				state, why = cacheMaybe, "another container serves in front of it, and what it adds to a request is not read"
			}
		}
		// Two commands for one port are one server to its callers. Which of
		// them runs is not known, so they have to agree on the cache.
		i := slices.IndexFunc(out, func(o cachingLaunch) bool { return o.server == l.server && slices.Equal(o.ports, ports) })
		if i < 0 {
			out = append(out, cachingLaunch{l.server, ports, state, why})
		} else if state != out[i].state {
			out[i].state, out[i].why = cacheMaybe, "two commands for its port differ"
			if state == cacheMaybe {
				out[i].why = why
			}
		}
	}
	return out
}

// unreadCache says why the vLLM or SGLang server of a container may be one
// that was not seen, or "".
func unreadCache(c map[string]any) (server, why string) {
	image, _ := serverImage(model.Str(c, "image"))
	if commandBytes(c) > maxCommandBytes {
		if image == serverVLLM || image == serverSGLang {
			return image, overBudget
		}
		return "", ""
	}
	cc := readContainer(c)
	found, unknown, more := cc.launches(image)
	server = first(image, cc.hidden)
	if len(found) > 0 {
		server = found[0].server
	}
	if server != serverVLLM && server != serverSGLang {
		return "", ""
	}
	why, _ = cc.commandGap(c, image, server, found, unknown, more)
	return server, why
}

// callers is who the NetworkPolicies let call one port of a pod.
type callers struct {
	// named are the tenant namespaces a policy selects by name or label, and
	// policies the ones that do.
	named, policies []string
	// byLabel says that a policy selects namespaces by a label.
	byLabel bool
	// open says that callers get in without being named: no policy selects
	// the pod, or a rule lets the whole cluster in.
	open bool
	// unsure says why this is not known. wrongType names a value of the
	// wrong type.
	unsure, wrongType string
}

type callerKey struct {
	pod  *podView
	port int
}

// namedCallers reads which namespaces the NetworkPolicies of the pod name as
// callers of the port. Only a rule that says which namespaces counts: one that
// lets everybody in names nobody. Its work has a budget of its own, so that it
// takes none from GPW-066.
func namedCallers(all []model.Resource, ns string, pod *podView, port int, sc *scope) (out callers) {
	if pod.hostNetwork {
		out.open = true
		return out
	}
	cache := sc.openCache()
	key := callerKey{pod, port}
	if old, ok := cache.callers[key]; ok {
		return old
	}
	defer func() { cache.callers[key] = out }()
	ix := sc.index(all)
	named, policies, selected := map[string]bool{}, map[string]bool{}, false
	spend := func(n int) bool {
		cache.named[ns] += n
		if cache.named[ns] <= maxNamespaceSteps {
			return true
		}
		out.unsure = overShared
		return false
	}
	for _, p := range netPolicies(ns, ix) {
		if !kubernetesPolicy(p) {
			continue
		}
		if !spend(1 + len(ingressRules(p))) {
			return out
		}
		switch problem := shape(p); {
		case problem.wrongType != "":
			out.wrongType = "NetworkPolicy " + ns + "/" + p.Name() + " " + problem.wrongType
			continue
		case problem.unknown != "":
			out.unsure = "NetworkPolicy " + p.Name() + " has an unknown " + problem.unknown
			continue
		}
		if ingress, _ := policyTypes(p); !ingress {
			continue
		}
		selector := model.Map(p, "spec", "podSelector")
		if pod.template && namesControllerLabel(selector) {
			out.unsure = "a NetworkPolicy selects by a label that a controller adds to the pod"
			continue
		}
		if !selectorMatches(selector, pod.labels) {
			continue
		}
		selected = true
		for _, rule := range ingressRules(p) {
			if !spend(len(model.Slice(rule, "ports")) + len(pod.named)) {
				return out
			}
			var ports portIndex
			ports.add(p.Name(), rule)
			ports.seal()
			if allows, unsure := ports.match(port, pod); allows == "" {
				if unsure {
					out.unsure = "its port is not known and NetworkPolicies allow only some ports"
				}
				continue
			}
			if admitsOtherNamespaces(rule) {
				out.open = true
			}
			for _, peer := range model.Slice(rule, "from") {
				sel, ok := peer["namespaceSelector"].(map[string]any)
				if _, block := peer["ipBlock"]; block || !ok || namespacesAreEverything(peer) || namespacesOnlyExcluded(peer) {
					continue
				}
				if !spend(selectorCost(sel) * (1 + len(ix.nsObject))) {
					return out
				}
				out.byLabel = out.byLabel || selectsByLabel(sel)
				for _, name := range selectedNamespaces(sel, ix) {
					if sc.workload(name) {
						named[name], policies[p.Name()] = true, true
					}
				}
			}
		}
	}
	out.open = out.open || !selected
	out.named, out.policies = sortedKeys(named), sortedKeys(policies)
	return out
}

// selectsByLabel reports a namespace selector that asks for more than names.
func selectsByLabel(sel map[string]any) bool {
	for k := range model.Map(sel, "matchLabels") {
		if k != metadataNameLabel {
			return true
		}
	}
	return slices.ContainsFunc(model.Slice(sel, "matchExpressions"), func(e map[string]any) bool {
		return model.Str(e, "key") != metadataNameLabel
	})
}

// selectedNamespaces are the namespaces of the input that a selector picks,
// and those it names by their name label.
func selectedNamespaces(sel map[string]any, ix *resIndex) []string {
	set := map[string]bool{}
	for name, obj := range ix.nsObject {
		labels := map[string]string{}
		for k, v := range model.Map(obj, "metadata", "labels") {
			labels[k] = fmt.Sprint(v)
		}
		labels[metadataNameLabel] = name
		if selectorMatches(sel, labels) {
			set[name] = true
		}
	}
	// A name alone says which namespace it is, also without its object.
	only := func(values []string) {
		for _, name := range values {
			if selectorMatches(sel, map[string]string{metadataNameLabel: name}) {
				set[name] = true
			}
		}
	}
	if v, ok := model.Map(sel, "matchLabels")[metadataNameLabel]; ok {
		only([]string{fmt.Sprint(v)})
	}
	for _, e := range model.Slice(sel, "matchExpressions") {
		if model.Str(e, "key") == metadataNameLabel && model.Str(e, "operator") == "In" {
			only(model.Strings(e, "values"))
		}
	}
	return sortedKeys(set)
}

// maxTenantsNamed bounds the namespaces in one message.
const maxTenantsNamed = 10

// sharedCache answers for one pod: a finding for each server that several
// tenants share, and a note for each one where that is not known or that
// GPW-066 reports.
func sharedCache(res model.Resource, spec map[string]any, all []model.Resource, sc *scope) (hits []string, notes []note) {
	ns := res.Namespace()
	var pod *podView
	var spoken []outcome
	ends := endingContainers(spec)
	for _, c := range model.Containers(spec) {
		if ends[cname(c)] {
			continue
		}
		name := cname(c)
		if server, why := unreadCache(c); why != "" {
			notes = append(notes, note{SkipNotCovered, "container " + name + " serves " + server +
				", and its prompt cache may be on: " + why})
		}
		if commandBytes(c) > maxCommandBytes {
			continue
		}
		launches := cachingLaunches(spec, c)
		if len(launches) == 0 {
			continue
		}
		if pod == nil {
			pod = sharedView(res, spec, sc)
			// GPW-066 speaks alone where it has a finding.
			if sc.openRule && sc.workload(ns) {
				spoken = openServers(res, spec, all, sc)
			}
		}
		for _, l := range launches {
			if l.state == cacheOff {
				continue
			}
			where, port := "container "+name+" serves "+l.server, ""
			apart := several(launches, l.server)
			if apart {
				if len(l.ports) != 1 || l.ports[0] == 0 {
					notes = append(notes, note{SkipNotJudged, where + " more than once, and the port of one of them is not read"})
					continue
				}
				port = " port " + strconv.Itoa(l.ports[0])
				where += " on" + port
			}
			if slices.ContainsFunc(spoken, func(o outcome) bool {
				return o.kind == outcomeFinding && o.container == name && o.server == l.server && (!apart || l.onPort(o.ports))
			}) {
				why := " with its prompt cache on: GPW-066 reports it"
				if l.state == cacheMaybe {
					why = ", which GPW-066 reports, and its prompt cache may be on: " + l.why
				}
				notes = append(notes, note{SkipNotCovered, where + why})
				continue
			}
			var who callers
			names, policies := map[string]bool{}, map[string]bool{}
			for _, port := range l.ports {
				one := namedCallers(all, ns, pod, port, sc)
				for _, n := range one.named {
					names[n] = true
				}
				for _, p := range one.policies {
					policies[p] = true
				}
				who.open, who.byLabel = who.open || one.open, who.byLabel || one.byLabel
				who.unsure, who.wrongType = first(who.unsure, one.unsure), first(who.wrongType, one.wrongType)
			}
			who.named, who.policies = sortedKeys(names), sortedKeys(policies)
			if who.wrongType != "" {
				notes = append(notes, note{SkipSetting, who.wrongType + " is of the wrong type"})
			}
			tenants := map[string]bool{}
			if sc.workload(ns) {
				tenants[sc.tenantOf(ns)] = true
			}
			for _, n := range who.named {
				tenants[sc.tenantOf(n)] = true
			}
			switch {
			case len(who.named) == 0 || len(tenants) < 2:
				switch {
				case who.unsure != "":
					notes = append(notes, note{SkipNotJudged, where + ": " + who.unsure})
				case who.byLabel && (!sc.fromCluster || len(sc.namespaces) > 0):
					notes = append(notes, note{SkipNotCovered, where + ", and a NetworkPolicy selects namespaces by label: only the " +
						"Namespace objects in the input can be matched, so other tenants may call it"})
				case who.open:
					notes = append(notes, note{SkipNotCovered, where + " to callers that no NetworkPolicy names, so it is not known " +
						"whether several tenants share its prompt cache"})
				}
			case l.state == cacheMaybe:
				notes = append(notes, note{SkipNotJudged, where + " to several tenants, and its prompt cache may be on: " + l.why})
			default:
				listed := strings.Join(who.named[:min(len(who.named), maxTenantsNamed)], ", ")
				if more := len(who.named) - maxTenantsNamed; more > 0 {
					listed += fmt.Sprintf(" and %d more", more)
				}
				kind, lets := "NetworkPolicy", "lets"
				if len(who.policies) > 1 {
					kind, lets = "NetworkPolicies", "let"
				}
				msg := fmt.Sprintf("%s with its prompt cache on, and %s %s %s %s call it: tenants share one cache, "+
					"and response times can show one what another sent. A cache_salt that a client sends or a gateway adds is not seen. "+
					"Declare a gateway or monitoring namespace with --platform-namespaces, or it counts as a tenant",
					where, kind, shortList(who.policies), lets, listed)
				prepare(all, ns, pod, sc)
				if pod.cilium.blocks || pod.admin.blocks {
					msg += ". Unconfirmed: a Cilium or other policy that is not evaluated might block those callers"
				}
				// One finding for a server. The key holds every namespace,
				// also those the message leaves out, so that an accepted
				// finding comes back when a tenant is added.
				hits = append(hits, sc.key(msg, "container "+name+" shared prompt cache "+l.server+port+" "+strings.Join(who.named, " ")))
			}
		}
	}
	return hits, notes
}

func hasOpenServerRule(rs []Rule) bool {
	return slices.ContainsFunc(rs, func(r Rule) bool { return r.Check == "inference-open-server" })
}

// checkSharedCache is GPW-092.
func checkSharedCache(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok || res.Namespace() == "" || sc.finished(res) {
		return nil
	}
	hits, _ := sharedCache(res, spec, all, sc)
	return hits
}

// SharedCacheNotes lists the servers GPW-092 could not judge, or where nothing
// names who calls them.
func SharedCacheNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, "inference-shared-cache")
	if id == "" {
		return nil
	}
	sc := newScope(resources, o)
	sc.openRule = hasOpenServerRule(rs)
	byNote := map[note][]string{}
	for _, res := range resources {
		spec, ok := model.PodSpec(res)
		ns := res.Namespace()
		if !ok || ns == "" || sc.finished(res) || len(o.Namespaces) > 0 && !slices.Contains(o.Namespaces, ns) {
			continue
		}
		_, notes := sharedCache(res, spec, resources, sc)
		for _, n := range notes {
			byNote[n] = append(byNote[n], ns+"/"+res.Kind()+"/"+res.Name())
		}
	}
	var out []Skip
	for n, places := range byNote {
		sort.Strings(places)
		out = append(out, Skip{RuleID: id, Reason: n.reason, Partial: true,
			Detail: fmt.Sprintf("%s: %s", shortList(slices.Compact(places)), n.detail)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Detail < out[j].Detail })
	return out
}

// sharesCache reports that a server of a container has its prompt cache on.
// listeners are what GPW-066 reports, which tells two servers of one kind
// apart.
func sharesCache(spec, c map[string]any, server string, listeners []string) bool {
	launches := cachingLaunches(spec, c)
	return slices.ContainsFunc(launches, func(l cachingLaunch) bool {
		return l.server == server && l.state == cacheOn && (!several(launches, server) || l.onPort(listeners))
	})
}
