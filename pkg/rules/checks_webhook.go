// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	kindValidatingWebhook = "ValidatingWebhookConfiguration"
	kindMutatingWebhook   = "MutatingWebhookConfiguration"
)

// immutableNamespaceLabel is set by the API server on every namespace and
// cannot be changed, so a selector on it is not a switch anyone can flip.
const immutableNamespaceLabel = "kubernetes.io/metadata.name"

// webhooksOf returns the webhooks of a configuration of the given kind.
func webhooksOf(res model.Resource, kind string) []map[string]any {
	if res.Kind() != kind {
		return nil
	}
	return model.Slice(res, "webhooks")
}

func hasAny(list []string, want ...string) bool {
	for _, have := range list {
		for _, w := range want {
			if have == w {
				return true
			}
		}
	}
	return false
}

// coversPodCreation reports whether a webhook is called when a pod is created:
// one of its rules matches the core group, the CREATE operation and pods.
// "*" counts in each of the three places.
func coversPodCreation(w map[string]any) bool {
	for _, r := range model.Slice(w, "rules") {
		if hasAny(model.Strings(r, "apiGroups"), "", "*") &&
			hasAny(model.Strings(r, "operations"), "CREATE", "*") &&
			hasAny(model.Strings(r, "resources"), "pods", "*", "*/*") {
			return true
		}
	}
	return false
}

// grouper collects webhook names under a key, so one configuration whose
// webhooks trip the same rule in the same way gives one finding that lists
// them, not one finding per webhook.
type grouper struct {
	keys  []string
	names map[string][]string
}

func (g *grouper) add(key, name string) {
	if g.names == nil {
		g.names = map[string][]string{}
	}
	if _, ok := g.names[key]; !ok {
		g.keys = append(g.keys, key)
	}
	g.names[key] = append(g.names[key], name)
}

// each sorts the names: their order in the configuration means nothing, and the
// message is part of the fingerprint.
func (g *grouper) each(fn func(key string, names []string)) {
	for _, k := range g.keys {
		sort.Strings(g.names[k])
		fn(k, g.names[k])
	}
}

// subject writes "webhook a sees" or "webhooks a, b see".
func subject(names []string, one, many string) string {
	if len(names) == 1 {
		return "webhook " + names[0] + " " + one
	}
	return "webhooks " + strings.Join(names, ", ") + " " + many
}

// failsOpen reports whether the API server lets the request through when the
// webhook cannot be reached. v1 defaults to Fail; the old v1beta1 API
// defaulted to Ignore, so a v1beta1 manifest that says nothing fails open.
func failsOpen(res model.Resource, w map[string]any) (bool, string) {
	switch model.Str(w, "failurePolicy") {
	case "Ignore":
		return true, "Ignore"
	case "":
		if strings.HasSuffix(res.APIVersion(), "/v1beta1") {
			return true, "Ignore, the v1beta1 default"
		}
	}
	return false, ""
}

// checkWebhookFailOpen flags webhooks of one kind that see pod creation and
// fail open. The webhook is the policy: while it is down, or while someone
// keeps it down, the policy is not enforced. Webhooks of one configuration
// with the same failurePolicy are reported together.
func checkWebhookFailOpen(kind string) checkFunc {
	return func(res model.Resource, _ []model.Resource, sc *scope) []string {
		var g grouper
		for _, w := range webhooksOf(res, kind) {
			if open, how := failsOpen(res, w); open && coversPodCreation(w) {
				g.add(how, model.Str(w, "name"))
			}
		}
		var out []string
		g.each(func(how string, names []string) {
			out = append(out, fmt.Sprintf("%s (failurePolicy %s)",
				subject(names, "sees pod creation and fails open", "see pod creation and fail open"), how))
		})
		return out
	}
}

// selectorKeys lists the label keys a label selector looks at.
func selectorKeys(sel map[string]any) []string {
	set := map[string]bool{}
	for k := range model.Map(sel, "matchLabels") {
		set[k] = true
	}
	for _, e := range model.Slice(sel, "matchExpressions") {
		if k := model.Str(e, "key"); k != "" {
			set[k] = true
		}
	}
	return sortedKeys(set)
}

// matchConditionNames lists the quoted names of a webhook's matchConditions, sorted.
func matchConditionNames(w map[string]any) []string {
	var names []string
	for _, c := range model.Slice(w, "matchConditions") {
		n := model.Str(c, "name")
		if n == "" {
			n = "(unnamed)"
		}
		names = append(names, strconv.Quote(n))
	}
	sort.Strings(names)
	return names
}

// schedulerCondition matches the one condition that splits all pods in two:
// every pod has a schedulerName, the API server fills it in.
var schedulerCondition = regexp.MustCompile(`^object\.spec\.schedulerName\s*(==|!=)\s*("[a-z0-9.-]+"|'[a-z0-9.-]+')$`)

func onlyScheduler(w map[string]any) (op, name string) {
	conds := model.Slice(w, "matchConditions")
	if len(conds) != 1 || len(model.Map(w, "objectSelector")) > 0 {
		return "", ""
	}
	m := schedulerCondition.FindStringSubmatch(strings.TrimSpace(model.Str(conds[0], "expression")))
	if m == nil {
		return "", ""
	}
	return m[1], strings.Trim(m[2], `"'`)
}

// splitByScheduler reports whether w and another webhook of its configuration
// are two halves of one: one for the pods of a scheduler, one for all others,
// and everything else the same, the namespaceSelector included. Together they
// see every pod that either of them selects.
func splitByScheduler(w map[string]any, all []map[string]any) bool {
	op, name := onlyScheduler(w)
	if op == "" {
		return false
	}
	rest := func(m map[string]any) map[string]any {
		out := maps.Clone(m)
		delete(out, "name")
		delete(out, "matchConditions")
		return out
	}
	return slices.ContainsFunc(all, func(other map[string]any) bool {
		op2, name2 := onlyScheduler(other)
		return op2 != "" && op2 != op && name2 == name && reflect.DeepEqual(rest(w), rest(other))
	})
}

// splitLeftOut names the tenant namespaces that the halves of a split mutating
// webhook do not select. GPW-039 does it for validating ones.
func splitLeftOut(res model.Resource, all []model.Resource, sc *scope) []string {
	webhooks := webhooksOf(res, kindMutatingWebhook)
	var g grouper // namespace -> halves that skip it
	for _, w := range webhooks {
		sel := model.Map(w, "namespaceSelector")
		if len(sel) == 0 || !coversPodCreation(w) || !splitByScheduler(w, webhooks) {
			continue
		}
		labels := tenantNamespaceLabels(all, sc)
		for _, ns := range sortedLabelNamespaces(labels) {
			if !sc.slurm[ns] && !selectorMatches(sel, labels[ns]) {
				g.add(ns, model.Str(w, "name"))
			}
		}
	}
	var out []string
	g.each(func(ns string, names []string) {
		out = append(out, sc.affects(fmt.Sprintf(
			"%s pods by scheduler name, and neither namespaceSelector matches tenant namespace %s, so pods there are never changed",
			subject(names, "splits", "split"), ns), ns))
	})
	return out
}

// checkWebhookSkippable flags a webhook of one kind on pods that only applies
// to some pods (GPW-032 for validating, GPW-041 for mutating). The pod's
// labels are written by whoever creates the pod, so the tenant picks the labels that keep the webhook away: leave
// one off for a matching selector, add one for an exclusion. A matchCondition
// is a CEL expression over the request, and it can look at the labels and
// annotations of the pod too. Nothing in the pod or the namespace can make
// this finding go away. Webhooks of one configuration with the same selector
// keys, or the same condition names, are reported together.
func checkWebhookSkippable(kind string) checkFunc {
	return func(res model.Resource, all []model.Resource, sc *scope) []string {
		out := webhookSkippable(res, kind)
		if kind == kindMutatingWebhook {
			out = append(out, splitLeftOut(res, all, sc)...)
		}
		return out
	}
}

func webhookSkippable(res model.Resource, kind string) []string {
	var out []string
	{
		var byKeys, byConds grouper
		webhooks := webhooksOf(res, kind)
		for _, w := range webhooks {
			if !coversPodCreation(w) {
				continue
			}
			if keys := selectorKeys(model.Map(w, "objectSelector")); len(keys) > 0 {
				byKeys.add(strings.Join(keys, ", "), model.Str(w, "name"))
			}
			if names := matchConditionNames(w); len(names) > 0 && !splitByScheduler(w, webhooks) {
				byConds.add(strings.Join(names, ", "), model.Str(w, "name"))
			}
		}
		byKeys.each(func(keys string, names []string) {
			out = append(out, fmt.Sprintf("%s but only for pods selected by label (%s); whoever creates the pod sets its labels",
				subject(names, "sees pod creation", "see pod creation"), keys))
		})
		byConds.each(func(conds string, names []string) {
			out = append(out, fmt.Sprintf("%s only when its matchConditions pass (%s); a condition can depend on what the pod's author writes",
				subject(names, "sees pod creation", "see pod creation"), conds))
		})
	}
	return out
}

// checkValidatingNamespaceSelector flags a validating webhook on pods whose
// namespaceSelector depends on namespace labels other than the immutable name
// label. Whoever may label a namespace decides whether it is covered. The
// scanner does not look at the labels the namespaces carry: those can change
// at any time, and a label on a tenant namespace must not make this go away.
func checkValidatingNamespaceSelector(res model.Resource, _ []model.Resource, sc *scope) []string {
	var g grouper
	for _, w := range webhooksOf(res, kindValidatingWebhook) {
		if !coversPodCreation(w) {
			continue
		}
		var keys []string
		for _, k := range selectorKeys(model.Map(w, "namespaceSelector")) {
			if k != immutableNamespaceLabel {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			g.add(strings.Join(keys, ", "), model.Str(w, "name"))
		}
	}
	var out []string
	g.each(func(keys string, names []string) {
		out = append(out, fmt.Sprintf("%s but only in namespaces selected by label (%s); anyone who can label a namespace changes that",
			subject(names, "sees pod creation", "see pod creation"), keys))
	})
	return out
}

// serviceHost matches the in-cluster DNS names of a Service:
// <service>.<namespace>.svc, optionally followed by the cluster domain.
var serviceHost = regexp.MustCompile(`^([a-z0-9-]+)\.([a-z0-9-]+)\.svc(\..+)?$`)

// webhookTarget says where a webhook calls: a Service in a namespace, or an
// IP address. A URL with any other host tells nothing about where the backend
// runs, and the scanner leaves it alone.
type webhookTarget struct {
	service, namespace string // an in-cluster Service, by clientConfig.service or URL
	ip                 string // the host of a URL that is an IP address
}

func targetOf(w map[string]any) webhookTarget {
	if ns := model.Str(w, "clientConfig", "service", "namespace"); ns != "" {
		return webhookTarget{service: model.Str(w, "clientConfig", "service", "name"), namespace: ns}
	}
	raw := model.Str(w, "clientConfig", "url")
	if raw == "" {
		return webhookTarget{}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return webhookTarget{}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if m := serviceHost.FindStringSubmatch(host); m != nil {
		return webhookTarget{service: m[1], namespace: m[2]}
	}
	if isIPHost(host) && !isLoopbackHost(host) {
		return webhookTarget{ip: host}
	}
	return webhookTarget{}
}

// isLoopbackHost is true for localhost and for a loopback address (127.0.0.0/8,
// ::1). The API server connects to it on its own host, which a tenant pod
// does not share, so nobody in a tenant namespace can serve it. IPv4-mapped
// forms of 127.x count as loopback too; every other address does not,
// including link-local and 0.0.0.0.
func isLoopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 { // zone id
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// isIPHost is true for an IP literal and for the number forms that resolvers
// also turn into an address (a bare integer, 0x7f.1).
func isIPHost(host string) bool {
	if host == "" {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil || net.ParseIP(host) != nil || strings.HasPrefix(host, "0x") {
		return true
	}
	return strings.Trim(host, "0123456789.") == ""
}

// checkWebhookTenantService flags a webhook served by a Service in a tenant
// namespace, named in clientConfig.service or in an in-cluster URL. Whoever
// controls the pods behind that Service answers for the webhook: a mutating
// one rewrites objects of every tenant it covers, and a validating one reads
// every request and can refuse them. One finding per configuration and
// namespace lists the webhooks and Services.
func checkWebhookTenantService(res model.Resource, _ []model.Resource, sc *scope) []string {
	var out []string
	for _, kind := range []string{kindMutatingWebhook, kindValidatingWebhook} {
		var g grouper
		services := map[string]map[string]bool{}
		for _, w := range webhooksOf(res, kind) {
			t := targetOf(w)
			if !sc.workload(t.namespace) || sc.slurm[t.namespace] {
				continue
			}
			g.add(t.namespace, model.Str(w, "name"))
			if services[t.namespace] == nil {
				services[t.namespace] = map[string]bool{}
			}
			services[t.namespace][t.service] = true
		}
		role := "reads and can refuse requests"
		if kind == kindMutatingWebhook {
			role = "can rewrite objects"
		}
		g.each(func(ns string, names []string) {
			svc := sortedKeys(services[ns])
			noun := "Service " + strings.Join(svc, ", ")
			if len(svc) > 1 {
				noun = "Services " + strings.Join(svc, ", ")
			}
			out = append(out, sc.affects(fmt.Sprintf("%s served by %s in tenant namespace %s, which %s",
				subject(names, "is", "are"), noun, ns, role), ns))
		})
	}
	sort.Strings(out)
	return out
}

// checkWebhookIPAddress flags a webhook whose URL is an IP address. The
// scanner cannot tell where it runs, so it cannot tell who controls it.
func checkWebhookIPAddress(res model.Resource, _ []model.Resource, sc *scope) []string {
	var out []string
	for _, kind := range []string{kindMutatingWebhook, kindValidatingWebhook} {
		var g grouper
		for _, w := range webhooksOf(res, kind) {
			if t := targetOf(w); t.ip != "" {
				g.add(t.ip, model.Str(w, "name"))
			}
		}
		g.each(func(ip string, names []string) {
			out = append(out, fmt.Sprintf("%s calls an IP address; location unverified (%s)",
				strings.TrimSpace(subject(names, "", "")), ip))
		})
	}
	sort.Strings(out)
	return out
}

// selectorMatches evaluates a Kubernetes label selector against a label set.
// An empty selector matches everything. An operator the scanner does not know
// matches nothing, so the namespace shows up as not covered.
func selectorMatches(sel map[string]any, labels map[string]string) bool {
	for k, v := range model.Map(sel, "matchLabels") {
		if got, ok := labels[k]; !ok || got != fmt.Sprint(v) {
			return false
		}
	}
	for _, e := range model.Slice(sel, "matchExpressions") {
		key := model.Str(e, "key")
		got, has := labels[key]
		values := model.Strings(e, "values")
		switch model.Str(e, "operator") {
		case "In":
			if !has || !hasAny(values, got) {
				return false
			}
		case "NotIn":
			if has && hasAny(values, got) {
				return false
			}
		case "Exists":
			if !has {
				return false
			}
		case "DoesNotExist":
			if has {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// tenantNamespaceLabels returns the labels of every tenant namespace: the
// Namespace and Project objects, and namespaces that only appear on other
// objects (their labels are unknown, so only the name label is set). The API
// server sets kubernetes.io/metadata.name on every namespace and nobody can
// change it, so it always comes from the name.
func tenantNamespaceLabels(all []model.Resource, sc *scope) map[string]map[string]string {
	if sc.nsLabels != nil {
		return sc.nsLabels
	}
	out := map[string]map[string]string{}
	add := func(name string, labels map[string]any) {
		if !sc.workload(name) {
			return
		}
		m := map[string]string{}
		for k, v := range labels {
			m[k] = fmt.Sprint(v)
		}
		m[immutableNamespaceLabel] = name
		out[name] = m
	}
	for _, r := range all {
		if k := r.Kind(); k == "Namespace" || k == "Project" {
			add(r.Name(), model.Map(r, "metadata", "labels"))
		}
	}
	for _, r := range all {
		if ns := r.Namespace(); ns != "" && out[ns] == nil {
			add(ns, nil)
		}
	}
	sc.nsLabels = out
	return out
}

// checkValidatingNamespaceCoverage flags a validating webhook on pods whose
// namespaceSelector does not match some tenant namespace, so pods created
// there are never sent to it. The selector is evaluated against the labels
// the namespaces carry now. A selector on the immutable name label, which
// GPW-033 accepts, can still leave a tenant out (NotIn [tenant], or
// matchLabels naming only kube-system). Where the selector depends on labels
// a tenant can edit, GPW-033 fires as well, and a label added to a tenant
// namespace to make it match does not hide that.
func checkValidatingNamespaceCoverage(res model.Resource, all []model.Resource, sc *scope) []string {
	var labels map[string]map[string]string
	var g grouper // namespace -> webhooks of this configuration that skip it
	for _, w := range webhooksOf(res, kindValidatingWebhook) {
		if sc.stopped() {
			return nil
		}
		sel := model.Map(w, "namespaceSelector")
		if !coversPodCreation(w) || len(sel) == 0 {
			continue
		}
		if labels == nil {
			labels = tenantNamespaceLabels(all, sc)
		}
		for _, ns := range sortedLabelNamespaces(labels) {
			if !sc.slurm[ns] && !selectorMatches(sel, labels[ns]) {
				g.add(ns, model.Str(w, "name"))
			}
		}
	}
	var out []string
	g.each(func(ns string, names []string) {
		msg := fmt.Sprintf("%s but its namespaceSelector does not match tenant namespace %s, so pods there are never checked",
			subject(names, "sees pod creation", "see pod creation"), ns)
		if sc.index(all).nsObject[ns] == nil {
			sc.absent(msg, "Namespace") // its labels are unknown
		}
		out = append(out, sc.affects(msg, ns))
	})
	return out
}

func sortedLabelNamespaces(m map[string]map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
