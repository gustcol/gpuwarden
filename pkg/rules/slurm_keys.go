// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// GPW-078 to 080: who gets to the keys and the daemons of a Slurm cluster that
// an operator runs in Kubernetes. They run for declared Slurm namespaces too:
// the declaration says that no tenant is in them, and these rules look.
//
// The operators' names, labels and ports come from their source:
//   - https://github.com/SlinkyProject/slurm-operator/tree/v1.3.1
//     (api/v1beta1, internal/builder)
//   - https://github.com/nebius/soperator/tree/5.0.0
//     (internal/naming, internal/render, internal/consts)
//
// No Secret is read or listed. The names are those the objects give.

//go:embed slurm_keys.yaml
var slurmKeysCatalogue []byte

// DefaultSlurmKeys returns GPW-078 to 080. WithSlurmClusters adds them.
func DefaultSlurmKeys() ([]Rule, error) { return Load(slurmKeysCatalogue) }

const (
	slinkyAPI    = "slinky.slurm.net/"
	soperatorAPI = "slurm.nebius.ai/"
	appName      = "app.kubernetes.io/name"
	appInstance  = "app.kubernetes.io/instance"
	appComponent = "app.kubernetes.io/component"
)

func init() {
	rbac := []string{"RoleBinding", "ClusterRoleBinding", "ClusterRole", "Role"}
	clusters := []string{"Controller", "SlurmCluster"}
	for name, c := range map[string]struct {
		run            func(*scanInput, model.SlurmCluster) []hit
		needs, partial []string
	}{
		"slurm-key-read":   {checkSlurmKeyRead, rbac, []string{"Accounting"}},
		"slurm-pod-access": {checkSlurmPodAccess, rbac, []string{"Pod"}},
		"slurm-open-ports": {checkSlurmPorts, []string{"Namespace", "NetworkPolicy", kindCiliumPolicy, kindCiliumClusterPol},
			[]string{"Accounting", "RestApi"}},
	} {
		scanChecks[name] = scanCheck{run: onSlurmClusters(c.run)}
		checkNeeds[name] = c.needs
		checkPartial[name] = append(slices.Clone(clusters), c.partial...)
	}
}

// onSlurmClusters runs a check on every cluster the scan reports on.
func onSlurmClusters(run func(*scanInput, model.SlurmCluster) []hit) func(*scanInput) []hit {
	return func(c *scanInput) []hit {
		targets := map[string]bool{}
		id := func(r model.Resource) string {
			return r.APIVersion() + " " + r.Kind() + " " + r.Namespace() + "/" + r.Name()
		}
		for _, r := range c.targets {
			if r.Kind() == "Controller" || r.Kind() == "SlurmCluster" {
				targets[id(r)] = true
			}
		}
		var out []hit
		for _, cl := range c.sc.clusters {
			if !targets[id(cl.Object)] || c.sc.stopped() {
				continue
			}
			if cl.Contradiction != "" {
				c.sc.wrongType("%s is not judged in full: the input contradicts itself, %s", clusterName(cl), cl.Contradiction)
			}
			out = append(out, run(c, cl)...)
		}
		return out
	}
}

func clusterName(cl model.SlurmCluster) string {
	return "Slurm cluster " + cl.Object.Namespace() + "/" + cl.Object.Name()
}

func isSlinky(r model.Resource) bool { return strings.HasPrefix(r.APIVersion(), slinkyAPI) }

// slinkyNamed returns the definitions of one Slinky object of a namespace.
func slinkyNamed(c *scanInput, kind, ns, name string) []model.Resource {
	var out []model.Resource
	for _, r := range c.sc.ofKindIn(c.all, kind, ns) {
		if isSlinky(r) && r.Name() == name {
			out = append(out, r)
		}
	}
	return out
}

// slurmKeys are the Secrets with the keys of a cluster, by name, with what
// each one holds.
func slurmKeys(c *scanInput, cl model.SlurmCluster) map[string][]string {
	o := cl.Object
	out := map[string][]string{}
	add := func(name, what string) {
		if !slices.Contains(out[name], what) {
			out[name] = append(out[name], what)
			slices.Sort(out[name])
		}
	}
	if !isSlinky(o) {
		// The SlurmCluster names neither: Soperator makes them under these.
		add(o.Name()+"-munge", "Slurm auth key")
		add(o.Name()+"-rest-jwt-key", "JWT key")
		return out
	}
	refs := func(r model.Resource) {
		spec := model.Map(r, "spec")
		if name := model.Str(spec, "slurmKeyRef", "name"); name != "" {
			add(name, "Slurm auth key")
		} else {
			c.sc.unknown("%s: %s %s names no Secret for the Slurm auth key", clusterName(cl), r.Kind(), r.Name())
		}
		if name := first(model.Str(spec, "jwtKeyRef", "name"), model.Str(spec, "jwtHs256KeyRef", "name")); name != "" {
			add(name, "JWT key")
		} else {
			c.sc.unknown("%s: %s %s names no Secret for the JWT key", clusterName(cl), r.Kind(), r.Name())
		}
	}
	refs(o)
	if name := model.Str(o, "spec", "accountingRef", "name"); name != "" {
		found := slinkyNamed(c, "Accounting", o.Namespace(), name)
		if len(found) == 0 {
			c.sc.unknown("%s: the Accounting %s that it names is not in the input, so the Secrets of slurmdbd are not judged", clusterName(cl), name)
		}
		for _, a := range found {
			if !model.Bool(a, "spec", "external") {
				refs(a)
			}
		}
	}
	return out
}

// slurmSubject is a subject from outside the cluster.
type slurmSubject struct {
	desc, ns string
	broad    bool
}

// slurmOutsiders are the subjects of a binding that are not the cluster's own:
// everyone, the service accounts of other tenant namespaces, and the people a
// RoleBinding in the namespace names. The accounts of the Slurm namespace
// belong to the cluster, and people named cluster wide run the platform.
func slurmOutsiders(sc *scope, b model.Resource, ns string) []slurmSubject {
	var out []slurmSubject
	for _, s := range model.Slice(b, "subjects") {
		kind, name, sns := model.Str(s, "kind"), model.Str(s, "name"), model.Str(s, "namespace")
		if user, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok && kind == "User" {
			if uns, sa, found := strings.Cut(user, ":"); found {
				kind, name, sns = "ServiceAccount", sa, uns
			}
		}
		group, isGroup := strings.CutPrefix(name, "system:serviceaccounts:")
		switch {
		case isBroadSubject(kind, name):
			out = append(out, slurmSubject{subjectDesc(kind, name), "", true})
		case kind == "Group" && isGroup:
			if group != ns && sc.grantee(group) {
				out = append(out, slurmSubject{subjectDesc(kind, name), group, false})
			}
		case kind == "ServiceAccount":
			if sns == "" {
				sns = b.Namespace()
			}
			if sns != ns && sc.grantee(sns) {
				out = append(out, slurmSubject{"ServiceAccount " + sns + "/" + name, sns, false})
			}
		case (kind == "User" || kind == "Group") && b.Kind() == "RoleBinding" && !strings.HasPrefix(name, "system:"):
			out = append(out, slurmSubject{subjectDesc(kind, name), "", false})
		}
	}
	return out
}

// slurmGrants reports, for every outside subject, what the bindings that reach
// the namespace of the cluster give it. allows names what one RBAC rule gives,
// and all is everything, for cluster-admin when the role is not in the input.
func slurmGrants(c *scanInput, cl model.SlurmCluster, allows func(rule map[string]any) []string, all []string,
	message func(subject string, what []string, via string) string) []hit {
	ns := cl.Object.Namespace()
	ix := c.sc.index(c.all)
	type grant struct {
		subject   slurmSubject
		what, via map[string]bool
	}
	grants := map[string]*grant{}
	for _, b := range slices.Concat(ix.byKindNS["RoleBinding"][ns], ix.byKind["ClusterRoleBinding"]) {
		subjects := slurmOutsiders(c.sc, b, ns)
		if len(subjects) == 0 || c.sc.stopped() {
			continue
		}
		roles := rolesFor(b, ix)
		var what []string
		for _, r := range roles {
			for _, rule := range model.Slice(r, "rules") {
				what = append(what, allows(rule)...)
			}
		}
		if len(roles) == 0 && model.Str(b, "roleRef", "kind") == "ClusterRole" && model.Str(b, "roleRef", "name") == "cluster-admin" {
			what = all
		} else if !roleReadable(b, ix) {
			c.sc.unknown("%s: the role of %s was not read, so what it allows is not judged", clusterName(cl), ref(b))
		}
		if len(what) == 0 {
			continue
		}
		for _, s := range subjects {
			g := grants[s.desc]
			if g == nil {
				g = &grant{s, map[string]bool{}, map[string]bool{}}
				grants[s.desc] = g
			}
			for _, w := range what {
				g.what[w] = true
			}
			g.via[ref(b)] = true
		}
	}
	var out []hit
	for desc, g := range grants {
		severity := ""
		if g.subject.broad {
			severity = "critical"
		}
		out = append(out, hit{res: cl.Object, severity: severity, affected: g.subject.ns, key: desc,
			message: message(desc, sortedKeys(g.what), strings.Join(sortedKeys(g.via), ", "))})
	}
	slices.SortFunc(out, func(a, b hit) int { return strings.Compare(a.key, b.key) })
	return out
}

// coreRule reports that an RBAC rule gives one of the verbs on the resource of
// the core API group.
func coreRule(rule map[string]any, resource string, verbs ...string) bool {
	return anyOf(model.Strings(rule, "apiGroups"), []string{""}) &&
		resourceMatches(model.Strings(rule, "resources"), []string{resource}) &&
		anyOf(model.Strings(rule, "verbs"), verbs)
}

// checkSlurmKeyRead is GPW-078. A patch answers with the whole Secret.
func checkSlurmKeyRead(c *scanInput, cl model.SlurmCluster) []hit {
	keys := slurmKeys(c, cl)
	if len(keys) == 0 {
		return nil
	}
	described := map[string]string{}
	var all []string
	for name, what := range keys {
		described[name] = "Secret " + cl.Object.Namespace() + "/" + name + " (" + strings.Join(what, " and ") + ")"
		all = append(all, described[name])
	}
	allows := func(rule map[string]any) []string {
		if !coreRule(rule, "secrets", "get", "list", "watch", "patch") {
			return nil
		}
		names := model.Strings(rule, "resourceNames")
		var out []string
		for name := range keys {
			if len(names) == 0 || slices.Contains(names, name) {
				out = append(out, described[name])
			}
		}
		return out
	}
	return slurmGrants(c, cl, allows, all, func(subject string, what []string, via string) string {
		return fmt.Sprintf("%s can read %s through %s", subject, strings.Join(what, ", "), via)
	})
}

const (
	slurmExec     = "exec into pods"
	slurmAttach   = "attach to pods"
	slurmDebug    = "add debug containers to pods"
	slurmCreate   = "create pods"
	slurmWorkload = "create or change workloads"
)

// slurmPodNames are the control, database and login pods of a cluster that are
// known: the ones in the input, and the StatefulSet pods Slinky makes. known
// says that the input holds some of them.
func slurmPodNames(c *scanInput, cl model.SlurmCluster) (names map[string]bool, known bool) {
	o := cl.Object
	names = map[string]bool{}
	for _, p := range c.sc.ofKindIn(c.all, "Pod", o.Namespace()) {
		labels := model.Map(p, "metadata", "labels")
		name, component := labels[appName], labels[appComponent]
		mine := name == "slurmctld" || name == "slurmdbd" || name == "login"
		if !isSlinky(o) {
			mine = name == "slurmcluster" && labels[appInstance] == o.Name() &&
				(component == "controller" || component == "accounting" || component == "login")
		}
		if mine {
			names[p.Name()], known = true, true
		}
	}
	if isSlinky(o) {
		replicas := 1
		if model.Bool(o, "spec", "highAvailability", "enabled") {
			backups, ok := model.Num(o, "spec", "highAvailability", "backups")
			if !ok {
				backups = 1
			}
			replicas += int(min(max(backups, 0), 16))
		}
		for i := range replicas {
			names[o.Name()+"-controller-"+strconv.Itoa(i)] = true
		}
		if a := model.Str(o, "spec", "accountingRef", "name"); a != "" {
			names[a+"-accounting-0"] = true
		}
	}
	return names, known
}

// checkSlurmPodAccess is GPW-079.
func checkSlurmPodAccess(c *scanInput, cl model.SlurmCluster) []hit {
	pods, known := slurmPodNames(c, cl)
	allows := func(rule map[string]any) (out []string) {
		names := model.Strings(rule, "resourceNames")
		// A name limits what acts on an existing pod.
		onPod := func(what, resource string, verbs ...string) {
			switch {
			case !coreRule(rule, resource, verbs...):
			case len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return pods[n] }):
				out = append(out, what)
			case !known:
				c.sc.unknown("%s: a role limits %s to %s, and it is not known whether these are pods of Slurm", clusterName(cl), what, strings.Join(names, ", "))
			}
		}
		onPod(slurmExec, "pods/exec", "create", "get")
		onPod(slurmAttach, "pods/attach", "create", "get")
		onPod(slurmDebug, "pods/ephemeralcontainers", "update", "patch")
		// RBAC cannot limit a create to a name.
		if len(names) == 0 && coreRule(rule, "pods", "create") {
			out = append(out, slurmCreate)
		}
		verbs := []string{"update", "patch"}
		if len(names) == 0 {
			verbs = append(verbs, "create")
		}
		if anyOf(model.Strings(rule, "apiGroups"), workloadGroups) &&
			resourceMatches(model.Strings(rule, "resources"), workloadResources) && anyOf(model.Strings(rule, "verbs"), verbs) {
			out = append(out, slurmWorkload)
		}
		return out
	}
	all := []string{slurmExec, slurmAttach, slurmDebug, slurmCreate, slurmWorkload}
	return slurmGrants(c, cl, allows, all, func(subject string, what []string, via string) string {
		return fmt.Sprintf("%s can %s in namespace %s of the Slurm cluster, through %s",
			subject, strings.Join(what, ", "), cl.Object.Namespace(), via)
	})
}

// slurmDaemon is a daemon of a cluster as NetworkPolicy sees its pod.
type slurmDaemon struct {
	name, of string
	port     int
	labels   map[string]string
	host     bool
}

// slurmDaemons are slurmctld, slurmdbd and slurmrestd, on their default ports,
// with the labels the operator gives their pods.
func slurmDaemons(c *scanInput, cl model.SlurmCluster) []slurmDaemon {
	o := cl.Object
	var out []slurmDaemon
	if !isSlinky(o) {
		add := func(name string, port int, component string) {
			labels := map[string]string{appName: "slurmcluster", appInstance: o.Name(), appComponent: component}
			if component == "controller" {
				labels["app.kubernetes.io/part-of"] = "slurm-operator"
				labels["app.kubernetes.io/managed-by"] = "slurm-operator"
				labels["slurm.nebius.ai/controller-type"] = "main"
			}
			out = append(out, slurmDaemon{name: name, of: o.Name(), port: port, labels: labels})
		}
		add("slurmctld", 6817, "controller")
		if model.Bool(o, "spec", "slurmNodes", "accounting", "enabled") {
			add("slurmdbd", 6819, "accounting")
		}
		if model.Bool(o, "spec", "slurmNodes", "rest", "enabled") {
			add("slurmrestd", 6820, "rest")
		}
		return out
	}
	add := func(r model.Resource, name string, port int, component string) {
		if model.Bool(r, "spec", "external") {
			c.sc.unknown("%s: %s runs outside Kubernetes, so who can reach it is not judged", clusterName(cl), name)
			return
		}
		labels := map[string]string{}
		for _, m := range []map[string]any{model.Map(r, "metadata", "labels"), model.Map(r, "spec", "template", "metadata", "labels")} {
			for k, v := range m {
				labels[k] = fmt.Sprint(v)
			}
		}
		labels[appName], labels[appInstance], labels[appComponent] = name, r.Name(), component
		out = append(out, slurmDaemon{name: name, of: r.Name(), port: port, labels: labels,
			host: model.Bool(r, "spec", "template", "spec", "hostNetwork")})
	}
	add(o, "slurmctld", 6817, "controller")
	if name := model.Str(o, "spec", "accountingRef", "name"); name != "" {
		found := slinkyNamed(c, "Accounting", o.Namespace(), name)
		if len(found) == 0 {
			c.sc.unknown("%s: the Accounting %s that it names is not in the input, so slurmdbd is not judged", clusterName(cl), name)
		}
		for _, a := range found {
			add(a, "slurmdbd", 6819, "accounting")
		}
	}
	for _, r := range c.sc.ofKindIn(c.all, "RestApi", o.Namespace()) {
		if isSlinky(r) && model.Str(r, "spec", "controllerRef", "name") == o.Name() {
			add(r, "slurmrestd", 6820, "restapi")
		}
	}
	return out
}

// checkSlurmPorts is GPW-080. It evaluates NetworkPolicies as GPW-066 does.
func checkSlurmPorts(c *scanInput, cl model.SlurmCluster) []hit {
	ns := cl.Object.Namespace()
	var out []hit
	seen := map[string]bool{}
	for _, d := range slurmDaemons(c, cl) {
		key := d.name + " " + d.of
		if seen[key] {
			continue
		}
		pod := &podView{labels: d.labels, template: true, hostNetwork: d.host,
			named: map[string][]int{d.name: {d.port}}, reaches: map[int]reach{}}
		r := reachable(c.all, ns, pod, d.port, c.sc)
		if r.wrongType != "" {
			c.sc.wrongType("%s: %s is not judged: %s is of the wrong type", clusterName(cl), d.name, r.wrongType)
		}
		if r.notJudged != "" {
			c.sc.unknown("%s: who can reach %s is not judged: %s", clusterName(cl), d.name, r.notJudged)
		}
		if !r.open {
			continue
		}
		seen[key] = true
		message := fmt.Sprintf("%s of %s (TCP %d) can be reached from other namespaces: %s", d.name, d.of, d.port, r.why)
		if r.unconfirmed {
			message += "; Cilium or other policies that are not evaluated might close it"
		}
		h := hit{res: cl.Object, message: message, key: key}
		if r.absent {
			h.absent = []string{"NetworkPolicy"}
		}
		out = append(out, h)
	}
	return out
}
