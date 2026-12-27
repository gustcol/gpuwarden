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

// Which verbs read a Secret, from Kubernetes 1.36.0:
//   - patch answers with the patched object
//   - deletecollection answers with the list of what it deleted
//     (apiserver/pkg/registry/generic/registry/store.go, DeleteCollection)
//   - a rule with resourceNames grants no deletecollection, because such a
//     request has no name (apiserver/pkg/endpoints/request/requestinfo.go
//     takes one from a field selector for list and watch only)
//   - delete answers with a Status, except when the object has finalizers
//     left. The caller can see to that: propagationPolicy Orphan or
//     Foreground adds one, and Delete then answers with the object (same file,
//     Delete and deletionFinalizersForGarbageCollection; the Secret strategy
//     does not turn garbage collection off)
//
// nodes/proxy covers the kubelet's /exec path (pkg/kubelet/server/auth.go).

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
			[]string{"Accounting", "RestApi", "AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"}},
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
			if !targets[id(cl.Object)] && c.sc.system(cl.Object.Namespace()) {
				c.sc.unknown("%s was left out: it is in a system namespace", clusterName(cl))
			}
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
// each one holds, and what is not known about them.
func slurmKeys(c *scanInput, cl model.SlurmCluster) (out map[string][]string, gaps []string) {
	o := cl.Object
	out = map[string][]string{}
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
		return out, nil
	}
	refs := func(r model.Resource) {
		spec := model.Map(r, "spec")
		if name := model.Str(spec, "slurmKeyRef", "name"); name != "" {
			add(name, "Slurm auth key")
		} else {
			gaps = append(gaps, r.Kind()+" "+r.Name()+" names no Secret for the Slurm auth key")
		}
		if name := first(model.Str(spec, "jwtKeyRef", "name"), model.Str(spec, "jwtHs256KeyRef", "name")); name != "" {
			add(name, "JWT key")
		} else {
			gaps = append(gaps, r.Kind()+" "+r.Name()+" names no Secret for the JWT key")
		}
	}
	refs(o)
	if name := model.Str(o, "spec", "accountingRef", "name"); name != "" {
		found := slinkyNamed(c, "Accounting", o.Namespace(), name)
		if len(found) == 0 {
			gaps = append(gaps, "the Accounting "+name+" that it names is not in the input, so the Secrets of slurmdbd are not judged")
		}
		for _, a := range found {
			if !model.Bool(a, "spec", "external") {
				refs(a)
			}
		}
	}
	return out, gaps
}

// slurmSubject is a subject from outside the cluster.
type slurmSubject struct {
	desc, ns string
	broad    bool
}

// slurmOutsiders are the subjects of a binding that are not the cluster's own:
// everyone, the service accounts of other tenant namespaces, and the people a
// RoleBinding in the namespace names. The accounts of the Slurm namespace
// belong to the cluster, and people named cluster wide run the platform. Those
// are left out on trust and returned to be named, the accounts only where the
// operator has not declared the namespace.
func slurmOutsiders(sc *scope, b model.Resource, ns string) (out []slurmSubject, trusted []string) {
	_, declared := sc.slurm[ns]
	own := func(desc string) {
		if !declared {
			trusted = append(trusted, desc)
		}
	}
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
			if group == ns {
				own(subjectDesc(kind, name))
			} else if sc.grantee(group) {
				out = append(out, slurmSubject{subjectDesc(kind, name), group, false})
			}
		case kind == "ServiceAccount":
			if sns == "" {
				sns = b.Namespace()
			}
			if sns == ns {
				own("ServiceAccount " + sns + "/" + name)
			} else if sc.grantee(sns) {
				out = append(out, slurmSubject{"ServiceAccount " + sns + "/" + name, sns, false})
			}
		case (kind == "User" || kind == "Group") && !strings.HasPrefix(name, "system:"):
			if b.Kind() == "RoleBinding" {
				out = append(out, slurmSubject{subjectDesc(kind, name), "", false})
			} else {
				trusted = append(trusted, subjectDesc(kind, name))
			}
		}
	}
	return out, trusted
}

// slurmGrants reports, for every outside subject, what the bindings that reach
// the namespace of the cluster give it. allows names what one RBAC rule gives,
// and all is everything, for cluster-admin when the role is not in the input.
func slurmGrants(c *scanInput, cl model.SlurmCluster, allows func(rule map[string]any, clusterWide bool) []string, all []string,
	message func(subject string, what []string, via string) string) []hit {
	ns := cl.Object.Namespace()
	ix := c.sc.index(c.all)
	type grant struct {
		subject   slurmSubject
		what, via map[string]bool
	}
	grants := map[string]*grant{}
	onTrust := map[string]bool{}
	for _, b := range slices.Concat(ix.byKindNS["RoleBinding"][ns], ix.byKind["ClusterRoleBinding"]) {
		subjects, trusted := slurmOutsiders(c.sc, b, ns)
		if len(subjects)+len(trusted) == 0 || c.sc.stopped() {
			continue
		}
		roles := rolesFor(b, ix)
		clusterWide := b.Kind() == "ClusterRoleBinding"
		var what []string
		for _, r := range roles {
			for _, rule := range model.Slice(r, "rules") {
				what = append(what, allows(rule, clusterWide)...)
			}
		}
		if len(roles) == 0 && model.Str(b, "roleRef", "kind") == "ClusterRole" && model.Str(b, "roleRef", "name") == "cluster-admin" {
			what = slices.Clone(all)
			if !clusterWide {
				// A RoleBinding grants nothing on nodes.
				what = slices.DeleteFunc(what, func(w string) bool { return w == slurmKubelet })
			}
		} else if !roleReadable(b, ix) && len(subjects) > 0 {
			c.sc.unknown("%s: the role of %s was not read, so what it allows is not judged", clusterName(cl), ref(b))
		}
		for _, r := range roles {
			// A cluster fills in the rules of an aggregated role, a file may not.
			if _, aggregated := r["aggregationRule"]; aggregated && !c.sc.fromCluster && len(subjects) > 0 && len(model.Slice(r, "rules")) > 0 {
				c.sc.unknown("%s: ClusterRole %s aggregates others, and the file may not hold all of its rules", clusterName(cl), r.Name())
			}
		}
		if len(what) == 0 {
			continue
		}
		for _, desc := range trusted {
			onTrust[desc] = true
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
	if len(onTrust) > 0 {
		c.sc.unknown("%s: not reported on trust: %s. Accounts of its namespace are taken as its own, and users and groups bound cluster wide as running the platform",
			clusterName(cl), strings.Join(sortedKeys(onTrust), ", "))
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

// checkSlurmKeyRead is GPW-078, see the verbs above.
func checkSlurmKeyRead(c *scanInput, cl model.SlurmCluster) []hit {
	keys, gaps := slurmKeys(c, cl)
	for _, gap := range gaps {
		c.sc.unknown("%s: %s", clusterName(cl), gap)
	}
	if len(keys) == 0 {
		return nil
	}
	described := map[string]string{}
	var all []string
	for name, what := range keys {
		described[name] = "Secret " + cl.Object.Namespace() + "/" + name + " (" + strings.Join(what, " and ") + ")"
		all = append(all, described[name])
	}
	allows := func(rule map[string]any, _ bool) []string {
		names := model.Strings(rule, "resourceNames")
		verbs := []string{"get", "list", "watch", "patch", "delete"}
		if len(names) == 0 {
			verbs = append(verbs, "deletecollection")
		}
		if !coreRule(rule, "secrets", verbs...) {
			return nil
		}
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
	slurmChange   = "change the images of pods"
	slurmCreate   = "create pods"
	slurmWorkload = "create or change workloads"
	slurmKubelet  = "reach the kubelet through nodes/proxy"
)

// slurmWorkloads are the controllers that make pods, by API group.
var slurmWorkloads = []struct {
	group     string
	resources []string
}{
	{"apps", []string{"deployments", "daemonsets", "statefulsets", "replicasets"}},
	{"batch", []string{"jobs", "cronjobs"}},
	{"", []string{"replicationcontrollers"}},
}

// usesSecret reports that a pod mounts one of the Secrets, or takes variables
// from it.
func usesSecret(spec map[string]any, keys map[string][]string) bool {
	has := func(name string) bool { return name != "" && keys[name] != nil }
	for _, v := range model.Slice(spec, "volumes") {
		if has(model.Str(v, "secret", "secretName")) || slices.ContainsFunc(model.Slice(v, "projected", "sources"),
			func(s map[string]any) bool { return has(model.Str(s, "secret", "name")) }) {
			return true
		}
	}
	return slices.ContainsFunc(model.Containers(spec), func(ct map[string]any) bool {
		return slices.ContainsFunc(model.Slice(ct, "env"), func(e map[string]any) bool {
			return has(model.Str(e, "valueFrom", "secretKeyRef", "name"))
		}) || slices.ContainsFunc(model.Slice(ct, "envFrom"), func(e map[string]any) bool {
			return has(model.Str(e, "secretRef", "name"))
		})
	})
}

// keyComponent reports that a pod is a part of the cluster that the operator
// gives a key.
func keyComponent(o, p model.Resource) bool {
	labels := model.Map(p, "metadata", "labels")
	name, component := labels[appName], labels[appComponent]
	if isSlinky(o) {
		return name == "slurmctld" || name == "slurmdbd" || name == "slurmrestd" || name == "slurmd" || name == "login"
	}
	return name == "slurmcluster" && labels[appInstance] == o.Name() &&
		(component == "controller" || component == "accounting" || component == "login" || component == "worker" || component == "nodeset")
}

// keyPods are the pods that hold a key of a cluster.
type keyPods struct {
	// held: a pod of the input, and whether it holds a key.
	held map[string]bool
	// expected are the pods Slinky makes that are not in the input, and sets
	// its NodeSets, whose pods are numbered.
	expected map[string]bool
	sets     []string
	// nodes are where the holders run.
	nodes map[string]bool
}

// holds says whether the pod holds a key, and whether that is known.
func (k keyPods) holds(name string) (holds, known bool) {
	if holds, known = k.held[name]; known {
		return holds, true
	}
	if k.expected[name] {
		return true, true
	}
	for _, set := range k.sets {
		if n, ok := strings.CutPrefix(name, set+"-"); ok && n != "" && strings.Trim(n, "0123456789") == "" {
			return true, true
		}
	}
	return false, false
}

func slurmKeyPods(c *scanInput, cl model.SlurmCluster) keyPods {
	o := cl.Object
	keys, _ := slurmKeys(c, cl) // GPW-078 says what is not known about them
	out := keyPods{held: map[string]bool{}, expected: map[string]bool{}, nodes: map[string]bool{}}
	for _, p := range c.sc.ofKindIn(c.all, "Pod", o.Namespace()) {
		spec := model.Map(p, "spec")
		holds := usesSecret(spec, keys) || keyComponent(o, p)
		out.held[p.Name()] = out.held[p.Name()] || holds
		if node := model.Str(spec, "nodeName"); holds && node != "" {
			out.nodes[node] = true
		}
	}
	if !isSlinky(o) {
		return out
	}
	replicas := 1
	if model.Bool(o, "spec", "ha", "enabled") {
		backups, ok := model.Num(o, "spec", "ha", "backups")
		if !ok {
			backups = 1
		}
		replicas += int(min(max(backups, 0), 16))
	}
	for i := range replicas {
		out.expected[o.Name()+"-controller-"+strconv.Itoa(i)] = true
	}
	if a := model.Str(o, "spec", "accountingRef", "name"); a != "" {
		out.expected[a+"-accounting-0"] = true
	}
	for _, n := range c.sc.ofKindIn(c.all, "NodeSet", o.Namespace()) {
		if isSlinky(n) && model.Str(n, "spec", "controllerRef", "name") == o.Name() {
			out.sets = append(out.sets, n.Name())
		}
	}
	return out
}

// loadedConfigMaps are the ConfigMaps that Slinky projects into /etc/slurm of
// the controller, scripts that Slurm runs among them
// (internal/builder/controllerbuilder/controller_app.go in 1.3.1).
func loadedConfigMaps(o model.Resource) (out []string) {
	if !isSlinky(o) {
		return nil
	}
	for _, field := range []string{"configFileRefs", "prologScriptRefs", "epilogScriptRefs", "prologSlurmctldScriptRefs", "epilogSlurmctldScriptRefs"} {
		for _, ref := range model.Slice(o, "spec", field) {
			if name := model.Str(ref, "name"); name != "" && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func slurmChangeFiles(configMap string) string {
	return "change ConfigMap " + configMap + " in /etc/slurm"
}

// checkSlurmPodAccess is GPW-079.
func checkSlurmPodAccess(c *scanInput, cl model.SlurmCluster) []hit {
	pods := slurmKeyPods(c, cl)
	files := loadedConfigMaps(cl.Object)
	allows := func(rule map[string]any, clusterWide bool) (out []string) {
		names := model.Strings(rule, "resourceNames")
		// A name limits what acts on an existing pod.
		onPod := func(what, resource string, verbs ...string) {
			if !coreRule(rule, resource, verbs...) {
				return
			}
			unknown := false
			for _, name := range names {
				holds, known := pods.holds(name)
				if holds {
					out = append(out, what)
					return
				}
				unknown = unknown || !known
			}
			switch {
			case len(names) == 0:
				out = append(out, what)
			case unknown:
				c.sc.unknown("%s: a role limits %s to %s, and it is not known whether these pods hold a key", clusterName(cl), what, strings.Join(names, ", "))
			}
		}
		onPod(slurmExec, "pods/exec", "create", "get")
		onPod(slurmAttach, "pods/attach", "create", "get")
		onPod(slurmDebug, "pods/ephemeralcontainers", "update", "patch")
		onPod(slurmChange, "pods", "update", "patch")
		if coreRule(rule, "configmaps", "update", "patch") {
			for _, f := range files {
				if len(names) == 0 || slices.Contains(names, f) {
					out = append(out, slurmChangeFiles(f))
				}
			}
		}
		// RBAC cannot limit a create to a name.
		if len(names) == 0 && coreRule(rule, "pods", "create") {
			out = append(out, slurmCreate)
		}
		verbs := []string{"update", "patch"}
		if len(names) == 0 {
			verbs = append(verbs, "create")
		}
		if anyOf(model.Strings(rule, "verbs"), verbs) && slices.ContainsFunc(slurmWorkloads, func(w struct {
			group     string
			resources []string
		}) bool {
			return anyOf(model.Strings(rule, "apiGroups"), []string{w.group}) &&
				resourceMatches(model.Strings(rule, "resources"), w.resources)
		}) {
			out = append(out, slurmWorkload)
		}
		// Nodes are not namespaced, and the names are those of nodes.
		if clusterWide && coreRule(rule, "nodes/proxy", "get", "create") {
			if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return pods.nodes[n] }) {
				out = append(out, slurmKubelet)
			} else {
				c.sc.unknown("%s: a role limits nodes/proxy to %s, and it is not known whether pods with a key run there", clusterName(cl), strings.Join(names, ", "))
			}
		}
		return out
	}
	all := []string{slurmExec, slurmAttach, slurmDebug, slurmChange, slurmCreate, slurmWorkload, slurmKubelet}
	for _, f := range files {
		all = append(all, slurmChangeFiles(f))
	}
	return slurmGrants(c, cl, allows, all, func(subject string, what []string, via string) string {
		return fmt.Sprintf("%s can %s in namespace %s of the Slurm cluster, through %s",
			subject, strings.Join(what, ", "), cl.Object.Namespace(), via)
	})
}

// soperatorPort is the port a SlurmCluster gives a daemon, def when it gives
// none. zero says that the operator takes 0 as none, as it does for slurmdbd
// and slurmrestd.
func soperatorPort(o model.Resource, node, container string, def int, zero bool) (port int, ok bool) {
	v := model.Map(o, "spec", "slurmNodes", node, container)["port"]
	var n float64
	switch x := v.(type) {
	case nil:
		return def, true
	case int:
		n = float64(x)
	case int64:
		n = float64(x)
	case uint64:
		n = float64(x)
	case float64:
		n = x
	default:
		return 0, false
	}
	if n == 0 && zero {
		return def, true
	}
	if n < 1 || n > 65535 || n != float64(int(n)) {
		return 0, false
	}
	return int(n), true
}

// slurmDaemon is a daemon of a cluster as NetworkPolicy sees its pod.
type slurmDaemon struct {
	name, of string
	port     int
	labels   map[string]string
	host     bool
}

// slurmDaemons are slurmctld, slurmdbd and slurmrestd, with their ports (the
// default ones with Slinky) and the labels the operator gives their pods.
func slurmDaemons(c *scanInput, cl model.SlurmCluster) []slurmDaemon {
	o := cl.Object
	var out []slurmDaemon
	if !isSlinky(o) {
		add := func(name, node, container string, def int, component string) {
			port, ok := soperatorPort(o, node, container, def, node != "controller")
			if !ok {
				c.sc.unknown("%s: the port of %s cannot be read from spec.slurmNodes.%s.%s.port, so who can reach it is not judged", clusterName(cl), name, node, container)
				return
			}
			labels := map[string]string{appName: "slurmcluster", appInstance: o.Name(), appComponent: component}
			if component == "controller" {
				labels["app.kubernetes.io/part-of"] = "slurm-operator"
				labels["app.kubernetes.io/managed-by"] = "slurm-operator"
				labels["slurm.nebius.ai/controller-type"] = "main"
			}
			out = append(out, slurmDaemon{name: name, of: o.Name(), port: port, labels: labels})
		}
		add("slurmctld", "controller", "slurmctld", 6817, "controller")
		if model.Bool(o, "spec", "slurmNodes", "accounting", "enabled") {
			add("slurmdbd", "accounting", "slurmdbd", 6819, "accounting")
		}
		if model.Bool(o, "spec", "slurmNodes", "rest", "enabled") {
			add("slurmrestd", "rest", "rest", 6820, "rest")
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

// slurmAdmitted names the tenant namespaces that a NetworkPolicy lets in to a
// daemon that is otherwise closed. Someone chose them, so it is no finding.
func slurmAdmitted(c *scanInput, cl model.SlurmCluster, d slurmDaemon) {
	ns := cl.Object.Namespace()
	ix := c.sc.index(c.all)
	for _, p := range netPolicies(ns, ix) {
		if !kubernetesPolicy(p) || !selectorMatches(model.Map(p, "spec", "podSelector"), d.labels) {
			continue
		}
		admitted, byLabel := map[string]bool{}, false
		for _, rule := range ingressRules(p) {
			if !rulePortHolds(rule, d) {
				continue
			}
			for _, peer := range model.Slice(rule, "from") {
				sel, ok := peer["namespaceSelector"].(map[string]any)
				if !ok {
					continue
				}
				byLabel = byLabel || selectsByLabel(sel)
				for _, name := range selectedNamespaces(sel, ix) {
					if name != ns && c.sc.grantee(name) {
						admitted["namespace "+name] = true
					}
				}
			}
		}
		if len(admitted) > 0 {
			c.sc.unknown("%s: NetworkPolicy %s lets %s reach %s, which is not reported", clusterName(cl), p.Name(), strings.Join(sortedKeys(admitted), ", "), d.name)
		}
		// Only the Namespace objects in the input have labels to match, and
		// files or a scan with --namespace may hold few of them.
		if byLabel && (!c.sc.fromCluster || len(c.sc.namespaces) > 0) {
			c.sc.unknown("%s: NetworkPolicy %s selects the namespaces that may reach %s by label, and only the Namespace objects "+
				"in the input can be matched, so it may let in tenants that are not named", clusterName(cl), p.Name(), d.name)
		}
	}
}

// rulePortHolds reports that an ingress rule covers the TCP port of a daemon.
func rulePortHolds(rule map[string]any, d slurmDaemon) bool {
	ports := model.Slice(rule, "ports")
	return len(ports) == 0 || slices.ContainsFunc(ports, func(e map[string]any) bool {
		if protocol := model.Str(e, "protocol"); protocol != "" && protocol != "TCP" {
			return false
		}
		if e["port"] == nil || model.Str(e, "port") == d.name {
			return true
		}
		from, ok := model.Num(e, "port")
		to, ranged := model.Num(e, "endPort")
		if !ranged {
			to = from
		}
		return ok && float64(from) <= float64(d.port) && float64(d.port) <= float64(to)
	})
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
			slurmAdmitted(c, cl, d)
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
