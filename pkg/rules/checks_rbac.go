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

// Groups that every user, or every service account, belongs to.
var broadGroups = map[string]bool{
	"system:authenticated":       true,
	"system:authenticated:oauth": true,
	"system:unauthenticated":     true,
	"system:serviceaccounts":     true,
}

// isBroadSubject is the one definition of "everyone": the groups every user
// or service account belongs to, and the anonymous user. Every check that asks
// whether a grant reaches tenants goes through it.
func isBroadSubject(kind, name string) bool {
	switch kind {
	case "Group":
		return broadGroups[name]
	case "User":
		return name == "system:anonymous"
	}
	return false
}

// subjectDesc names a subject for messages.
func subjectDesc(kind, name string) string { return kind + " " + name }

const sccRolePrefix = "system:openshift:scc:"

// SCCs that ship with OpenShift and are safe to hand to tenants.
var safeSCCs = map[string]bool{
	"restricted": true, "restricted-v2": true, "restricted-v3": true,
	"nonroot": true, "nonroot-v2": true, "nonroot-v3": true,
}

// Built-in SCCs that open up host access or arbitrary UIDs.
var permissiveBuiltinSCCs = map[string]bool{
	"privileged": true, "anyuid": true, "hostaccess": true, "hostmount-anyuid": true,
	"hostnetwork": true, "hostnetwork-v2": true, "node-exporter": true,
	"machine-api-termination-handler": true,
}

func isBinding(res model.Resource) bool {
	return res.Kind() == "RoleBinding" || res.Kind() == "ClusterRoleBinding"
}

func ref(res model.Resource) string {
	if res.Namespace() != "" {
		return res.Kind() + " " + res.Namespace() + "/" + res.Name()
	}
	return res.Kind() + " " + res.Name()
}

// reportsBroadAdmin says whether GPW-021 reports this subject of a binding:
// cluster-admin, admin or edit (as a ClusterRole) given to a group everyone
// belongs to, or cluster-admin given through a ClusterRoleBinding to the
// service account group of a tenant namespace. GPW-042 leaves these subjects
// to GPW-021 so one grant is not reported twice.
func reportsBroadAdmin(sc *scope, b model.Resource, kind, name string) (clusterWide, reported bool) {
	if !isBinding(b) || model.Str(b, "roleRef", "kind") != "ClusterRole" {
		return false, false
	}
	role := model.Str(b, "roleRef", "name")
	if role != "cluster-admin" && role != "admin" && role != "edit" {
		return false, false
	}
	clusterWide = b.Kind() == "ClusterRoleBinding" && role == "cluster-admin" && kind == "Group" && isTenantSAGroup(sc, name)
	return clusterWide, isBroadSubject(kind, name) || clusterWide
}

// checkBroadAdminBinding flags bindings that give cluster-admin, admin or
// edit to a group every user or service account belongs to.
func checkBroadAdminBinding(res model.Resource, _ []model.Resource, sc *scope) []string {
	var out []string
	for _, s := range model.Slice(res, "subjects") {
		kind, name := model.Str(s, "kind"), model.Str(s, "name")
		clusterWide, reported := reportsBroadAdmin(sc, res, kind, name)
		if !reported {
			continue
		}
		msg := fmt.Sprintf("grants ClusterRole %s to %s", model.Str(res, "roleRef", "name"), name)
		if clusterWide {
			ns, _ := strings.CutPrefix(name, "system:serviceaccounts:")
			msg = sc.affects(msg, ns)
		}
		out = append(out, msg)
	}
	return out
}

// clusterPower is one thing a ClusterRole can let a tenant do that reaches
// past its own namespaces. A rule matches when one of its apiGroups, resources
// and verbs is in the lists (empty list: anything; "*" in the rule: anything).
// The groups and names are data, not logic.
//
// A rule limited by resourceNames is skipped for a power unless named is set.
// It is set for namespaced resources and for escalate, bind and impersonate:
// under a ClusterRoleBinding the names apply in every namespace, so a rule
// that names one secret still reads that secret everywhere, and a bind rule
// that names cluster-admin still hands out cluster-admin. Cluster scoped
// resources (nodes, webhook configurations) stay limited to what they name.
type clusterPower struct {
	label                    string
	groups, resources, verbs []string
	named                    bool
}

// writeVerbs is every verb that changes an object. changeVerbs is the same
// without create, for powers where only changing or removing an existing
// object matters. Every write power below uses one of the two, so a verb such
// as deletecollection is never left out of one entry and put in another.
var (
	writeVerbs  = []string{"create", "update", "patch", "delete", "deletecollection"}
	changeVerbs = []string{"update", "patch", "delete", "deletecollection"}
)

// privilegeGroups are the API groups where any write on any resource hands
// out cluster power: roles, admission, certificates, tokens and access
// reviews, CRDs and aggregated APIs, and the OpenShift identity, OAuth and SCC
// groups. A wildcard resource with a write verb in one of them counts as
// everything.
var privilegeGroups = []string{
	"rbac.authorization.k8s.io", "admissionregistration.k8s.io", "certificates.k8s.io",
	"authentication.k8s.io", "authorization.k8s.io", "apiextensions.k8s.io",
	"apiregistration.k8s.io", "oauth.openshift.io", "user.openshift.io", "security.openshift.io",
}

// workloadGroups and workloadResources are the controllers that make pods.
var (
	workloadGroups    = []string{"apps", "batch", ""}
	workloadResources = []string{"deployments", "daemonsets", "statefulsets", "replicasets", "jobs", "cronjobs", "replicationcontrollers"}
)

var clusterPowers = []clusterPower{
	{"read secrets", []string{""}, []string{"secrets"}, []string{"get", "list", "watch"}, true},
	{"create pods", []string{""}, []string{"pods"}, []string{"create"}, true},
	// Old clusters let GET start an exec, attach or port-forward session.
	{"exec into pods", []string{""}, []string{"pods/exec"}, []string{"create", "get"}, true},
	{"attach to pods", []string{""}, []string{"pods/attach"}, []string{"create", "get"}, true},
	{"port-forward into pods", []string{""}, []string{"pods/portforward"}, []string{"create", "get"}, true},
	{"reach kubelets through nodes/proxy", []string{""}, []string{"nodes/proxy"}, nil, false},
	{"escalate, bind or impersonate", nil, nil, []string{"escalate", "bind", "impersonate"}, true},
	// A controller makes pods under its own service account and node, so a
	// write on one is a pod create.
	{"create or change workload controllers", workloadGroups, workloadResources, writeVerbs, true},
	{"mint service account tokens", []string{""}, []string{"serviceaccounts/token"}, []string{"create"}, true},
	{"create persistent volumes (hostPath)", []string{""}, []string{"persistentvolumes"}, writeVerbs, false},
	{"approve certificate signing requests", []string{"certificates.k8s.io"},
		[]string{"certificatesigningrequests/approval"}, []string{"update", "patch"}, false},
	{"approve certificate signers", []string{"certificates.k8s.io"}, []string{"signers"}, []string{"approve"}, true},
	{"change nodes", []string{""}, []string{"nodes", "nodes/status"}, changeVerbs, false},
	{"change admission webhooks", []string{"admissionregistration.k8s.io"},
		[]string{"validatingwebhookconfigurations", "mutatingwebhookconfigurations"}, writeVerbs, false},
	{"change CustomResourceDefinitions", []string{"apiextensions.k8s.io"}, []string{"customresourcedefinitions"}, writeVerbs, false},
	{"change APIServices", []string{"apiregistration.k8s.io"}, []string{"apiservices"}, writeVerbs, false},
	// Tokens and identities are credentials: reading them is the power, also
	// through a wildcard resource.
	{"read OAuth tokens", []string{"oauth.openshift.io"}, []string{"oauthaccesstokens", "oauthauthorizetokens"},
		[]string{"get", "list", "watch"}, true},
	{"read user identities", []string{"user.openshift.io"}, []string{"identities"}, []string{"get", "list", "watch"}, true},
	// API group of the GPU operator CRD: confirm on lab cluster.
	{"change the GPU operator ClusterPolicy", []string{"nvidia.com"}, []string{"clusterpolicies"}, writeVerbs, false},
	// API group of DRA device classes: confirm on lab cluster.
	{"change DRA device classes", []string{"resource.k8s.io"}, []string{"deviceclasses"}, writeVerbs, false},
	// Tenants can open up their own isolation: drop a deny policy, strip the
	// Pod Security labels from a namespace, lift a quota, or attach a debug
	// container to a running pod.
	{"change or delete NetworkPolicies", []string{"networking.k8s.io"}, []string{"networkpolicies"}, writeVerbs, true},
	{"strip labels from namespaces (Pod Security)", []string{""}, []string{"namespaces"}, changeVerbs, false},
	{"change or delete ResourceQuotas and LimitRanges", []string{""}, []string{"resourcequotas", "limitranges"},
		changeVerbs, true},
	{"add ephemeral containers to pods", []string{""}, []string{"pods/ephemeralcontainers"}, []string{"update", "patch"}, true},
	{"change admission policies", []string{"admissionregistration.k8s.io"},
		[]string{"validatingadmissionpolicies", "validatingadmissionpolicybindings", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings"},
		writeVerbs, false},
}

// privilegedRoleNames are the roles whose name in a bind or escalate rule
// makes the grant as strong as cluster-admin. "system:masters" is the group
// an impersonate rule can name to become it.
var privilegedRoleNames = []string{"cluster-admin", "admin", "edit", "system:masters"}

func anyOf(have, want []string) bool {
	if len(want) == 0 {
		return true
	}
	return hasString(have, "*") || hasString(have, want...)
}

// resourceMatches is anyOf for resources, where "*/exec" covers "pods/exec", as
// in Kubernetes. "pods/*" does too, to stay on the safe side.
func resourceMatches(have, want []string) bool {
	if len(want) == 0 || anyOf(have, want) {
		return true
	}
	for _, h := range have {
		if base, ok := strings.CutSuffix(h, "/*"); ok {
			for _, w := range want {
				if strings.HasPrefix(w, base+"/") {
					return true
				}
			}
		}
		if sub, ok := strings.CutPrefix(h, "*/"); ok && sub != "" {
			for _, w := range want {
				if strings.HasSuffix(w, "/"+sub) {
					return true
				}
			}
		}
	}
	return false
}

// scopeImpersonationOnly reports a rule that can only impersonate the
// OpenShift scopes user extra (the system:scope-impersonation role bound to
// system:authenticated by default). Setting that extra can only narrow what
// the caller's own token may do, so it is not an escalation. Seen on OKD 4.20
// on 2026-12-09: the role holds exactly this rule.
func scopeImpersonationOnly(groups, resources, verbs []string) bool {
	if len(groups) != 1 || groups[0] != "authentication.k8s.io" {
		return false
	}
	for _, r := range resources {
		if r != "userextras/scopes.authorization.openshift.io" {
			return false
		}
	}
	for _, v := range verbs {
		if v != "impersonate" {
			return false
		}
	}
	return true
}

// escalationTargets are the resources the escalate, bind and impersonate
// verbs apply to.
var escalationTargets = []string{"clusterroles", "roles", "users", "groups", "serviceaccounts", "userextras", "uids", "*"}

// rolePowers reads the rules of the roles a binding points at and returns the
// labels of what they allow, and whether that includes everything (a wildcard
// on verbs or resources, or a bind, escalate or impersonate rule that names
// cluster-admin or another privileged role). Rules limited by resourceNames
// count only for the powers marked named; their label says which names.
func rolePowers(roles []model.Resource) (labels []string, everything bool) {
	seen := map[string]bool{}
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			groups, resources, verbs := model.Strings(rule, "apiGroups"), model.Strings(rule, "resources"), model.Strings(rule, "verbs")
			names := model.Strings(rule, "resourceNames")
			if len(resources) == 0 || len(verbs) == 0 || scopeImpersonationOnly(groups, resources, verbs) {
				continue
			}
			matched := false
			add := func(label string) {
				matched = true
				if !seen[label] {
					seen[label] = true
					labels = append(labels, label)
				}
			}
			if len(names) == 0 && hasString(resources, "*") {
				writes := hasString(verbs, "*") || hasString(verbs, writeVerbs...)
				switch {
				case hasString(verbs, "escalate", "bind", "impersonate"):
					// Unscoped, on every resource: it reaches cluster-admin.
					everything, matched = true, true
				case writes && (hasString(groups, "*") || hasString(groups, "") || hasString(groups, privilegeGroups...)):
					everything, matched = true, true
				case writes:
					// A wildcard resource in named API groups only (kubeflow.org,
					// say) is not the whole cluster, but it can write. Read-only
					// access is reported only where the group holds credentials
					// (the powers below).
					add("write every resource in API group " + strings.Join(groups, ", "))
				}
			}
			for _, p := range clusterPowers {
				if len(names) > 0 && !p.named {
					continue
				}
				if !anyOf(groups, p.groups) || !resourceMatches(resources, p.resources) || !anyOf(verbs, p.verbs) {
					continue
				}
				label := p.label
				isEsc := p.label == "escalate, bind or impersonate"
				// A wildcard verb is the escalate power only for the kinds
				// those verbs apply to. On any other resource it falls to the
				// all-verbs finding below.
				if isEsc && !hasString(verbs, p.verbs...) && !hasString(resources, escalationTargets...) {
					continue
				}
				if len(names) > 0 {
					label += " (resourceNames " + strings.Join(names, ", ") + ", valid in every namespace)"
					if isEsc && hasString(names, privilegedRoleNames...) {
						everything = true
					}
				}
				add(label)
			}
			// Fail closed: all verbs always include the writes. When nothing
			// above names the power, say what the rule allows.
			if len(names) == 0 && hasString(verbs, "*") && !matched {
				add("do all verbs on " + strings.Join(resources, ", ") + " in " + groupList(groups))
			}
		}
	}
	return labels, everything
}

// groupList names API groups for a message; the core group is "" in a rule.
func groupList(groups []string) string {
	names := make([]string, 0, len(groups))
	for _, g := range groups {
		if g == "" {
			g = "core"
		}
		names = append(names, g)
	}
	if len(names) == 0 {
		return "no API group"
	}
	return strings.Join(names, ", ")
}

// tenantClusterSubjects lists the subjects of a ClusterRoleBinding that sit on
// the tenant side and that GPW-021 does not already report: service accounts
// in tenant namespaces (the default one included), the user form of the same,
// the service account group of a tenant namespace, and the broad groups.
func tenantClusterSubjects(sc *scope, b model.Resource) []tenantSubject {
	var out []tenantSubject
	for _, s := range model.Slice(b, "subjects") {
		kind, name, ns := model.Str(s, "kind"), model.Str(s, "name"), model.Str(s, "namespace")
		if _, reported := reportsBroadAdmin(sc, b, kind, name); reported {
			continue
		}
		switch {
		case isBroadSubject(kind, name):
			out = append(out, tenantSubject{subjectDesc(kind, name), ""})
		case kind == "Group" && isTenantSAGroup(sc, name) && sc.grantee(strings.TrimPrefix(name, "system:serviceaccounts:")):
			gns, _ := strings.CutPrefix(name, "system:serviceaccounts:")
			out = append(out, tenantSubject{subjectDesc(kind, name), gns})
		case kind == "ServiceAccount" && sc.grantee(ns):
			out = append(out, tenantSubject{"ServiceAccount " + ns + "/" + name, ns})
		case kind == "User":
			if rest, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok {
				if uns, sa, found := strings.Cut(rest, ":"); found && sc.grantee(uns) {
					out = append(out, tenantSubject{"ServiceAccount " + uns + "/" + sa, uns})
				}
			}
		}
	}
	return out
}

// checkTenantClusterGrant looks at ClusterRoleBindings that give a tenant
// side subject a role with power over the whole cluster: wildcards,
// cluster-admin, secrets, pods and pod exec, attach and port-forward, workload
// controllers, service account tokens, persistent volumes, certificate
// approval, node writes, nodes/proxy, escalate, bind and impersonate, and
// writes on webhook configurations, the GPU operator ClusterPolicy and DRA
// device classes, NetworkPolicies, namespace updates (they can strip Pod
// Security labels), ResourceQuotas, LimitRanges, ephemeral containers and
// admission policies. A wildcard on every resource of every API group (or on
// the core group) with a write or wildcard verb, and cluster-admin, are
// critical. A wildcard resource in named groups only is high when it can
// write and is not reported when read-only.
//
// On OpenShift the default system:scope-impersonation role, bound to
// system:authenticated, only impersonates the scopes user extra and is not a
// power (see scopeImpersonationOnly).
//
// GPW-021 keeps the grants it already reports (cluster-admin, admin or edit to
// the broad groups, cluster-admin to a tenant service account group), and
// those subjects are skipped here.
//
// RoleBindings are read too, for subjects that live in another namespace than
// the binding (that gives a tenant power over someone else's namespace) and for
// the broad groups (system:authenticated, system:serviceaccounts), which reach
// every namespace. It is critical when the binding is in a platform namespace
// (kube-system, an OpenShift or operator namespace, a declared platform
// namespace) and high otherwise. A RoleBinding in the subject's own namespace
// is the tenant's own power and is not reported.
//
// A role that is not in the data (or an aggregated one with no rules) cannot
// be judged, and is reported as unreadable instead of passing.
func checkTenantClusterGrant(res model.Resource, all []model.Resource, sc *scope) []string {
	var subjects []tenantSubject
	where, forceSev := "", ""
	switch res.Kind() {
	case "ClusterRoleBinding":
		if model.Str(res, "roleRef", "kind") != "ClusterRole" {
			return nil
		}
		subjects = tenantClusterSubjects(sc, res)
	case "RoleBinding":
		for _, s := range tenantClusterSubjects(sc, res) {
			// Broad groups (ns "") reach every namespace, so they count in any
			// RoleBinding. Other subjects count only from another namespace.
			if s.ns == "" || s.ns != res.Namespace() {
				subjects = append(subjects, s)
			}
		}
		ns := res.Namespace()
		where = "in namespace " + ns + " "
		if sc.looksPlatform(ns) || sc.declared[ns] || strings.HasPrefix(ns, "openshift-") {
			forceSev = "critical"
		}
	default:
		return nil
	}
	if len(subjects) == 0 {
		return nil
	}
	role, roleKind := model.Str(res, "roleRef", "name"), model.Str(res, "roleRef", "kind")
	roles := rolesFor(res, sc.index(all))
	labels, everything := rolePowers(roles)
	var detail, sev string
	unreadable := false
	switch {
	case role == "cluster-admin" || everything:
		detail, sev = "full cluster access", "critical"
		if where != "" {
			detail, sev = "full access to the namespace", "high"
		}
	case len(roles) == 0 || !roleReadable(res, sc.index(all)):
		detail, sev, unreadable = "role unreadable, so what it allows is unknown", "high", true
	case len(labels) > 0:
		detail, sev = "it can "+strings.Join(labels, ", "), "high"
	default:
		return nil
	}
	if forceSev != "" {
		sev = forceSev
	}
	out := perNamespace(sc, subjects, func(descs []string) string {
		return fmt.Sprintf("grants %s %s %sto %s: %s", roleKind, role, where, strings.Join(descs, ", "), detail)
	})
	for _, m := range out {
		sc.severity(m, sev)
		if unreadable {
			sc.absent(m, "ClusterRole", "Role")
		}
	}
	return out
}

// systemRoleBindings returns the RoleBindings that sit in platform namespaces.
// The scope filter drops them as targets, but a tenant subject bound there
// is what GPW-042 most needs to see.
func systemRoleBindings(resources []model.Resource, o Options) []model.Resource {
	isSystem := systemFilter(resources, o)
	var out []model.Resource
	for _, r := range resources {
		if r.Kind() == "RoleBinding" && isSystem(r.Namespace()) {
			out = append(out, r)
		}
	}
	return out
}

// tenantSubject is a subject on the tenant side, with the tenant namespace it
// maps to ("" for the broad groups, which map to no single tenant).
type tenantSubject struct{ desc, ns string }

// bindingTenantSubjects describes the subjects of a binding that sit on the
// tenant side: service accounts in tenant namespaces, the broad groups, and
// any subject of a RoleBinding that lives in a tenant namespace.
func bindingTenantSubjects(sc *scope, b model.Resource) []tenantSubject {
	var out []tenantSubject
	for _, s := range model.Slice(b, "subjects") {
		kind, name, ns := model.Str(s, "kind"), model.Str(s, "name"), model.Str(s, "namespace")
		if user, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok && kind == "User" {
			// The user name of a service account means the same account.
			if uns, sa, found := strings.Cut(user, ":"); found {
				kind, name, ns = "ServiceAccount", sa, uns
			}
		}
		switch {
		case isBroadSubject(kind, name), kind == "Group" && isTenantSAGroup(sc, name):
			ns, _ := strings.CutPrefix(name, "system:serviceaccounts:")
			if !isBroadSubject(kind, name) {
				out = append(out, tenantSubject{subjectDesc(kind, name), ns})
			} else {
				out = append(out, tenantSubject{subjectDesc(kind, name), ""})
			}
		case kind == "ServiceAccount":
			if ns == "" {
				ns = b.Namespace()
			}
			if sc.tenant(ns) || noPlatformAccounts(ns) {
				out = append(out, tenantSubject{"ServiceAccount " + ns + "/" + name, ns})
			}
		case b.Kind() == "RoleBinding" && sc.tenant(b.Namespace()):
			out = append(out, tenantSubject{kind + " " + name, b.Namespace()})
		}
	}
	return out
}

// noPlatformAccounts names the system namespaces where no part of Kubernetes
// runs under a service account. A grant to one there is never the platform's.
func noPlatformAccounts(ns string) bool { return ns == "kube-public" || ns == "kube-node-lease" }

// grantee reports whether a grant to a service account of ns is reported.
func (s *scope) grantee(ns string) bool { return s.workload(ns) || noPlatformAccounts(ns) }

func isTenantSAGroup(sc *scope, g string) bool {
	ns, ok := strings.CutPrefix(g, "system:serviceaccounts:")
	return ok && (sc.tenant(ns) || noPlatformAccounts(ns))
}

func hasString(list []string, want ...string) bool {
	for _, s := range list {
		for _, w := range want {
			if s == w {
				return true
			}
		}
	}
	return false
}

// sccsGrantedBy returns the SCC names a binding lets its subjects use. "*"
// means any. It understands the system:openshift:scc:<name> cluster roles
// and any Role or ClusterRole in the data with a "use" rule on SCCs.
//
// When the role is in the data its rules are read, even for the
// system:openshift:scc:<name> names: the name is only a convention, and a
// modified role grants what it says. The name convention is used only when the
// role is not in the data.
func sccsGrantedBy(b model.Resource, ix *resIndex) []string {
	roleKind, roleName := model.Str(b, "roleRef", "kind"), model.Str(b, "roleRef", "name")
	roles := rolesFor(b, ix)
	if name, ok := strings.CutPrefix(roleName, sccRolePrefix); ok && roleKind == "ClusterRole" && len(roles) == 0 {
		return []string{name}
	}
	var out []string
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			if !hasString(model.Strings(rule, "apiGroups"), "security.openshift.io", "*") ||
				!hasString(model.Strings(rule, "resources"), "securitycontextconstraints", "*") ||
				!hasString(model.Strings(rule, "verbs"), "use", "*") {
				continue
			}
			if names := model.Strings(rule, "resourceNames"); len(names) > 0 {
				out = append(out, names...)
			} else {
				out = append(out, "*")
			}
		}
	}
	return out
}

// rolesFor returns the Role or ClusterRole objects in the data that a binding
// points at (normally zero or one).
func rolesFor(b model.Resource, ix *resIndex) []model.Resource {
	roleKind, roleName := model.Str(b, "roleRef", "kind"), model.Str(b, "roleRef", "name")
	var out []model.Resource
	for _, r := range ix.byKindName[roleKind][roleName] {
		if roleKind == "Role" && r.Namespace() != b.Namespace() {
			continue
		}
		out = append(out, r)
	}
	return out
}

func findSCC(name string, ix *resIndex) model.Resource {
	if r := ix.byKindName["SecurityContextConstraints"][name]; len(r) > 0 {
		return r[0]
	}
	return nil
}

// sccFlags lists the settings that put the node, other tenants' processes or
// the device files within reach of a container admitted by this SCC.
func sccDangerFlags(scc model.Resource) []string {
	var out []string
	for _, f := range []struct{ key, label string }{
		{"allowPrivilegedContainer", "privileged containers"},
		{"allowHostIPC", "host IPC"},
		{"allowHostPID", "host PID"},
		{"allowHostNetwork", "host network"},
		{"allowHostDirVolumePlugin", "host directory volumes"},
	} {
		if model.Bool(scc, f.key) {
			out = append(out, f.label)
		}
	}
	if hasString(model.Strings(scc, "allowedCapabilities"), "*", "ALL", "SYS_ADMIN") {
		out = append(out, "SYS_ADMIN or all capabilities")
	}
	return out
}

// sccLooseFlags is the danger list plus the weaker ways an SCC departs from
// restricted: RunAsAny, host ports, host path volumes, extra capabilities.
func sccLooseFlags(scc model.Resource) []string {
	out := sccDangerFlags(scc)
	if model.Str(scc, "runAsUser", "type") == "RunAsAny" {
		out = append(out, "any UID (RunAsAny)")
	}
	if model.Str(scc, "seLinuxContext", "type") == "RunAsAny" {
		out = append(out, "any SELinux context (RunAsAny)")
	}
	if model.Bool(scc, "allowHostPorts") {
		out = append(out, "host ports")
	}
	if hasString(model.Strings(scc, "volumes"), "*", "hostPath") && !model.Bool(scc, "allowHostDirVolumePlugin") {
		out = append(out, "hostPath volumes")
	}
	if len(model.Strings(scc, "defaultAddCapabilities")) > 0 {
		out = append(out, "default added capabilities")
	}
	for _, c := range model.Strings(scc, "allowedCapabilities") {
		if c != "NET_BIND_SERVICE" && c != "*" && c != "ALL" && c != "SYS_ADMIN" {
			out = append(out, "extra capabilities")
			break
		}
	}
	return out
}

// sccGrant is a binding and the SCCs it lets its subjects use.
type sccGrant struct {
	binding model.Resource
	names   []string
}

// allSCCGrants returns the bindings of the scan that grant an SCC.
func (sc *scope) allSCCGrants(all []model.Resource) []sccGrant {
	if sc.sccGrants == nil {
		sc.sccGrants = []sccGrant{}
		ix := sc.index(all)
		for _, b := range slices.Concat(ix.byKind["RoleBinding"], ix.byKind["ClusterRoleBinding"]) {
			if names := sccsGrantedBy(b, ix); len(names) > 0 {
				sc.sccGrants = append(sc.sccGrants, sccGrant{b, names})
			}
		}
	}
	return sc.sccGrants
}

// sccTenantGrantees lists who on the tenant side can use the SCC, through its
// own users and groups fields or through RBAC bindings found in the data, each
// with the tenant namespace it maps to ("" for the broad groups).
func sccTenantGrantees(sc *scope, scc model.Resource, all []model.Resource) []tenantSubject {
	set := map[string]string{} // description -> tenant namespace ("" for broad groups)
	for _, u := range model.Strings(scc, "users") {
		if isBroadSubject("User", u) {
			set["User "+u+" (listed in the SCC)"] = ""
		}
		if rest, ok := strings.CutPrefix(u, "system:serviceaccount:"); ok {
			if ns, name, found := strings.Cut(rest, ":"); found && (sc.tenant(ns) || noPlatformAccounts(ns)) {
				set["ServiceAccount "+ns+"/"+name+" (listed in the SCC)"] = ns
			}
		}
	}
	for _, g := range model.Strings(scc, "groups") {
		switch {
		case isBroadSubject("Group", g):
			set["Group "+g+" (listed in the SCC)"] = ""
		case isTenantSAGroup(sc, g):
			ns, _ := strings.CutPrefix(g, "system:serviceaccounts:")
			set["Group "+g+" (listed in the SCC)"] = ns
		}
	}
	for _, g := range sc.allSCCGrants(all) {
		if sc.stopped() {
			return nil
		}
		b := g.binding
		if !hasString(g.names, scc.Name(), "*") {
			continue
		}
		for _, s := range bindingTenantSubjects(sc, b) {
			set[s.desc+" through "+ref(b)] = s.ns
		}
	}
	out := make([]tenantSubject, 0, len(set))
	for d, ns := range set {
		out = append(out, tenantSubject{d, ns})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].desc < out[j].desc })
	return out
}

// perNamespace turns a list of grantees into messages: one per tenant
// namespace, listing that namespace's grantees plus the broad ones, and one
// for the broad grantees alone (tied to no namespace). Each message is tied to
// its namespace. A grant that reaches every tenant is thus reported on its own
// and also shows up under each tenant it names, without every message listing
// every tenant.
func perNamespace(sc *scope, gs []tenantSubject, msg func(descs []string) string) []string {
	var broad []string
	byNS := map[string][]string{}
	for _, g := range gs {
		if g.ns == "" {
			broad = append(broad, g.desc)
		} else {
			byNS[g.ns] = append(byNS[g.ns], g.desc)
		}
	}
	nss := make([]string, 0, len(byNS))
	for ns := range byNS {
		nss = append(nss, ns)
	}
	sort.Strings(nss)
	var out []string
	for _, ns := range nss {
		descs := append(append([]string{}, broad...), byNS[ns]...)
		sort.Strings(descs)
		out = append(out, sc.affects(msg(descs), ns))
	}
	if len(broad) > 0 {
		out = append(out, sc.affects(msg(broad), ""))
	}
	return out
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sccMayRunAsRoot says whether an SCC could admit a pod running as UID 0 in
// namespace ns. It only answers "no" for the settings that force a non-root
// UID; anything else, including a missing or unknown type, counts as "yes".
//
// MustRunAsRange with both bounds uses them. With either bound missing the
// range comes from the namespace's openshift.io/sa.scc.uid-range annotation
// ("start/size"); if that is not in the data, cannot be parsed, or starts at 0
// or below, the answer is "yes".
func sccMayRunAsRoot(scc model.Resource, ns string, ix *resIndex) bool {
	switch model.Str(scc, "runAsUser", "type") {
	case "MustRunAsNonRoot":
		return false
	case "MustRunAs":
		uid, ok := model.Num(scc, "runAsUser", "uid")
		return !ok || uid <= 0
	case "MustRunAsRange":
		min, hasMin := model.Num(scc, "runAsUser", "uidRangeMin")
		_, hasMax := model.Num(scc, "runAsUser", "uidRangeMax")
		if hasMin && hasMax {
			return min <= 0
		}
		start, ok := namespaceUIDStart(ns, ix)
		return !ok || start <= 0
	}
	return true // RunAsAny, empty, or something this scanner does not know
}

// namespaceUIDStart reads the first UID of the namespace's SCC range.
func namespaceUIDStart(ns string, ix *resIndex) (int64, bool) {
	if r, ok := ix.nsObject[ns]; ok {
		raw, _ := model.Map(r, "metadata", "annotations")["openshift.io/sa.scc.uid-range"].(string)
		startStr, sizeStr, found := strings.Cut(raw, "/")
		if !found {
			// Some clusters write "start-end".
			startStr, sizeStr, found = strings.Cut(raw, "-")
		}
		start, err1 := strconv.ParseInt(strings.TrimSpace(startStr), 10, 64)
		size, err2 := strconv.ParseInt(strings.TrimSpace(sizeStr), 10, 64)
		if !found || err1 != nil || err2 != nil || size <= 0 {
			return 0, false
		}
		return start, true
	}
	return 0, false
}

// sccsUsableBy returns the SCCs that pods running as ServiceAccount ns/name can
// be admitted under: the ones that list the account or one of its groups, and
// the ones a binding that reaches the account lets it use. certain is false
// when a binding that reaches the account names a role we cannot read, since
// that role might grant more.
func sccsUsableBy(ns, name string, ix *resIndex) (usable []model.Resource, certain bool) {
	user := "system:serviceaccount:" + ns + ":" + name
	groups := []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}
	certain = true
	granted := map[string]bool{}
	bindings := append(append([]model.Resource(nil), ix.byKindNS["RoleBinding"][ns]...), ix.byKind["ClusterRoleBinding"]...)
	for _, b := range bindings {
		if !bindingReaches(b, ns, name, user, groups) {
			continue
		}
		if !roleReadable(b, ix) {
			certain = false
			continue
		}
		for _, n := range sccsGrantedBy(b, ix) {
			granted[n] = true
		}
	}
	// A grant that names an SCC we do not have cannot be judged: it may be a
	// permissive one that was not collected or not provided.
	have := map[string]bool{}
	sccs := ix.byKind["SecurityContextConstraints"]
	for _, r := range sccs {
		have[r.Name()] = true
	}
	for name := range granted {
		if name != "*" && !have[name] {
			certain = false
		}
	}
	for _, r := range sccs {
		if hasString(model.Strings(r, "users"), user) || hasString(model.Strings(r, "groups"), groups...) ||
			granted[r.Name()] || granted["*"] {
			usable = append(usable, r)
		}
	}
	return usable, certain
}

func bindingReaches(b model.Resource, ns, name, user string, groups []string) bool {
	for _, s := range model.Slice(b, "subjects") {
		kind, sname := model.Str(s, "kind"), model.Str(s, "name")
		switch kind {
		case "ServiceAccount":
			sns := model.Str(s, "namespace")
			if sns == "" {
				sns = b.Namespace()
			}
			if sname == name && sns == ns {
				return true
			}
		case "Group":
			if hasString(groups, sname) {
				return true
			}
		case "User":
			if sname == user {
				return true
			}
		}
	}
	return false
}

// roleReadable reports whether the role a binding points at can be resolved.
// A role in the data is readable unless it is an aggregated ClusterRole with no
// rules filled in. A system:openshift:scc:<name> role that is not in the data
// is known by name.
func roleReadable(b model.Resource, ix *resIndex) bool {
	roles := rolesFor(b, ix)
	if len(roles) == 0 {
		_, ok := strings.CutPrefix(model.Str(b, "roleRef", "name"), sccRolePrefix)
		return ok && model.Str(b, "roleRef", "kind") == "ClusterRole"
	}
	for _, r := range roles {
		if _, aggregated := r["aggregationRule"]; aggregated && len(model.Slice(r, "rules")) == 0 {
			return false
		}
	}
	return true
}

func isSCC(res model.Resource) bool { return res.Kind() == "SecurityContextConstraints" }

func checkSCCDangerousUsable(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isSCC(res) {
		return nil
	}
	flags := sccDangerFlags(res)
	grantees := sccTenantGrantees(sc, res, all)
	if len(flags) == 0 || len(grantees) == 0 {
		return nil
	}
	return perNamespace(sc, grantees, func(descs []string) string {
		return fmt.Sprintf("SCC allows %s and tenants can use it: %s", strings.Join(flags, ", "), strings.Join(descs, "; "))
	})
}

func checkSCCRunAsAnyUsable(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isSCC(res) || model.Str(res, "runAsUser", "type") != "RunAsAny" {
		return nil
	}
	grantees := sccTenantGrantees(sc, res, all)
	if len(grantees) == 0 {
		return nil
	}
	return perNamespace(sc, grantees, func(descs []string) string {
		return "SCC allows any UID (RunAsAny) and tenants can use it: " + strings.Join(descs, "; ")
	})
}

func checkSCCBroadGroups(res model.Resource, _ []model.Resource, sc *scope) []string {
	if !isSCC(res) {
		return nil
	}
	var broad []string
	for _, g := range model.Strings(res, "groups") {
		if isBroadSubject("Group", g) {
			broad = append(broad, g)
		}
	}
	for _, u := range model.Strings(res, "users") {
		if isBroadSubject("User", u) {
			broad = append(broad, u)
		}
	}
	loose := sccLooseFlags(res)
	if len(broad) == 0 || len(loose) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("SCC grants %s to group %s",
		strings.Join(loose, ", "), strings.Join(broad, ", "))}
}

// Built-in SCC families and the settings each is expected to have. Anything
// beyond the allowed labels (see sccLooseFlags) is drift.
var builtinSCCAllowed = map[string][]string{
	"restricted": nil, "restricted-v2": nil, "restricted-v3": nil,
	"nonroot": nil, "nonroot-v2": nil, "nonroot-v3": nil,
	"hostnetwork": {"host network", "host ports"}, "hostnetwork-v2": {"host network", "host ports"},
}

// Legacy v1 SCCs ship with allowPrivilegeEscalation true.
var legacySCCs = map[string]bool{"restricted": true, "nonroot": true, "hostnetwork": true}

func checkSCCRestrictedModified(res model.Resource, _ []model.Resource, sc *scope) []string {
	allowed, ok := builtinSCCAllowed[res.Name()]
	if !isSCC(res) || !ok {
		return nil
	}
	var loose []string
	for _, f := range sccLooseFlags(res) {
		if !hasString(allowed, f) {
			loose = append(loose, f)
		}
	}
	if !legacySCCs[res.Name()] && model.Bool(res, "allowPrivilegeEscalation") {
		loose = append(loose, "privilege escalation")
	}
	if len(loose) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("built-in SCC %s was loosened: allows %s", res.Name(), strings.Join(loose, ", "))}
}

// checkSCCGrantToTenant looks at bindings: does a tenant get the right to use
// an SCC that is known to be permissive, or one in the data that is?
func checkSCCGrantToTenant(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isBinding(res) {
		return nil
	}
	tenantSubjects := bindingTenantSubjects(sc, res)
	if len(tenantSubjects) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, name := range sccsGrantedBy(res, sc.index(all)) {
		if seen[name] {
			continue
		}
		seen[name] = true
		// An SCC that is in the data is judged by its fields, whatever its
		// name. The name lists are only for SCCs we could not see.
		var permissive bool
		scc := findSCC(name, sc.index(all))
		if scc != nil {
			permissive = len(sccLooseFlags(scc)) > 0
		} else {
			permissive = name == "*" || (permissiveBuiltinSCCs[name] && !safeSCCs[name])
		}
		if permissive {
			msgs := perNamespace(sc, tenantSubjects, func(descs []string) string {
				return fmt.Sprintf("grants use of SCC %s to %s", name, strings.Join(descs, ", "))
			})
			for _, m := range msgs {
				if scc == nil && name != "*" { // judged by its name
					sc.absent(m, "SecurityContextConstraints", "ClusterRole", "Role")
				}
			}
			out = append(out, msgs...)
		}
	}
	return out
}
