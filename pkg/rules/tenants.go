// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Some platforms give one tenant several namespaces. Options.TenantMap and
// Options.TenantLabel say which namespaces belong together, and the rules that
// compare tenants then count tenants instead of namespaces. Grouping removes
// findings, so it rests only on what the operator chose: no object or label
// turns it on. A namespace that the two do not group is a tenant of its own.

// Grouping says how namespaces were grouped into tenants.
type Grouping struct {
	// Label is Options.TenantLabel.
	Label string `json:"label,omitempty"`
	// LabelNotUsed says why no namespace was grouped by its label.
	LabelNotUsed string `json:"labelNotUsed,omitempty"`
	// Map says that Options.TenantMap was given.
	Map bool `json:"map"`
	// JoinedNamespaces is how many namespaces share a tenant with another one.
	JoinedNamespaces int `json:"joinedNamespaces"`
	// Tenants are the tenants that hold two or more namespaces.
	Tenants []GroupedTenant `json:"tenants"`
	// Apart are namespaces that the label or the map names a tenant for and
	// that were not grouped.
	Apart []ApartNamespace `json:"apart"`
	// Unmatched are entries of the map that match no tenant namespace of the
	// input, so they did nothing.
	Unmatched []string `json:"unmatched"`
	// Removed counts, by rule, the findings that grouping took out. Run sets
	// it. It is nil when they could not be counted.
	Removed map[string]int `json:"removed"`
}

// GroupedTenant is one tenant with several namespaces.
type GroupedTenant struct {
	Name       string   `json:"name"`
	Namespaces []string `json:"namespaces"`
}

// ApartNamespace is a namespace that was left as its own tenant, and why.
type ApartNamespace struct {
	Namespace string `json:"namespace"`
	Reason    string `json:"reason"`
}

var labelKey = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)

// ValidLabelKey reports whether key can be the key of a Kubernetes label.
func ValidLabelKey(key string) bool { return len(key) <= 317 && labelKey.MatchString(key) }

// Capsule v0.16.1. The label:
// https://github.com/projectcapsule/capsule/blob/v0.16.1/pkg/api/meta/labels.go
// Its provisioner role lets every Capsule user create and patch namespaces
// (internal/controllers/rbac/manager.go), so RBAC does not protect the label.
// These two admission webhooks do:
// https://github.com/projectcapsule/capsule/blob/v0.16.1/charts/capsule/templates/controllers/configuration.yaml
const (
	capsuleLabel             = "capsule.clastix.io/tenant"
	capsuleAPIGroup          = "capsule.clastix.io/"
	capsuleValidatingWebhook = "namespaces.validating.projectcapsule.dev"
	capsuleMutatingWebhook   = "namespaces.mutating.projectcapsule.dev"
)

// groupTenants reads which namespaces belong together. It returns nil when the
// operator gave neither a label nor a map.
func (s *scope) groupTenants(resources []model.Resource, o Options) (map[string]string, *Grouping) {
	if o.TenantLabel == "" && len(o.TenantMap) == 0 {
		return nil, nil
	}
	g := &Grouping{Label: o.TenantLabel, Map: len(o.TenantMap) > 0, Tenants: []GroupedTenant{}, Apart: []ApartNamespace{}, Unmatched: []string{}}
	names := map[string]bool{}
	labels := map[string][]string{} // namespace -> values of the label
	objects := map[string]model.Resource{}
	for _, r := range resources {
		ns := r.Namespace()
		if k := r.Kind(); k == "Namespace" || k == "Project" {
			ns = r.Name()
			if v, ok := model.Map(r, "metadata", "labels")[o.TenantLabel].(string); ok && v != "" && !slices.Contains(labels[ns], v) {
				labels[ns] = append(labels[ns], v)
			}
			objects[ns] = r
		}
		if s.workload(ns) {
			names[ns] = true
		}
	}
	listed := map[string]bool{}
	for ns := range o.TenantMap {
		listed[ns] = !names[ns]
	}
	for _, ns := range sortedKeys(listed) {
		if listed[ns] {
			g.Unmatched = append(g.Unmatched, ns)
		}
	}
	var writers map[string]string
	if o.TenantLabel != "" {
		switch {
		case !o.FromCluster:
			g.LabelNotUsed = "whoever writes the files can write their labels, so only a live scan groups by a label"
		case len(o.Namespaces) > 0:
			g.LabelNotUsed = "a scan limited to namespaces does not see who can change the labels of the others"
		case o.Unread:
			g.LabelNotUsed = "some input was not read, and it may change who can write the label"
		case o.NotCollected["Namespace"]:
			g.LabelNotUsed = "the Namespace objects could not be read"
		case o.TenantLabel == capsuleLabel:
			// Capsule's webhooks guard the label against its users, who may
			// create and patch namespaces. They do not guard it against
			// someone who can act as another identity or change the webhooks.
			if g.LabelNotUsed = s.capsuleRefusal(resources, o); g.LabelNotUsed == "" {
				g.LabelNotUsed, _ = s.namespaceWriters(resources, o)
			}
		default:
			g.LabelNotUsed, writers = s.namespaceWriters(resources, o)
		}
	}

	of := map[string]string{}
	members := map[string][]string{}
	for _, ns := range sortedKeys(names) {
		mapped, values := o.TenantMap[ns], labels[ns]
		apart := func(format string, args ...any) {
			g.Apart = append(g.Apart, ApartNamespace{ns, fmt.Sprintf(format, args...)})
		}
		tenant := mapped
		switch {
		case len(values) > 1:
			apart("the input holds it twice, with different values of the label")
			continue
		case mapped != "" && len(values) == 1 && values[0] != mapped:
			apart("the tenant map says %.80q and the label says %.80q", mapped, values[0])
			continue
		case mapped != "":
		case len(values) == 0 || g.LabelNotUsed != "":
			continue
		case o.TenantLabel == capsuleLabel && !ownedByCapsuleTenant(objects[ns], values[0]):
			apart("the label says %.80q, and the namespace has no matching ownerReference to that Capsule Tenant", values[0])
			continue
		case writers[ns] != "":
			apart("%s", writers[ns])
			continue
		default:
			tenant = values[0]
		}
		of[ns] = tenant
		members[tenant] = append(members[tenant], ns)
	}
	tenants := map[string]bool{}
	for t := range members {
		tenants[t] = true
	}
	for _, t := range sortedKeys(tenants) {
		if len(members[t]) > 1 {
			g.Tenants = append(g.Tenants, GroupedTenant{t, members[t]})
			g.JoinedNamespaces += len(members[t])
		}
	}
	return of, g
}

// platformNamespace reports a namespace whose service accounts are the
// platform's own.
func (s *scope) platformNamespace(ns string) bool {
	return !noPlatformAccounts(ns) && (s.system(ns) || s.declared[ns])
}

// capsuleRefusal says why Capsule's webhooks do not show that the label is
// guarded, or "".
func (s *scope) capsuleRefusal(resources []model.Resource, o Options) string {
	for _, want := range [][2]string{{kindValidatingWebhook, capsuleValidatingWebhook}, {kindMutatingWebhook, capsuleMutatingWebhook}} {
		kind, name := want[0], want[1]
		if o.NotCollected[kind] || o.PartlyRead[kind] {
			return "the " + kind + " objects could not be read, so it is not known whether Capsule's webhook guards the label"
		}
		found := false
		for _, r := range resources {
			for _, w := range webhooksOf(r, kind) {
				if model.Str(w, "name") != name {
					continue
				}
				found = true
				url, service := model.Str(w, "clientConfig", "url"), model.Str(w, "clientConfig", "service", "namespace")
				switch {
				case model.Str(w, "failurePolicy") != "Fail":
					return "webhook " + name + " does not fail closed (failurePolicy is not Fail), so a namespace write gets through while Capsule is down"
				case len(model.Map(w, "namespaceSelector")) > 0 || len(model.Map(w, "objectSelector")) > 0 || len(model.Slice(w, "matchConditions")) > 0:
					return "webhook " + name + " has a selector or a match condition, so some namespace writes may not reach Capsule"
				case url != "" || !s.platformNamespace(service):
					return "webhook " + name + " is not served by a service in a platform namespace, so whoever runs its server decides what passes (declare Capsule's namespace with --platform-namespaces)"
				case !coversNamespaceWrites(w):
					return "webhook " + name + " does not cover the creation and update of namespaces and their status and finalize subresources"
				}
			}
		}
		if !found {
			return "the cluster has no webhook " + name + ", so nothing shows that Capsule guards the label"
		}
	}
	return ""
}

func coversNamespaceWrites(w map[string]any) bool {
	for _, op := range []string{"CREATE", "UPDATE"} {
		for _, res := range []string{"namespaces", "namespaces/status", "namespaces/finalize"} {
			if !slices.ContainsFunc(model.Slice(w, "rules"), func(r map[string]any) bool {
				// Namespaces are cluster scoped, so a rule for namespaced
				// objects never matches them.
				scope := model.Str(r, "scope")
				return (scope == "" || scope == "*" || scope == "Cluster") && hasString(model.Strings(r, "apiVersions"), "v1", "*") &&
					hasString(model.Strings(r, "apiGroups"), "", "*") && hasString(model.Strings(r, "operations"), op, "*") &&
					hasString(model.Strings(r, "resources"), res, "*/*")
			}) {
				return false
			}
		}
	}
	return true
}

// ownedByCapsuleTenant reports the second mark Capsule puts on a namespace of
// a tenant. Capsule refuses a namespace where the two disagree.
func ownedByCapsuleTenant(ns model.Resource, tenant string) bool {
	n := 0
	match := false
	for _, ref := range model.Slice(ns, "metadata", "ownerReferences") {
		if model.Str(ref, "kind") == "Tenant" && strings.HasPrefix(model.Str(ref, "apiVersion"), capsuleAPIGroup) {
			n++
			match = model.Str(ref, "name") == tenant
		}
	}
	return n == 1 && match
}

// namespaceWriters judges by RBAC who can change namespace labels, or can
// get the power to. A tenant who can do so cluster wide, or who can run code
// as the platform, makes the label useless (first result). A RoleBinding in a
// tenant namespace only reaches that namespace (second result, by namespace).
// For Capsule's label the direct namespace writes do not count: its webhooks
// judge those.
func (s *scope) namespaceWriters(resources []model.Resource, o Options) (string, map[string]string) {
	for _, kind := range []string{"ClusterRoleBinding", "ClusterRole", "RoleBinding", "Role"} {
		if o.NotCollected[kind] || o.PartlyRead[kind] {
			return "the " + kind + " objects could not all be read, so it is not known who can write the label", nil
		}
	}
	ix := s.index(resources)
	// Every cluster has ClusterRoleBindings. None at all means that the input
	// does not show the cluster's RBAC.
	if len(ix.byKind["ClusterRoleBinding"]) == 0 {
		return "the input holds no ClusterRoleBinding, so it does not show who can write the label", nil
	}
	capsule := o.TenantLabel == capsuleLabel
	// why is what a role lets its holder do about the label, or "".
	why := func(b model.Resource, cluster bool) string {
		roles := rolesFor(b, ix)
		switch {
		case !roleReadable(b, ix):
			return "binds a role that cannot be read, which may allow writing the label, to"
		case cluster && !capsule && mayWriteNamespaces(roles):
			return "allows creating or changing namespaces, and so writing the label, to"
		}
		if power := takesPower(roles, cluster, capsule); power != "" {
			return "allows to " + power + ", which can lead to writing the label, to"
		}
		return ""
	}
	refusal := func(b model.Resource, what string) string {
		who, unsure := s.outsider(b, ix)
		if who == "" || what == "" {
			return ""
		}
		out := ref(b) + " " + what + " " + who
		if unsure {
			out += "; the scan cannot tell whether that is a tenant"
		}
		return out
	}
	for _, b := range ix.byKind["ClusterRoleBinding"] {
		if out := refusal(b, why(b, true)); out != "" {
			return out, nil
		}
	}
	local := map[string]string{}
	for _, b := range ix.byKind["RoleBinding"] {
		switch ns := b.Namespace(); {
		case s.system(ns) || s.declared[ns]:
			// Whoever can run code here, or take the identity of what runs
			// here, holds what the platform holds.
			if out := refusal(b, why(b, false)); out != "" {
				return out, nil
			}
		case local[ns] == "" && s.workload(ns):
			roles := rolesFor(b, ix)
			if !roleReadable(b, ix) || mayChangeNamespace(roles) || mayGrantRoles(roles) {
				local[ns] = refusal(b, "may let its subject change this namespace, and so write the label:")
			}
		}
	}
	return "", local
}

// outsider names a subject of the binding who is not known to be the platform
// or an administrator. unsure is set when the scan cannot tell whether that
// subject is a tenant.
func (s *scope) outsider(b model.Resource, ix *resIndex) (who string, unsure bool) {
	// Who holds the whole cluster needs no label to reach another tenant.
	admin := b.Kind() == "ClusterRoleBinding" &&
		(model.Str(b, "roleRef", "name") == "cluster-admin" || fullAccess(rolesFor(b, ix)))
	for _, sub := range model.Slice(b, "subjects") {
		kind, name, ns := model.Str(sub, "kind"), model.Str(sub, "name"), model.Str(sub, "namespace")
		if user, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok && kind == "User" {
			if uns, sa, found := strings.Cut(user, ":"); found {
				kind, name, ns = "ServiceAccount", sa, uns
			}
		}
		if ns == "" {
			ns = b.Namespace()
		}
		group, saGroup := strings.CutPrefix(name, "system:serviceaccounts:")
		switch {
		case kind == "ServiceAccount":
			if !s.platformNamespace(ns) {
				return "ServiceAccount " + plain(ns) + "/" + plain(name), false
			}
		case kind == "Group" && saGroup:
			if !s.platformNamespace(group) {
				return "Group " + plain(name), false
			}
		case isBroadSubject(kind, name):
			return kind + " " + name, false
		case strings.HasPrefix(name, "system:") || admin:
		default:
			return kind + " " + plain(name), true
		}
	}
	return "", false
}

// anyRule reports whether a rule of one of the roles passes match.
func anyRule(roles []model.Resource, match func(groups, resources, verbs []string) bool) bool {
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			if match(model.Strings(rule, "apiGroups"), model.Strings(rule, "resources"), model.Strings(rule, "verbs")) {
				return true
			}
		}
	}
	return false
}

// fullAccess is a rule for every verb on every resource of every API group.
func fullAccess(roles []model.Resource) bool {
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			if len(model.Strings(rule, "resourceNames")) == 0 && hasString(model.Strings(rule, "apiGroups"), "*") &&
				hasString(model.Strings(rule, "resources"), "*") && hasString(model.Strings(rule, "verbs"), "*") {
				return true
			}
		}
	}
	return false
}

var namespaceResources = []string{"namespaces", "namespaces/status", "namespaces/finalize"}

// mayChangeNamespace reports a rule that updates or patches Namespace objects.
func mayChangeNamespace(roles []model.Resource) bool {
	return anyRule(roles, func(groups, resources, verbs []string) bool {
		return anyOf(groups, []string{""}) && resourceMatches(resources, namespaceResources) && anyOf(verbs, []string{"update", "patch"})
	})
}

// mayWriteNamespaces also counts creating a namespace, which a
// ClusterRoleBinding can allow. On OpenShift, creating a Project does that and
// keeps the labels. Updating or patching a Project cannot change them:
// https://github.com/openshift/openshift-apiserver/blob/8a56e479fe282b6eacf3655cf61aa1c31ba2a756/pkg/project/apis/project/validation/validation.go
func mayWriteNamespaces(roles []model.Resource) bool {
	return mayChangeNamespace(roles) || anyRule(roles, func(groups, resources, verbs []string) bool {
		if !anyOf(verbs, []string{"create"}) {
			return false
		}
		return anyOf(groups, []string{""}) && resourceMatches(resources, []string{"namespaces"}) ||
			anyOf(groups, []string{"project.openshift.io"}) && resourceMatches(resources, []string{"projects"})
	})
}

// mayGrantRoles reports the two verbs that let a subject grant more than it
// holds. Without them, writing roles and rolebindings can't add a power.
func mayGrantRoles(roles []model.Resource) bool {
	return anyRule(roles, func(groups, resources, verbs []string) bool {
		return anyOf(groups, []string{"rbac.authorization.k8s.io"}) && resourceMatches(resources, []string{"roles", "clusterroles"}) &&
			anyOf(verbs, []string{"escalate", "bind"})
	})
}

// powersToTake are the powers of rolePowers that let their holder act as
// someone else, or run code where it can take another identity.
var powersToTake = []string{
	"escalate, bind or impersonate", "read secrets", "create pods", "create or change workload controllers",
	"exec into pods", "attach to pods", "add ephemeral containers to pods", "reach kubelets through nodes/proxy",
	"mint service account tokens", "approve certificate", "read OAuth tokens", "change APIServices",
}

// takesPower says which power of the roles can be turned into a write of the
// label, or "". cluster says that the grant is cluster wide.
func takesPower(roles []model.Resource, cluster, capsule bool) string {
	labels, everything := rolePowers(roles)
	if everything {
		return "do everything"
	}
	for _, label := range labels {
		if slices.ContainsFunc(powersToTake, func(p string) bool { return strings.HasPrefix(label, p) }) {
			return label
		}
	}
	if !cluster {
		return ""
	}
	// A mutating webhook or policy can set the label on somebody else's
	// request. Capsule's guard is a validating webhook, which a writer of
	// those can also take away. A rule that names objects counts too: the
	// scan does not know what a changed one would then match.
	resources := []string{"mutatingwebhookconfigurations", "mutatingadmissionpolicies", "mutatingadmissionpolicybindings"}
	if capsule {
		resources = append(resources, "validatingwebhookconfigurations")
	}
	if anyRule(roles, func(groups, have, verbs []string) bool {
		return anyOf(groups, []string{"admissionregistration.k8s.io"}) && resourceMatches(have, resources) && anyOf(verbs, writeVerbs)
	}) {
		return "change admission webhooks or policies"
	}
	return ""
}

// tenantOf is the tenant of a namespace, as a key: two namespaces of one
// tenant give the same one. A tenant name can't look like a namespace name.
func (s *scope) tenantOf(ns string) string {
	if t := s.grouped[ns]; t != "" {
		return "\x00" + t
	}
	return ns
}

// tenantCount is how many tenants hold the namespaces.
func (s *scope) tenantCount(namespaces []string) int {
	set := map[string]bool{}
	for _, ns := range namespaces {
		set[s.tenantOf(ns)] = true
	}
	return len(set)
}

// TenantGrouping says how a scan with these options grouped namespaces, nil
// when it was not asked to.
func TenantGrouping(resources []model.Resource, o Options) *Grouping {
	if o.TenantLabel == "" && len(o.TenantMap) == 0 {
		return nil
	}
	_, g := newScope(resources, o).groupTenants(resources, o)
	return g
}
