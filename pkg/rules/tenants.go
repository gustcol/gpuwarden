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
	g := &Grouping{Label: o.TenantLabel, Map: len(o.TenantMap) > 0, Tenants: []GroupedTenant{}, Apart: []ApartNamespace{}}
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
			g.LabelNotUsed = capsuleRefusal(resources, o)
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

// capsuleRefusal says why Capsule's webhooks do not show that the label is
// guarded, or "".
func capsuleRefusal(resources []model.Resource, o Options) string {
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
				switch {
				case model.Str(w, "failurePolicy") != "Fail":
					return "webhook " + name + " does not fail closed (failurePolicy is not Fail), so a namespace write gets through while Capsule is down"
				case len(model.Map(w, "namespaceSelector")) > 0 || len(model.Map(w, "objectSelector")) > 0 || len(model.Slice(w, "matchConditions")) > 0:
					return "webhook " + name + " has a selector or a match condition, so some namespace writes may not reach Capsule"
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
				return hasString(model.Strings(r, "apiGroups"), "", "*") && hasString(model.Strings(r, "operations"), op, "*") &&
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

// namespaceWriters judges by RBAC who can change namespace labels, for a label
// whose platform the scan does not know. A tenant who can create or change any
// namespace makes the label useless (first result). A RoleBinding in a tenant
// namespace only reaches that namespace (second result, by namespace).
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
	for _, b := range ix.byKind["ClusterRoleBinding"] {
		if who, unsure := s.namespaceWriter(b, ix); who != "" {
			why := ref(b) + " lets " + who + " create or change namespaces, and so write the label"
			if unsure {
				why += "; the scan cannot tell whether that is a tenant"
			}
			return why, nil
		}
	}
	local := map[string]string{}
	for _, b := range ix.byKind["RoleBinding"] {
		if ns := b.Namespace(); local[ns] == "" && s.workload(ns) {
			if who, _ := s.namespaceWriter(b, ix); who != "" {
				local[ns] = ref(b) + " lets " + who + " change this namespace, and so write the label"
			}
		}
	}
	return "", local
}

// namespaceWriter names a subject of the binding who is not known to be the
// platform or an administrator and may write the namespaces it reaches. unsure
// is set when the scan cannot tell whether that subject is a tenant.
func (s *scope) namespaceWriter(b model.Resource, ix *resIndex) (who string, unsure bool) {
	cluster := b.Kind() == "ClusterRoleBinding"
	roles := rolesFor(b, ix)
	if !mayWriteNamespaces(roles, cluster) && roleReadable(b, ix) {
		return "", false
	}
	// Who holds the whole cluster needs no label to reach another tenant.
	_, everything := rolePowers(roles)
	admin := cluster && (everything || model.Str(b, "roleRef", "name") == "cluster-admin")
	platform := func(ns string) bool { return !noPlatformAccounts(ns) && (s.system(ns) || s.declared[ns]) }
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
			if !platform(ns) {
				return "ServiceAccount " + plain(ns) + "/" + plain(name), false
			}
		case kind == "Group" && saGroup:
			if !platform(group) {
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

// mayWriteNamespaces reports a rule that creates, updates or patches Namespace
// objects. Creating counts only in a ClusterRoleBinding.
func mayWriteNamespaces(roles []model.Resource, cluster bool) bool {
	verbs := []string{"update", "patch", "*"}
	if cluster {
		verbs = append(verbs, "create")
	}
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			if hasString(model.Strings(rule, "apiGroups"), "", "*") && hasString(model.Strings(rule, "verbs"), verbs...) &&
				hasString(model.Strings(rule, "resources"), "namespaces", "namespaces/status", "namespaces/finalize", "*", "*/*", "*/status", "*/finalize") {
				return true
			}
		}
	}
	return false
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
