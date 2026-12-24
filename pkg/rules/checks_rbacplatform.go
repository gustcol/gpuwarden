// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// tenantSideOfBinding splits the tenant side subjects of a binding into those
// GPW-042 judges and those it leaves alone: in a RoleBinding it does not look
// at subjects of the binding's own namespace. Subjects GPW-021 reports are in
// neither.
func tenantSideOfBinding(sc *scope, b model.Resource) (judged, own []tenantSubject) {
	for _, s := range tenantClusterSubjects(sc, b) {
		if b.Kind() == "RoleBinding" && s.ns != "" && s.ns == b.Namespace() {
			own = append(own, s)
		} else {
			judged = append(judged, s)
		}
	}
	return judged, own
}

// DRA resources for GPW-054. Kubernetes 1.36 split the writes on claim status,
// behind the feature gate DRAResourceClaimGranularStatusAuthorization, which is
// beta and on by default there. The rules assume the default, as the gate can't
// be read. On top of update or patch on resourceclaims/status the API server
// then asks for:
//   - the same verb on resourceclaims/binding, cluster wide and for every name,
//     to change status.allocation or status.reservedFor. So a RoleBinding or
//     resourceNames grant nothing.
//   - associated-node:<verb> or arbitrary-node:<verb> on resourceclaims/driver,
//     in the claim's namespace and with the driver name, to change
//     status.devices. The plain verbs grant nothing.
//
// https://github.com/kubernetes/kubernetes/blob/v1.36.0/pkg/registry/resource/resourceclaim/strategy.go
// https://github.com/kubernetes/kubernetes/blob/v1.36.0/pkg/registry/resource/utils.go
const (
	draStatusResource  = "resourceclaims/status"
	draBindingResource = "resourceclaims/binding"
	draDriverResource  = "resourceclaims/driver"
	draSlicesResource  = "resourceslices"
	draClassesResource = "deviceclasses"
	draArbitraryNode   = "arbitrary-node:"
	draAssociatedNode  = "associated-node:"
)

// draStatusModel says how the API server authorizes writes on claim status.
type draStatusModel int

const (
	draVersionUnknown draStatusModel = iota // no version was read
	draStatusOnly                           // before 1.36
	draStatusSplit                          // 1.36 and later
)

// draModel reads an API server gitVersion such as v1.36.0 or v1.34.1+k3s1.
func draModel(version string) draStatusModel {
	var major, minor int
	if _, err := fmt.Sscanf(version, "v%d.%d", &major, &minor); err != nil {
		return draVersionUnknown
	}
	if major > 1 || major == 1 && minor >= 36 {
		return draStatusSplit
	}
	return draStatusOnly
}

// subresourceWrites are the verbs that change a subresource of an object.
var subresourceWrites = []string{"update", "patch"}

// draWrite says how a rule lets its holder write target, "" when it does not.
// clusterScoped targets are only reachable through a ClusterRoleBinding.
func draWrite(version draStatusModel, target string, verbs, names []string) string {
	writes := hasString(verbs, "*") || hasString(verbs, writeVerbs...)
	if target != draDriverResource {
		if !writes {
			return ""
		}
		what := "write ResourceSlices"
		if target == draClassesResource {
			what = "write DeviceClasses"
		}
		if len(names) > 0 {
			what += " (resourceNames " + strings.Join(names, ", ") + ")"
		}
		return what
	}
	// Before 1.36 there is no such subresource, see draSplitWrite.
	if version == draStatusOnly {
		return ""
	}
	// From 1.36 only the node aware verbs, and "*", grant anything.
	writes = writes && (version != draStatusSplit || hasString(verbs, "*"))
	arbitrary, associated := hasString(verbs, "*"), false
	for _, v := range verbs {
		arbitrary = arbitrary || strings.HasPrefix(v, draArbitraryNode)
		associated = associated || strings.HasPrefix(v, draAssociatedNode)
	}
	var how []string
	if len(names) == 0 && (arbitrary || associated || writes) {
		how = append(how, "of every DRA driver")
	}
	if arbitrary {
		how = append(how, "from any node (arbitrary-node)")
	}
	if len(how) == 0 {
		return ""
	}
	return "write ResourceClaim device status " + strings.Join(how, " and ")
}

// draSplitWrite is draWrite for what came with the 1.36 split: the binding
// subresource and, before it, the status subresource that covered everything.
// clusterWide is true for the rules of a ClusterRoleBinding. They are reported
// apart from what draWrite says, so that the fingerprints of those findings
// stay as they are.
func draSplitWrite(version draStatusModel, clusterWide bool) func(target string, verbs, names []string) string {
	return func(target string, verbs, names []string) string {
		if !hasString(verbs, "*") && !hasString(verbs, subresourceWrites...) {
			return ""
		}
		switch {
		case target == draBindingResource && version != draStatusOnly && clusterWide && len(names) == 0:
			return "change the allocation and reservation of any ResourceClaim (resourceclaims/binding, with resourceclaims/status)"
		case target == draStatusResource && version == draStatusOnly:
			what := "write ResourceClaim status, which holds the allocation, the reservation and the device status (Kubernetes older than 1.36 has no further check)"
			if len(names) > 0 {
				what += " (resourceNames " + strings.Join(names, ", ") + ")"
			}
			return what
		}
		return ""
	}
}

// draNodeDriverWrite is the shape a DRA node driver uses, associated-node verbs
// limited to driver names. One service account holding it looks like a driver.
// A group never is one, and every pod's service account in it can use it.
func draNodeDriverWrite(target string, verbs, names []string) string {
	if target != draDriverResource || len(names) == 0 || hasString(verbs, "*") {
		return ""
	}
	node := false
	for _, v := range verbs {
		if strings.HasPrefix(v, draArbitraryNode) {
			return "" // draWrite reports it
		}
		node = node || strings.HasPrefix(v, draAssociatedNode)
	}
	if !node {
		return ""
	}
	return "write ResourceClaim device status of the DRA driver " + strings.Join(names, ", ") + " from the node a claim is allocated to (associated-node)"
}

// draPowers lists the DRA writes the roles allow. With skip042 set, what
// GPW-042 reports for the same rule narrowed to the one resource is left out:
// writes on DeviceClasses without resourceNames, a wildcard resource that can
// write, and a wildcard verb.
func draPowers(roles []model.Resource, targets []string, skip042 bool, write func(target string, verbs, names []string) string) []string {
	set := map[string]bool{}
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			groups, resources, verbs := model.Strings(rule, "apiGroups"), model.Strings(rule, "resources"), model.Strings(rule, "verbs")
			names := model.Strings(rule, "resourceNames")
			if !hasString(groups, model.DRAAPIGroup, "*") {
				continue
			}
			for _, target := range targets {
				for _, entry := range resources {
					if !resourceMatches([]string{entry}, []string{target}) {
						continue
					}
					what := write(target, verbs, names)
					if what == "" {
						continue
					}
					if skip042 {
						narrow := model.Resource{"rules": []any{map[string]any{
							"apiGroups": anySlice(groups), "resources": []any{entry},
							"verbs": anySlice(verbs), "resourceNames": anySlice(names),
						}}}
						if labels, all := rolePowers([]model.Resource{narrow}); all || len(labels) > 0 {
							continue
						}
					}
					set[what] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

func anySlice(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// checkDRAWrite (GPW-054) flags a tenant identity that can write DRA objects a
// DRA driver or the platform owns: driver status on claims without
// resourceNames or from any node, ResourceSlices and DeviceClasses. A
// RoleBinding only reaches the claims; the other two are cluster scoped.
//
// GPW-042 already reports DeviceClass writes, wildcard resources and wildcard
// verbs for the subjects it judges, and cluster-admin and unreadable roles, so
// those are not repeated here.
//
// From 1.36, when the version is known, it also reports
// resourceclaims/binding, and a group that holds the grant of a node driver.
// Before 1.36 it reports resourceclaims/status. Without a version binding is
// judged and status is not, see draStatusNote.
//
// A DRA driver installed outside the platform namespaces looks like a tenant.
// Declare its namespace with --platform-namespaces. The same holds for a
// scheduler that binds claims.
func checkDRAWrite(res model.Resource, all []model.Resource, sc *scope) []string {
	if !isBinding(res) {
		return nil
	}
	targets := []string{draDriverResource}
	where := ""
	switch res.Kind() {
	case "ClusterRoleBinding":
		if model.Str(res, "roleRef", "kind") != "ClusterRole" {
			return nil
		}
		targets = append(targets, draSlicesResource, draClassesResource)
	case "RoleBinding":
		where = "in namespace " + res.Namespace() + " "
	}
	judged, own := tenantSideOfBinding(sc, res)
	if len(judged)+len(own) == 0 {
		return nil
	}
	ix := sc.index(all)
	roles := rolesFor(res, ix)
	role, roleKind := model.Str(res, "roleRef", "name"), model.Str(res, "roleRef", "kind")
	if len(roles) == 0 || !roleReadable(res, ix) {
		return nil
	}
	var out []string
	report := func(subjects []tenantSubject, powers []string) {
		if len(subjects) == 0 || len(powers) == 0 {
			return
		}
		out = append(out, perNamespace(sc, subjects, func(descs []string) string {
			return fmt.Sprintf("grants %s %s %sto %s: it can %s", roleKind, role, where, strings.Join(descs, ", "), strings.Join(powers, ", "))
		})...)
	}
	version, clusterWide := sc.draStatus, res.Kind() == "ClusterRoleBinding"
	old := func(target string, verbs, names []string) string { return draWrite(version, target, verbs, names) }
	added := []string{draBindingResource, draStatusResource}
	split := draSplitWrite(version, clusterWide)
	if _, everything := rolePowers(roles); role != "cluster-admin" && !everything {
		report(judged, draPowers(roles, targets, true, old))
		report(judged, draPowers(roles, added, true, split))
	}
	report(own, draPowers(roles, targets, false, old))
	report(own, draPowers(roles, added, false, split))
	if version != draStatusOnly {
		groups := slices.DeleteFunc(append(slices.Clone(judged), own...), func(s tenantSubject) bool {
			return strings.HasPrefix(s.desc, "ServiceAccount ")
		})
		report(groups, draPowers(roles, []string{draDriverResource}, false, draNodeDriverWrite))
	}
	return out
}

// draStatusNote says that claim status grants were not judged, when a tenant
// holds one and the Kubernetes version that gives them their meaning is not
// known.
func draStatusNote(resources []model.Resource, o Options) []string {
	if draModel(o.ServerVersion) != draVersionUnknown {
		return nil
	}
	sc := newScope(resources, o)
	ix := sc.index(resources)
	for _, res := range resources {
		if !isBinding(res) {
			continue
		}
		judged, own := tenantSideOfBinding(sc, res)
		if len(judged)+len(own) == 0 {
			continue
		}
		status := draSplitWrite(draStatusOnly, res.Kind() == "ClusterRoleBinding")
		if len(draPowers(rolesFor(res, ix), []string{draStatusResource}, false, status)) > 0 {
			return []string{"resourceclaims/status grants not judged: the Kubernetes version was not read. Before 1.36 they write allocations"}
		}
	}
	return nil
}

// batchResources are the workload and queue objects of batch systems outside
// the core, apps and batch groups, which GPW-042 already covers. The names
// follow the editor roles Kueue ships (config/components/rbac) and the Volcano
// CRDs. Confirm on lab cluster.
var batchResources = []struct {
	group     string
	resources []string
}{
	{"kubeflow.org", []string{"pytorchjobs", "tfjobs", "mpijobs", "xgboostjobs", "paddlejobs", "jaxjobs"}},
	{"trainer.kubeflow.org", []string{"trainjobs"}},
	{"ray.io", []string{"rayclusters", "rayjobs", "rayservices"}},
	{"jobset.x-k8s.io", []string{"jobsets"}},
	{"leaderworkerset.x-k8s.io", []string{"leaderworkersets"}},
	{"disaggregatedset.x-k8s.io", []string{"disaggregatedsets"}},
	{"workload.codeflare.dev", []string{"appwrappers"}},
	{"sparkoperator.k8s.io", []string{"sparkapplications"}},
	{"kueue.x-k8s.io", []string{"workloads", "localqueues"}},
	{"batch.volcano.sh", []string{"jobs"}},
}

// batchWrites lists the batch objects the roles can write, as resource.group.
func batchWrites(roles []model.Resource) []string {
	set := map[string]bool{}
	for _, r := range roles {
		for _, rule := range model.Slice(r, "rules") {
			groups, resources, verbs := model.Strings(rule, "apiGroups"), model.Strings(rule, "resources"), model.Strings(rule, "verbs")
			names := model.Strings(rule, "resourceNames")
			want := writeVerbs
			if len(names) > 0 {
				want = changeVerbs // resourceNames never allow a create
			}
			if !hasString(verbs, "*") && !hasString(verbs, want...) {
				continue
			}
			for _, b := range batchResources {
				if !hasString(groups, b.group, "*") {
					continue
				}
				for _, name := range b.resources {
					if !resourceMatches(resources, []string{name}) {
						continue
					}
					label := name + "." + b.group
					if len(names) > 0 {
						label += " (resourceNames " + strings.Join(names, ", ") + ")"
					}
					set[label] = true
				}
			}
		}
	}
	return sortedKeys(set)
}

// checkBatchForAll (GPW-055) flags a ClusterRoleBinding that lets every user
// create or change batch workloads in every namespace (the shape of
// CVE-2025-10725, a Kueue batch user role bound to all users).
//
// The boundary with the other RBAC rules: GPW-021 keeps cluster-admin, admin
// and edit given to everyone. GPW-042 keeps every binding whose role holds one
// of its powers, which includes writes on Jobs, CronJobs, Deployments and pod
// creation, wildcards and unreadable roles. A role like that is reported there
// once, even when it also writes custom batch objects. This rule only speaks
// for a role GPW-042 finds harmless: writes on the batch APIs of other groups
// (Kubeflow, Ray, Kueue, JobSet, Volcano and the like).
func checkBatchForAll(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != "ClusterRoleBinding" || model.Str(res, "roleRef", "kind") != "ClusterRole" {
		return nil
	}
	var groups []string
	for _, s := range model.Slice(res, "subjects") {
		kind, name := model.Str(s, "kind"), model.Str(s, "name")
		if _, reported := reportsBroadAdmin(sc, res, kind, name); reported {
			continue
		}
		if isBroadSubject(kind, name) {
			groups = append(groups, subjectDesc(kind, name))
		}
	}
	if len(groups) == 0 {
		return nil
	}
	role := model.Str(res, "roleRef", "name")
	roles := rolesFor(res, sc.index(all))
	if labels, everything := rolePowers(roles); role == "cluster-admin" || everything || len(labels) > 0 {
		return nil
	}
	writes := batchWrites(roles)
	if len(writes) == 0 {
		return nil
	}
	return []string{fmt.Sprintf("grants ClusterRole %s to %s: everyone can create or change %s in every namespace",
		role, strings.Join(groups, ", "), strings.Join(writes, ", "))}
}
