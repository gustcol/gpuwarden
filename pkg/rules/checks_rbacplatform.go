// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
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

// DRA resources for GPW-054. Source:
// https://kubernetes.io/docs/tasks/administer-cluster/hardening-dra/
// resourceclaims/driver is checked from Kubernetes 1.36 with the node aware
// verbs associated-node:<verb> and arbitrary-node:<verb>. Confirm on lab
// cluster, also whether a plain update or patch still grants anything there.
const (
	draDriverResource  = "resourceclaims/driver"
	draSlicesResource  = "resourceslices"
	draClassesResource = "deviceclasses"
	draArbitraryNode   = "arbitrary-node:"
	draAssociatedNode  = "associated-node:"
)

// draWrite says how a rule lets its holder write target, "" when it does not.
// clusterScoped targets are only reachable through a ClusterRoleBinding.
func draWrite(target string, verbs, names []string) string {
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

// draPowers lists the DRA writes the roles allow. With skip042 set, what
// GPW-042 reports for the same rule narrowed to the one resource is left out:
// writes on DeviceClasses without resourceNames, a wildcard resource that can
// write, and a wildcard verb.
func draPowers(roles []model.Resource, targets []string, skip042 bool) []string {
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
					what := draWrite(target, verbs, names)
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
// A DRA driver installed outside the platform namespaces looks like a tenant.
// Declare its namespace with --platform-namespaces.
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
	if _, everything := rolePowers(roles); role != "cluster-admin" && !everything {
		report(judged, draPowers(roles, targets, true))
	}
	report(own, draPowers(roles, targets, false))
	return out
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
