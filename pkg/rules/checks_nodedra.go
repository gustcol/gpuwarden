// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// nodeLabel returns one label of a node, "" when it is missing.
func nodeLabel(node model.Resource, key string) string {
	v, _ := model.Map(node, "metadata", "labels")[key].(string)
	return strings.TrimSpace(v)
}

// tenantGPUNamespacesOnNode lists the tenant namespaces that run pods on the
// node which hold a GPU, by a GPU resource or by a DRA claim. What counts is
// spec.nodeName, the one fact the scheduler leaves behind.
func tenantGPUNamespacesOnNode(node string, all []model.Resource, sc *scope) []string {
	names := sc.gpuResources(all)
	dra := sc.draIndex(all)
	set := map[string]bool{}
	for _, p := range sc.index(all).podsOnNode[node] {
		if !sc.workload(p.Namespace()) {
			continue
		}
		if sc.finished(p) {
			continue
		}
		spec, _ := model.PodSpec(p)
		gpu := dra.PodUsesGPU(p.Namespace(), spec)
		for _, c := range model.Containers(spec) {
			if requestsGPUOrUnreadable(c, names) {
				gpu = true
				break
			}
		}
		if gpu {
			set[p.Namespace()] = true
		}
	}
	return sortedKeys(set)
}

// checkNodeGPUReplicas (GPW-048) reads what GPU Feature Discovery says about a
// node, and not what a config says about the cluster. A node with more than one
// replica per GPU, or a time-slicing or MPS sharing strategy, that runs GPU
// pods of two or more tenant namespaces puts those tenants on the same GPU.
//
// Relation to the other rules: GPW-035 and GPW-036 judge the device plugin
// config cluster wide and report on the ClusterPolicy; GPW-038 reports a GPU
// node with several tenants whatever the sharing. GPW-048 is the per node
// proof that the sharing is live on that node. A node can trip all of them,
// each answering a different question (is it configured, is it in effect on
// this node, are tenants mixed on it).
func checkNodeGPUReplicas(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != "Node" {
		return nil
	}
	replicas, _ := model.QuantityInt(nodeLabel(res, model.LabelGPUReplicas))
	strategy := strings.ToLower(nodeLabel(res, model.LabelGPUSharingStrategy))
	if replicas <= 1 && strategy != model.SharingTimeSlicing && strategy != model.SharingMPS {
		return nil
	}
	tenants := tenantGPUNamespacesOnNode(res.Name(), all, sc)
	if sc.tenantCount(tenants) < 2 {
		return nil
	}
	how := fmt.Sprintf("%s=%s", model.LabelGPUReplicas, nodeLabel(res, model.LabelGPUReplicas))
	if strategy != "" {
		how += fmt.Sprintf(", %s=%s", model.LabelGPUSharingStrategy, strategy)
	}
	return []string{sc.affects(sc.key(fmt.Sprintf("node shares each GPU between pods (%s) and runs GPU pods of %d tenant namespaces (%s)",
		how, len(tenants), strings.Join(tenants, ", ")), "GPUs shared between pods, strategy "+strategy), tenants...)}
}

// checkNodeMIGState (GPW-049) flags a node whose MIG layout is not applied
// (mig.config.state is present and is not "success") while tenant GPU pods run
// on it: the GPUs are in a half configured state, a layout change is pending,
// failed, or the node is rebooting, and the isolation the layout should give
// is not there yet.
func checkNodeMIGState(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != "Node" {
		return nil
	}
	state := nodeLabel(res, model.LabelMIGConfigState)
	if state == "" || strings.EqualFold(state, model.MIGStateSuccess) {
		return nil
	}
	tenants := tenantGPUNamespacesOnNode(res.Name(), all, sc)
	if len(tenants) == 0 {
		return nil
	}
	cfg := nodeLabel(res, model.LabelMIGConfig)
	if cfg == "" {
		cfg = "not set"
	}
	return []string{sc.affects(sc.key(fmt.Sprintf("MIG configuration of the node is %q (%s=%s) while GPU pods of %d tenant namespaces run on it (%s)",
		state, model.LabelMIGConfig, cfg, len(tenants), strings.Join(tenants, ", ")), fmt.Sprintf("MIG configuration %q is %q", cfg, state)), tenants...)}
}

// hasDRAQuota reports whether a ResourceQuota caps DRA devices: the devices of
// one device class, or the number of claims. It shares the rules of the GPU
// quota checks (unquotaLimits): unscoped quotas only, a value that parses, and
// zero is a cap. The device class keys have no requests. prefix in
// Kubernetes; the prefixed spelling is accepted too.
func hasDRAQuota(ix *resIndex, ns string) bool {
	for key := range unscopedQuotaLimits(ns, ix) {
		key = strings.TrimPrefix(key, "requests.")
		if key == model.DRAQuotaClaimsKey || strings.HasSuffix(key, model.DRAQuotaDevicesSuffix) {
			return true
		}
	}
	return false
}

// checkDRANoQuota (GPW-050) flags a tenant namespace that holds GPUs through
// DRA and has no quota on DRA devices or claims. The usual
// requests.nvidia.com/gpu quota does not count DRA devices at all.
func checkDRANoQuota(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != "Namespace" && res.Kind() != "Project" {
		return nil
	}
	ns := res.Name()
	dra := sc.draIndex(all)
	classes := dra.GPUClasses()
	if len(classes) == 0 || !sc.workload(ns) {
		return nil
	}
	uses := dra.NamespaceHasGPUClaims(ns)
	if !uses {
		for _, t := range gpuTenantNamespaces(all, sc) {
			if t == ns {
				uses = true
				break
			}
		}
	}
	if !uses || hasDRAQuota(sc.index(all), ns) {
		return nil
	}
	msg := fmt.Sprintf("namespace uses GPUs and a GPU DeviceClass exists (%s), but no ResourceQuota has a DRA entry (<class>%s or %s), so DRA claims are not capped",
		strings.Join(classes, ", "), model.DRAQuotaDevicesSuffix, model.DRAQuotaClaimsKey)
	return []string{sc.affects(sc.absent(sc.key(msg, "no DRA quota"), "ResourceQuota"), ns)}
}

// checkDRAAdminAccess (GPW-051) flags adminAccess in a tenant namespace. A
// claim with adminAccess: true can reach devices that other tenants are using,
// without allocating them. The namespace label
// resource.kubernetes.io/admin-access=true is what allows it, so a tenant
// namespace that carries it is flagged on its own.
func checkDRAAdminAccess(res model.Resource, _ []model.Resource, sc *scope) []string {
	switch res.Kind() {
	case "ResourceClaim", "ResourceClaimTemplate":
		if !sc.workload(res.Namespace()) || !model.ClaimAdminAccess(model.ClaimSpecOf(res)) {
			return nil
		}
		return []string{sc.affects(fmt.Sprintf("%s requests adminAccess: true, which reaches devices that other tenants hold", res.Kind()), res.Namespace())}
	case "Namespace", "Project":
		if !sc.workload(res.Name()) || !strings.EqualFold(nodeLabel(res, model.LabelDRAAdminAccess), "true") {
			return nil
		}
		return []string{fmt.Sprintf("tenant namespace is labelled %s=true, so its claims may use adminAccess", model.LabelDRAAdminAccess)}
	}
	return nil
}
