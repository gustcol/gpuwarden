// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import "github.com/gustcol/gpuwarden/pkg/model"

// This file is the read-only view of the GPU helpers that the report's
// inventory needs. It wraps the unexported functions in checks_gpu.go and
// adds no logic of its own, so the inventory and the rules cannot disagree
// about what a GPU resource or a sharing config is.

// GPUSharing is one resource of a device plugin config in force.
type GPUSharing struct {
	Strategy string // "timeSlicing" or "mps"; empty when Unparsed
	Resource string // e.g. nvidia.com/gpu
	Replicas int
	// Unparsed marks a config that mentions sharing but could not be read.
	Unparsed bool
	Source   string
}

// GPUSharingConfigs returns every sharing entry reachable from a ClusterPolicy
// or a standalone device plugin DaemonSet, in input order. Entries with fewer
// than two replicas are kept: they say the config exists and splits nothing.
func GPUSharingConfigs(all []model.Resource, o Options) []GPUSharing {
	sc := &scope{system: platformSystem(all, o), platform: o.Platform, notCollected: o.NotCollected}
	var out []GPUSharing
	for _, res := range all {
		for _, e := range sharingConfigsOf(res, all, sc) {
			out = append(out, GPUSharing{
				Strategy: e.strategy, Resource: e.resource, Replicas: e.replicas,
				Unparsed: e.unparsed, Source: e.source,
			})
		}
	}
	return out
}

// GPUResourceNames returns the extra resource names the sharing configs
// advertise GPUs under, for IsGPUResource and RequestsGPU.
func GPUResourceNames(all []model.Resource, o Options) map[string]bool {
	sc := &scope{system: platformSystem(all, o), platform: o.Platform, notCollected: o.NotCollected}
	return sc.gpuResources(all)
}

// IsGPUResource says whether a resource name is a GPU resource.
func IsGPUResource(key string, extra map[string]bool) bool { return isGPUResource(key, extra) }

// RequestsGPU says whether a container asks for a GPU resource.
func RequestsGPU(container map[string]any, extra map[string]bool) bool {
	return requestsGPUOrUnreadable(container, extra)
}

// inventoryScope builds the scope the report helpers share with the rules:
// same tenant filter (declared platform namespaces, --tenant-namespaces) and
// same DRA drivers.
func inventoryScope(all []model.Resource, o Options) *scope {
	sc := &scope{system: platformSystem(all, o), platform: o.Platform, notCollected: o.NotCollected,
		declared: map[string]bool{}, tenantPatterns: o.TenantNamespaces, gpuDrivers: o.GPUDrivers}
	for _, ns := range o.PlatformNamespaces {
		sc.declared[ns] = true
	}
	return sc
}

// TenantGPUNamespacesFunc returns, for a node name, the tenant namespaces that
// run pods on it holding a GPU by a resource request or a DRA claim. It is the
// function GPW-038 and GPW-048 use, so the inventory and the rules cannot
// disagree.
func TenantGPUNamespacesFunc(all []model.Resource, o Options) func(node string) []string {
	sc := inventoryScope(all, o)
	return func(node string) []string { return tenantGPUNamespacesOnNode(node, all, sc) }
}

// DRAGPUDevices returns how many GPU devices the ResourceSlices publish on a
// node, for the drivers the rules treat as GPU drivers.
func DRAGPUDevices(all []model.Resource, o Options) func(node string) int {
	return inventoryScope(all, o).draIndex(all).GPUDevices
}
