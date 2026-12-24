// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"sort"
	"strings"
)

// Names of external objects the GPU rules depend on. They come from the NVIDIA
// GPU Operator, GPU Feature Discovery and the Kubernetes DRA API. Every one of
// them is a constant here and nowhere else, so a wrong guess is a one line fix.
// All of them: confirm on lab cluster.
const (
	// Node labels set by GPU Feature Discovery and the operator.
	LabelGPUReplicas        = "nvidia.com/gpu.replicas"
	LabelGPUSharingStrategy = "nvidia.com/gpu.sharing-strategy"
	LabelMIGStrategy        = "nvidia.com/mig.strategy"
	LabelMIGConfig          = "nvidia.com/mig.config"
	LabelMIGConfigState     = "nvidia.com/mig.config.state"
	// LabelDevicePluginConfig picks the key of the device plugin ConfigMap a
	// node uses, instead of the ClusterPolicy default.
	LabelDevicePluginConfig = "nvidia.com/device-plugin.config"
	// LabelGPUProduct and LabelGPUCount describe the GPUs of a node.
	LabelGPUProduct = "nvidia.com/gpu.product"
	LabelGPUCount   = "nvidia.com/gpu.count"

	// Sharing strategies as GPU Feature Discovery writes them.
	SharingTimeSlicing = "time-slicing"
	SharingMPS         = "mps"

	// MIGStateSuccess is the only mig.config.state value that means the
	// requested layout is applied.
	MIGStateSuccess = "success"

	// Dynamic Resource Allocation.
	DRAAPIGroup = "resource.k8s.io"
	// LabelDRAAdminAccess on a namespace allows claims with adminAccess.
	LabelDRAAdminAccess = "resource.kubernetes.io/admin-access"
	// DRAQuotaDevicesSuffix ends a ResourceQuota key that caps the devices of
	// one DeviceClass: <class>.deviceclass.resource.k8s.io/devices.
	DRAQuotaDevicesSuffix = ".deviceclass.resource.k8s.io/devices"
	// MIGResourcePrefix starts the allocatable name of a MIG profile.
	MIGResourcePrefix = "nvidia.com/mig-"
	// DRAQuotaClaimsKey caps the number of ResourceClaims in a namespace.
	DRAQuotaClaimsKey = "count/resourceclaims.resource.k8s.io"
)

// GPUDRADrivers lists the DRA drivers that hand out GPUs. A DeviceClass whose
// selectors name one of them is a GPU class. Confirm on lab cluster; change
// the list to add other vendors.
var GPUDRADrivers = []string{"gpu.nvidia.com"}

// IsGPUResource says whether an extended resource name is a GPU: nvidia.com/gpu,
// nvidia.com/gpu.* (shared or renamed GPUs), nvidia.com/mig-*, AMD and Intel
// GPUs, or a name in extra (what a sharing config advertises). Other
// nvidia.com/ resources (hostdev, rdma, sriov) are NIC or fabric devices and
// do not count.
func IsGPUResource(key string, extra map[string]bool) bool {
	return key == "nvidia.com/gpu" || strings.HasPrefix(key, "nvidia.com/gpu.") ||
		strings.HasPrefix(key, MIGResourcePrefix) || key == "amd.com/gpu" ||
		strings.HasPrefix(key, "gpu.intel.com/") || extra[key]
}

// ContainerGPUResources returns the sorted GPU resource names (IsGPUResource)
// that a container asks for with a quantity above zero, in limits or requests.
// A zero, negative or unreadable quantity is not a request: nvidia.com/gpu: "0"
// gives the container no GPU. Use it where a request suppresses a finding, so
// an unreadable value leaves the finding in place. Where a request raises a
// finding, use ContainerGPUResourcesOrUnreadable.
func ContainerGPUResources(container map[string]any, extra map[string]bool) []string {
	return containerGPUResources(container, extra, QuantityPositive)
}

// ContainerGPUResourcesOrUnreadable is ContainerGPUResources for the rules
// where a request raises a finding: a quantity that is present but cannot be
// read counts as a request (see QuantityPositiveOrUnreadable). "0" still does
// not.
func ContainerGPUResourcesOrUnreadable(container map[string]any, extra map[string]bool) []string {
	return containerGPUResources(container, extra, QuantityPositiveOrUnreadable)
}

func containerGPUResources(container map[string]any, extra map[string]bool, counts func(any) bool) []string {
	set := map[string]bool{}
	for _, section := range []string{"limits", "requests"} {
		for key, v := range Map(container, "resources", section) {
			if IsGPUResource(key, extra) && counts(v) {
				set[key] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RequestsGPU reports whether a container asks for a GPU resource with a
// quantity above zero. See ContainerGPUResources.
func RequestsGPU(container map[string]any, extra map[string]bool) bool {
	return len(ContainerGPUResources(container, extra)) > 0
}

// RequestsGPUOrUnreadable is RequestsGPU for the rules where a request raises
// a finding. See ContainerGPUResourcesOrUnreadable.
func RequestsGPUOrUnreadable(container map[string]any, extra map[string]bool) bool {
	return len(ContainerGPUResourcesOrUnreadable(container, extra)) > 0
}

// RequestsNvidiaGPU is RequestsGPU limited to NVIDIA resources (nvidia.com/gpu,
// nvidia.com/gpu.*, nvidia.com/mig-*, and the names in extra): the ones the
// NVIDIA device plugin hands out.
func RequestsNvidiaGPU(container map[string]any, extra map[string]bool) bool {
	for _, k := range ContainerGPUResources(container, extra) {
		if strings.HasPrefix(k, "nvidia.com/") || extra[k] {
			return true
		}
	}
	return false
}

// ClaimRef is one entry of a pod's spec.resourceClaims.
type ClaimRef struct {
	Claim    string // resourceClaimName
	Template string // resourceClaimTemplateName
}

// DRAIndex answers which ResourceClaims, templates and pods hand out GPUs,
// from the DeviceClasses, claims and templates the scan collected.
type DRAIndex struct {
	drivers    []string
	gpuClasses map[string]bool
	claims     map[string][]string // namespace/name -> device classes
	templates  map[string][]string
	gpuNodes   map[string]bool
	gpuDevices map[string]int
	// gpuSpread says that a GPU ResourceSlice names no single node.
	gpuSpread bool
}

// IsGPUDRADriver reports whether text names a GPU DRA driver: the built-in
// list (GPUDRADrivers) or one of extra, the drivers the scan config names.
func IsGPUDRADriver(text string, extra ...string) bool {
	for _, list := range [][]string{GPUDRADrivers, extra} {
		for _, d := range list {
			if d != "" && strings.Contains(text, d) {
				return true
			}
		}
	}
	return false
}

func (x *DRAIndex) looksGPUDriver(text string) bool { return IsGPUDRADriver(text, x.drivers...) }

// requestClasses returns the device class names asked for by the requests of a
// claim spec (spec.devices.requests). The shape differs between API versions:
// the class is on the request, under "exactly", or under each firstAvailable
// entry.
func requestClasses(claimSpec map[string]any) []string {
	var out []string
	for _, r := range Slice(claimSpec, "devices", "requests") {
		if c := Str(r, "deviceClassName"); c != "" {
			out = append(out, c)
		}
		if c := Str(r, "exactly", "deviceClassName"); c != "" {
			out = append(out, c)
		}
		for _, f := range Slice(r, "firstAvailable") {
			if c := Str(f, "deviceClassName"); c != "" {
				out = append(out, c)
			}
		}
	}
	return out
}

// ClaimAdminAccess reports whether a claim spec (spec of a ResourceClaim, or
// spec.spec of a template) has a request with adminAccess: true.
func ClaimAdminAccess(claimSpec map[string]any) bool {
	for _, r := range Slice(claimSpec, "devices", "requests") {
		if Bool(r, "adminAccess") || Bool(r, "exactly", "adminAccess") {
			return true
		}
		for _, f := range Slice(r, "firstAvailable") {
			if Bool(f, "adminAccess") {
				return true
			}
		}
	}
	return false
}

// ClaimSpecOf returns the claim spec of a ResourceClaim or ResourceClaimTemplate.
func ClaimSpecOf(r Resource) map[string]any {
	switch r.Kind() {
	case "ResourceClaim":
		return Map(r, "spec")
	case "ResourceClaimTemplate":
		return Map(r, "spec", "spec")
	}
	return nil
}

// NewDRAIndex reads DeviceClasses, ResourceClaims, ResourceClaimTemplates and
// ResourceSlices out of the collected resources.
func NewDRAIndex(all []Resource) *DRAIndex { return NewDRAIndexDrivers(all, nil) }

// NewDRAIndexDrivers is NewDRAIndex with extra DRA driver names (the config's
// gpuDrivers) that count as GPU drivers next to the built-in NVIDIA one.
func NewDRAIndexDrivers(all []Resource, drivers []string) *DRAIndex {
	x := &DRAIndex{
		drivers:    drivers,
		gpuClasses: map[string]bool{},
		claims:     map[string][]string{},
		templates:  map[string][]string{},
		gpuNodes:   map[string]bool{},
		gpuDevices: map[string]int{},
	}
	for _, r := range all {
		switch r.Kind() {
		case "DeviceClass":
			gpu := x.looksGPUDriver(r.Name())
			for _, s := range Slice(Map(r, "spec"), "selectors") {
				if x.looksGPUDriver(Str(s, "cel", "expression")) {
					gpu = true
				}
			}
			if gpu {
				x.gpuClasses[r.Name()] = true
			}
		case "ResourceClaim":
			x.claims[r.Namespace()+"/"+r.Name()] = requestClasses(ClaimSpecOf(r))
		case "ResourceClaimTemplate":
			x.templates[r.Namespace()+"/"+r.Name()] = requestClasses(ClaimSpecOf(r))
		case "ResourceSlice":
			if x.looksGPUDriver(Str(r, "spec", "driver")) {
				if n := Str(r, "spec", "nodeName"); n != "" {
					x.gpuNodes[n] = true
					x.gpuDevices[n] += len(Slice(r, "spec", "devices"))
				} else {
					x.gpuSpread = true
				}
			}
		}
	}
	return x
}

// isGPUClass is true for a collected GPU class, and for a class that was not
// collected but is named after a GPU driver (the class list may be unreadable).
func (x *DRAIndex) isGPUClass(name string) bool {
	return x.gpuClasses[name] || x.looksGPUDriver(name)
}

// GPUClasses returns the sorted names of the GPU DeviceClasses.
func (x *DRAIndex) GPUClasses() []string {
	if x == nil {
		return nil
	}
	out := make([]string, 0, len(x.gpuClasses))
	for c := range x.gpuClasses {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// GPUDevices returns how many devices the ResourceSlices of GPU drivers
// publish on a node.
func (x *DRAIndex) GPUDevices(node string) int {
	if x == nil {
		return 0
	}
	return x.gpuDevices[node]
}

// GPUSpread reports whether a ResourceSlice of a GPU driver names no single
// node (allNodes, nodeSelector or perDeviceNodeSelection).
func (x *DRAIndex) GPUSpread() bool { return x != nil && x.gpuSpread }

// GPUNode reports whether a ResourceSlice publishes GPUs of a DRA driver on
// the node.
func (x *DRAIndex) GPUNode(name string) bool { return x != nil && x.gpuNodes[name] }

func (x *DRAIndex) anyGPU(classes []string) bool {
	for _, c := range classes {
		if x.isGPUClass(c) {
			return true
		}
	}
	return false
}

// ClaimsUseGPU reports whether any of the claim references of a pod in ns
// resolves, through the claim or the template, to a GPU DeviceClass. A
// reference that cannot be resolved (the claim was not collected) counts as
// no.
func (x *DRAIndex) ClaimsUseGPU(ns string, refs []ClaimRef) bool {
	if x == nil {
		return false
	}
	for _, ref := range refs {
		if ref.Claim != "" && x.anyGPU(x.claims[ns+"/"+ref.Claim]) {
			return true
		}
		if ref.Template != "" && x.anyGPU(x.templates[ns+"/"+ref.Template]) {
			return true
		}
	}
	return false
}

// ClaimKnown reports whether the claim or template a reference names was
// collected, so its device classes are known. A nil index knows nothing.
func (x *DRAIndex) ClaimKnown(ns string, ref ClaimRef) bool {
	if x == nil {
		return false
	}
	if ref.Claim != "" {
		_, ok := x.claims[ns+"/"+ref.Claim]
		return ok
	}
	if ref.Template != "" {
		_, ok := x.templates[ns+"/"+ref.Template]
		return ok
	}
	return false
}

// PodClaimRefs reads spec.resourceClaims of a pod spec.
func PodClaimRefs(spec map[string]any) []ClaimRef {
	var out []ClaimRef
	for _, c := range Slice(spec, "resourceClaims") {
		out = append(out, ClaimRef{Claim: Str(c, "resourceClaimName"), Template: Str(c, "resourceClaimTemplateName")})
	}
	return out
}

// PodUsesGPU reports whether a pod spec in ns holds a GPU through DRA.
func (x *DRAIndex) PodUsesGPU(ns string, spec map[string]any) bool {
	return x.ClaimsUseGPU(ns, PodClaimRefs(spec))
}

// ContainerUsesGPU reports whether one container of a pod spec in ns holds a
// GPU through DRA: its own resources.claims must name an entry of
// spec.resourceClaims, and that entry must resolve to a GPU DeviceClass. A GPU
// claim that is declared on the pod but not used by this container does not
// count for it.
func (x *DRAIndex) ContainerUsesGPU(ns string, spec, container map[string]any) bool {
	if x == nil {
		return false
	}
	used := map[string]bool{}
	for _, c := range Slice(Map(container, "resources"), "claims") {
		if n := Str(c, "name"); n != "" {
			used[n] = true
		}
	}
	for _, c := range Slice(spec, "resourceClaims") {
		if !used[Str(c, "name")] {
			continue
		}
		ref := ClaimRef{Claim: Str(c, "resourceClaimName"), Template: Str(c, "resourceClaimTemplateName")}
		if x.ClaimsUseGPU(ns, []ClaimRef{ref}) {
			return true
		}
	}
	return false
}

// NamespaceHasGPUClaims reports whether ns holds a ResourceClaim or template
// that asks for a GPU class.
func (x *DRAIndex) NamespaceHasGPUClaims(ns string) bool {
	if x == nil {
		return false
	}
	for _, m := range []map[string][]string{x.claims, x.templates} {
		for key, classes := range m {
			if strings.HasPrefix(key, ns+"/") && x.anyGPU(classes) {
				return true
			}
		}
	}
	return false
}
