// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"math"
	"slices"
	"sort"
	"strings"
	"time"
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
	// nvidiaClasses holds every collected class name: true when each object
	// of that name selects NVIDIA's DRA driver and nothing else.
	nvidiaClasses map[string]bool
	// objects says which object each collected claim is, by namespace/name.
	objects map[string]ClaimObject
	// copies holds every claim or template object read under one name.
	copies map[claimKey][]claimCopy
	// gpuSpread says that a GPU ResourceSlice names no single node.
	gpuSpread bool
	// names holds the class and request names of the objects given to Add.
	names map[string]string
}

type claimKey struct {
	template bool
	name     string // namespace/name
}

// claimCopy is one claim or template object: its requests, and the names of
// the requests its status shows a device of NVIDIA's driver for. A template
// has no status.
type claimCopy struct {
	requests  []claimRequest
	allocated map[string]bool
	// hasAllocation says that the status shows an allocation at all.
	hasAllocation bool
}

// ClaimObject says which object a collected ResourceClaim is.
type ClaimObject struct {
	UID     string
	Created time.Time // zero when not readable
	// Node is the one node the allocation is for, "" when it names none, or
	// more than one, or cannot be judged.
	Node string
}

// ClaimObject returns the collected ResourceClaim ns/name of the DRA API.
func (x *DRAIndex) ClaimObject(ns, name string) (ClaimObject, bool) {
	if x == nil {
		return ClaimObject{}, false
	}
	o, ok := x.objects[ns+"/"+name]
	return o, ok
}

func claimObject(r Resource) ClaimObject {
	created, err := time.Parse(time.RFC3339, Str(r, "metadata", "creationTimestamp"))
	if err != nil {
		created = time.Time{}
	}
	return ClaimObject{UID: Str(r, "metadata", "uid"), Created: created, Node: allocationNode(r)}
}

// allocationNode reads status.allocation.nodeSelector. The terms are ORed, so
// every one has to pin the same node by name, which is what the scheduler
// writes for devices of one node.
func allocationNode(claim Resource) string {
	node := ""
	terms := Slice(claim, "status", "allocation", "nodeSelector", "nodeSelectorTerms")
	for _, term := range terms {
		pinned := ""
		for _, f := range Slice(term, "matchFields") {
			values, _ := Map(f)["values"].([]any)
			if Str(f, "key") == "metadata.name" && Str(f, "operator") == "In" && len(values) == 1 {
				pinned, _ = values[0].(string)
			}
		}
		if pinned == "" || node != "" && pinned != node {
			return ""
		}
		node = pinned
	}
	return node
}

// claimRequest is one request of a claim with every way it can be met. A
// request that cannot be read has no choices.
type claimRequest struct {
	name    string
	choices []claimChoice
}

type claimChoice struct {
	class string // "" when none is named
	// counted is a request for one device or more, so a pod does not start
	// without it. all is allocationMode All, which can be met with none.
	counted, all bool
}

func newClaimChoice(m map[string]any, class string) claimChoice {
	c := claimChoice{class: class}
	switch m["allocationMode"] {
	case nil, "", "ExactCount":
		n, ok := Num(m, "count")
		c.counted = m["count"] == nil || ok && n >= 1 && n == math.Trunc(n)
	case "All":
		c.all = true
	}
	return c
}

// claimRequests reads spec.devices.requests of a claim. The class and the
// count are on the request (v1beta1), under "exactly", or under each
// firstAvailable entry. A list with an entry that is not an object gives
// nothing: what it asks for is not known.
func claimRequests(claimSpec map[string]any) []claimRequest {
	raw, _ := Map(claimSpec, "devices")["requests"].([]any)
	var out []claimRequest
	for _, item := range raw {
		r, ok := item.(map[string]any)
		if !ok {
			return nil
		}
		q := claimRequest{name: Str(r, "name")}
		if c := Str(r, "deviceClassName"); c != "" {
			q.choices = append(q.choices, newClaimChoice(r, c))
		}
		if c := Str(r, "exactly", "deviceClassName"); c != "" {
			q.choices = append(q.choices, newClaimChoice(Map(r, "exactly"), c))
		}
		if v := r["firstAvailable"]; v != nil {
			alternatives, ok := v.([]any)
			for _, a := range alternatives {
				m, isObject := a.(map[string]any)
				ok = ok && isObject
				q.choices = append(q.choices, newClaimChoice(m, Str(m, "deviceClassName")))
			}
			if !ok {
				q.choices = nil
			}
		}
		out = append(out, q)
	}
	return out
}

// allocatedRequests names the requests that status.allocation of a claim shows
// a device of NVIDIA's driver for. A subrequest is named both as
// "request/subrequest" and as its request.
func allocatedRequests(claim Resource) map[string]bool {
	out := map[string]bool{}
	for _, d := range Slice(claim, "status", "allocation", "devices", "results") {
		if Str(d, "driver") == nvidiaGPUDriver {
			full := Str(d, "request")
			request, _, _ := strings.Cut(full, "/")
			out[request], out[full] = true, true
		}
	}
	return out
}

// selectsNVIDIA reports whether a DeviceClass can only match devices of
// NVIDIA's GPU driver. One selector has to compare device.driver with it, as
// the whole expression or as one term of a chain of &&. A device has to match
// every selector, so the other selectors and terms only narrow the match. NVIDIA's own classes are written that way:
// https://github.com/kubernetes-sigs/dra-driver-nvidia-gpu/tree/main/deployments/helm/dra-driver-nvidia-gpu/templates
// A class without such a selector says nothing.
func selectsNVIDIA(class Resource) bool {
	return anySelectsNVIDIA(selectorExpressions(class))
}

func selectorExpressions(class Resource) []string {
	var out []string
	for _, s := range Slice(Map(class, "spec"), "selectors") {
		out = append(out, Str(s, "cel", "expression"))
	}
	return out
}

func anySelectsNVIDIA(expressions []string) bool {
	return slices.ContainsFunc(expressions, func(e string) bool {
		return slices.ContainsFunc(andTerms(e), isNVIDIADriverTerm)
	})
}

func (x *DRAIndex) addClass(name string, expressions []string, isDRA bool) {
	gpu := x.looksGPUDriver(name) || slices.ContainsFunc(expressions, x.looksGPUDriver)
	if gpu {
		x.gpuClasses[name] = true
	}
	if isDRA {
		before, seen := x.nvidiaClasses[name]
		x.nvidiaClasses[name] = anySelectsNVIDIA(expressions) && (before || !seen)
	}
}

const nvidiaGPUDriver = "gpu.nvidia.com"

func isNVIDIADriverTerm(term string) bool {
	return term == "device.driver == '"+nvidiaGPUDriver+"'" || term == `device.driver == "`+nvidiaGPUDriver+`"`
}

// andTerms splits a CEL expression at the && that are outside every bracket
// and string. It returns nothing when the terms are not all needed for a match
// (|| or ?: outside brackets) and for what it does not read: comments,
// escapes, triple quotes, backticks and unbalanced text.
func andTerms(expr string) []string {
	if strings.ContainsAny(expr, "\\`") || strings.Contains(expr, "'''") || strings.Contains(expr, `"""`) {
		return nil
	}
	var terms []string
	depth, start := 0, 0
	var quote byte
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		var next byte
		if i+1 < len(expr) {
			next = expr[i+1]
		}
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '/' && next == '/':
			return nil
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
			if depth < 0 {
				return nil
			}
		case depth > 0:
		case c == '?' || c == '|' && next == '|':
			return nil
		case c == '&' && next == '&':
			terms = append(terms, strings.TrimSpace(expr[start:i]))
			i++
			start = i + 1
		}
	}
	if depth != 0 || quote != 0 {
		return nil
	}
	return append(terms, strings.TrimSpace(expr[start:]))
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

		nvidiaClasses: map[string]bool{},
		copies:        map[claimKey][]claimCopy{},
		objects:       map[string]ClaimObject{},
	}
	for _, r := range all {
		// Only objects of the DRA API can excuse a finding.
		isDRA := strings.HasPrefix(r.APIVersion(), DRAAPIGroup+"/")
		switch r.Kind() {
		case "DeviceClass":
			x.addClass(r.Name(), selectorExpressions(r), isDRA)
		case "ResourceClaim":
			x.claims[r.Namespace()+"/"+r.Name()] = requestClasses(ClaimSpecOf(r))
			if isDRA {
				k := claimKey{false, r.Namespace() + "/" + r.Name()}
				x.objects[k.name] = claimObject(r)
				x.copies[k] = append(x.copies[k], claimCopy{claimRequests(ClaimSpecOf(r)), allocatedRequests(r), Map(r, "status", "allocation") != nil})
			}
		case "ResourceClaimTemplate":
			x.templates[r.Namespace()+"/"+r.Name()] = requestClasses(ClaimSpecOf(r))
			if isDRA {
				k := claimKey{true, r.Namespace() + "/" + r.Name()}
				x.copies[k] = append(x.copies[k], claimCopy{requests: claimRequests(ClaimSpecOf(r))})
			}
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

// AlwaysHolds reports whether a claim reference of a pod in ns is certain to
// give a device of an accepted class: one of its requests is met by such a
// class, with at least one device, in every alternative. allocationMode All can
// be met with no device (Kubernetes 1.32 runs such a pod), so it counts only
// when the claim's status shows an NVIDIA device for the request, and only
// with liveStatus: a status in a file is whatever its author wrote. request
// limits this to the request of that name, as resources.claims[].request does;
// empty means the whole claim. A "request/subrequest" name matches nothing,
// since the scheduler may pick another subrequest. A collected class counts
// when it selects NVIDIA's driver and nothing else, whatever its name; accept
// decides for a class that was not collected. A claim or template that was not
// read holds nothing, and of two objects with one name both have to.
func (x *DRAIndex) AlwaysHolds(ns string, ref ClaimRef, request string, liveStatus bool, accept func(class string) bool) bool {
	if x == nil || (ref.Claim == "") == (ref.Template == "") {
		return false
	}
	key := claimKey{false, ns + "/" + ref.Claim}
	if ref.Template != "" {
		key = claimKey{true, ns + "/" + ref.Template}
	}
	for _, c := range x.copies[key] {
		sure := func(q claimRequest) bool {
			other := func(a claimChoice) bool {
				nvidia, collected := x.nvidiaClasses[a.class]
				if !collected {
					nvidia = accept(a.class)
				}
				return !nvidia || !a.counted && !(a.all && liveStatus && c.allocated[q.name])
			}
			return (request == "" || q.name == request) && len(q.choices) > 0 && !slices.ContainsFunc(q.choices, other)
		}
		if !slices.ContainsFunc(c.requests, sure) {
			return false
		}
	}
	return len(x.copies[key]) > 0
}

// LiveClaim says what a claim of a started pod in ns gives its containers.
// takes holds, per container that names the claim, the request it asks for,
// "" for the whole claim. Only the allocation in the claim's status gives a
// GPU: gpu when a container takes a request with an NVIDIA device. unsure means
// it may or may not: the claim cannot be read, has no allocation yet although
// it could give a GPU, or no container takes its NVIDIA device. Only for
// objects read from a cluster: a status in a file is whatever its author wrote.
func (x *DRAIndex) LiveClaim(ns string, ref ClaimRef, takes []string) (gpu, unsure bool) {
	if !x.ClaimKnown(ns, ref) {
		return false, true
	}
	copies := x.copies[claimKey{false, ns + "/" + ref.Claim}]
	if ref.Template != "" || len(copies) == 0 || slices.ContainsFunc(copies, func(c claimCopy) bool { return !c.hasAllocation }) {
		return false, x.ClaimsUseGPU(ns, []ClaimRef{ref})
	}
	if !slices.ContainsFunc(copies, func(c claimCopy) bool { return len(c.allocated) > 0 }) {
		return false, false
	}
	held := slices.ContainsFunc(takes, func(request string) bool {
		return !slices.ContainsFunc(copies, func(c claimCopy) bool {
			return len(c.allocated) == 0 || request != "" && !c.allocated[request]
		})
	})
	return held, !held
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
