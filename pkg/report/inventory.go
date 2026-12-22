// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Sharing modes reported in InventoryNode.Mode. MIG, time slicing and MPS
// carry a detail: mig:<profile or strategy>, time-slicing xN, mps xN.
const (
	ModeExclusive = "exclusive"
	ModeDRA       = "dra"
	ModeUnknown   = "unknown"
)

// Where a mode or a count came from, so a reader knows how far to trust it.
const (
	SourceLabels        = "node-labels"
	SourceAllocatable   = "allocatable"
	SourceSharingConfig = "sharing-config"
	SourceResourceSlice = "resourceslice"
	SourceNone          = "none"
)

// Inventory lists the GPU nodes of the scan.
type Inventory struct {
	Nodes []InventoryNode `json:"nodes"`
}

// InventoryNode is one GPU node.
type InventoryNode struct {
	Name       string `json:"name"`
	GPUProduct string `json:"gpuProduct,omitempty"`
	GPUCount   int    `json:"gpuCount"`
	// CountSource is "node-labels" (nvidia.com/gpu.count, physical GPUs),
	// "allocatable" (what the kubelet advertises, which counts slices on a
	// MIG or time-sliced node) or "resourceslice" (DRA devices).
	CountSource string `json:"countSource"`
	// Mode is exclusive, mig:<profile or strategy>, time-slicing xN, mps xN,
	// dra or unknown.
	Mode string `json:"mode"`
	// ModeSource says what the mode was read from: node-labels, allocatable,
	// sharing-config (the cluster wide device plugin config), resourceslice,
	// or none when the mode is unknown.
	ModeSource string `json:"modeSource"`
	// Namespaces are the tenant namespaces with a running pod on this node
	// that asks for a GPU resource.
	Namespaces []string `json:"namespaces"`
}

// Cluster holds what the scan could read about the cluster itself. Every
// field is optional: a --dir scan knows only what the manifests contain.
type Cluster struct {
	// KubernetesVersion is the API server gitVersion, from a live scan.
	KubernetesVersion string `json:"kubernetesVersion,omitempty"`
	// NodeCount is the number of Node objects read, left out when none were.
	NodeCount int `json:"nodeCount,omitempty"`
	// GPUOperatorVersion is the image tag of the gpu-operator Deployment.
	GPUOperatorVersion string `json:"gpuOperatorVersion,omitempty"`
}

// BuildInventory derives the GPU node inventory from the collected
// resources. It returns nil when there is no GPU node.
func BuildInventory(all []model.Resource, o rules.Options) *Inventory {
	names := rules.GPUResourceNames(all, o)
	sharing := rules.GPUSharingConfigs(all, o)
	namespacesOn := rules.TenantGPUNamespacesFunc(all, o)
	draDevices := rules.DRAGPUDevices(all, o)

	var nodes []InventoryNode
	for _, r := range all {
		if r.Kind() != "Node" {
			continue
		}
		n := nodeInventory(r, names, sharing, draDevices(r.Name()))
		if n == nil {
			continue
		}
		n.Namespaces = namespacesOn(r.Name())
		if n.Namespaces == nil {
			n.Namespaces = []string{}
		}
		nodes = append(nodes, *n)
	}
	if len(nodes) == 0 {
		return nil
	}
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	return &Inventory{Nodes: nodes}
}

func nodeInventory(node model.Resource, names map[string]bool, sharing []rules.GPUSharing, draDevices int) *InventoryNode {
	labels := model.Map(node, "metadata", "labels")
	label := func(k string) string { s, _ := labels[k].(string); return s }

	gpus := 0
	var migProfiles []string
	for key, v := range model.Map(node, "status", "allocatable") {
		if !rules.IsGPUResource(key, names) {
			continue
		}
		n, _ := model.QuantityInt(v)
		if n <= 0 {
			continue
		}
		if strings.HasPrefix(key, model.MIGResourcePrefix) {
			migProfiles = append(migProfiles, strings.TrimPrefix(key, model.MIGResourcePrefix))
			continue
		}
		gpus += n
	}
	sort.Strings(migProfiles)
	product := label(model.LabelGPUProduct)
	if gpus == 0 && len(migProfiles) == 0 && draDevices == 0 && product == "" {
		return nil // not a GPU node
	}

	out := &InventoryNode{Name: node.Name(), GPUProduct: product, GPUCount: gpus, CountSource: SourceAllocatable}
	switch c, ok := model.QuantityInt(label(model.LabelGPUCount)); {
	case ok && c > 0:
		out.GPUCount, out.CountSource = c, SourceLabels
	case gpus == 0 && draDevices > 0:
		out.GPUCount, out.CountSource = draDevices, SourceResourceSlice
	}
	out.Mode, out.ModeSource = deriveMode(label, migProfiles, gpus, draDevices, sharing)
	return out
}

// deriveMode decides the sharing mode of one node. Evidence is tried from
// the most specific to the least: MIG profiles the kubelet advertises, the
// labels GPU Feature Discovery writes for this node, DRA ResourceSlices, and
// last the cluster wide device plugin config. "exclusive" is only said when
// something positive backs it (a label that says so, or a parsed config with
// no sharing in it); a node with no evidence at all is "unknown".
func deriveMode(label func(string) string, migProfiles []string, gpus, draDevices int, sharing []rules.GPUSharing) (mode, source string) {
	migStrategy, migConfig := label(model.LabelMIGStrategy), label(model.LabelMIGConfig)
	migOn := migConfig != "" && !strings.HasPrefix(migConfig, "all-disabled")
	switch {
	case len(migProfiles) > 0:
		return "mig:" + strings.Join(migProfiles, ","), SourceAllocatable
	case migStrategy == "single" || migStrategy == "mixed":
		if migOn {
			return "mig:" + migConfig, SourceLabels
		}
		return "mig:" + migStrategy, SourceLabels
	case migOn:
		return "mig:" + migConfig, SourceLabels
	}

	replicas, hasReplicas := model.QuantityInt(label(model.LabelGPUReplicas))
	switch label(model.LabelGPUSharingStrategy) {
	case model.SharingTimeSlicing:
		return sharedMode("time-slicing", replicas, hasReplicas), SourceLabels
	case model.SharingMPS:
		return sharedMode("mps", replicas, hasReplicas), SourceLabels
	case "none":
		return ModeExclusive, SourceLabels
	case "":
	default:
		return ModeUnknown, SourceNone
	}
	switch {
	case hasReplicas && replicas > 1:
		return ModeUnknown, SourceNone // replicas without a strategy: do not guess
	case hasReplicas && replicas == 1:
		return ModeExclusive, SourceLabels
	case gpus == 0 && draDevices > 0:
		return ModeDRA, SourceResourceSlice
	case label(model.LabelDevicePluginConfig) != "":
		return ModeUnknown, SourceNone // a named per-node config: the cluster wide one may not apply
	}

	type shared struct {
		strategy string
		replicas int
	}
	seen := map[shared]bool{}
	parsed := false
	for _, s := range sharing {
		if s.Unparsed {
			return ModeUnknown, SourceNone
		}
		parsed = true
		if s.Replicas > 1 && rules.IsGPUResource(s.Resource, nil) {
			seen[shared{s.Strategy, s.Replicas}] = true
		}
	}
	if len(seen) == 0 {
		if parsed {
			return ModeExclusive, SourceSharingConfig
		}
		return ModeUnknown, SourceNone
	}
	if len(seen) == 1 {
		for k := range seen {
			name := "time-slicing"
			if k.strategy == "mps" {
				name = "mps"
			}
			return sharedMode(name, k.replicas, true), SourceSharingConfig
		}
	}
	return ModeUnknown, SourceNone
}

func sharedMode(name string, replicas int, known bool) string {
	if known && replicas > 1 {
		return fmt.Sprintf("%s x%d", name, replicas)
	}
	return name
}

// BuildCluster collects what the resources say about the cluster.
// serverVersion is the API server version a live scan read, or "". It returns
// nil when nothing is known.
func BuildCluster(all []model.Resource, serverVersion string) *Cluster {
	c := &Cluster{KubernetesVersion: serverVersion}
	for _, r := range all {
		switch {
		case r.Kind() == "Node":
			c.NodeCount++
		case r.Kind() == "Deployment" && model.IsGPUOperatorNamespace(r.Namespace()) && r.Name() == "gpu-operator":
			if c.GPUOperatorVersion == "" {
				c.GPUOperatorVersion = operatorVersion(r)
			}
		}
	}
	if *c == (Cluster{}) {
		return nil
	}
	return c
}

// operatorVersion is the tag of the operator image. The ClusterPolicy status
// carries only a state, no version, so the Deployment is the place to look.
func operatorVersion(dep model.Resource) string {
	spec, _ := model.PodSpec(dep)
	for _, c := range model.Containers(spec) {
		img := model.Str(c, "image")
		if i := strings.IndexByte(img, '@'); i >= 0 {
			img = img[:i]
		}
		if i := strings.LastIndexByte(img, ':'); i >= 0 && i > strings.LastIndexByte(img, '/') {
			return img[i+1:]
		}
	}
	return ""
}
