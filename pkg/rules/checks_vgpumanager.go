// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

// What GPW-056 reads about the NVIDIA vGPU Manager, the driver of a host that
// splits its GPUs between virtual machines. It has its own fixed versions, and
// shares its number range with the ordinary driver, so the number alone never
// says which of the two runs.

import (
	"fmt"
	"path"

	"github.com/gustcol/gpuwarden/pkg/advisory"
	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	// labelVGPUHostDriver is written by GPU Feature Discovery in a vGPU
	// machine and names the manager of the host below it.
	// https://github.com/NVIDIA/k8s-device-plugin/blob/c1969123/internal/lm/vgpu.go
	labelVGPUHostDriver = "nvidia.com/vgpu.host-driver-version"
	labelVGPUPresent    = "nvidia.com/vgpu.present"
	// These two say what a node is meant for, not what runs on it.
	labelWorkloadConfig    = "nvidia.com/gpu.workload.config"
	labelDeployVGPUManager = "nvidia.com/gpu.deploy.vgpu-manager"

	// vgpuHostBelow keeps the manager of the machine below the nodes apart
	// from the manager of a node: accepting one must not accept the other.
	vgpuHostBelow = "vgpu-manager-host"

	// guestDriverOnly is the guest driver of vGPU 19.6, whose manager is
	// 580.178.05. NVIDIA's build example puts a guest number in the manager's
	// image tag, and this one would read as a flawed manager.
	guestDriverOnly = "580.178.4"

	vgpuNotSeen = "the node is labeled for vGPU and no manager version was seen; run gpuwarden node-check on it"
	vgpuClaimed = "the node is labeled for vGPU and its manager pod is in a namespace not proven to be the platform's; run gpuwarden node-check on it"
	// vgpuExempt is the note for a driver that is not compared.
	vgpuExempt = "a vGPU Manager pod runs on the node, so its driver is not compared with the ordinary driver list"
)

// vgpuManagers is what the GPU Operator's objects say about its managers.
type vgpuManagers struct {
	sightings []sighting
	// nodes run a manager pod in a namespace that is proven to be the
	// platform's, so their driver is not the ordinary one. claimed have one
	// where that is only likely, which adds findings and takes nothing away.
	nodes, claimed map[string]bool
}

// provenPlatform says which namespaces may take something away from a scan:
// what the user declares, what needs no look at the objects, and the namespace
// the operator wrote into a ClusterPolicy that was read from the cluster.
// Unlike scope.looksPlatform, nothing that a tenant can create or a file can
// claim counts.
func (s *scope) provenPlatform(all []model.Resource) func(ns string) bool {
	policy := map[string]bool{}
	for _, r := range all {
		if s.fromCluster && r.Kind() == "ClusterPolicy" {
			policy[model.Str(r, "status", "namespace")] = true
		}
	}
	return func(ns string) bool { return ns != "" && (s.declared[ns] || s.namedPlatform(ns) || policy[ns]) }
}

// managerWorkloads reads the manager's pods and DaemonSets from platform
// namespaces, and the ClusterPolicy when none of them is in sight in a proven
// one. The names are those of
// https://github.com/NVIDIA/gpu-operator/blob/e54aec53/assets/state-vgpu-manager/0500_daemonset.yaml
// https://github.com/NVIDIA/gpu-operator/blob/e54aec53/manifests/state-driver/0500_daemonset.yaml
func managerWorkloads(all, policies []model.Resource, system, proven func(string) bool, declared map[string]bool) vgpuManagers {
	m := vgpuManagers{nodes: map[string]bool{}, claimed: map[string]bool{}}
	inSight := false
	add := func(version, why string, res model.Resource) {
		if v, ok := advisory.ParseVersion(version); ok && v.Numbers() == guestDriverOnly {
			version, why = "", fmt.Sprintf("version %q: this is the number of a guest driver, not of a vGPU Manager", version)
		}
		m.sightings = append(m.sightings, sighting{component: advisory.VGPUManager, version: version, why: why, res: res})
	}
	for _, r := range all {
		if r.Kind() != "Pod" && r.Kind() != "DaemonSet" {
			continue
		}
		if ns := r.Namespace(); !system(ns) && !declared[ns] {
			continue
		}
		if p := model.Str(r, "status", "phase"); p == "Succeeded" || p == "Failed" {
			continue
		}
		spec, ok := model.PodSpec(r)
		if !ok {
			continue
		}
		labels := model.Map(r, "metadata", "labels")
		if r.Kind() == "DaemonSet" {
			labels = model.Map(r, "spec", "template", "metadata", "labels")
		}
		hostManager := labels["app.kubernetes.io/component"] == "nvidia-vgpu-host-manager"
		// Init containers only prepare the node, so their images say nothing.
		for _, c := range model.Slice(spec, "containers") {
			name := model.Str(c, "name")
			repo, tag, digest := advisory.SplitImage(model.Str(c, "image"))
			if name == "openshift-driver-toolkit-ctr" ||
				name != "nvidia-vgpu-manager-ctr" && !(hostManager && name == "nvidia-driver-ctr") && path.Base(repo) != "vgpu-manager" {
				continue
			}
			sure := proven(r.Namespace())
			inSight = inSight || sure
			if r.Kind() == "DaemonSet" {
				if n, ok := model.Num(r, "status", "desiredNumberScheduled"); ok && n == 0 {
					continue
				}
			} else if node := model.Str(spec, "nodeName"); node != "" {
				if sure {
					m.nodes[node] = true
				} else {
					m.claimed[node] = true
				}
			}
			version, why := imageVersion(tag, digest)
			add(version, why, r)
		}
	}
	if inSight {
		return m
	}
	for _, p := range policies {
		if model.Map(p, "spec", "vgpuManager")["enabled"] != true || model.Map(p, "spec", "sandboxWorkloads")["enabled"] != true {
			continue
		}
		version, why, ok := policyVersion(p, "vgpuManager")
		if !ok {
			why = "no version tag"
		}
		add(version, why, p)
	}
	return m
}

// hostBelow reads the manager of the machine below a node that is a vGPU
// machine. A version there does not say anything about the node's own driver.
func hostBelow(n model.Resource) (sighting, bool) {
	labels := model.Map(n, "metadata", "labels")
	raw, present := labels[labelVGPUHostDriver]
	if !present && labels[labelVGPUPresent] != "true" {
		return sighting{}, false
	}
	s := sighting{component: vgpuHostBelow, res: n}
	s.version, _ = raw.(string)
	switch {
	case s.version != "":
	case present:
		s.why = "the host driver version label has no version"
	default:
		s.why = "the node is a vGPU machine with no host driver version label"
	}
	return s, true
}

// labeledForVGPU says that someone asked for the vGPU Manager on the node.
// That never takes a finding away.
func labeledForVGPU(n model.Resource) bool {
	labels := model.Map(n, "metadata", "labels")
	return labels[labelWorkloadConfig] == "vm-vgpu" || labels[labelDeployVGPUManager] == "true"
}

// vgpuDriverDoubt is added to a driver finding about nodes that may run the
// vGPU Manager: nodes labeled for vGPU, and nodes with a manager pod that does
// not prove it. It is not part of the finding's key.
func vgpuDriverDoubt(labeled, claimed []string) string {
	out := ""
	for _, c := range []struct {
		nodes     []string
		one, many string
	}{
		{labeled, "is labeled for vGPU", "are labeled for vGPU"},
		{claimed, "has a vGPU Manager pod in a namespace not proven to be the platform's",
			"have a vGPU Manager pod in a namespace not proven to be the platform's"},
	} {
		if len(c.nodes) == 0 {
			continue
		}
		subject, verb, pronoun, object := "Node", c.one, "it runs", "it"
		if len(c.nodes) > 1 {
			subject, verb, pronoun, object = "Nodes", c.many, "they run", "them"
		}
		out += fmt.Sprintf(". %s %s %s. If %s the vGPU Manager, this comparison does not apply: run gpuwarden node-check on %s",
			subject, shortList(c.nodes), verb, pronoun, object)
	}
	return out
}
