// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// What it takes for a pod to hold an NVIDIA GPU the scheduler gave it, where
// that silences a finding (GPW-009, GPW-047), and the ways a pod spec asks for
// GPUs past the scheduler. The quota and inventory rules are more generous,
// see model.IsGPUResource: there a request raises a finding.

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// pluginResourceName matches what NVIDIA's device plugin publishes without a
// rename: nvidia.com/gpu, a MIG profile, and either with .shared
// (k8s-device-plugin v0.17.4 and v0.20.2; renaming is switched off there
// except for that suffix). Renamed resources come from a sharing config in the
// input or from what a node offers.
var pluginResourceName = regexp.MustCompile(`^nvidia\.com/(gpu|mig-([0-9]+c\.)?[0-9]+g\.[0-9]+gb(\.me(\.all)?|-me|\.gfx)?)(\.shared)?$`)

// deviceListRoot is where NVIDIA's container toolkit looks for devices asked
// for as mounts (DeviceListAsVolumeMountsRoot, v1.17.8 and v1.20.3). It
// compares the path as written, so /run/nvidia-container-devices is not read.
const deviceListRoot = "/var/run/nvidia-container-devices"

// allocatable returns status.allocatable of every node that reports it, and
// every resource name any of them offers. A node without it, as in most
// manifest files, says nothing.
func (sc *scope) allocatable(all []model.Resource) (map[string]map[string]any, map[string]bool) {
	if sc.nodeOffers == nil {
		sc.nodeOffers, sc.offered = map[string]map[string]any{}, map[string]bool{}
		for _, n := range sc.ofKind(all, "Node") {
			a := model.Map(n, "status", "allocatable")
			if len(a) == 0 {
				continue
			}
			sc.nodeOffers[n.Name()] = a
			for name := range a {
				sc.offered[name] = true
			}
		}
	}
	return sc.nodeOffers, sc.offered
}

// handedOut says whether a pod on the named node ("" when not set) can really
// get the resource. This matters because the kubelet drops an extended
// resource its node does not have and admits the pod (removeMissingExtendedResources,
// Kubernetes v1.34.0), so with nodeName a made-up name costs nothing.
//
// Presence in allocatable counts, not the quantity: that is what the kubelet
// looks at before it enforces the request. A node in a file can rule a name
// out but cannot make one up.
func (sc *scope) handedOut(name, node string, all []model.Resource) bool {
	published := pluginResourceName.MatchString(name) || sc.gpuResources(all)[name]
	// DRA can serve an extended resource that no node lists. As with a node, a
	// class in a file cannot make a name up.
	gpuClasses := sc.draIndex(all).GPUClasses()
	for _, c := range sc.ofKind(all, "DeviceClass") {
		if model.Str(c, "spec", "extendedResourceName") == name && slices.Contains(gpuClasses, c.Name()) {
			return published || sc.fromCluster
		}
	}
	byNode, anyNode := sc.allocatable(all)
	if len(byNode) == 0 {
		return published
	}
	_, offered := anyNode[name]
	if a, ok := byNode[node]; ok {
		_, offered = a[name]
	}
	return offered && (published || sc.fromCluster)
}

// nvidiaRequest reports whether a container asks for more than zero of an
// NVIDIA GPU resource that can be handed out. rejected names the GPU
// resources it asks for that do not count.
func (sc *scope) nvidiaRequest(spec, container map[string]any, all []model.Resource) (ok bool, rejected []string) {
	extra := sc.gpuResources(all)
	for _, name := range model.ContainerGPUResources(container, extra) {
		if (strings.HasPrefix(name, "nvidia.com/") || extra[name]) && sc.handedOut(name, model.Str(spec, "nodeName"), all) {
			return true, nil
		}
		rejected = append(rejected, name)
	}
	return false, rejected
}

// rejectedRequest adds to msg why the GPU requests in names did not count. The
// message stays the finding's key, so the note does not change the
// fingerprint.
func (sc *scope) rejectedRequest(msg string, names []string) string {
	if len(names) == 0 {
		return msg
	}
	slices.Sort(names)
	return sc.key(fmt.Sprintf("%s (the request for %s does not count: it is not an NVIDIA GPU that a node or the device plugin in this input can hand out)",
		msg, strings.Join(slices.Compact(names), ", ")), msg)
}

// deviceListMounts reports the volume mounts of a container that ask NVIDIA's
// container toolkit for devices. A GPU request does not excuse them: the
// toolkit takes the mounts over NVIDIA_VISIBLE_DEVICES, and the device plugin
// adds its own at the runtime, never in the pod spec.
//
// A mount with a subPath comes from a kubelet directory and an emptyDir or
// ConfigMap from its own, so neither has /dev/null as its source. Any other
// host path can be a link to it, which containerd and CRI-O resolve.
func deviceListMounts(spec, container map[string]any) []string {
	hostPaths := map[string]string{}
	for _, v := range model.Slice(spec, "volumes") {
		if p := model.Str(v, "hostPath", "path"); p != "" {
			hostPaths[model.Str(v, "name")] = path.Clean(p)
		}
	}
	var out []string
	for _, m := range model.Slice(container, "volumeMounts") {
		source, ok := hostPaths[model.Str(m, "name")]
		if !ok || model.Str(m, "subPath") != "" || model.Str(m, "subPathExpr") != "" {
			continue
		}
		// The kubelet makes a relative mountPath absolute.
		target := path.Clean("/" + model.Str(m, "mountPath"))
		// A plain prefix, as in the toolkit: no separator is needed.
		rest, under := strings.CutPrefix(target, deviceListRoot)
		device := strings.Trim(rest, "/")
		if !under || device == "" {
			continue
		}
		what := "device " + device
		if device == "all" {
			what = "every GPU on the node"
		} else if d, ok := strings.CutPrefix(device, "cdi/"); ok {
			what = "CDI device " + d
		} else if d, ok := strings.CutPrefix(device, "imex/"); ok {
			what = "IMEX channel " + d
		}
		name := model.Str(container, "name")
		if source == "/dev/null" {
			out = append(out, fmt.Sprintf("container %s mounts /dev/null at %s: where NVIDIA's container toolkit accepts device lists from volume mounts, this gives it %s past the scheduler and the GPU quota",
				name, target, what))
			continue
		}
		out = append(out, fmt.Sprintf("container %s mounts host path %s at %s: if that path is a link to /dev/null on the node, NVIDIA's container toolkit reads this as a request for %s where it accepts volume mounts",
			name, source, target, what))
	}
	return out
}
