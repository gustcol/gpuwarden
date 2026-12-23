// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"regexp"
	"strings"
)

// VisibleDevicesEnv is the variable NVIDIA's container runtime reads the GPUs
// of a container from.
const VisibleDevicesEnv = "NVIDIA_VISIBLE_DEVICES"

// VisibleDevicesGPU reports whether a value of VisibleDevicesEnv asks for a
// GPU.
func VisibleDevicesGPU(v string) bool { return v != "" && v != "none" && v != "void" }

// pluginResourceName matches what NVIDIA's device plugin publishes without a
// rename: nvidia.com/gpu, a MIG profile, and either with .shared
// (k8s-device-plugin v0.17.4 and v0.20.2; renaming is switched off there
// except for that suffix).
var pluginResourceName = regexp.MustCompile(`^nvidia\.com/(gpu|mig-([0-9]+c\.)?[0-9]+g\.[0-9]+gb(\.me(\.all)?|-me|\.gfx)?)(\.shared)?$`)

// PluginResourceName reports whether NVIDIA's device plugin can publish name
// as it is.
func PluginResourceName(name string) bool { return pluginResourceName.MatchString(name) }

// otherGPUName matches names other NVIDIA plugins and renamed setups offer
// GPUs under: vGPU, passthrough and names that are a GPU model. NICs share the
// nvidia.com/ prefix, so this is a list of what is a GPU and not of what is
// not.
var otherGPUName = regexp.MustCompile(`^nvidia\.com/(vgpu|pgpu|[ABHLPTVabhlptv][0-9]{1,4}[A-Za-z]*([-_.][A-Za-z0-9_.-]*)?|G[A-Z]{1,2}[0-9]{3}[A-Z0-9]*_[A-Za-z0-9_.-]+|GRID_[A-Za-z0-9_.-]+)$`)

// NvidiaGPUName reports whether a resource some node offers under nvidia.com/
// is a GPU: a name of IsGPUResource or one of otherGPUName. On its own, the
// name proves nothing: anyone can write it in a pod.
func NvidiaGPUName(name string) bool {
	return PluginResourceName(name) || otherGPUName.MatchString(name) ||
		strings.HasPrefix(name, "nvidia.com/") && IsGPUResource(name, nil)
}
