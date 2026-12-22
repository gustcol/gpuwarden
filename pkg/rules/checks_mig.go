// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// MIG facts behind GPW-057. Source:
// https://docs.nvidia.com/datacenter/tesla/mig-user-guide/device-nodes-and-capabilities.html
// Capabilities are device nodes under /dev/nvidia-caps, described under
// /proc/driver/nvidia/capabilities (in the older /proc based mode, reading the
// file is the grant), and CAP_SYS_ADMIN holds all of them. The container
// toolkit injects the management device nodes for the two variables below when
// the value is "all" and the container has SYS_ADMIN
// (https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/docker-specialized.html).
var migManagementEnv = []string{"NVIDIA_MIG_CONFIG_DEVICES", "NVIDIA_MIG_MONITOR_DEVICES"}

// Values of the node labels that tell whether MIG is in use: confirm on lab
// cluster. A custom mig.config name that only disables MIG counts as MIG on.
const (
	migConfigDisabled = "all-disabled"
	migProductMarker  = "-MIG-"
)

// nodeHasMIG says whether a node runs with MIG instances.
func nodeHasMIG(node model.Resource) bool {
	if c := nodeLabel(node, model.LabelMIGConfig); c != "" && c != migConfigDisabled {
		return true
	}
	if strings.Contains(nodeLabel(node, model.LabelGPUProduct), migProductMarker) {
		return true
	}
	for key, v := range model.Map(node, "status", "allocatable") {
		if strings.HasPrefix(key, model.MIGResourcePrefix) && model.QuantityPositive(v) {
			return true
		}
	}
	return false
}

// hostProcRoot matches a host path that holds or goes through the root or cwd
// link of a process or thread. Either link leads to the whole host file system,
// capability paths included.
var hostProcRoot = regexp.MustCompile(`^/proc/(\d+|self|thread-self)(/task(/\d+)?)?($|/(root|cwd)(/|$))`)

// checkMIGCapability (GPW-057) flags what reaches the MIG capabilities and
// GPW-005 and GPW-008 do not see, in a tenant pod on a node with MIG (or one
// that asks for a MIG device):
//
//   - privileged, which holds SYS_ADMIN without adding it (GPW-005 reads only
//     the added capabilities; GPW-004 reports privileged but not this);
//   - a hostPath of /proc, /proc/driver or a process directory (GPW-008 skips
//     parents under /proc, and reports /dev and the capability paths itself);
//   - a toolkit variable that asks for the MIG management devices.
//
// An added SYS_ADMIN is left to GPW-005.
func checkMIGCapability(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	ns := res.Namespace()
	if !ok || !sc.workload(ns) {
		return nil
	}
	where := ""
	for _, c := range model.Containers(spec) {
		for _, name := range model.ContainerGPUResourcesOrUnreadable(c, nil) {
			if strings.HasPrefix(name, model.MIGResourcePrefix) && where == "" {
				where = "in a pod that requests " + name
			}
		}
	}
	if where == "" {
		name := model.Str(spec, "nodeName")
		for _, n := range sc.index(all).byKindName["Node"][name] {
			if nodeHasMIG(n) {
				where = "on MIG node " + name
			}
		}
	}
	if where == "" {
		return nil
	}
	var out []string
	add := func(msg string) { out = append(out, sc.affects(msg+" "+where, ns)) }
	for _, c := range model.Containers(spec) {
		privileged := model.Bool(c, "securityContext", "privileged")
		if privileged {
			add(fmt.Sprintf("container %s runs privileged, so it holds SYS_ADMIN and every MIG capability,", cname(c)))
		}
		admin := privileged
		for _, capability := range model.Strings(c, "securityContext", "capabilities", "add") {
			admin = admin || strongCaps[normalizeCap(capability)]
		}
		for _, e := range model.Slice(c, "env") {
			name := model.Str(e, "name")
			if admin && hasString(migManagementEnv, name) && model.Str(e, "value") == "all" {
				add(fmt.Sprintf("container %s sets %s=all with SYS_ADMIN, which injects the MIG management devices,", cname(c), name))
			}
		}
	}
	for _, v := range model.Slice(spec, "volumes") {
		p := model.Str(v, "hostPath", "path")
		if p == "" {
			continue
		}
		if clean := path.Clean(p); clean == "/proc" || clean == "/proc/driver" || hostProcRoot.MatchString(clean) {
			add(fmt.Sprintf("mounts host path %s, which reaches the MIG capability files,", p))
		}
	}
	return out
}
