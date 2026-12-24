// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// GPW-082. A device plugin has no notion of who asks: any pod that names the
// resource gets the VFIO device. Up to KubeVirt 1.9 nothing in KubeVirt stops
// that, for any entry of permittedHostDevices:
// https://github.com/kubevirt/kubevirt/tree/v1.9.1/pkg/virt-operator/resource/generate/components/validatingadmissionpolicies
//
// The main branch has a ValidatingAdmissionPolicy that lets only
// virt-controller request the entries KubeVirt serves itself, and leaves out
// those with externalResourceProvider. It was in no release when this was
// written, so which release gets it is not known:
// https://github.com/kubevirt/kubevirt/blob/c39f3b690916174d1e7dedf0bf89e91ba59d326d/pkg/virt-operator/resource/generate/components/validatingadmissionpolicies/validatingadmissionpolicy_hostdevices.go
//
// Admission policies of others are not read.

const kindKubeVirt = "KubeVirt"

func init() {
	scanChecks["kubevirt-passthrough"] = scanCheck{run: checkKubeVirtPassthrough}
	checkNeeds["kubevirt-passthrough"] = []string{kindKubeVirt, "Namespace", "ResourceQuota"}
}

// passthroughGPU is an NVIDIA GPU resource that a KubeVirt object permits.
type passthroughGPU struct {
	resource string
	external bool // another device plugin serves it
}

// passthroughGPUs returns the NVIDIA GPU resources of permittedHostDevices,
// one for each name, external if any entry of the name is.
func passthroughGPUs(kv model.Resource) []passthroughGPU {
	external := map[string]bool{}
	permitted := model.Map(kv, "spec", "configuration", "permittedHostDevices")
	for _, list := range []struct{ field, selector string }{
		{"pciHostDevices", "pciVendorSelector"},
		{"mediatedDevices", "mdevNameSelector"},
	} {
		for _, d := range model.Slice(permitted, list.field) {
			name := model.Str(d, "resourceName")
			selector := strings.ToUpper(model.Str(d, list.selector))
			nvidia := strings.HasPrefix(name, "nvidia.com/") || strings.HasPrefix(selector, "10DE:") ||
				strings.HasPrefix(selector, "GRID ") || strings.HasPrefix(selector, "NVIDIA ")
			// Only a name with a domain is an extended resource a pod can ask
			// for. NVSwitches are NVIDIA devices but no GPUs.
			if !nvidia || !strings.Contains(name, "/") || strings.Contains(strings.ToLower(name), "nvswitch") {
				continue
			}
			external[name] = external[name] || model.Bool(d, "externalResourceProvider")
		}
	}
	var out []passthroughGPU
	for _, name := range sortedKeys(external) {
		out = append(out, passthroughGPU{name, external[name]})
	}
	return out
}

// kubevirtUnguarded says whether a version is known to have no admission check
// on host devices.
func kubevirtUnguarded(version string) bool {
	var major, minor int
	_, err := fmt.Sscanf(version, "v%d.%d", &major, &minor)
	return err == nil && (major == 0 || major == 1 && minor <= 9)
}

// checkKubeVirtPassthrough reports, for each tenant namespace, the passthrough
// GPUs its pods can ask for. A ResourceQuota that sets the resource to 0 and
// has no scope closes it for that namespace. Without any Namespace object it
// reports the resource once, for no namespace.
func checkKubeVirtPassthrough(c *scanInput) []hit {
	namespaces := map[string]bool{}
	seen := false
	for _, kind := range []string{"Namespace", "Project"} {
		for _, ns := range c.sc.ofKind(c.all, kind) {
			seen = true
			if c.sc.workload(ns.Name()) && !c.sc.outside(ns.Name()) {
				namespaces[ns.Name()] = true
			}
		}
	}
	targets := sortedKeys(namespaces)
	if !seen {
		targets = []string{""}
	}
	ix := c.sc.index(c.all)
	var out []hit
	for _, kv := range c.sc.ofKind(c.all, kindKubeVirt) {
		if !strings.HasPrefix(kv.APIVersion(), "kubevirt.io/") {
			continue
		}
		version := model.Str(kv, "status", "observedKubeVirtVersion")
		for _, gpu := range passthroughGPUs(kv) {
			var why string
			switch {
			case gpu.external:
				why = "it has externalResourceProvider: true, which KubeVirt leaves open to every pod"
			case kubevirtUnguarded(version):
				why = "KubeVirt " + plain(version) + " has no admission check on host devices"
			default:
				c.sc.unknown("who can request %s: KubeVirt newer than 1.9, or of an unread version, may deny it to pods", plain(gpu.resource))
				continue
			}
			for _, ns := range targets {
				if c.sc.stopped() {
					return nil
				}
				who := "a pod"
				if ns != "" {
					if n, ok := unscopedQuotaLimits(ns, ix)["requests."+gpu.resource]; ok && n == 0 {
						continue
					}
					who = "a pod in namespace " + ns
				}
				out = append(out, hit{res: kv, affected: ns, key: gpu.resource,
					message: fmt.Sprintf("%s can request the passthrough GPU %s and get the device without a virtual machine: %s", who, plain(gpu.resource), why)})
			}
		}
	}
	return out
}
