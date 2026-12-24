// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// GPW-082. A device plugin has no notion of who asks: any pod that names the
// resource gets the VFIO device. Up to KubeVirt 1.10 nothing in KubeVirt stops
// that, for any entry of permittedHostDevices:
// https://github.com/kubevirt/kubevirt/tree/v1.9.1/pkg/virt-operator/resource/generate/components/validatingadmissionpolicies
//
// The main branch has a ValidatingAdmissionPolicy that lets only
// virt-controller request the entries KubeVirt serves itself, and leaves out
// those with externalResourceProvider. It was in no release when this was
// written, so which release gets it is not known:
// https://github.com/kubevirt/kubevirt/blob/c39f3b690916174d1e7dedf0bf89e91ba59d326d/pkg/virt-operator/resource/generate/components/validatingadmissionpolicies/validatingadmissionpolicy_hostdevices.go
//
// 1.10.0 has no such policy either:
// https://github.com/kubevirt/kubevirt/tree/v1.10.0/pkg/virt-operator/resource/generate/components/validatingadmissionpolicies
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
			// for. 15b3 is the vendor of NVIDIA's network cards.
			if !nvidia || !strings.Contains(name, "/") || strings.HasPrefix(selector, "15B3:") || notGPU(name) {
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

// notGPU tells the NVIDIA devices that are no GPU by the names the PCI ID list
// gives them, which device plugins take over: NVSwitches, and the audio, USB
// and USB-C functions of a card.
func notGPU(resource string) bool {
	name := strings.ToLower(resource)
	return slices.ContainsFunc([]string{"nvswitch", "audio", "usb", "ucsi", "serial_bus"}, func(part string) bool {
		return strings.Contains(name, part)
	})
}

// kubevirtUnguarded says whether a version is known to have no admission check
// on host devices.
func kubevirtUnguarded(version string) bool {
	var major, minor int
	_, err := fmt.Sscanf(version, "v%d.%d", &major, &minor)
	return err == nil && (major == 0 || major == 1 && minor <= 10)
}

// kubevirtOwn returns the namespaces of KubeVirt's and CDI's controllers, told
// by their ClusterRoleBindings, which no tenant can write. In files anyone can,
// so only a live scan counts.
func kubevirtOwn(c *scanInput) map[string]bool {
	own := map[string]bool{}
	if !c.sc.fromCluster {
		return own
	}
	for _, b := range c.sc.ofKind(c.all, "ClusterRoleBinding") {
		// The binding and the service account have one name.
		if name := b.Name(); name == "kubevirt-controller" || name == "cdi-sa" {
			for _, s := range model.Slice(b, "subjects") {
				if model.Str(s, "kind") == "ServiceAccount" && model.Str(s, "name") == name {
					own[model.Str(s, "namespace")] = true
				}
			}
		}
	}
	return own
}

// passthroughTenants returns the tenant namespaces that have a Namespace
// object, and whether the input also has objects in tenant namespaces without
// one, as files often do. KubeVirt's object does not count as such an object.
func passthroughTenants(c *scanInput) (tenants []string, undeclared bool) {
	own := kubevirtOwn(c)
	counts := func(ns string) bool { return c.sc.workload(ns) && !c.sc.outside(ns) && !own[ns] }
	declared := map[string]bool{}
	for _, kind := range []string{"Namespace", "Project"} {
		for _, r := range c.sc.ofKind(c.all, kind) {
			if counts(r.Name()) {
				declared[r.Name()] = true
			}
		}
	}
	for _, r := range c.all {
		if ns := r.Namespace(); r.Kind() != kindKubeVirt && !declared[ns] && counts(ns) {
			undeclared = true
			break
		}
	}
	return sortedKeys(declared), undeclared
}

// checkKubeVirtPassthrough reports each passthrough GPU that pods of a tenant
// namespace can ask for, once. A ResourceQuota that sets the resource to 0 and
// has no scope closes it for its namespace. In files a namespace need not have
// a Namespace object, so a resource is still reported, for no namespace in
// particular, when none is declared or an object sits in one that is not.
func checkKubeVirtPassthrough(c *scanInput) []hit {
	tenants, undeclared := passthroughTenants(c)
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
				c.sc.unknown("who can request %s: KubeVirt newer than 1.10, or of an unread version, may deny it to pods", plain(gpu.resource))
				continue
			}
			var open []string
			for _, ns := range tenants {
				if c.sc.stopped() {
					return nil
				}
				if n, ok := unscopedQuotaLimits(ns, ix)["requests."+gpu.resource]; !ok || n != 0 {
					open = append(open, ns)
				}
			}
			who := "a pod"
			switch {
			case len(open) == 1:
				who = "pods in 1 tenant namespace (" + open[0] + ")"
			case len(open) > 1:
				who = fmt.Sprintf("pods in %d tenant namespaces (%s)", len(open), shortList(open))
			case c.sc.fromCluster || len(tenants) > 0 && !undeclared:
				continue
			}
			out = append(out, hit{res: kv, clusterWide: true, key: gpu.resource,
				message: fmt.Sprintf("%s can request the passthrough GPU %s and get the device without a virtual machine: %s", who, plain(gpu.resource), why)})
		}
	}
	return out
}
