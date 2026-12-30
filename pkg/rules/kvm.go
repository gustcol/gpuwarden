// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"cmp"
	_ "embed"
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformKVM is the platform of a scan made with --libvirt-dir or
// --proxmox-dir.
const PlatformKVM = "kvm"

//go:embed kvm.yaml
var kvmCatalogue []byte

// DefaultKVM returns the rules for saved settings of KVM hosts.
func DefaultKVM() ([]Rule, error) { return Load(kvmCatalogue) }

func init() {
	for check, c := range map[string]struct {
		run     func(*scanInput) []hit
		partial []string
	}{
		"kvm-iommu-group": {checkKVMGroups, []string{model.KindKVMTenants, model.KindKVMIOMMU}},
		"kvm-unconfined": {kvmGuests("unconfined", true, func(g model.KVMGuest) []string { return g.Unconfined },
			"%s runs without SELinux or AppArmor confinement: %s"), []string{model.KindKVMTenants, model.KindKVMConfinement}},
		"kvm-qemu-root": {kvmGuests("root", false, func(g model.KVMGuest) []string { return g.Root },
			"QEMU of %s runs as root: %s"), []string{model.KindKVMUser}},
		"kvm-monitor-tcp": {checkKVMMonitor, []string{model.KindKVMArgs, model.KindKVMMonitor}},
		"kvm-gpu-3d": {kvmGuests("3d", true, func(g model.KVMGuest) []string { return g.Graphics3D },
			"%s has a virtio GPU with 3D acceleration, which QEMU says is only for trusted guests: %s"), []string{model.KindKVMTenants, model.KindKVMArgs, model.KindKVMVideo}},
		"kvm-machine": {kvmGuests("machine", true, func(g model.KVMGuest) []string { return g.Machine },
			"%s is outside what QEMU's security policy covers: %s"), []string{model.KindKVMTenants, model.KindKVMArgs, model.KindKVMMachine}},
		"kvm-qemu-options": {checkKVMOptions, []string{model.KindKVMArgs}},
		"kvm-remote-display": {kvmGuests("display", false, func(g model.KVMGuest) []string { return g.Display },
			"the remote display of %s listens on all addresses: %s"), []string{model.KindKVMArgs, model.KindKVMDisplay}},
		"kvm-shared-storage": {checkKVMStorage, []string{model.KindKVMTenants, model.KindKVMDisks}},
	} {
		scanChecks[check] = scanCheck{run: c.run}
		checkNeeds[check] = []string{model.KindKVMData}
		checkPartial[check] = append([]string{model.KindKVMInput}, c.partial...)
	}
}

func kvmVMName(vm model.KVMVM) string {
	out := "VM " + vm.ID
	if vm.Name != "" {
		out += " (" + vm.Name + ")"
	}
	if vm.Tenant != "" {
		out += " of tenant " + vm.Label
	}
	return out
}

func kvmGuest(r model.Resource) (model.KVMGuest, bool) {
	g, ok := model.Map(r, "spec")["guest"].(model.KVMGuest)
	return g, ok && r.Kind() == model.KindKVMGuest
}

// kvmGuests makes a check that reports one list of reasons of each VM.
// tenantOnly leaves out the VMs listed as infrastructure; a VM that is in no
// list is judged like a tenant's.
func kvmGuests(key string, tenantOnly bool, reasons func(model.KVMGuest) []string, format string) func(*scanInput) []hit {
	return func(c *scanInput) []hit {
		var out []hit
		for _, r := range c.all {
			g, ok := kvmGuest(r)
			if !ok || tenantOnly && g.Infra || len(reasons(g)) == 0 {
				continue
			}
			why := slices.Sorted(slices.Values(reasons(g)))
			out = append(out, hit{res: r, key: key, message: fmt.Sprintf(format, kvmVMName(g.KVMVM), strings.Join(why, "; "))})
		}
		return out
	}
}

// checkKVMMonitor (GPW-404). A monitor on a loopback address is rated lower:
// only the host itself reaches it. The two have their own keys, so an accepted
// finding does not hide a monitor that is later opened to the network.
func checkKVMMonitor(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		g, ok := kvmGuest(r)
		if !ok {
			continue
		}
		switch {
		case len(g.Monitor) > 0:
			why := slices.Sorted(slices.Values(g.Monitor))
			out = append(out, hit{res: r, key: "monitor network", message: fmt.Sprintf(
				"the QEMU monitor of %s is open to the network: %s", kvmVMName(g.KVMVM), strings.Join(why, "; "))})
		case len(g.MonitorLocal) > 0:
			why := slices.Sorted(slices.Values(g.MonitorLocal))
			out = append(out, hit{res: r, severity: "high", key: "monitor loopback", message: fmt.Sprintf(
				"the QEMU monitor of %s listens on TCP on a loopback address, so anything that can connect there on the host controls the VM: %s",
				kvmVMName(g.KVMVM), strings.Join(why, "; "))})
		}
	}
	return out
}

// checkKVMOptions (GPW-407): options that go around the manager. What they set
// raises the severity, and is part of the key: a new option is a new finding.
func checkKVMOptions(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		g, ok := kvmGuest(r)
		if !ok || len(g.Options) == 0 {
			continue
		}
		why := strings.Join(slices.Sorted(slices.Values(g.Options)), "; ")
		out = append(out, hit{res: r, severity: g.OptionsSeverity, key: "options " + cmp.Or(g.OptionsSeverity, "low") + " " + why, message: fmt.Sprintf(
			"%s gets QEMU options that go around the checks of its manager: %s", kvmVMName(g.KVMVM), why)})
	}
	return out
}

// kvmSharers says which tenants use something and with what. VMs that are
// infrastructure or in no list are not tenants here.
func kvmSharers(r model.Resource) (tenants int, shown, key string) {
	uses, _ := model.Map(r, "spec")["uses"].([]model.KVMUse)
	say := map[string][]string{}
	ids := map[string][]string{}
	for _, u := range uses {
		if u.Tenant == "" {
			continue
		}
		say[u.Tenant] = append(say[u.Tenant], fmt.Sprintf("VM %s %s", u.ID, u.Where))
		ids[u.Tenant] = append(ids[u.Tenant], u.ID+" "+u.Where)
	}
	labels := map[string]string{}
	for _, u := range uses {
		labels[u.Tenant] = u.Label
	}
	names := make([]string, 0, len(say))
	for name := range say {
		names = append(names, name)
	}
	slices.Sort(names)
	var parts, keys []string
	for _, name := range names {
		list := slices.Compact(slices.Sorted(slices.Values(say[name])))
		if len(list) > 4 {
			list = append(list[:4:4], fmt.Sprintf("%d more", len(list)-4))
		}
		parts = append(parts, fmt.Sprintf("%s (%s)", labels[name], strings.Join(list, ", ")))
		keys = append(keys, fmt.Sprintf("%q %s", name, strings.Join(slices.Compact(slices.Sorted(slices.Values(ids[name]))), ",")))
	}
	if len(parts) > 8 {
		parts = append(parts[:8], fmt.Sprintf("%d more", len(parts)-8))
	}
	return len(names), strings.Join(parts, "; "), strings.Join(keys, "; ")
}

// checkKVMGroups (GPW-401): the devices of one IOMMU group can't be kept
// apart from each other.
func checkKVMGroups(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		if r.Kind() != model.KindKVMIOMMUGroup {
			continue
		}
		if n, shown, key := kvmSharers(r); n > 1 {
			out = append(out, hit{res: r, key: "group " + key, message: fmt.Sprintf(
				"the IOMMU group of %s holds devices set up for VMs of %d tenants: %s. The IOMMU can't keep the devices of one group apart", r.Name(), n, shown)})
		}
	}
	return out
}

// checkKVMStorage (GPW-409): what one tenant writes, another reads.
func checkKVMStorage(c *scanInput) []hit {
	var out []hit
	for _, r := range c.all {
		if r.Kind() != model.KindKVMStorage {
			continue
		}
		uses, _ := model.Map(r, "spec")["uses"].([]model.KVMUse)
		if !slices.ContainsFunc(uses, func(u model.KVMUse) bool { return u.Writable }) {
			continue
		}
		if n, shown, key := kvmSharers(r); n > 1 {
			out = append(out, hit{res: r, key: "storage " + key, message: fmt.Sprintf(
				"VMs of %d tenants use one disk or folder that can be written: %s", n, shown)})
		}
	}
	return out
}

// kvmInfraShare reports whether infrastructure and a tenant share something
// that one of them writes.
func kvmInfraShare(r model.Resource) bool {
	uses, _ := model.Map(r, "spec")["uses"].([]model.KVMUse)
	return slices.ContainsFunc(uses, func(u model.KVMUse) bool { return u.Writable }) &&
		slices.ContainsFunc(uses, func(u model.KVMUse) bool { return u.Infra }) &&
		slices.ContainsFunc(uses, func(u model.KVMUse) bool { return u.Tenant != "" })
}

// KVMNotes says what the rules leave open on this host. None of it makes the
// scan incomplete.
func KVMNotes(rs []Rule, resources []model.Resource) []Skip {
	var out []Skip
	note := func(check, detail string) {
		for _, r := range rs {
			if r.Check == check {
				out = append(out, Skip{RuleID: r.ID, Reason: SkipNotCovered, Partial: true, Detail: detail})
			}
		}
	}
	for _, r := range resources {
		if r.Kind() == model.KindKVMStorage && kvmInfraShare(r) {
			note("kvm-shared-storage", "a disk or folder that can be written is used by an infrastructure VM and a tenant VM, which is not judged")
			break
		}
	}
	for _, r := range resources {
		if r.Kind() != model.KindKVMHost {
			continue
		}
		spec := model.Map(r, "spec")
		if spec["proxmox"] == true {
			note("kvm-qemu-root", "Proxmox VE starts QEMU as root on every VM, so this is said once for the host and not reported per VM")
			note("kvm-unconfined", "the configuration of Proxmox VE says nothing about SELinux or AppArmor confinement of a VM, so this rule judges libvirt only")
		}
		if n := specInt(r, "unused"); n > 0 && spec["listed"] != true {
			for _, rule := range rs {
				note(rule.Check, fmt.Sprintf("%d tenant entries of tenants.yaml match no VM in the folder: check that every VM of this host was saved, or add vms.txt", n))
			}
		}
		if n := specInt(r, "mediated"); n > 0 {
			note("kvm-iommu-group", fmt.Sprintf("%d mediated devices (mdev, such as vGPU) are shares of a card: how the driver keeps them apart is not judged", n))
		}
		if n := specInt(r, "mappedFolders"); n > 0 {
			note("kvm-shared-storage", "virtiofs folders are compared by their mapping ID; the paths behind the mappings are not read")
		}
		if n := specInt(r, "sharedMemory"); n > 0 {
			note("kvm-shared-storage", fmt.Sprintf("%d shared memory devices: who shares memory with whom is not judged", n))
		}
	}
	return out
}
