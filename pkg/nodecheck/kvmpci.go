// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"encoding/binary"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// The ACS bits and capability IDs of
// https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/pci_regs.h
const (
	pciExpressCap = 0x10
	acsExtCap     = 0x0d
	rootPort      = 0x4
	downstream    = 0x6
)

// acsNeeded are the protections Linux asks for before it gives a device an
// IOMMU group of its own (REQ_ACS_FLAGS in drivers/iommu/iommu.c).
var acsNeeded = []struct {
	bit  uint16
	name string
}{
	{0x01, "source validation"},
	{0x04, "request redirect"},
	{0x08, "completion redirect"},
	{0x10, "upstream forwarding"},
}

var bdfRe = regexp.MustCompile(`^[0-9a-f]{4,}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

// bridge is what the configuration space of a PCI bridge says about ACS.
type bridge struct {
	// port is false for what is not a root or downstream port, which has no
	// ACS to turn off.
	port, acs bool
	// down says that the port is one of a switch.
	down bool
	// short says that the part with the answer was not given, and broken that
	// what was given does not read as configuration space.
	short, broken bool
	off           []string
}

// Most capabilities that fit in each part of configuration space, so that a
// list that loops ends.
const (
	maxCaps    = (256 - 64) / 4
	maxExtCaps = (4096 - 256) / 4
)

// parseBridge reads the first bytes of configuration space as /sys gives them:
// 64 bytes without CAP_SYS_ADMIN, else 256, or 4096 with the extended part.
// spt says that the port is one of the Intel chipset ports whose ACS registers
// are 32 bits wide (pci_quirk_intel_spt_pch_acs in drivers/pci/quirks.c).
func parseBridge(c []byte, spt bool) (b bridge) {
	if len(c) < 256 {
		b.short = true
		return b
	}
	// All ones is what a device that does not answer reads as. A bridge
	// without a capability list is not expected above a GPU.
	pos := int(c[0x34] &^ 3)
	if binary.LittleEndian.Uint32(c) == 0xffffffff || binary.LittleEndian.Uint16(c[0x06:])&0x10 == 0 || pos == 0 {
		b.broken = true
		return b
	}
	for n := 0; pos != 0; n++ {
		if n >= maxCaps || pos < 0x40 {
			b.broken = true
			return b
		}
		if c[pos] == pciExpressCap {
			kind := (c[pos+2] >> 4) & 0xf
			b.down = kind == downstream
			b.port = b.down || kind == rootPort
			break
		}
		pos = int(c[pos+1] &^ 3)
	}
	if !b.port {
		return b
	}
	if len(c) <= 256 {
		// The extended capabilities, where ACS is, were not given.
		b.short = true
		return b
	}
	for pos, n := 0x100, 0; pos != 0; n++ {
		if n >= maxExtCaps || pos < 0x100 || pos+4 > len(c) {
			b.broken = true
			return b
		}
		header := binary.LittleEndian.Uint32(c[pos:])
		if header == 0 && pos == 0x100 {
			return b // no extended capability at all
		}
		if header == 0 || header == 0xffffffff {
			b.broken = true
			return b
		}
		if header&0xffff == acsExtCap {
			control := pos + 6
			if spt {
				control = pos + 8
			}
			if control+2 > len(c) {
				b.broken = true
				return b
			}
			b.acs = true
			have := binary.LittleEndian.Uint16(c[pos+4:])
			ctrl := binary.LittleEndian.Uint16(c[control:])
			for _, p := range acsNeeded {
				// What a port does not implement can't be turned off.
				if have&p.bit != 0 && ctrl&p.bit == 0 {
					b.off = append(b.off, p.name)
				}
			}
			break
		}
		pos = int(header>>20) & 0xffc
	}
	return b
}

func sptPort(vendor, device string) bool {
	if vendor != "0x8086" {
		return false
	}
	var id uint16
	if _, err := fmt.Sscanf(device, "0x%x", &id); err != nil {
		return false
	}
	return id >= 0xa110 && id <= 0xa11f || id >= 0xa167 && id <= 0xa16a ||
		id >= 0xa290 && id <= 0xa29f || id >= 0xa2e7 && id <= 0xa2ee || id >= 0x9d10 && id <= 0x9d1b
}

// guestPCI answers for a check of the PCI bus where it is not the node's own.
func (h *host) guestPCI() *Result {
	f, early := h.ccState()
	switch {
	case early != nil:
		return early
	case f.flags["hypervisor"]:
		return &Result{State: NotApplicable, Message: "not judged: in a virtual machine the PCI bus and its resets are what the host shows"}
	}
	return nil
}

func noPassthrough(unread bool) Result {
	if unread {
		return unknown("a PCI device could not be read, so a GPU bound to VFIO may be missed")
	}
	return Result{State: NotApplicable, Message: "not looked at: no NVIDIA GPU is bound to VFIO"}
}

// besides looks at the devices below the other ports of the switch that a
// port belongs to. ok is false where the switch or a group could not be read.
func (h *host) besides(port, group string) (devices, apart int, ok bool) {
	up := filepath.Dir(port)
	if !bdfRe.MatchString(filepath.Base(up)) {
		return 0, 0, false
	}
	ok = true
	list := func(dir string, visit func(child string)) {
		cut, err := h.eachName(dir, func(name string) bool {
			if bdfRe.MatchString(name) {
				visit(filepath.Join(dir, name))
			}
			return false
		})
		ok = ok && !cut && err == nil
	}
	var below func(dir string)
	below = func(dir string) {
		list(dir, func(child string) {
			devices++
			if g, err := h.opt.readLink(filepath.Join(child, "iommu_group")); err != nil {
				ok = false
			} else if filepath.Base(g) != group {
				apart++
			}
			below(child)
		})
	}
	list(up, func(other string) {
		if other != port {
			below(other)
		}
	})
	return devices, apart, ok
}

// kvmACS looks at the PCIe ports above the GPUs passed to virtual machines.
// Linux makes the IOMMU groups when it finds the devices, so ACS turned off
// after that leaves the groups as they were.
func (h *host) kvmACS() Result {
	gpus, unread := h.passthroughGPUs()
	if len(gpus) == 0 {
		return noPassthrough(unread)
	}
	if early := h.guestPCI(); early != nil {
		return *early
	}
	ports := map[string]bridge{}
	// Switch ports without ACS: those with a device beside them in another
	// group, and those where all of them share the GPU's group.
	apart, shared := map[string]bool{}, map[string]bool{}
	ungrouped, noGroup := false, false
	for _, at := range gpus {
		full, err := h.resolve(at)
		if err != nil {
			unread = true
			continue
		}
		link, err := h.opt.readLink(filepath.Join(full, "iommu_group"))
		// A GPU with no group at all, as without an IOMMU, is for gpu-iommu.
		group, none := "", missing(err)
		if err == nil {
			group = filepath.Base(link)
		}
		for dir := filepath.Dir(full); bdfRe.MatchString(filepath.Base(dir)); dir = filepath.Dir(dir) {
			name := filepath.Base(dir)
			b, seen := ports[name]
			if !seen {
				b = readBridge(dir)
				ports[name] = b
			}
			if !b.down || b.acs || b.short || b.broken {
				continue
			}
			if none {
				noGroup = true
				continue
			}
			devices, others, ok := h.besides(dir, group)
			switch {
			case group != "" && others > 0: // a finding outranks what was not read
				apart[name] = true
			case group == "" || !ok:
				ungrouped = true
			case devices > 0:
				shared[name] = true
			}
		}
	}
	names := make([]string, 0, len(ports))
	for name := range ports {
		names = append(names, name)
	}
	slices.Sort(names)
	var off []string
	judged, without, short, broken := 0, 0, 0, 0
	for _, name := range names {
		switch b := ports[name]; {
		case b.short:
			short++
		case b.broken:
			broken++
		case !b.port:
		case !b.acs:
			if !apart[name] && !shared[name] {
				without++
			}
		default:
			judged++
			if len(b.off) > 0 {
				off = append(off, name+" ("+strings.Join(b.off, ", ")+")")
			}
		}
	}
	notes := ""
	if without > 0 {
		notes = fmt.Sprintf("; %d ports above the GPUs have no ACS and are not judged", without)
	}
	for name := range apart {
		delete(shared, name)
	}
	if len(shared) > 0 {
		notes += fmt.Sprintf("; %d switch ports above the GPUs have no ACS, and the devices beside them share the GPU's IOMMU group, see gpu-iommu", len(shared))
	}
	if noGroup {
		notes += "; a GPU below a switch port without ACS has no IOMMU group, see gpu-iommu"
	}
	var found []string
	if len(off) > 0 {
		found = append(found, "ACS is off on the PCIe port "+firstFour(off)+
			" above a GPU passed to a virtual machine, so devices below it may reach each other without the IOMMU. The IOMMU groups do not show a change made after start")
	}
	if len(apart) > 0 {
		found = append(found, "no ACS on the PCIe switch port "+firstFour(slices.Sorted(maps.Keys(apart)))+
			" above a GPU passed to a virtual machine, and a device below another port of the same switch is in another IOMMU group: Linux can give such devices separate groups although nothing on the switch keeps them apart")
	}
	switch {
	case len(found) > 0:
		return Result{State: Warning, Message: strings.Join(found, "; ") + ". Who the devices belong to was not checked" + notes}
	case short > 0:
		return unknown(fmt.Sprintf("not judged, needs root: the configuration space of %d bridges above a passthrough GPU was not given in full", short))
	case broken > 0:
		return unknown(fmt.Sprintf("not judged: the configuration space of %d bridges above a passthrough GPU could not be read", broken))
	case ungrouped:
		return unknown("not judged: a switch port above a passthrough GPU has no ACS, and the IOMMU group of the GPU or of the devices beside the port could not be read")
	case unread:
		return unknown("a PCI device could not be read")
	case judged == 0:
		return Result{State: NotApplicable, Message: "no PCIe port with ACS is above a passthrough GPU" + notes}
	}
	return Result{State: OK, Message: fmt.Sprintf("ACS is on for the %d PCIe ports with it above the passthrough GPUs; settings in the GPUs and switches were not checked", judged) + notes}
}

func firstFour(names []string) string {
	if len(names) > 4 {
		names = append(names[:4:4], fmt.Sprintf("and %d more", len(names)-4))
	}
	return strings.Join(names, ", ")
}

func readBridge(dir string) bridge {
	data, _, err := readFile(filepath.Join(dir, "config"))
	if err != nil {
		return bridge{broken: true}
	}
	vendor, _, _ := readFile(filepath.Join(dir, "vendor"))
	device, _, _ := readFile(filepath.Join(dir, "device"))
	return parseBridge(data, sptPort(strings.TrimSpace(string(vendor)), strings.TrimSpace(string(device))))
}

// kvmGPUReset looks for a passthrough GPU that Linux cannot reset on its own.
// https://github.com/torvalds/linux/blob/v6.18/Documentation/ABI/testing/sysfs-bus-pci
func (h *host) kvmGPUReset() Result {
	gpus, unread := h.passthroughGPUs()
	if len(gpus) == 0 {
		return noPassthrough(unread)
	}
	if early := h.guestPCI(); early != nil {
		return *early
	}
	var none []string
	for _, at := range gpus {
		data, _, err := h.read(at + "/reset_method")
		switch {
		case err == nil && strings.TrimSpace(string(data)) != "":
		case err == nil:
			none = append(none, filepath.Base(at))
		case !missing(err):
			unread = true
		default:
			// Kernels before 5.15 have the reset file but no reset_method.
			if _, err := h.stat(at + "/reset"); missing(err) {
				none = append(none, filepath.Base(at))
			} else if err != nil {
				unread = true
			}
		}
	}
	slices.Sort(none)
	switch {
	case len(none) > 0:
		count := len(none)
		if count > 4 {
			none = append(none[:4], fmt.Sprintf("and %d more", count-4))
		}
		return Result{State: Warning, Message: "Linux has no way to reset the passthrough GPU " + strings.Join(none, ", ") +
			" on its own, so it may keep its state from one virtual machine to the next. A reset of its whole bus may still work and was not checked"}
	case unread:
		return unknown("the reset methods of a passthrough GPU could not be read")
	}
	return Result{State: OK, Message: "every passthrough GPU has a reset method; this does not show that its memory is cleared"}
}
