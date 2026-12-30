// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// pciInGroup adds a PCI device in an IOMMU group whose default is a DMA
// domain.
func (n *node) pciInGroup(addr, class, driver, group string) {
	n.pci(addr, "0x10de", class, driver)
	n.file("sys/kernel/iommu_groups/"+group+"/type", "DMA\n", 0o444)
	n.link("sys/devices/pci0000:00/"+addr+"/iommu_group", "../../../kernel/iommu_groups/"+group)
}

// The two cases of a host that passes GPUs to virtual machines: nvidia-smi
// can't see them there, so nobody passes its output.
func TestIOMMUTwoPassthroughGPUsInOneGroup(t *testing.T) {
	for name, file := range map[string]bool{"without a memory file": false, "with one": true} {
		t.Run(name, func(t *testing.T) {
			n, opt := gpuNode(t, 0, gpuMemoryHeader)
			if !file {
				opt.GPUMemoryFile = ""
			}
			n.pciInGroup("0000:41:00.0", "0x030200", "vfio-pci", "7")
			n.pciInGroup("0000:42:00.0", "0x030200", "vfio-pci", "7")
			says(t, Run(opt), "gpu-iommu", Warning, "IOMMU group 7", "same virtual machine")
		})
	}
}

// What shares a group with a GPU without being one, what is not passed on, and
// what can't be read.
func TestIOMMUPassthrough(t *testing.T) {
	const gpu, audio, usb, bridge = "0x030200", "0x040300", "0x0c0330", "0x060400"
	type device struct{ addr, class, driver, group string }
	for name, c := range map[string]struct {
		file    bool
		devices []device
		change  func(n *node)
		state   State
		says    string
	}{
		"own groups": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}, {"0000:42:00.0", gpu, "vfio-pci", "2"}}, nil,
			OK, "every NVIDIA GPU bound to VFIO, and no two of them in one IOMMU group"},
		"the other functions and a bridge": {false, []device{{"0000:40:00.0", bridge, "pcieport", "1"}, {"0000:41:00.0", gpu, "vfio-pci", "1"},
			{"0000:41:00.1", audio, "vfio-pci", "1"}, {"0000:41:00.2", usb, "vfio-pci", "1"}}, nil, OK, "no two of them"},
		"two display functions of one GPU": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}, {"0000:41:00.1", gpu, "vfio-pci", "1"}}, nil,
			OK, ""},
		"two virtual functions": {false, []device{{"0000:41:00.0", gpu, "nvidia", "2"}, {"0000:41:00.4", gpu, "vfio-pci", "1"}, {"0000:41:00.5", gpu, "vfio-pci", "1"}},
			func(n *node) {
				n.link("sys/devices/pci0000:00/0000:41:00.4/physfn", "../0000:41:00.0")
				n.link("sys/devices/pci0000:00/0000:41:00.5/physfn", "../0000:41:00.0")
			}, Warning, "IOMMU group 1 holds 2"},
		"a variant driver": {false, []device{{"0000:41:00.0", gpu, "nvgrace_gpu_vfio_pci", "1"}, {"0000:42:00.0", gpu, "vfio-pci", "1"}}, nil,
			Warning, "IOMMU group 1"},
		"one passed on, one of the host, without a file": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}, {"0000:42:00.0", gpu, "nvidia", "1"}},
			nil, OK, "the other NVIDIA GPUs (1) are judged only with --gpu-memory-file"},
		"a group shared with a GPU of the host": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}, {"0000:42:00.0", gpu, "nvidia", "1"}},
			nil, OK, "2 NVIDIA GPUs are in an IOMMU group with another GPU"},
		"a host GPU whose group can't be read": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}, {"0000:42:00.0", gpu, "nvidia", ""}},
			func(n *node) { n.link("sys/devices/pci0000:00/0000:42:00.0/iommu_group", "iommu_group") }, OK, "no two of them"},
		"no passthrough GPU": {false, []device{{"0000:41:00.0", gpu, "nvidia", "1"}}, nil, NotApplicable, "no NVIDIA GPU is bound to VFIO"},
		"no GPU": {false, nil, func(n *node) { n.pci("0000:01:00.0", "0x15b3", "0x020000", "mlx5_core") },
			NotApplicable, "no NVIDIA GPU was found"},
		"no group": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", ""}}, nil,
			Warning, "1 of 1 NVIDIA GPUs bound to VFIO have no IOMMU group"},
		"a driver that can't be read": {false, []device{{"0000:41:00.0", gpu, "", "1"}},
			func(n *node) { n.file("sys/devices/pci0000:00/0000:41:00.0/driver", "vfio-pci", 0o444) }, Unknown, "can't be read"},
		"a class that can't be read": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}},
			func(n *node) {
				n.file("sys/devices/pci0000:00/0000:42:00.0/vendor", "0x10de\n", 0o444)
				n.link("sys/bus/pci/devices/0000:42:00.0", "../../../devices/pci0000:00/0000:42:00.0")
			}, Unknown, "can't be read"},
		"a group name that can't be read": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}},
			func(n *node) { n.mkdir("sys/kernel/iommu_groups/1/name") }, Unknown, "can't be read"},
		"one unread beside a shared group": {false, []device{{"0000:41:00.0", gpu, "vfio-pci", "1"}, {"0000:42:00.0", gpu, "vfio-pci", "1"},
			{"0000:43:00.0", gpu, "", "2"}}, func(n *node) { n.file("sys/devices/pci0000:00/0000:43:00.0/driver", "x", 0o444) },
			Warning, "IOMMU group 1"},
	} {
		t.Run(name, func(t *testing.T) {
			n, opt := gpuNode(t, 0, gpuMemoryHeader)
			if !c.file {
				opt.GPUMemoryFile = ""
			}
			for _, d := range c.devices {
				if d.group == "" {
					n.pci(d.addr, "0x10de", d.class, d.driver)
					continue
				}
				n.pciInGroup(d.addr, d.class, d.driver, d.group)
			}
			if c.change != nil {
				c.change(n)
			}
			says(t, Run(opt), "gpu-iommu", c.state, c.says)
		})
	}
}

// Many shared groups are cut to four, and the rest are counted.
func TestIOMMUManySharedGroups(t *testing.T) {
	n, opt := gpuNode(t, 0, gpuMemoryHeader)
	opt.GPUMemoryFile = ""
	for i := range 12 {
		n.pciInGroup(fmt.Sprintf("0000:%02x:00.0", 0x40+i), "0x030200", "vfio-pci", strconv.Itoa(1+i/2))
	}
	says(t, Run(opt), "gpu-iommu", Warning, "IOMMU group 1 holds 2", "IOMMU group 4 holds 2", "and 2 more such groups")
}

// Without /sys nobody looked at a PCI bus, whatever /dev holds.
func TestIOMMUNoSys(t *testing.T) {
	for _, file := range []bool{false, true} {
		n, opt := gpuNode(t, 1, gpuMemoryHeader)
		if !file {
			opt.GPUMemoryFile = ""
		}
		n.mkdir("sys")
		says(t, Run(opt), "gpu-iommu", NotApplicable, "/sys/bus/pci/devices is not there")
	}
}

// Two display functions of one GPU are not two GPUs that share a group.
func TestIOMMUOneGPUIsNotShared(t *testing.T) {
	for _, driver := range []string{"vfio-pci", "nvidia"} {
		n, opt := gpuNode(t, 0, gpuMemoryHeader)
		opt.GPUMemoryFile = ""
		n.pciInGroup("0000:41:00.0", "0x030000", "vfio-pci", "1")
		n.pciInGroup("0000:42:00.0", "0x030000", driver, "2")
		n.pciInGroup("0000:42:00.1", "0x030200", driver, "2")
		if m := result(t, Run(opt), "gpu-iommu").Message; strings.Contains(m, "with another GPU") {
			t.Errorf("%s: %q", driver, m)
		}
	}
}

// A device that is removed while /sys is read is not one that can't be read.
func TestPCIDeviceRemovedWhileRead(t *testing.T) {
	n, opt := gpuNode(t, 0, gpuMemoryHeader)
	h := &host{opt: opt}
	const at = "sys/bus/pci/devices/0000:41:00.0"
	for _, c := range []struct {
		name    string
		reads   []bool
		remove  string
		removed bool
		calls   int
	}{
		{"read", []bool{true}, "", false, 1},
		{"back on the second look", []bool{false, true}, "", false, 2},
		{"never readable", []bool{false, false}, "", false, 2},
		{"the entry is gone", []bool{false}, at, true, 1},
		{"gone after a read", []bool{true}, at, true, 1},
		{"a link into nothing", []bool{false, false}, "sys/devices/pci0000:00/0000:41:00.0", false, 2},
	} {
		n.pci("0000:41:00.0", "0x10de", "0x030200", "nvidia")
		calls := 0
		removed := h.look(at, func() bool {
			calls++
			if c.remove != "" {
				if err := os.RemoveAll(n.path(c.remove)); err != nil {
					t.Fatal(err)
				}
			}
			return c.reads[calls-1]
		})
		if removed != c.removed || calls != c.calls {
			t.Errorf("%s: removed %v after %d reads, want %v after %d", c.name, removed, calls, c.removed, c.calls)
		}
		if err := os.RemoveAll(n.path("sys")); err != nil {
			t.Fatal(err)
		}
	}
}

// A GPU that looks like it has no group may be going away and coming back, so
// it is looked at once more.
func TestIOMMUSecondLook(t *testing.T) {
	n, opt := gpuNode(t, 0, gpuMemoryHeader)
	opt.GPUMemoryFile = ""
	n.pciInGroup("0000:41:00.0", "0x030200", "vfio-pci", "1")
	read := iommuRead
	t.Cleanup(func() { iommuRead = read })
	looks := 0
	iommuRead = func(h *host, at string, every bool) iommuDevice {
		if looks++; looks == 1 {
			return iommuDevice{setting: iommuOff, judged: true}
		}
		return read(h, at, every)
	}
	says(t, Run(opt), "gpu-iommu", OK)
	if looks != 2 {
		t.Errorf("%d looks, want 2", looks)
	}
}
