// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"os"
	"strings"
	"testing"
)

const (
	vgpuID = "vgpu-manager"
	nvVF   = "0000:41:00.4"
)

// vgpuHost is a made up node with the manager's VFIO module and a version.
func vgpuHost(t *testing.T, version string) *node {
	t.Helper()
	n := newNode(t)
	n.mkdir("sys/module/nvidia_vgpu_vfio")
	n.file("sys/module/nvidia/version", version+"\n", 0o444)
	return n
}

func (n *node) vf(addr, vendor, driver string) {
	n.mkdir("sys/devices/pci0000:00/0000:41:00.0")
	n.pci(addr, vendor, "0x030200", driver)
	n.link("sys/devices/pci0000:00/"+addr+"/physfn", "../0000:41:00.0")
}

func (n *node) driverVersion(version string) {
	n.file("sys/module/nvidia/version", version+"\n", 0o444)
}

func TestVGPUManagerVersions(t *testing.T) {
	for name, c := range map[string]struct {
		version string
		state   State
		says    string
	}{
		"old": {"580.159.01", Warning,
			"node runs NVIDIA vGPU Manager 580.159.01, which has 48 published flaws; fixed in 580.178.05 (NVIDIA bulletin 5861)"},
		"fixed":            {"580.178.05", OK, "with no flaw in the built-in list of 2026-12-30"},
		"newer than fixes": {"595.112.08", OK, "595.112.08"},
		"uncovered":        {"570.211.01", NotApplicable, "not a clean result"},
		"empty":            {"", Unknown, "could not be read"},
		"garbage":          {"custom", Unknown, "could not be read"},
		"two numbers":      {"582.51", Unknown, "could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			says(t, Run(vgpuHost(t, c.version).options()), vgpuID, c.state, c.says)
		})
	}
	t.Run("no version file", func(t *testing.T) {
		n := newNode(t)
		n.mkdir("sys/module/nvidia_vgpu_vfio")
		says(t, Run(n.options()), vgpuID, Unknown, "could not be read")
	})
	t.Run("MIG backed", func(t *testing.T) {
		n := vgpuHost(t, "580.159.01")
		n.file("proc/driver/nvidia/capabilities/gpu0/mig/gi1/access", "DeviceFileMinor: 12\n", 0o444)
		n.vf(nvVF, "0x10de", "nvidia")
		says(t, Run(n.options()), vgpuID, Warning, "580.159.01")
	})
}

// The ordinary driver shares the number range, so without a sign of the
// manager no number is judged.
func TestVGPUManagerSigns(t *testing.T) {
	for name, c := range map[string]struct {
		build func(*node)
		state State
	}{
		"virtual function on nvidia": {func(n *node) {
			n.driverVersion("580.159.01")
			n.vf(nvVF, "0x10de", "nvidia")
		}, Warning},
		"ordinary host": {func(n *node) {
			n.driverVersion("595.91.04")
			n.pci("0000:41:00.0", "0x10de", "0x030200", "nvidia")
		}, NotApplicable},
		"old ordinary host": {func(n *node) {
			n.driverVersion("580.105.08")
			n.pci("0000:41:00.0", "0x10de", "0x030200", "nvidia")
		}, NotApplicable},
		"virtual functions on VFIO": {func(n *node) { n.vf(nvVF, "0x10de", "vfio-pci") }, NotApplicable},
		"virtual functions unbound": {func(n *node) { n.vf(nvVF, "0x10de", "") }, NotApplicable},
		"a VFIO variant driver": {func(n *node) {
			n.driverVersion("580.159.01")
			n.vf(nvVF, "0x10de", "nvgrace_gpu_vfio_pci")
		}, NotApplicable},
		"network card": {func(n *node) { n.vf("0000:81:00.2", "0x15b3", "mlx5_core") }, NotApplicable},
		"Intel mdev host": {func(n *node) {
			n.mkdir("sys/bus/mdev/devices")
			n.pci("0000:00:02.0", "0x8086", "0x030000", "i915")
		}, NotApplicable},
		"every GPU on VFIO": {func(n *node) {
			n.pci("0000:41:00.0", "0x10de", "0x030200", "vfio-pci")
			n.pci("0000:42:00.0", "0x10de", "0x030200", "vfio-pci")
		}, NotApplicable},
		"no sys/module": {func(n *node) { n.remove("sys/module") }, NotApplicable},
		"sys/module loops": {func(n *node) {
			n.remove("sys/module")
			n.link("sys/module", "module")
		}, Unknown},
		"sys/module is a file": {func(n *node) {
			n.remove("sys/module")
			n.file("sys/module", "", 0o444)
		}, Unknown},
		"module entry loops": {func(n *node) {
			n.link("sys/module/nvidia_vgpu_vfio", "nvidia_vgpu_vfio")
		}, Unknown},
		"the other sign answers": {func(n *node) {
			n.link("sys/module/nvidia_vgpu_vfio", "nvidia_vgpu_vfio")
			n.driverVersion("580.159.01")
			n.vf(nvVF, "0x10de", "nvidia")
		}, Warning},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			c.build(n)
			says(t, Run(n.options()), vgpuID, c.state)
		})
	}
}

func TestVGPUManagerKeepsItsPlace(t *testing.T) {
	if got := IDs()[22]; got != vgpuID {
		t.Errorf("ID %s in the place of %s: earlier places must not move", got, vgpuID)
	}
	rep := Run(newNode(t).options())
	r := result(t, rep, vgpuID)
	if r.State != NotApplicable || strings.TrimSpace(r.Message) != "" {
		t.Errorf("a node without a sign: %s %q", r.State, r.Message)
	}
}

func (n *node) remove(p string) {
	n.t.Helper()
	if err := os.RemoveAll(n.path(p)); err != nil {
		n.t.Fatal(err)
	}
}
