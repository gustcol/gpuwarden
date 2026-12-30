// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

// The NVIDIA vGPU Manager is the driver of a KVM host that splits its GPUs
// between virtual machines. It has the module name and the number range of the
// ordinary driver but other fixed versions, so it is told apart by /sys and
// never by its number. None of this has been tried on a real vGPU host.

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/advisory"
)

const (
	vgpuUnread = "node runs the NVIDIA vGPU Manager and /sys/module/nvidia/version could not be read"
	// Only the manager's build has this module. NVIDIA's guide checks an
	// install with it:
	// https://docs.nvidia.com/vgpu/latest/grid-vgpu-user-guide/installing-configuring-grid-vgpu.html
	vgpuModule = "sys/module/nvidia_vgpu_vfio"
)

// vgpuLoaded says whether the loaded NVIDIA driver is the vGPU Manager. An
// error means that the module could not be looked for and the virtual
// functions do not say so either. With the module known to be absent, a PCI
// bus that can't be read is not an error.
func (h *host) vgpuLoaded() (bool, error) {
	info, err := h.stat("sys/module")
	switch {
	case missing(err):
		return false, nil
	case err == nil && !info.IsDir():
		err = fmt.Errorf("sys/module is not a folder")
	case err == nil:
		_, err = h.stat(vgpuModule)
		if err == nil {
			return true, nil
		}
		if missing(err) {
			err = nil
		}
	}
	if h.nvidiaOnVirtualFunction() {
		return true, nil
	}
	return false, err
}

// nvidiaOnVirtualFunction says whether the nvidia driver holds an SR-IOV
// virtual function of an NVIDIA device. The ordinary driver refuses one:
// https://github.com/NVIDIA/open-gpu-kernel-modules/blob/580.178.04/kernel-open/nvidia/nv-pci.c
func (h *host) nvidiaOnVirtualFunction() bool {
	const dir = "sys/bus/pci/devices"
	names, _ := h.names(dir)
	for _, name := range names {
		device := dir + "/" + name
		vendor, _, err := h.read(device + "/vendor")
		if err != nil || strings.TrimSpace(string(vendor)) != "0x10de" {
			continue
		}
		if _, err := h.stat(device + "/physfn"); err != nil {
			continue
		}
		full, err := h.resolve(device)
		if err != nil {
			continue
		}
		if driver, err := os.Readlink(filepath.Join(full, "driver")); err == nil && filepath.Base(driver) == "nvidia" {
			return true
		}
	}
	return false
}

func (h *host) vgpuManager() Result {
	loaded, err := h.vgpuLoaded()
	switch {
	case err != nil:
		return unknown("/sys/module could not be read")
	case !loaded:
		return Result{State: NotApplicable}
	}
	// The module that is loaded, not the package on disk.
	data, _, err := h.read("sys/module/nvidia/version")
	version := strings.TrimSpace(string(data))
	v, ok := advisory.ParseVersion(version)
	if err != nil || !ok || len(v.Parts) != 3 {
		return unknown(vgpuUnread)
	}
	db, err := advisory.Default()
	if err != nil {
		return unknown("the built-in list of flaws could not be read")
	}
	return judgeVGPUManager(db, version)
}

func judgeVGPUManager(db *advisory.DB, version string) Result {
	r := db.Match(advisory.VGPUManager, version)
	switch r.Status {
	case advisory.Vulnerable:
		flaws, newest := len(r.CVEs()), ""
		for _, s := range r.Sources() {
			newest = max(newest, s)
		}
		noun := "flaws"
		if flaws == 1 {
			noun = "flaw"
		}
		return Result{State: Warning, Message: fmt.Sprintf("node runs NVIDIA vGPU Manager %s, which has %d published %s; fixed in %s (NVIDIA bulletin %s)",
			version, flaws, noun, r.Fixed(), strings.TrimSuffix(path.Base(newest), ".md"))}
	case advisory.NoKnownFlaw:
		checked := ""
		for _, a := range db.Advisories {
			if a.Component == advisory.VGPUManager {
				checked = max(checked, a.Checked)
			}
		}
		return Result{State: OK, Message: fmt.Sprintf("node runs NVIDIA vGPU Manager %s, with no flaw in the built-in list of %s", version, checked)}
	}
	// Not Unknown: a healthy host would never leave that state.
	return Result{State: NotApplicable, Message: "not judged: node runs NVIDIA vGPU Manager " + version +
		", and the newest bulletins do not mention its branch, so this is not a clean result"}
}
