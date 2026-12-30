// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// addKVMChecks adds the checks of a host that runs virtual machines.
func (h *host) addKVMChecks(fns map[string]func() Result) {
	fns["kvm-acs"] = h.kvmACS
	fns["kvm-gpu-reset"] = h.kvmGPUReset
	fns["kvm-cpu-mitigations"] = h.kvmCPUMitigations
	fns["kvm-vfio-params"] = h.kvmVFIOParams
	fns["kvm-ksm"] = h.kvmKSM
	fns["kvm-libvirt-socket"] = h.kvmLibvirtSocket
	fns["kvm-vfio-device"] = h.kvmVFIODevice
}

// kvmFacts says whether the node runs virtual machines.
type kvmFacts struct {
	// inUse says that the vendor module of KVM has users: a virtual
	// machine, paused ones included, or a program that holds /dev/kvm open.
	inUse bool
	// counted says that the module's reference count was read.
	counted bool
	// running is a process that holds a KVM virtual machine.
	running bool
	// unread is a process that is named like a hypervisor and whose open
	// files could not all be read.
	unread bool
	// cut says that the time ran out before every process was looked at.
	cut bool
	// failed is what could not be read at all.
	failed string
}

// The link of a file that holds a virtual machine:
// https://github.com/torvalds/linux/blob/v6.18/virt/kvm/kvm_main.c
const kvmVMLink = "anon_inode:kvm-vm"

// hypervisorName says whether a process is named like a program that runs
// virtual machines. The name alone never makes a finding: it only says that
// the open files of this process had to be read.
func hypervisorName(comm string) bool {
	switch comm {
	case "qemu-kvm", "kvm", "cloud-hyperviso", "firecracker", "crosvm":
		return true
	}
	return strings.HasPrefix(comm, "qemu-system-")
}

// moduleUsers reads the reference count of kvm_intel and kvm_amd, which every
// user can read. /dev/kvm, each virtual machine and each virtual CPU hold a
// reference for as long as they are open (kvm_init in virt/kvm/kvm_main.c, and
// show_refcnt in kernel/module/main.c). KVM that is built into the kernel has
// no count.
func (h *host) moduleUsers() (inUse, counted bool) {
	all := true
	for _, module := range []string{"kvm_intel", "kvm_amd"} {
		data, _, err := h.read("sys/module/" + module + "/refcnt")
		if missing(err) {
			continue
		}
		n, perr := strconv.Atoi(strings.TrimSpace(string(data)))
		switch {
		case err != nil || perr != nil:
			all = false
		case n > 0:
			return true, true
		default:
			counted = true
		}
	}
	return false, counted && all
}

// eachName calls visit for every name in a folder, however many there are,
// until visit says to stop. It gives up when the time is over.
func (h *host) eachName(full string, visit func(name string) (stop bool)) (cut bool, err error) {
	f, err := os.OpenFile(full, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	for {
		names, err := f.Readdirnames(1024)
		for _, name := range names {
			if time.Now().After(h.stopBy) {
				return true, nil
			}
			if visit(name) {
				return false, nil
			}
		}
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// readKVM looks for a virtual machine. A tenant can start one where it may
// open /dev/kvm, which only adds checks and never takes one away.
func (h *host) readKVM() kvmFacts {
	var f kvmFacts
	// Without the kvm module nothing on the node holds a KVM machine.
	if _, err := h.stat("sys/module/kvm"); missing(err) {
		return f
	} else if err != nil {
		f.failed = "/sys/module/kvm"
		return f
	}
	if f.inUse, f.counted = h.moduleUsers(); f.counted {
		return f
	}
	proc, err := h.resolve("proc")
	if err != nil {
		f.failed = "/proc"
		return f
	}
	// open looks through the files of one process.
	open := func(pid string, named bool) {
		dir := filepath.Join(proc, pid, "fd")
		cut, err := h.eachName(dir, func(fd string) bool {
			target, err := h.opt.readLink(filepath.Join(dir, fd))
			f.running = err == nil && target == kvmVMLink
			f.unread = f.unread || (named && err != nil && !gone(err))
			return f.running
		})
		f.cut = f.cut || cut
		f.unread = f.unread || (named && err != nil && !gone(err))
	}
	// Processes named like a hypervisor first, so that the time limit cuts
	// off the others.
	var others []string
	cut, err := h.eachName(proc, func(pid string) bool {
		if _, err := strconv.Atoi(pid); err != nil {
			return false
		}
		comm, _, err := readFile(filepath.Join(proc, pid, "comm"))
		if err == nil && hypervisorName(strings.TrimSpace(string(comm))) {
			open(pid, true)
		} else {
			others = append(others, pid)
		}
		return f.running
	})
	f.cut = f.cut || cut
	if err != nil {
		f.failed = "/proc"
	}
	for _, pid := range others {
		if f.running {
			break
		}
		if time.Now().After(h.stopBy) {
			f.cut = true
			break
		}
		open(pid, false)
	}
	return f
}

// passthroughGPUs lists the NVIDIA GPUs bound to VFIO, and says whether a PCI
// device could not be read.
func (h *host) passthroughGPUs() (at []string, unread bool) {
	found, n, err := h.pciGPUs()
	unread = err != nil || n > 0
	for _, device := range found {
		vfio, err := h.vfioBound(device)
		switch {
		case err != nil:
			unread = true
		case vfio:
			at = append(at, device)
		}
	}
	return at, unread
}

// vmHost says why the node is one that runs virtual machines. Where it is not,
// or that can't be told, the result is what the check answers.
func (h *host) vmHost() (why string, early *Result) {
	f := h.kvm()
	switch {
	case f.inUse:
		return "KVM is in use", nil
	case f.running:
		return "a KVM virtual machine is running", nil
	}
	gpus, unread := h.passthroughGPUs()
	if len(gpus) > 0 {
		return "an NVIDIA GPU is bound to VFIO", nil
	}
	var r Result
	switch {
	case f.failed != "":
		r = unknown(f.failed + " could not be read, so it is not known whether virtual machines run here")
	case f.unread:
		r = unknown("the open files of a hypervisor process could not be read, so it is not known whether a virtual machine runs here (run as root)")
	case f.cut:
		r = unknown("not every process was looked at in time, so it is not known whether a virtual machine runs here")
	case unread:
		r = unknown("a PCI device could not be read, so it is not known whether a GPU is bound to VFIO")
	default:
		r = Result{State: NotApplicable, Message: "not looked at: no KVM virtual machine and no NVIDIA GPU bound to VFIO was seen"}
	}
	return "", &r
}

// cpuFlaws are the files of /sys/devices/system/cpu/vulnerabilities for flaws
// that a virtual machine can use against the host or another machine. The
// kernel marks these as guest-to-host or guest-to-guest in
// https://docs.kernel.org/admin-guide/hw-vuln/attack_vector_controls.html
// except itlb_multihit, which a guest can use to stop the machine:
// https://docs.kernel.org/admin-guide/hw-vuln/multihit.html
var cpuFlaws = []string{
	"gather_data_sampling",      // gather_data_sampling.html
	"indirect_target_selection", // indirect-target-selection.html
	"itlb_multihit",             // multihit.html
	"l1tf",                      // l1tf.html
	"mds",                       // mds.html
	"mmio_stale_data",           // processor_mmio_stale_data.html
	"reg_file_data_sampling",    // reg-file-data-sampling.html
	"retbleed",                  // spectre.html and attack_vector_controls.html
	"spec_rstack_overflow",      // srso.html
	"spectre_v2",                // spectre.html
	"srbds",                     // special-register-buffer-data-sampling.html
	"tsa",                       // attack_vector_controls.html
	"tsx_async_abort",           // tsx_async_abort.html
	"vmscape",                   // vmscape.html
}

// The verdicts on the kernel's text for a flaw.
type verdict int

const (
	covered verdict = iota
	open
	notKnown // a text, or a part of it, that is not in these lists
	noAnswer // the kernel itself says "Unknown"
)

// mitigations are the texts after "Mitigation: " under which a guest is
// covered, from the show functions in arch/x86/kernel/cpu/bugs.c of Linux
// 4.19 to 6.18 and arch/arm64/kernel/proton-pack.c.
var mitigations = map[string][]string{
	"gather_data_sampling":      {"AVX disabled, no microcode", "Microcode", "Microcode (locked)"},
	"indirect_target_selection": {"Aligned branch/return thunks", "Retpolines, Stuffing RSB", "Vulnerable, KVM: Not affected"},
	"l1tf":                      {"PTE Inversion"},
	"mds":                       {"Clear CPU buffers"},
	"mmio_stale_data":           {"Clear CPU buffers"},
	"reg_file_data_sampling":    {"Clear Register File"},
	"retbleed":                  {"untrained return thunk", "IBPB", "IBRS", "Enhanced IBRS", "Stuffing"},
	"spec_rstack_overflow": {"SMT disabled", "Safe RET", "safe RET", "IBPB", "IBPB on VMEXIT only",
		"Reduced Speculation"},
	"spectre_v2": {"Retpolines", "Full generic retpoline", "Full AMD retpoline", "IBRS", "Enhanced IBRS", "Enhanced IBRS + LFENCE", "Enhanced IBRS + Retpolines",
		"Enhanced / Automatic IBRS", "Enhanced / Automatic IBRS + LFENCE", "Enhanced / Automatic IBRS + Retpolines",
		"CSV2", "CSV2, BHB", "Branch predictor hardening", "Branch predictor hardening, BHB"},
	"srbds":           {"Microcode", "TSX disabled"},
	"tsa":             {"Clear CPU buffers", "Clear CPU buffers: VM"},
	"tsx_async_abort": {"Clear CPU buffers", "TSX disabled"},
	"vmscape":         {"IBPB before exit to userspace", "IBPB on VMEXIT"},
}

// openTexts are texts under which a guest is not covered though they do not
// start with "Vulnerable".
var openTexts = map[string][]string{
	"spectre_v2": {"Mitigation: CSV2, but not BHB", "Mitigation: Branch predictor hardening, but not BHB"},
	"tsa":        {"Mitigation: Clear CPU buffers: user/kernel boundary"},
}

// parts are what can follow the first part of a text. SMT and STIBP are about
// two threads of one core, which these checks do not judge.
var parts = map[string]verdict{
	"IBPB: always-on": covered, "IBPB: conditional": covered, "IBPB: disabled": open,
	"IBRS_FW": covered, "RSB filling": covered,
	"STIBP: disabled": covered, "STIBP: conditional": covered, "STIBP: always-on": covered, "STIBP: forced": covered,
	"SMT vulnerable": covered, "SMT disabled": covered, "SMT mitigated": covered,
	"SMT Host state unknown": covered, "SMT enabled with STIBP protection": covered,
	"PBRSB-eIBRS: Not affected": covered, "PBRSB-eIBRS: SW sequence": covered, "PBRSB-eIBRS: Vulnerable": open,
	"BHI: Not affected": covered, "BHI: BHI_DIS_S": covered, "BHI: Retpoline": covered,
	"BHI: SW loop, KVM: SW loop": covered, "BHI: Syscall hardening, KVM: SW loop": covered,
	"BHI: Vulnerable, KVM: SW loop": covered, // the loop covers guests
	"VMX: auto":                     covered, "VMX: conditional cache flushes": covered, "VMX: cache flushes": covered,
	"VMX: EPT disabled": covered, "VMX: flush not necessary": covered, "VMX: vulnerable": open,
}

// Older kernels, 5.15 and 6.6 among them, join the parts of spectre_v2 with commas.
var commaParts = strings.NewReplacer(", IBPB:", "; IBPB:", ", IBRS_FW", "; IBRS_FW", ", STIBP:", "; STIBP:",
	", RSB filling", "; RSB filling", ", PBRSB", "; PBRSB", ", SMT ", "; SMT ", ", BHI:", "; BHI:")

// judgeFlaw reads the text of one file of /sys/devices/system/cpu/vulnerabilities.
// One open part makes the flaw open, whatever else the text holds.
func judgeFlaw(name, text string) verdict {
	if text == "Not affected" {
		return covered
	}
	if strings.HasPrefix(text, "Unknown") {
		return noAnswer
	}
	// Linux 6.5 and 6.6 add this to SRSO's "Mitigation:" texts. Later kernels
	// call the same states "Vulnerable".
	if name == "spec_rstack_overflow" && strings.HasSuffix(text, ", no microcode") || text == "Mitigation: microcode" {
		return open
	}
	if name == "itlb_multihit" {
		switch text {
		case "KVM: Vulnerable", "Processor vulnerable":
			return open
		case "KVM: Mitigation: Split huge pages", "KVM: Mitigation: VMX disabled", "KVM: Mitigation: VMX unsupported":
			return covered
		}
		return notKnown
	}
	if name == "spectre_v2" || name == "l1tf" {
		text = commaParts.Replace(text)
	}
	segments := strings.Split(text, "; ")
	head, worst := segments[0], covered
	switch m, ok := strings.CutPrefix(head, "Mitigation: "); {
	case strings.HasPrefix(head, "Vulnerable"), strings.Contains(head, "vulnerable module"),
		slices.Contains(openTexts[name], head):
		return open
	case !ok || !slices.Contains(mitigations[name], m):
		worst = notKnown
	}
	for _, s := range segments[1:] {
		v, ok := parts[s]
		switch {
		case ok && v == covered:
		case ok, strings.Contains(strings.ToLower(s), "vulnerable"):
			return open
		default:
			worst = notKnown
		}
	}
	return worst
}

func (h *host) kvmCPUMitigations() Result {
	why, early := h.vmHost()
	if early != nil {
		return *early
	}
	const dir = "sys/devices/system/cpu/vulnerabilities"
	var bad, unread, absent, undecided, silent []string
	for _, name := range cpuFlaws {
		data, _, err := h.read(dir + "/" + name)
		text := strings.TrimSpace(string(data))
		switch {
		case missing(err):
			absent = append(absent, name)
		case err != nil || text == "":
			unread = append(unread, name)
		default:
			switch judgeFlaw(name, text) {
			case open:
				bad = append(bad, name)
			case notKnown:
				undecided = append(undecided, name)
			case noAnswer:
				silent = append(silent, name)
			}
		}
	}
	if len(absent) == len(cpuFlaws) {
		return unknown(why + ", and /" + dir + " could not be read")
	}
	var notes []string
	if len(unread) > 0 {
		notes = append(notes, "not read: "+strings.Join(unread, ", "))
	}
	if len(undecided) > 0 {
		notes = append(notes, "not judged, the kernel's text is not known to gpuwarden for "+strings.Join(undecided, ", "))
	}
	// A kernel in a virtual machine says this, and nobody on that host can
	// change it, so it is named and does not make the check UNKNOWN.
	if len(silent) > 0 {
		notes = append(notes, "not judged, the kernel says Unknown for "+strings.Join(silent, ", "))
	}
	if len(absent) > 0 {
		notes = append(notes, "this kernel has no file for "+strings.Join(absent, ", ")+", so they are not judged")
	}
	more := func(parts ...string) string { return strings.Join(append(parts, notes...), "; ") }
	switch {
	case len(bad) > 0:
		first := why + ", and the kernel reports these CPU flaws that a guest can use as not mitigated: " + strings.Join(bad, ", ")
		if data, _, err := h.read("proc/cmdline"); err == nil && mitigationsOff(string(data)) {
			first += " (the kernel was started with mitigations=off)"
		}
		return Result{State: Warning, Message: more(first)}
	case len(unread)+len(undecided) > 0:
		return unknown(more(why))
	}
	return Result{State: OK, Message: more("the kernel reports no listed CPU flaw as open to a guest",
		"firmware, microcode versions and SMT were not judged")}
}

func mitigationsOff(cmdline string) bool {
	off := false
	for _, f := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(f, "mitigations="); ok {
			first, _, _ := strings.Cut(v, ",")
			off = first == "off"
		}
	}
	return off
}

// kvmKSM looks at kernel samepage merging, which lets one virtual machine learn
// about or change the memory of another, as shown in
// https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/razavi
// The files are described in
// https://docs.kernel.org/admin-guide/mm/ksm.html
func (h *host) kvmKSM() Result {
	why, early := h.vmHost()
	if early != nil {
		return *early
	}
	data, _, err := h.read("sys/kernel/mm/ksm/run")
	if missing(err) {
		if _, err := h.stat("sys/kernel/mm"); err == nil {
			return Result{State: NotApplicable, Message: "the kernel has no samepage merging"}
		}
	}
	if err != nil {
		return unknown("/sys/kernel/mm/ksm/run could not be read")
	}
	const rest = ". Not checked: which machines allow their memory to be merged (libvirt's nosharepages turns it off) and whether they belong to different tenants"
	switch strings.TrimSpace(string(data)) {
	case "1":
		return Result{State: Warning, Message: why + " and kernel samepage merging is on, so equal memory pages of different machines can be shared" + rest}
	case "0":
		// Stopping ksmd with 0 keeps what is already merged.
		shared, _, err := h.read("sys/kernel/mm/ksm/pages_shared")
		n, perr := strconv.ParseUint(strings.TrimSpace(string(shared)), 10, 64)
		switch {
		case err != nil || perr != nil:
			return unknown("/sys/kernel/mm/ksm/pages_shared could not be read, so pages merged earlier may remain")
		case n > 0:
			return Result{State: Warning, Message: why + ". Samepage merging is stopped, but pages merged earlier stay shared (write 2 to run to unmerge them)" + rest}
		}
	case "2":
	default:
		return unknown("/sys/kernel/mm/ksm/run has a value that is not known")
	}
	return Result{State: OK, Message: "node reports samepage merging off"}
}

// vfioParams are module parameters that take away a protection of VFIO.
var vfioParams = []struct{ module, name, risk string }{
	// https://github.com/torvalds/linux/blob/v6.18/drivers/vfio/vfio_iommu_type1.c
	{"vfio_iommu_type1", "allow_unsafe_interrupts", "VFIO works without interrupt remapping"},
	// https://github.com/torvalds/linux/blob/v6.18/drivers/vfio/vfio_main.c
	{"vfio", "enable_unsafe_noiommu_mode", "VFIO allows devices with no IOMMU isolation"},
	// https://github.com/torvalds/linux/blob/v6.18/drivers/vfio/pci/vfio_pci.c
	{"vfio_pci", "disable_denylist", "VFIO binds devices with known errata"},
}

func (h *host) kvmVFIOParams() Result {
	why, early := h.vmHost()
	if early != nil {
		return *early
	}
	var on, unread []string
	loaded := 0
	for _, p := range vfioParams {
		data, _, err := h.read("sys/module/" + p.module + "/parameters/" + p.name)
		if missing(err) {
			continue
		}
		loaded++
		switch v := strings.TrimSpace(string(data)); {
		case err == nil && v == "Y":
			on = append(on, p.module+"."+p.name+" is on, so "+p.risk)
		case err != nil || v != "N":
			unread = append(unread, p.module+"."+p.name)
		}
	}
	switch {
	case len(on) > 0:
		return Result{State: Warning, Message: why + "; " + strings.Join(on, "; ")}
	case len(unread) > 0:
		return unknown("could not be read: " + strings.Join(unread, ", "))
	case loaded == 0:
		return Result{State: NotApplicable, Message: "no VFIO module with these settings is loaded"}
	}
	return Result{State: OK}
}
