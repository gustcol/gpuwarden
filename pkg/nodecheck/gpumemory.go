// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

// The GPU memory checks report how the memory of each GPU is protected against
// errors, and whether the IOMMU limits what a GPU can reach. node-check runs no
// command, so the GPU side comes from saved nvidia-smi output.

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The columns that are judged, by the names nvidia-smi --help-query-gpu gives
// them. A file may have more.
const (
	colIndex     = "index"
	colECC       = "ecc.mode.current"
	colECCNext   = "ecc.mode.pending"
	colVolatile  = "ecc.errors.uncorrected.volatile.total"
	colAggregate = "ecc.errors.uncorrected.aggregate.total"
	colRemap     = "remapped_rows.pending"
	colFailure   = "remapped_rows.failure"
	colRetire    = "retired_pages.pending"
)

// What is found on a GPU, in the order it is reported.
const (
	eccOff       = "ECC is off"
	eccToOff     = "ECC is on now and set to be off after the next reboot"
	eccToOn      = "ECC is off now and set to be on after the next reboot"
	remapFailed  = "row remapping failed"
	remapWaits   = "row remapping waits for a GPU reset"
	retireWaits  = "page retirement waits for a reboot"
	newErrors    = "uncorrectable ECC errors since the driver was loaded"
	gpuMemoryHow = "nvidia-smi --query-gpu CSV output with the columns the guide lists"
)

var memoryProblems = []string{eccOff, eccToOff, eccToOn, remapFailed, remapWaits, retireWaits, newErrors}

type memoryReport struct {
	found       map[string][]string // problem to GPU indexes
	unsupported []string            // GPUs without ECC
	past        []string            // GPUs with errors before the driver was loaded
	unread      []string            // GPUs with a value that is not judged
	noRepair    []string            // GPUs that do not report their repairs
	broken      int                 // rows that are no rows
	gpus        map[string]bool
}

func add(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(list, v)
}

// notAvailable is how nvidia-smi says that a GPU has no such value.
func notAvailable(v string) bool {
	return v == "[N/A]" || v == "N/A" || v == "[Not Supported]"
}

// parseGPUMemory reads the CSV output, or gives nil when it is not that.
func parseGPUMemory(data []byte) *memoryReport {
	m := &memoryReport{found: map[string][]string{}, gpus: map[string]bool{}}
	var header string
	col := map[string]int{}
	width := 0
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line == header && header != "" {
			continue
		}
		fields := strings.Split(line, ",")
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		if header == "" {
			header, width = line, len(fields)
			for i, f := range fields {
				col[f] = i
			}
			for _, c := range []string{colIndex, colECC, colECCNext, colVolatile, colAggregate, colRemap, colFailure, colRetire} {
				if _, ok := col[c]; !ok {
					return nil
				}
			}
			continue
		}
		if len(fields) != width {
			m.broken++
			continue
		}
		index, err := strconv.ParseUint(fields[col[colIndex]], 10, 16)
		if err != nil {
			m.broken++
			continue
		}
		m.row(strconv.FormatUint(index, 10), func(c string) string { return fields[col[c]] })
	}
	if len(m.gpus) == 0 {
		return nil
	}
	return m
}

func (m *memoryReport) row(gpu string, value func(string) string) {
	m.gpus[gpu] = true
	bad := func(problem string) { m.found[problem] = add(m.found[problem], gpu) }
	unread := func() { m.unread = add(m.unread, gpu) }

	mode, next := value(colECC), value(colECCNext)
	switch {
	case mode == "Enabled":
		if next == "Disabled" {
			bad(eccToOff)
		} else if next != "Enabled" {
			unread()
		}
	case mode == "Disabled":
		bad(eccOff)
		if next == "Enabled" {
			bad(eccToOn)
		} else if next != "Disabled" {
			unread()
		}
	case notAvailable(mode) && notAvailable(next):
		m.unsupported = add(m.unsupported, gpu)
	default:
		unread()
	}
	count := func(c string) uint64 {
		v := value(c)
		n, err := strconv.ParseUint(v, 10, 64)
		// Without ECC there is nothing to count.
		if err != nil && (mode == "Enabled" || !notAvailable(v)) {
			unread()
		}
		if err != nil {
			return 0
		}
		return n
	}
	now, ever := count(colVolatile), count(colAggregate)
	switch {
	case now > 0:
		bad(newErrors)
	case ever > 0:
		m.past = add(m.past, gpu)
	}
	// A model without row remapping or page retirement says N/A.
	for _, p := range []struct{ column, problem string }{
		{colFailure, remapFailed}, {colRemap, remapWaits}, {colRetire, retireWaits},
	} {
		switch v := value(p.column); {
		case v == "Yes":
			bad(p.problem)
		case v != "No" && !notAvailable(v):
			unread()
		}
	}
	// Row remapping has two columns and page retirement one. A model has one
	// kind or the other, so with ECC on one of them has to answer.
	failure, waits := value(colFailure), value(colRemap)
	half := notAvailable(failure) != notAvailable(waits)
	none := notAvailable(failure) && notAvailable(waits) && notAvailable(value(colRetire))
	if (half && !notAvailable(mode)) || (none && mode == "Enabled") {
		m.noRepair = add(m.noRepair, gpu)
	}
}

func gpuList(gpus []string) string { return "GPU " + strings.Join(gpus, ", ") }

// judgeGPUMemory judges saved query output on a node that shows so many GPUs
// to nvidia-smi. unseen says that a PCI device could not be read.
func judgeGPUMemory(data []byte, shown int, unseen bool) Result {
	m := parseGPUMemory(data)
	if m == nil {
		return unknown("the file does not read as " + gpuMemoryHow)
	}
	var bad, notes, unjudged []string
	for _, p := range memoryProblems {
		if gpus := m.found[p]; len(gpus) > 0 {
			bad = append(bad, p+" on "+gpuList(gpus))
		}
	}
	if len(m.unread) > 0 {
		unjudged = append(unjudged, "a value of "+gpuList(m.unread)+" can't be read and is not judged")
	}
	if len(m.noRepair) > 0 {
		unjudged = append(unjudged, "row remapping and page retirement of "+gpuList(m.noRepair)+" are not fully reported and not judged")
	}
	if m.broken > 0 {
		unjudged = append(unjudged, fmt.Sprintf("%d lines of the file can't be read and are not judged", m.broken))
	}
	if unseen {
		unjudged = append(unjudged, "a PCI device could not be read, so GPUs may be missing")
	}
	// The indexes of nvidia-smi count from 0 over the GPUs it shows.
	var strange []string
	for gpu := range m.gpus {
		if n, _ := strconv.Atoi(gpu); n >= shown {
			strange = append(strange, gpu)
		}
	}
	slices.Sort(strange)
	switch {
	case shown <= 0:
	case len(m.gpus) > shown:
		unjudged = append(unjudged, fmt.Sprintf("the file lists %d GPUs and the node shows %d, so it may be another node's", len(m.gpus), shown))
	default:
		if len(m.gpus) < shown {
			unjudged = append(unjudged, fmt.Sprintf("the file lists %d of %d GPUs", len(m.gpus), shown))
		}
		if len(strange) > 0 {
			unjudged = append(unjudged, "the file lists "+gpuList(strange)+", which the node does not have")
		}
	}
	if len(m.unsupported) > 0 {
		notes = append(notes, "no ECC support on "+gpuList(m.unsupported)+", so this is not a clean result")
	}
	if len(m.past) > 0 {
		notes = append(notes, "uncorrectable ECC errors earlier in the life of "+gpuList(m.past))
	}
	message := func(parts ...[]string) string { return strings.Join(slices.Concat(parts...), "; ") }
	switch {
	case len(bad) > 0:
		return Result{State: Warning, Message: message(bad, unjudged, notes)}
	case len(unjudged) > 0:
		return unknown(message(unjudged, notes))
	case len(m.unsupported) > 0:
		return Result{State: NotApplicable, Message: message(notes)}
	}
	return Result{State: OK, Message: message([]string{"node reports ECC on, with no change or repair waiting"}, notes)}
}

// pciGPUs lists the NVIDIA display controllers on the PCI bus, and counts the
// devices that could not be read.
func (h *host) pciGPUs() (at []string, unread int, err error) {
	const dir = "sys/bus/pci/devices"
	names, err := h.names(dir)
	if missing(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	for _, name := range names {
		device := dir + "/" + name
		var display bool
		var err error
		if h.look(device, func() bool {
			display, err = h.nvidiaDisplay(device)
			return err == nil
		}) {
			continue
		}
		switch {
		case err != nil:
			unread++
		case display:
			at = append(at, device)
		}
	}
	return at, unread, nil
}

func (h *host) gpuMemory() Result {
	file := h.opt.GPUMemoryFile
	if file == "" {
		return Result{State: NotApplicable, Message: "not looked at: no --gpu-memory-file"}
	}
	nodes, err := h.gpuDevices()
	if err != nil {
		return unknown("/dev could not be read")
	}
	gpus, unread, err := h.pciGPUs()
	unseen := err != nil || unread > 0
	var onHost, vfio int
	for _, at := range gpus {
		// nvidia-smi does not list the virtual functions of a vGPU host.
		if _, err := h.stat(at + "/physfn"); err == nil {
			continue
		}
		if h.boundToVFIO(at) {
			vfio++
		} else {
			onHost++
		}
	}
	// A device file can stay behind when its GPU moves to VFIO.
	shown := max(len(nodes)-vfio, onHost)
	switch {
	case len(nodes) == 0 && len(gpus) == 0 && unseen:
		return unknown("a PCI device could not be read")
	case len(nodes) == 0 && len(gpus) == 0:
		return Result{State: NotApplicable, Message: "no NVIDIA GPU was found on the node, so the file was not looked at"}
	case shown <= 0 && vfio > 0 && !unseen:
		return Result{State: NotApplicable, Message: "every NVIDIA GPU is bound to VFIO, where nvidia-smi on this host can't see it, so this is not a clean result"}
	}
	return h.judgeSaved(file, func(data []byte) Result { return judgeGPUMemory(data, shown, unseen) })
}

// iommuDevice is what /sys says about the IOMMU for one PCI function.
type iommuDevice struct {
	setting iommuSetting
	// judged says that the driver was read and the function is judged.
	judged bool
	passed bool
	// group and gpu are empty when there is no group to count.
	group, gpu string
}

type iommuSetting int

const (
	iommuOn iommuSetting = iota
	iommuOff
	iommuThrough
	iommuUnread
	// iommuNotJudged is a GPU outside VFIO on a node without the file.
	iommuNotJudged
)

// final says that one look is enough. "No group" and "can't be read" are also
// what a device looks like while it goes away and comes back.
func (d iommuDevice) final() bool { return d.setting != iommuOff && d.setting != iommuUnread }

// iommuRead is a variable so that a test can change what the second look sees.
var iommuRead = (*host).iommuOf

func (h *host) iommuOf(at string, every bool) (d iommuDevice) {
	read := func(file string) (string, error) {
		data, _, err := h.read(at + "/" + file)
		return strings.TrimSpace(string(data)), err
	}
	vfio, err := h.vfioBound(at)
	if err != nil {
		d.setting = iommuUnread
		return d
	}
	if !vfio && !every {
		d.setting = iommuNotJudged
		// Its group is read only to say that a GPU shares one. What can't
		// be read here does not count against a node without the file.
		if group, err := h.resolve(at + "/iommu_group"); err == nil {
			if _, err := os.Lstat(group); err == nil {
				if gpu, err := h.gpuOf(at); err == nil {
					d.group, d.gpu = filepath.Base(group), gpu
				}
			}
		}
		return d
	}
	d.judged = true
	if _, err := h.stat(at + "/iommu_group"); missing(err) {
		d.setting = iommuOff
		return d
	} else if err != nil {
		d.setting = iommuUnread
		return d
	}
	group, err := h.resolve(at + "/iommu_group")
	if err != nil {
		d.setting = iommuUnread
		return d
	}
	gpu, err := h.gpuOf(at)
	if err != nil {
		d.setting = iommuUnread
		return d
	}
	d.group, d.gpu = filepath.Base(group), gpu
	// VFIO without an IOMMU makes a group too, and names it so.
	name, err := read("iommu_group/name")
	switch {
	case err == nil && name == "vfio-noiommu":
		d.setting = iommuOff
		return d
	case err != nil && !missing(err):
		d.setting = iommuUnread
		return d
	}
	// VFIO puts its own translation in place of the default one.
	if vfio {
		d.passed = true
		return d
	}
	switch kind, err := read("iommu_group/type"); {
	case err != nil:
		d.setting = iommuUnread
	case kind == "identity":
		d.setting = iommuThrough
	case kind != "DMA" && kind != "DMA-FQ" && kind != "blocked":
		d.setting = iommuUnread
	}
	return d
}

// gpuIOMMU looks at the IOMMU group of the NVIDIA GPUs on the PCI bus. The
// GPUs bound to VFIO, which are passed to virtual machines, are always judged:
// nvidia-smi can't see them on the host, so nobody there has a file to pass.
// The other GPUs are judged only with --gpu-memory-file, so that a node does
// not change its state without being asked: many GPU hosts run with iommu=pt.
//
// What /sys shows of groups and drivers:
// https://docs.kernel.org/driver-api/vfio.html
// https://github.com/torvalds/linux/blob/v6.12/Documentation/ABI/testing/sysfs-kernel-iommu_groups
func (h *host) gpuIOMMU() Result {
	every := h.opt.GPUMemoryFile != ""
	// pciGPUs takes a missing folder for an empty one.
	if _, err := h.stat("sys/bus/pci/devices"); missing(err) {
		return Result{State: NotApplicable, Message: "not looked at: /sys/bus/pci/devices is not there"}
	}
	found, unread, err := h.pciGPUs()
	if err != nil {
		return unknown("/sys/bus/pci/devices could not be read")
	}
	var gpus, others, off, through int
	// The GPUs of each group, and the passthrough ones among them.
	groups, passed := map[string]map[string]bool{}, map[string]map[string]bool{}
	add := func(of map[string]map[string]bool, id, gpu string) {
		if of[id] == nil {
			of[id] = map[string]bool{}
		}
		of[id][gpu] = true
	}
	for _, at := range found {
		var d iommuDevice
		if h.look(at, func() bool {
			d = iommuRead(h, at, every)
			return d.final()
		}) {
			continue
		}
		if d.group != "" {
			add(groups, d.group, d.gpu)
			if d.passed {
				add(passed, d.group, d.gpu)
			}
		}
		if d.setting == iommuNotJudged {
			others++
			continue
		}
		switch d.setting {
		case iommuUnread:
			unread++
		case iommuOff:
			off++
		case iommuThrough:
			through++
		}
		// A function whose driver can't be read is not among the judged.
		if d.judged {
			gpus++
		}
	}
	one, all := "NVIDIA GPU", "NVIDIA GPUs"
	if !every {
		one, all = one+" bound to VFIO", all+" bound to VFIO"
	}
	if gpus == 0 && unread == 0 {
		switch {
		case every:
			return Result{State: NotApplicable, Message: "no NVIDIA GPU was found on the PCI bus"}
		case others > 0:
			return Result{State: NotApplicable, Message: "not looked at: no NVIDIA GPU is bound to VFIO, and the others are judged only with --gpu-memory-file"}
		}
		return Result{State: NotApplicable, Message: "not looked at: no NVIDIA GPU was found on the PCI bus"}
	}
	f, early := h.ccState()
	switch {
	case early != nil:
		return *early
	case f.flags["hypervisor"]:
		return Result{State: NotApplicable, Message: "not judged: in a virtual machine the IOMMU that limits the GPU is the host's and can't be seen"}
	}
	var bad []string
	if off > 0 {
		bad = append(bad, fmt.Sprintf("%d of %d %s have no IOMMU group, so the IOMMU is off for them", off, gpus, all))
	}
	if through > 0 {
		bad = append(bad, fmt.Sprintf("%d of %d NVIDIA GPUs are in IOMMU pass-through, so their DMA is not limited", through, gpus))
	}
	var together []string
	for _, id := range slices.Sorted(maps.Keys(passed)) {
		if n := len(passed[id]); n > 1 {
			together = append(together, fmt.Sprintf("IOMMU group %s holds %d NVIDIA GPUs bound to VFIO", id, n))
		}
	}
	if len(together) > 0 {
		if len(together) > 4 {
			together = append(together[:4], fmt.Sprintf("and %d more such groups", len(together)-4))
		}
		bad = append(bad, strings.Join(together, ", ")+
			". This is fine only if the GPUs of a group all go to the same virtual machine, which node-check can't see")
	}
	switch {
	case len(bad) > 0:
		return Result{State: Warning, Message: strings.Join(bad, "; ")}
	case unread > 0:
		return unknown("the IOMMU setting of a PCI device can't be read and is not judged")
	}
	message := "node reports the IOMMU on for every " + one
	if !every {
		message += ", and no two of them in one IOMMU group"
		if others > 0 {
			message += fmt.Sprintf("; the other NVIDIA GPUs (%d) are judged only with --gpu-memory-file", others)
		}
	}
	shared := 0
	for _, n := range groups {
		if len(n) > 1 {
			shared += len(n)
		}
	}
	if shared > 0 {
		message += fmt.Sprintf("; %d NVIDIA GPUs are in an IOMMU group with another GPU, and the IOMMU does not separate devices inside a group", shared)
	}
	return Result{State: OK, Message: message}
}

// nvidiaDisplay says whether a PCI device is an NVIDIA display controller.
func (h *host) nvidiaDisplay(device string) (bool, error) {
	vendor, _, err := h.read(device + "/vendor")
	if err != nil || strings.TrimSpace(string(vendor)) != "0x10de" {
		return false, err
	}
	class, _, err := h.read(device + "/class")
	return strings.HasPrefix(string(class), "0x03"), err
}

// look reads one PCI device, and once more when that fails. A device can be
// removed while /sys is read, with any error for what was asked of it. It says
// that it was, and then the node does not have it. An entry that is still
// there and can't be read stays unread.
func (h *host) look(device string, read func() bool) (removed bool) {
	for range 2 {
		ok := read()
		// The entry itself, not where it leads: a link into nothing is there.
		if dir, err := h.resolve(filepath.Dir(device)); err == nil {
			if _, err := os.Lstat(filepath.Join(dir, filepath.Base(device))); missing(err) {
				return true
			}
		}
		if ok {
			break
		}
	}
	return false
}

// gpuOf names the GPU a PCI function belongs to. The functions of one GPU are
// one GPU, and each virtual function is one of its own.
func (h *host) gpuOf(device string) (string, error) {
	name := filepath.Base(device)
	if _, err := h.stat(device + "/physfn"); missing(err) {
		name, _, _ = strings.Cut(name, ".")
	} else if err != nil {
		return "", err
	}
	return name, nil
}

// vfioBound says whether a PCI device is bound to vfio-pci or a variant of it.
// A device without a driver is not.
func (h *host) vfioBound(device string) (bool, error) {
	full, err := h.resolve(device)
	if err != nil {
		return false, err
	}
	driver, err := os.Readlink(filepath.Join(full, "driver"))
	switch {
	case missing(err):
		return false, nil
	case err != nil:
		return false, err
	}
	return strings.Contains(filepath.Base(driver), "vfio"), nil
}

func (h *host) boundToVFIO(device string) bool {
	vfio, _ := h.vfioBound(device)
	return vfio
}
