// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The elements read here are those of https://libvirt.org/formatdomain.html
// and https://libvirt.org/drvqemu.html.

const kvmMaxDepth = 64

type libvirtAddress struct {
	Type     string `xml:"type,attr"`
	Domain   string `xml:"domain,attr"`
	Bus      string `xml:"bus,attr"`
	Slot     string `xml:"slot,attr"`
	Function string `xml:"function,attr"`
}

func (a libvirtAddress) pci() (string, bool) {
	var n [4]uint64
	for i, s := range []string{a.Domain, a.Bus, a.Slot, a.Function} {
		if s == "" && i == 0 {
			continue
		}
		v, err := strconv.ParseUint(s, 0, 32)
		if err != nil || v > []uint64{0xffffffff, 0xff, 0x1f, 7}[i] {
			return "", false
		}
		n[i] = v
	}
	hex := func(v uint64, width int) string {
		s := strconv.FormatUint(v, 16)
		return strings.Repeat("0", max(0, width-len(s))) + s
	}
	return hex(n[0], 4) + ":" + hex(n[1], 2) + ":" + hex(n[2], 2) + "." + hex(n[3], 1), true
}

type libvirtSource struct {
	XMLName  xml.Name // empty without a <source>
	File     string   `xml:"file,attr"`
	Dev      string   `xml:"dev,attr"`
	Dir      string   `xml:"dir,attr"`
	Socket   string   `xml:"socket,attr"`
	Protocol string   `xml:"protocol,attr"`
	Name     string   `xml:"name,attr"`
	Pool     string   `xml:"pool,attr"`
	Volume   string   `xml:"volume,attr"`
	Type     string   `xml:"type,attr"`
	Hosts    []struct {
		Name string `xml:"name,attr"`
		Port string `xml:"port,attr"`
	} `xml:"host"`
	Address *libvirtAddress `xml:"address"`
}

type libvirtDisk struct {
	Device string        `xml:"device,attr"`
	Type   string        `xml:"type,attr"`
	Source libvirtSource `xml:"source"`
	Target struct {
		Dev string `xml:"dev,attr"`
		Dir string `xml:"dir,attr"`
	} `xml:"target"`
	Readonly  *struct{} `xml:"readonly"`
	Transient *struct{} `xml:"transient"`
}

type libvirtMemory struct {
	Model    string    `xml:"model,attr"`
	Path     string    `xml:"source>path"`
	Readonly *struct{} `xml:"target>readonly"`
}

type libvirtGraphics struct {
	Type      string  `xml:"type,attr"`
	Listen    string  `xml:"listen,attr"`
	Socket    string  `xml:"socket,attr"`
	Passwd    *string `xml:"passwd,attr"`
	ValidTo   string  `xml:"passwdValidTo,attr"`
	Default   string  `xml:"defaultMode,attr"`
	Listeners []struct {
		Type    string `xml:"type,attr"`
		Address string `xml:"address,attr"`
	} `xml:"listen"`
}

type libvirtDomain struct {
	XMLName xml.Name `xml:"domain"`
	Type    string   `xml:"type,attr"`
	ID      string   `xml:"id,attr"` // only a running domain has one
	Name    string   `xml:"name"`
	UUID    string   `xml:"uuid"`
	OS      struct {
		Type struct {
			Arch    string `xml:"arch,attr"`
			Machine string `xml:"machine,attr"`
		} `xml:"type"`
		NVRAM struct {
			Path   string        `xml:",chardata"`
			Source libvirtSource `xml:"source"`
		} `xml:"nvram"`
	} `xml:"os"`
	Devices struct {
		Disks       []libvirtDisk `xml:"disk"`
		Filesystems []libvirtDisk `xml:"filesystem"`
		Hostdevs    []struct {
			Mode   string        `xml:"mode,attr"`
			Type   string        `xml:"type,attr"`
			Source libvirtSource `xml:"source"`
		} `xml:"hostdev"`
		Interfaces []struct {
			Type   string        `xml:"type,attr"`
			Source libvirtSource `xml:"source"`
		} `xml:"interface"`
		Memory []libvirtMemory `xml:"memory"`
		Shmem  []struct{}      `xml:"shmem"`
		Videos []struct {
			Driver struct {
				Name string `xml:"name,attr"`
			} `xml:"driver"`
			Model struct {
				Type         string `xml:"type,attr"`
				Acceleration struct {
					Accel3D string `xml:"accel3d,attr"`
				} `xml:"acceleration"`
			} `xml:"model"`
		} `xml:"video"`
		Graphics []libvirtGraphics `xml:"graphics"`
	} `xml:"devices"`
	Seclabels []struct {
		Type  string `xml:"type,attr"`
		Model string `xml:"model,attr"`
		Label string `xml:"label"`
	} `xml:"seclabel"`
	Commandline []struct {
		Args []struct {
			Value string `xml:"value,attr"`
		} `xml:"http://libvirt.org/schemas/domain/qemu/1.0 arg"`
		Envs []struct{} `xml:"http://libvirt.org/schemas/domain/qemu/1.0 env"`
	} `xml:"http://libvirt.org/schemas/domain/qemu/1.0 commandline"`
	Override     []struct{} `xml:"http://libvirt.org/schemas/domain/qemu/1.0 override"`
	Capabilities []struct{} `xml:"http://libvirt.org/schemas/domain/qemu/1.0 capabilities"`
}

// parseDomain reads one domain XML. A document type declaration is refused,
// so no entity is ever defined: virsh writes none.
func parseDomain(data []byte) (*libvirtDomain, error) {
	bad := errors.New("it is not well formed domain XML")
	dec := xml.NewDecoder(bytes.NewReader(data))
	depth, roots := 0, 0
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, bad
		}
		switch t := t.(type) {
		case xml.CharData:
			if depth == 0 && len(bytes.TrimSpace(t)) > 0 {
				return nil, bad
			}
		case xml.Directive:
			return nil, errors.New("it has a document type declaration, which is not accepted")
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			if depth++; depth > kvmMaxDepth {
				return nil, errors.New("it is nested too deeply")
			}
		case xml.EndElement:
			depth--
		}
	}
	if roots != 1 || depth != 0 {
		return nil, bad
	}
	var d libvirtDomain
	if err := xml.Unmarshal(data, &d); err != nil {
		return nil, bad
	}
	return &d, nil
}

// LibvirtFromDir reads the saved domain XML of the VMs of one host, with
// iommu.txt and tenants.yaml. It never contacts libvirt.
func LibvirtFromDir(dir string) (*Result, error) {
	names, err := kvmFolder(dir)
	if err != nil {
		return nil, err
	}
	h := newKVMHost(false)
	total := 0
	for _, name := range names {
		if !strings.HasSuffix(name, ".xml") {
			h.gap(model.KindKVMInput, "%s was not read: a saved VM is named <vm>.xml", Printable(name))
			continue
		}
		if len(h.vms) >= kvmMaxVMs {
			h.gap(model.KindKVMInput, "more than %d VM files; the rest were not read", kvmMaxVMs)
			break
		}
		data, ok := h.read(dir, name, &total)
		if !ok {
			continue
		}
		d, err := parseDomain(data)
		if err != nil {
			h.gap(model.KindKVMInput, "%s was not read: %v", Printable(name), err)
			continue
		}
		uuid := strings.ToLower(strings.TrimSpace(d.UUID))
		h.present[uuid] = true
		switch {
		case d.Type != "kvm" && d.Type != "qemu":
			h.gap(model.KindKVMInput, "%s is not a QEMU or KVM domain and was not judged", Printable(name))
		case !kvmUUID.MatchString(uuid):
			h.gap(model.KindKVMInput, "%s has no UUID", Printable(name))
		default:
			vm := &kvmVM{}
			vm.ID, vm.Name = uuid, Printable(d.Name)
			h.domain(vm, d)
			h.vms = append(h.vms, vm)
		}
	}
	return h.result(dir), nil
}

func (h *kvmHost) domain(vm *kvmVM, d *libvirtDomain) {
	running := d.ID != ""
	h.seclabels(vm, d, running)

	arch, machine := d.OS.Type.Arch, d.OS.Type.Machine
	if d.Type == "qemu" {
		vm.Machine = append(vm.Machine, "domain type qemu runs it without KVM")
	}
	switch {
	case arch == "" || machine == "":
		h.gap(model.KindKVMMachine, "the XML of VM %s does not say its architecture and machine type", vm.ID)
	case !kvmSecureMachine(arch, machine):
		vm.Machine = append(vm.Machine, "machine type "+Printable(machine)+" on "+Printable(arch))
	}

	for _, c := range d.Commandline {
		var tokens []string
		for _, a := range c.Args {
			tokens = append(tokens, a.Value)
		}
		h.kvmQEMUOptions(vm, tokens, "qemu:commandline")
		if len(c.Envs) > 0 {
			vm.Options = append(vm.Options, "qemu:env sets the environment of QEMU")
		}
	}
	if len(d.Override) > 0 {
		vm.Options = append(vm.Options, "qemu:override changes device properties")
		h.gap(model.KindKVMArgs, "what qemu:override of VM %s changes was not judged", vm.ID)
	}
	if len(d.Capabilities) > 0 {
		vm.Options = append(vm.Options, "qemu:capabilities changes what libvirt uses of QEMU")
	}

	device := func(a *libvirtAddress) {
		if a != nil {
			if address, ok := a.pci(); ok {
				vm.devices = append(vm.devices, address)
				return
			}
		}
		h.gap(model.KindKVMIOMMU, "the PCI address of a passthrough device of VM %s was not read", vm.ID)
	}
	for _, dev := range d.Devices.Hostdevs {
		switch {
		case dev.Type == "mdev":
			h.mediated++
		case dev.Mode == "subsystem" && dev.Type == "pci":
			device(dev.Source.Address)
		case dev.Type == "usb":
		case dev.Type == "scsi" || dev.Type == "scsi_host":
			h.gap(model.KindKVMDisks, "VM %s gets a SCSI device of the host, whose disks were not compared", vm.ID)
		default:
			h.gap(model.KindKVMIOMMU, "VM %s gets a host device of a kind that was not judged", vm.ID)
		}
	}
	for _, i := range d.Devices.Interfaces {
		if i.Type == "hostdev" && i.Source.Address != nil && i.Source.Address.Type == "pci" {
			device(i.Source.Address)
		}
	}

	for _, v := range d.Devices.Videos {
		switch a := v.Model.Acceleration.Accel3D; {
		case v.Driver.Name == "vhostuser":
			h.gap(model.KindKVMVideo, "the video device of VM %s is run by another program, so whether it does 3D was not judged", vm.ID)
		case v.Model.Type != "virtio" || a == "" || a == "no":
		case a == "yes":
			vm.Graphics3D = append(vm.Graphics3D, "video model virtio has accel3d")
		default:
			h.gap(model.KindKVMVideo, "accel3d of VM %s has a value that was not judged", vm.ID)
		}
	}
	for _, g := range d.Devices.Graphics {
		h.graphics(vm, g)
	}

	for _, disk := range d.Devices.Disks {
		if disk.Type == "nvme" {
			device(disk.Source.Address)
			continue
		}
		s := disk.Source
		var key string
		switch {
		case disk.Type == "network" && s.Name != "":
			hosts := make([]string, 0, len(s.Hosts))
			for _, host := range s.Hosts {
				hosts = append(hosts, net.JoinHostPort(host.Name, host.Port))
			}
			slices.Sort(hosts)
			key = "net:" + s.Protocol + " " + s.Name + " " + strings.Join(hosts, ",")
			if s.Protocol == "rbd" {
				if h.rbd[s.Name] == nil {
					h.rbd[s.Name] = map[string]bool{}
				}
				h.rbd[s.Name][strings.Join(hosts, ",")] = true
			}
		case s.Pool != "" && s.Volume != "":
			key = "volume:" + s.Pool + "/" + s.Volume
		case s.File != "":
			key = kvmPathKey(s.File)
		case s.Dev != "":
			key = kvmPathKey(s.Dev)
		case s.Dir != "":
			key = kvmPathKey(s.Dir)
		default:
			// A drive with no source, or an empty tray, holds nothing.
			if s.XMLName.Local != "" && disk.Device != "cdrom" && disk.Device != "floppy" {
				h.gap(model.KindKVMDisks, "a disk of VM %s has a source that was not compared", vm.ID)
			}
			continue
		}
		vm.disks = append(vm.disks, kvmDisk{key: key, where: "disk " + Printable(disk.Target.Dev),
			writable: disk.Readonly == nil && disk.Transient == nil && disk.Device != "cdrom",
			folder:   s.Dir != ""})
	}
	for _, f := range d.Devices.Filesystems {
		source := f.Source.Dir
		if source == "" {
			source = f.Source.File
		}
		if source == "" {
			source = f.Source.Socket
		}
		if source == "" {
			source = f.Source.Dev
		}
		if source == "" {
			if f.Type != "ram" {
				h.gap(model.KindKVMDisks, "a shared folder of VM %s has a source that was not compared", vm.ID)
			}
			continue
		}
		vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(source), where: "shared folder " + Printable(f.Target.Dir),
			writable: f.Readonly == nil, folder: f.Source.Dir != ""})
	}
	nvram := strings.TrimSpace(d.OS.NVRAM.Path)
	if nvram == "" {
		nvram = d.OS.NVRAM.Source.File
	}
	if nvram != "" {
		vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(nvram), where: "nvram", writable: true})
	}
	for _, m := range d.Devices.Memory {
		if m.Path != "" && (m.Model == "nvdimm" || m.Model == "virtio-pmem") {
			vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(m.Path), where: "memory device " + Printable(m.Model), writable: m.Readonly == nil})
		}
	}
	h.sharedMemory += len(d.Devices.Shmem)
}

// kvmLabel says what a SELinux or AppArmor label stands for: "confined",
// "unconfined", or "" when it can't be told. sVirt gives VMs a svirt_ type on
// SELinux and a libvirt- profile on AppArmor:
// https://libvirt.org/drvqemu.html#selinux-svirt-confinement
func kvmLabel(lsm, label string) string {
	if lsm == "apparmor" {
		switch {
		case label == "unconfined":
			return "unconfined"
		case strings.HasPrefix(label, "libvirt-"):
			return "confined"
		}
		return ""
	}
	parts := strings.Split(label, ":")
	if len(parts) < 3 {
		return ""
	}
	switch {
	case strings.HasPrefix(parts[2], "unconfined"):
		return "unconfined"
	case strings.HasPrefix(parts[2], "svirt_"):
		return "confined"
	}
	return ""
}

// seclabels judges confinement and the user of QEMU. libvirt writes the labels
// in use into the XML of a running domain.
func (h *kvmHost) seclabels(vm *kvmVM, d *libvirtDomain, running bool) {
	var confined, unconfined, unclear, off bool
	dac := ""
	for _, l := range d.Seclabels {
		label := strings.TrimSpace(l.Label)
		switch {
		case l.Model == "dac":
			dac = label
		case l.Type == "none":
			off = true
		case l.Model == "selinux" || l.Model == "apparmor":
			switch kvmLabel(l.Model, label) {
			case "confined":
				confined = true
			case "unconfined":
				unconfined = true
			default:
				unclear = true
			}
		}
	}
	notRunning := func() {
		h.gap(model.KindKVMConfinement, "VM %s was not running, so it has no label yet", vm.ID)
	}
	switch {
	case confined:
		if !running {
			notRunning()
		}
	case unconfined:
		vm.Unconfined = append(vm.Unconfined, "its SELinux or AppArmor label is an unconfined one")
	case unclear && running:
		h.gap(model.KindKVMConfinement, "VM %s has a seclabel with no label, or with one that is not known to confine", vm.ID)
	case unclear:
		notRunning()
	case off:
		vm.Unconfined = append(vm.Unconfined, "its seclabel is none")
	case running:
		vm.Unconfined = append(vm.Unconfined, "it runs without a SELinux or AppArmor label")
	default:
		notRunning()
	}
	user, _, _ := strings.Cut(dac, ":")
	switch {
	case user == "+0" || user == "0" || user == "root":
		vm.Root = append(vm.Root, "its DAC label names root")
	case dac == "":
		h.gap(model.KindKVMUser, "the XML of VM %s has no DAC label, so the user of QEMU is not known", vm.ID)
	}
}

// graphics judges VNC and SPICE. virsh dumpxml leaves out passwords unless it
// is asked for security information, and TLS for VNC is set in qemu.conf, so
// a server on every address is often not judged.
func (h *kvmHost) graphics(vm *kvmVM, g libvirtGraphics) {
	switch g.Type {
	case "vnc", "spice":
	case "dbus", "desktop", "egl-headless", "sdl":
		return
	default:
		h.gap(model.KindKVMDisplay, "VM %s has a display of a kind that was not judged", vm.ID)
		return
	}
	if g.Socket != "" {
		return
	}
	addresses := []string{g.Listen}
	local := false
	for _, l := range g.Listeners {
		if l.Type == "socket" || l.Type == "none" {
			local = true
		}
		addresses = append(addresses, l.Address)
	}
	all, known, unknown := false, false, false
	for _, a := range addresses {
		if a == "" {
			continue
		}
		switch kvmListen(a) {
		case "all":
			all = true
		case "unknown":
			unknown = true
		default:
			known = true
		}
	}
	protected := g.Passwd != nil || g.ValidTo != "" || // an empty password turns access off
		g.Type == "spice" && g.Default == "secure"
	switch {
	case protected:
	case all:
		h.gap(model.KindKVMDisplay, "%s of VM %s listens on all addresses, and the XML does not show whether a password or TLS protects it", strings.ToUpper(g.Type), vm.ID)
	case unknown || !known && !local:
		h.gap(model.KindKVMDisplay, "the XML of VM %s does not say which address %s listens on", vm.ID, strings.ToUpper(g.Type))
	}
}
