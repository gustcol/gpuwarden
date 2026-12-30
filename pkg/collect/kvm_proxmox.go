// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The options are those of https://pve.proxmox.com/pve-docs/qm.conf.5.html.
// The file layout is the one qemu-server reads (parse_vm_config):
// https://git.proxmox.com/?p=qemu-server.git;a=blob;f=src/PVE/QemuServer.pm

var (
	proxmoxFile = regexp.MustCompile(`^([1-9][0-9]{0,8})\.conf$`)
	// A section header; a snapshot or a pending change follows.
	proxmoxSection = regexp.MustCompile(`^\[[^\]]*\][ \t]*$`)
	proxmoxLine    = regexp.MustCompile(`^([a-z][a-z_\-]*[0-9]*):[ \t]*(.*?)[ \t]*$`)
	proxmoxDrive   = regexp.MustCompile(`^(?:(?:ide|sata|scsi|virtio)[0-9]{1,2}|efidisk0|tpmstate0)$`)
	proxmoxPCI     = regexp.MustCompile(`^hostpci[0-9]{1,2}$`)
	proxmoxShare   = regexp.MustCompile(`^virtiofs[0-9]$`)
)

// proxmoxConfig returns the settings of the current configuration: the lines
// before the first section, which holds a snapshot or a pending change.
func proxmoxConfig(data []byte) (map[string]string, gaps) {
	out := map[string]string{}
	var g gaps
	lines, cut := nvlinkText(data)
	if cut {
		g.add("it ends in the middle of a line")
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		if proxmoxSection.MatchString(line) {
			break
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := proxmoxLine.FindStringSubmatch(line)
		if m == nil {
			g.add("line %d was not understood", i+1)
			continue
		}
		key := m[1]
		if key == "cdrom" {
			key = "ide2"
		}
		if m[1] == "cdrom" {
			m[2] += ",media=cdrom"
		}
		out[key] = m[2]
	}
	if len(out) == 0 {
		g.add("it holds no setting")
	}
	return out, g
}

// proxmoxProperties splits "value,key=value,...". A first part without "="
// is the value of implied.
func proxmoxProperties(value, implied string) map[string]string {
	out := map[string]string{}
	for i, part := range strings.Split(value, ",") {
		k, v, ok := strings.Cut(part, "=")
		switch {
		case ok:
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		case i == 0:
			out[implied] = strings.TrimSpace(k)
		}
	}
	return out
}

// proxmoxBool reads a boolean the way Proxmox VE does (check_type).
func proxmoxBool(s string) (value, ok bool) {
	switch strings.ToLower(s) {
	case "1", "on", "yes", "true":
		return true, true
	case "0", "off", "no", "false":
		return false, true
	}
	return false, false
}

// splitCommand splits a saved command line the way a shell would, without
// expanding anything.
func splitCommand(s string) (tokens []string, ok bool) {
	var b strings.Builder
	var quote byte
	started := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == '\'':
			b.WriteByte(c)
		case c == '\\' && i+1 < len(s):
			i++
			if s[i] != '\n' { // a continued line
				b.WriteByte(s[i])
				started = true
			}
		case quote != 0:
			b.WriteByte(c)
		case c == '\'' || c == '"':
			quote, started = c, true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if started {
				tokens = append(tokens, b.String())
				b.Reset()
				started = false
			}
		default:
			b.WriteByte(c)
			started = true
		}
	}
	if started {
		tokens = append(tokens, b.String())
	}
	return tokens, quote == 0
}

// ProxmoxFromDir reads the saved configuration of the VMs of one Proxmox VE
// host, with iommu.txt and tenants.yaml. It never contacts the host.
func ProxmoxFromDir(dir string) (*Result, error) {
	names, err := kvmFolder(dir)
	if err != nil {
		return nil, err
	}
	h := newKVMHost(true)
	total, count := 0, 0
	for _, name := range names {
		m := proxmoxFile.FindStringSubmatch(name)
		if m == nil {
			h.gap(model.KindKVMInput, "%s was not read: a saved VM is named <id>.conf", Printable(name))
			continue
		}
		if count++; count > kvmMaxVMs {
			h.gap(model.KindKVMInput, "more than %d VM files; the rest were not read", kvmMaxVMs)
			break
		}
		data, ok := h.read(dir, name, &total)
		if !ok {
			continue
		}
		conf, g := proxmoxConfig(data)
		for _, gap := range g {
			h.gap(model.KindKVMInput, "%s: %s", name, gap)
		}
		h.present[m[1]] = true
		// A template can't be started.
		template, ok := proxmoxBool(conf["template"])
		if !ok && conf["template"] != "" {
			h.gap(model.KindKVMInput, "%s: the value of template was not understood", name)
		}
		if len(conf) == 0 || template {
			continue
		}
		vm := &kvmVM{}
		vm.ID = m[1]
		if n := conf["name"]; n != "" {
			vm.Name = Printable(n)
		}
		h.proxmoxVM(vm, conf)
		h.vms = append(h.vms, vm)
	}
	return h.result(dir), nil
}

func (h *kvmHost) proxmoxVM(vm *kvmVM, conf map[string]string) {
	keys := make([]string, 0, len(conf))
	for k := range conf {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		value := conf[key]
		switch {
		case proxmoxPCI.MatchString(key):
			p := proxmoxProperties(value, "host")
			switch {
			// A mediated device is a share of the card, not the card.
			case p["mdev"] != "":
				h.mediated++
			case p["host"] == "":
				h.gap(model.KindKVMIOMMU, "%s of VM %s names a resource mapping, so its PCI address is not known", key, vm.ID)
			default:
				for _, host := range strings.Split(p["host"], ";") {
					if address, ok := kvmAddress(host); ok {
						vm.devices = append(vm.devices, address)
					} else {
						h.gap(model.KindKVMIOMMU, "%s of VM %s was not understood", key, vm.ID)
					}
				}
			}
		case proxmoxDrive.MatchString(key):
			p := proxmoxProperties(value, "file")
			file := p["file"]
			if file == "" || file == "none" || file == "cdrom" {
				continue
			}
			ro, ok := proxmoxBool(p["ro"])
			if !ok && p["ro"] != "" {
				h.gap(model.KindKVMDisks, "%s of VM %s has a ro value that was not understood", key, vm.ID)
			}
			vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(file), where: "disk " + key,
				writable: p["media"] != "cdrom" && !ro})
		case proxmoxShare.MatchString(key):
			p := proxmoxProperties(value, "dirid")
			if p["dirid"] != "" {
				h.mappedFolders++
				vm.disks = append(vm.disks, kvmDisk{key: "mapping:" + p["dirid"], where: "shared folder " + key, writable: true})
			}
		}
	}
	switch t := proxmoxProperties(conf["vga"], "type")["type"]; {
	case strings.HasPrefix(t, "virtio") && strings.HasSuffix(t, "-gl"):
		vm.Graphics3D = append(vm.Graphics3D, "vga is "+Printable(t))
	case t == "", t == "std", t == "cirrus", t == "vmware", t == "none", t == "virtio", t == "virtio-ramfb",
		strings.HasPrefix(t, "qxl"), strings.HasPrefix(t, "serial"):
	default:
		h.gap(model.KindKVMVideo, "vga of VM %s has a type that was not judged", vm.ID)
	}
	if conf["ivshmem"] != "" {
		h.sharedMemory++
	}
	// KVM is on by default only for the architecture of the host, which the
	// file does not say. Proxmox VE runs on x86_64.
	arch := conf["arch"]
	if on, set := conf["kvm"]; set {
		switch v, ok := proxmoxBool(on); {
		case !ok:
			h.gap(model.KindKVMMachine, "the value of kvm of VM %s was not understood", vm.ID)
		case !v:
			vm.Machine = append(vm.Machine, "kvm is off, so it runs without KVM")
		}
	} else if arch != "" && arch != "x86_64" {
		h.gap(model.KindKVMMachine, "VM %s has another architecture and no kvm setting, so whether it uses KVM is not known", vm.ID)
	}
	if m := proxmoxProperties(conf["machine"], "type")["type"]; m != "" && !kvmSecureMachine(arch, m) {
		vm.Machine = append(vm.Machine, "machine type "+Printable(m))
	}
	if args := conf["args"]; args != "" {
		tokens, ok := splitCommand(args)
		if !ok {
			h.gap(model.KindKVMArgs, "args of VM %s has a quote that does not end", vm.ID)
		}
		h.kvmQEMUOptions(vm, tokens, "args")
	}
}
