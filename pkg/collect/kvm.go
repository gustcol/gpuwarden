// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// File names inside a --libvirt-dir or --proxmox-dir directory, one host per
// folder.
const (
	KVMFileTenants = "tenants.yaml"
	KVMFileIOMMU   = "iommu.txt"
	KVMFileVMs     = "vms.txt" // optional: the VMs of the host, one ID per line
)

const (
	kvmMaxFile    = 1 << 20
	kvmMaxTotal   = 64 << 20
	kvmMaxVMs     = 4096
	kvmMaxEntries = 100000 // entries of tenants.yaml
	kvmMaxDevices = 65536  // lines of iommu.txt
	kvmMaxUses    = 1 << 16
	kvmMaxSteps   = 1 << 22 // uses looked at below shared folders
)

var (
	kvmPCI = regexp.MustCompile(`^(?:([0-9a-fA-F]{4,8}):)?([0-9a-fA-F]{2}):([01][0-9a-fA-F])(?:\.([0-7]))?$`)
	// A line of iommu.txt: "<device> <group>", or the path of the device
	// under /sys/kernel/iommu_groups. A group can also hold devices that are
	// not PCI, such as mediated and platform devices.
	kvmIOMMUPair = regexp.MustCompile(`^([0-9A-Za-z_.,:@+-]{1,128})[ \t]+([0-9]{1,6})$`)
	kvmIOMMUPath = regexp.MustCompile(`^/sys/kernel/iommu_groups/([0-9]{1,6})/devices/([0-9A-Za-z_.,:@+-]{1,128})$`)
	// A name that starts like a PCI address has to be one.
	kvmLikePCI = regexp.MustCompile(`^[0-9a-fA-F]+:[0-9a-fA-F]+:`)
	kvmUUID    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	kvmVMID    = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)
)

// kvmAddress writes a PCI address as domain:bus:slot.function. Without a
// function it names every function of the slot.
func kvmAddress(s string) (string, bool) {
	m := kvmPCI.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	domain, _ := strconv.ParseUint("0"+m[1], 16, 64)
	out := strings.ToLower(fmt.Sprintf("%04x:%s:%s", domain, m[2], m[3]))
	if m[4] != "" {
		out += "." + m[4]
	}
	return out, true
}

type kvmDisk struct {
	key      string // what the disk or folder is; never printed
	where    string // the disk target or the option that names it
	writable bool
	folder   bool // a shared folder: what lies under it is part of it
}

// kvmVM is what one saved VM says, before tenants.yaml.
type kvmVM struct {
	model.KVMGuest
	devices []string // PCI addresses handed to the VM
	disks   []kvmDisk
}

// kvmHost collects the VMs of one folder and why they are not complete.
type kvmHost struct {
	proxmox bool
	vms     []*kvmVM
	gaps    map[string]*gaps // by the kind that names them
	// open is what the scan leaves open without being incomplete.
	mediated, mappedFolders, sharedMemory int
	present                               map[string]bool            // VMs that have a file
	rbd                                   map[string]map[string]bool // server lists of an image
}

func newKVMHost(proxmox bool) *kvmHost {
	return &kvmHost{proxmox: proxmox, gaps: map[string]*gaps{}, present: map[string]bool{}, rbd: map[string]map[string]bool{}}
}

// blind is for an option or setting that could hand the VM anything.
func (h *kvmHost) blind(format string, args ...any) {
	for _, kind := range []string{model.KindKVMArgs, model.KindKVMIOMMU, model.KindKVMDisks} {
		h.gap(kind, format, args...)
	}
}

// listed compares vms.txt with the files of the folder, and reports whether
// there is a vms.txt.
func (h *kvmHost) listed(dir string) bool {
	if _, err := os.Lstat(filepath.Join(dir, KVMFileVMs)); errors.Is(err, fs.ErrNotExist) {
		return false
	}
	data, err := readFabricFile(dir, KVMFileVMs, kvmMaxFile)
	if err != nil {
		h.gap(model.KindKVMInput, "%v", err)
		return true
	}
	lines, cut := nvlinkText(data)
	if cut {
		h.gap(model.KindKVMInput, "%s ends in the middle of a line", KVMFileVMs)
		lines = lines[:len(lines)-1]
	}
	bad := 0
	var missing []string
	listed := map[string]bool{}
	for i, line := range lines {
		id := strings.ToLower(strings.TrimSpace(line))
		switch {
		case id == "" || strings.HasPrefix(id, "#"):
		case h.proxmox && !kvmVMID.MatchString(id), !h.proxmox && !kvmUUID.MatchString(id):
			bad = cmpFirst(bad, i+1)
		default:
			listed[id] = true
			if !h.present[id] {
				missing = append(missing, id)
			}
		}
	}
	if bad > 0 {
		h.gap(model.KindKVMInput, "%s: line %d and maybe others are not the ID of a VM", KVMFileVMs, bad)
	}
	// A list that is empty or short, as a failed command leaves it, says
	// nothing about which files are missing.
	unlisted := 0
	for id := range h.present {
		if !listed[id] {
			unlisted++
		}
	}
	hint := ""
	if !h.proxmox {
		hint = "; with a stopped VM in the folder, make it with virsh list --all --uuid"
	}
	switch {
	case len(listed) == 0:
		h.gap(model.KindKVMInput, "%s lists no VM%s", KVMFileVMs, hint)
	case unlisted > 0:
		h.gap(model.KindKVMInput, "%d VMs with a file are not in %s%s", unlisted, KVMFileVMs, hint)
	}
	slices.Sort(missing)
	missing = slices.Compact(missing)
	if n := len(missing); n > 0 {
		h.gap(model.KindKVMInput, "%s lists %d VMs that have no file, such as %s", KVMFileVMs, n, strings.Join(missing[:min(n, 3)], ", "))
	}
	return true
}

func (h *kvmHost) gap(kind, format string, args ...any) {
	if h.gaps[kind] == nil {
		h.gaps[kind] = &gaps{}
	}
	if len(*h.gaps[kind]) <= fabricMaxGaps*20 {
		h.gaps[kind].add(format, args...)
	}
}

type kvmTenantsFile struct {
	Tenants        map[string][]kvmEntry `yaml:"tenants"`
	Infrastructure []kvmEntry            `yaml:"infrastructure"`
}

type kvmEntry struct {
	UUID string `yaml:"uuid"` // of a libvirt domain
	ID   string `yaml:"id"`   // of a Proxmox VM
}

type kvmOwner struct {
	tenant string // "" for infrastructure
	used   bool
}

// parseKVMTenants reads tenants.yaml. A VM is named by what only the operator
// sets: a tenant can often choose the name of a VM. An entry that is not
// understood is left out and named in the gaps; the others still count. It
// also returns the tenants that have no entry. Gaps do not quote the file.
func parseKVMTenants(data []byte, proxmox bool) (map[string]*kvmOwner, []string, gaps) {
	want := "a VM is named by uuid for libvirt and by id for Proxmox, not by name"
	var g gaps
	var f kvmTenantsFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		g.add("tenants.yaml is not in the expected format (%s)", want)
		// A type error leaves what did fit; after any other there is nothing.
		var typed *yaml.TypeError
		if !errors.As(err, &typed) {
			return nil, nil, g
		}
	} else if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		g.add("tenants.yaml holds more than one document; only the first was read")
	}
	if len(f.Tenants) == 0 {
		g.add("tenants.yaml lists no tenant")
		return nil, nil, g
	}
	out := map[string]*kvmOwner{}
	twice := map[string]bool{}
	bad, total := 0, 0
	add := func(tenant string, entries []kvmEntry) {
		for _, e := range entries {
			key, other := strings.ToLower(e.UUID), e.ID
			if proxmox {
				key, other = e.ID, e.UUID
			}
			if other != "" || proxmox && !kvmVMID.MatchString(key) || !proxmox && !kvmUUID.MatchString(key) {
				bad++
				continue
			}
			if total++; total > kvmMaxEntries {
				return
			}
			switch have := out[key]; {
			case twice[key]:
			case have == nil:
				out[key] = &kvmOwner{tenant: tenant}
			default:
				g.add("tenants.yaml lists %s twice", key)
				// With two owners it is not known whose the VM is.
				if have.tenant != tenant {
					twice[key] = true
					delete(out, key)
				}
			}
		}
	}
	names := make([]string, 0, len(f.Tenants))
	for name := range f.Tenants {
		names = append(names, name)
	}
	sort.Strings(names)
	var empty []string
	for _, name := range names {
		switch {
		case name == "":
			g.add("tenants.yaml has a tenant without a name")
			continue
		case len(f.Tenants[name]) == 0:
			empty = append(empty, name)
		}
		add(name, f.Tenants[name])
	}
	add("", f.Infrastructure)
	if bad > 0 {
		g.add("%d entries of tenants.yaml were left out: %s", bad, want)
	}
	if total > kvmMaxEntries {
		g.add("tenants.yaml has more than %d entries", kvmMaxEntries)
	}
	return out, empty, g
}

// parseIOMMU reads iommu.txt into the group of each PCI address.
func parseIOMMU(data []byte) (map[string]int, gaps) {
	out := map[string]int{}
	var g gaps
	lines, cut := nvlinkText(data)
	if cut {
		g.add("it ends in the middle of a line")
		lines = lines[:len(lines)-1]
	}
	unknown := 0
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var name, group string
		if m := kvmIOMMUPath.FindStringSubmatch(line); m != nil {
			group, name = m[1], m[2]
		} else if m := kvmIOMMUPair.FindStringSubmatch(line); m != nil {
			name, group = m[1], m[2]
		}
		address, ok := kvmAddress(name)
		if !ok || !strings.Contains(address, ".") {
			// The other lines still count: one of them may hold a shared group.
			if name == "" || kvmLikePCI.MatchString(name) {
				unknown = cmpFirst(unknown, i+1)
			}
			continue
		}
		n, _ := strconv.Atoi(group)
		if have, twice := out[address]; twice && have != n {
			g.add("%s is listed in two groups", address)
		}
		if len(out) >= kvmMaxDevices {
			g.add("it lists more devices than are judged")
			return out, g
		}
		out[address] = n
	}
	if unknown > 0 {
		g.add("line %d and maybe others were not understood", unknown)
	}
	if len(out) == 0 {
		g.add("it lists no PCI device")
	}
	return out, g
}

// kvmFolder lists the files of a saved host. Hidden files are left alone.
func kvmFolder(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if n := e.Name(); !strings.HasPrefix(n, ".") && n != KVMFileTenants && n != KVMFileIOMMU && n != KVMFileVMs {
			names = append(names, n)
		}
	}
	return names, nil
}

// read returns one saved file, within the limit for all of them together.
func (h *kvmHost) read(dir, name string, total *int) ([]byte, bool) {
	data, err := readFabricFile(dir, name, kvmMaxFile)
	if err != nil {
		h.gap(model.KindKVMInput, "%v", err)
		return nil, false
	}
	if *total += len(data); *total > kvmMaxTotal {
		h.gap(model.KindKVMInput, "the VM files are larger than %d MiB together; %s and maybe others were not read", kvmMaxTotal>>20, Printable(name))
		return nil, false
	}
	return data, true
}

// result compares the VMs with tenants.yaml and iommu.txt.
func (h *kvmHost) result(dir string) *Result {
	owners := map[string]*kvmOwner{}
	data, err := readFabricFile(dir, KVMFileTenants, kvmMaxFile)
	if err != nil {
		h.gap(model.KindKVMTenants, "%v, so it is not known whose the VMs are", err)
	} else {
		o, empty, g := parseKVMTenants(data, h.proxmox)
		if o != nil {
			owners = o
		}
		for _, gap := range g {
			h.gap(model.KindKVMTenants, "%s", gap)
		}
		for _, name := range empty {
			h.gap(model.KindKVMTenants, "%s gives tenant %s no VM", KVMFileTenants, Printable(name))
		}
	}
	var tenantNames []string
	for _, o := range owners {
		tenantNames = append(tenantNames, o.tenant)
	}
	tenantLabels := labels(tenantNames)

	slices.SortStableFunc(h.vms, func(a, b *kvmVM) int { return strings.Compare(a.ID, b.ID) })
	unlisted := 0
	seen := map[string]int{}
	for _, vm := range h.vms {
		if o := owners[vm.ID]; o != nil {
			o.used = true
			vm.Tenant, vm.Label, vm.Infra = o.tenant, tenantLabels[o.tenant], o.tenant == ""
		} else if len(owners) > 0 {
			unlisted++
		}
		if seen[vm.ID]++; seen[vm.ID] > 1 {
			h.gap(model.KindKVMInput, "two files are of VM %s", Printable(vm.ID))
		}
	}
	if unlisted > 0 {
		h.gap(model.KindKVMTenants, "%d VMs are not in %s: they were judged as tenant VMs, and what they share with tenants was not judged", unlisted, KVMFileTenants)
	}

	res := &Result{NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Details: map[string]string{}}
	add := func(kind, name string, spec map[string]any) {
		res.Resources = append(res.Resources, model.Resource{
			"kind": kind, "apiVersion": "kvm/v1", "metadata": map[string]any{"name": name}, "spec": spec,
		})
	}
	count := map[string]int{}
	for _, vm := range h.vms {
		name := vm.ID
		if count[name]++; count[name] > 1 {
			name += " #" + strconv.Itoa(count[name])
		}
		add(model.KindKVMGuest, name, map[string]any{"guest": vm.KVMGuest})
	}
	h.groups(dir, add)
	h.storage(add)
	for _, hosts := range h.rbd {
		if len(hosts) > 1 {
			h.gap(model.KindKVMDisks, "an rbd image is named with different server lists, so whether it is one image was not judged")
		}
	}
	listed := h.listed(dir)

	unused := 0
	for _, o := range owners {
		if o.tenant != "" && !o.used {
			unused++
		}
	}
	add(model.KindKVMHost, "host", map[string]any{
		"proxmox": h.proxmox, "unused": unused, "mediated": h.mediated, "mappedFolders": h.mappedFolders,
		"sharedMemory": h.sharedMemory, "listed": listed,
	})

	if len(h.vms) == 0 {
		res.NotCollected[model.KindKVMData] = true
		all := gaps{"no VM was read"}
		if g := h.gaps[model.KindKVMInput]; g != nil {
			all = append(all, *g...)
		}
		res.Details[model.KindKVMData] = all.String()
		return res
	}
	for kind, g := range h.gaps {
		res.PartlyRead[kind] = true
		res.Details[kind] = g.String()
	}
	return res
}

type kvmAdd func(kind, name string, spec map[string]any)

// groups puts the passthrough devices of the VMs into their IOMMU groups.
func (h *kvmHost) groups(dir string, add kvmAdd) {
	if !slices.ContainsFunc(h.vms, func(vm *kvmVM) bool { return len(vm.devices) > 0 }) {
		return // nothing is handed to a VM, so no group matters
	}
	data, err := readFabricFile(dir, KVMFileIOMMU, kvmMaxFile*4)
	if err != nil {
		h.gap(model.KindKVMIOMMU, "%v, so the IOMMU groups of the devices are not known", err)
		return
	}
	table, g := parseIOMMU(data)
	for _, gap := range g {
		h.gap(model.KindKVMIOMMU, "%s: %s", KVMFileIOMMU, gap)
	}
	slots := map[string][]string{} // domain:bus:slot to its functions
	for address := range table {
		slot := address[:strings.LastIndexByte(address, '.')]
		slots[slot] = append(slots[slot], address)
	}
	groups := map[int][]model.KVMUse{}
	uses := 0
	for _, vm := range h.vms {
		seen := map[string]bool{}
		for _, device := range vm.devices {
			addresses := []string{device}
			if !strings.Contains(device, ".") {
				addresses = slots[device]
				slices.Sort(addresses)
			}
			if len(addresses) == 0 {
				h.gap(model.KindKVMIOMMU, "%s does not list %s", KVMFileIOMMU, device)
			}
			for _, a := range addresses {
				group, ok := table[a]
				if !ok {
					h.gap(model.KindKVMIOMMU, "%s does not list %s", KVMFileIOMMU, a)
					continue
				}
				if !seen[a] && uses < kvmMaxUses {
					seen[a] = true
					uses++
					groups[group] = append(groups[group], model.KVMUse{KVMVM: vm.KVMVM, Where: a})
				}
			}
		}
	}
	if uses >= kvmMaxUses {
		h.gap(model.KindKVMIOMMU, "the VMs name more devices than are judged")
	}
	ids := make([]int, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		// Group numbers can change at a restart; the lowest address is stable.
		first := groups[id][0].Where
		for _, u := range groups[id] {
			first = min(first, u.Where)
		}
		add(model.KindKVMIOMMUGroup, first, map[string]any{"uses": groups[id]})
	}
}

// storage puts together the VMs that use one disk or folder. A folder also
// takes in what lies under it.
func (h *kvmHost) storage(add kvmAdd) {
	uses := map[string][]model.KVMUse{}
	folders := map[string]bool{}
	n, steps := 0, 0
	for _, vm := range h.vms {
		for _, d := range vm.disks {
			if n++; n > kvmMaxUses {
				h.gap(model.KindKVMDisks, "the VMs have more disks than are judged")
				break
			}
			uses[d.key] = append(uses[d.key], model.KVMUse{KVMVM: vm.KVMVM, Where: d.where, Writable: d.writable})
			if d.folder {
				folders[d.key] = true
			}
		}
	}
	keys := make([]string, 0, len(uses))
	for k := range uses {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		all := slices.Clone(uses[key])
		if folders[key] {
			prefix := strings.TrimSuffix(key, "/") + "/"
			i, _ := slices.BinarySearch(keys, prefix)
			// One use of each VM below the folder says enough, and a
			// writable one says the most.
			below := map[string]int{}
			for ; i < len(keys) && strings.HasPrefix(keys[i], prefix) && steps <= kvmMaxSteps; i++ {
				for _, u := range uses[keys[i]] {
					steps++
					if j, ok := below[u.ID]; !ok {
						below[u.ID] = len(all)
						all = append(all, u)
					} else if u.Writable && !all[j].Writable {
						all[j] = u
					}
				}
			}
			if steps > kvmMaxSteps {
				h.gap(model.KindKVMDisks, "there are more disks below shared folders than are compared")
			}
		}
		if len(all) < 2 {
			continue
		}
		sum := sha256.Sum256([]byte(key))
		add(model.KindKVMStorage, "disk-"+hex.EncodeToString(sum[:6]), map[string]any{"uses": all, "folder": folders[key]})
	}
}

// kvmPathKey names a disk or folder on the host.
func kvmPathKey(s string) string {
	if strings.HasPrefix(s, "/") {
		return "path:" + path.Clean(s)
	}
	return "name:" + s
}
