// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// QEMU options given past libvirt or Proxmox. Values can hold passwords and
// keys, so nothing here reports one: a message holds names from these lists.
// The options are those of
// https://www.qemu.org/docs/master/system/invocation.html

// kvmValueOptions take a value, so the next token is never an option.
var kvmValueOptions = []string{
	"accel", "acpitable", "action", "add-fd", "append", "audio", "audiodev", "bios", "blockdev", "boot", "cdrom",
	"chardev", "compat", "cpu", "device", "display", "drive", "fda", "fdb", "fsdev", "fw_cfg", "gdb", "global",
	"hda", "hdb", "hdc", "hdd", "icount", "incoming", "initrd", "k", "kernel", "L", "m", "machine", "M", "mem-path",
	"mon", "monitor", "msg", "mtdblock", "name", "net", "netdev", "nic", "numa", "object", "overcommit", "parallel",
	"pflash", "pidfile", "qmp", "qmp-pretty", "readconfig", "rtc", "run-with", "sandbox", "sd", "seed", "serial",
	"set", "smbios", "smp", "spice", "tb-size", "tpmdev", "trace", "uuid", "vga", "virtfs", "vnc", "watchdog",
	"watchdog-action",
}

var kvmFlags = []string{"daemonize", "enable-kvm", "full-screen", "mem-prealloc", "no-acpi", "no-fd-bootchk",
	"no-hpet", "no-reboot", "no-shutdown", "no-user-config", "nodefaults", "nographic", "only-migratable",
	"preconfig", "S", "s", "snapshot", "usb"}

// Options that give the VM something of the host that the manager does not
// see, so it neither confines nor checks it. "" is a disk image given without
// an option.
var kvmHostOptions = []string{"", "add-fd", "blockdev", "cdrom", "drive", "fda", "fdb", "fsdev", "hda", "hdb",
	"hdc", "hdd", "mtdblock", "net", "netdev", "nic", "pflash", "readconfig", "sd", "set", "virtfs"}

// Block drivers that hold no storage of their own, or a file or folder of the
// host. Any other one without a file name can't be compared.
var kvmLocalDrivers = []string{"blkdebug", "blkverify", "bochs", "cloop", "compress", "copy-before-write",
	"copy-on-read", "dmg", "file", "host_cdrom", "host_device", "luks", "null-aio", "null-co", "parallels",
	"preallocate", "qcow", "qcow2", "qed", "quorum", "raw", "replication", "snapshot-access", "throttle", "vdi",
	"vhdx", "vmdk", "vpc", "vvfat"}

// Block drivers whose path= is a device of the host.
var kvmPathDrivers = []string{"nvme-io_uring", "virtio-blk-vhost-vdpa"}

// The parts of a -blockdev key that are followed. QEMU nests a few, and the
// work below grows with the square of the number.
const kvmMaxKeyParts = 32

// Prefixes of a file name that reach storage by other means than a path.
var kvmProtocols = []string{"blkdebug", "blkverify", "ftp", "ftps", "gluster", "http", "https", "iscsi", "json",
	"nbd", "nfs", "nvme", "rbd", "sheepdog", "ssh", "vxhs"}

type kvmOption struct{ name, value string }

func kvmOptions(tokens []string) []kvmOption {
	var out []kvmOption
	for i := 0; i < len(tokens); i++ {
		name, ok := strings.CutPrefix(tokens[i], "-")
		if !ok {
			// QEMU takes a word that is no option as the first disk.
			if tokens[i] != "" {
				out = append(out, kvmOption{value: tokens[i]})
			}
			continue
		}
		o := kvmOption{name: strings.TrimPrefix(name, "-")}
		if i+1 < len(tokens) && !slices.Contains(kvmFlags, o.name) &&
			(slices.Contains(kvmValueOptions, o.name) || !strings.HasPrefix(tokens[i+1], "-")) {
			i++
			o.value = tokens[i]
		}
		out = append(out, o)
	}
	return out
}

// kvmKeyValues splits a QEMU option value. A first part without "=" is the
// value of implied.
func kvmKeyValues(value, implied string) map[string]string {
	out := map[string]string{}
	// ",," is a comma inside a value.
	for i, part := range strings.Split(strings.ReplaceAll(value, ",,", "\x00"), ",") {
		k, v, ok := strings.Cut(strings.ReplaceAll(part, "\x00", ","), "=")
		switch {
		case ok:
			out[k] = v
		case i == 0 && implied != "":
			out[implied] = k
		default:
			out[k] = "on"
		}
	}
	return out
}

func kvmOn(v string) bool { return v == "on" || v == "yes" || v == "true" || v == "y" }

// kvmListen says what a listen address takes in: "all" interfaces, only
// "loopback", one "other" address, or "unknown" for a name.
func kvmListen(host string) string {
	host, _, _ = strings.Cut(strings.Trim(host, "[]"), "%")
	switch host {
	case "", "0":
		return "all"
	case "localhost":
		return "loopback"
	}
	ip := net.ParseIP(host)
	switch {
	case ip == nil:
		return "unknown"
	case ip.IsUnspecified():
		return "all"
	case ip.IsLoopback():
		return "loopback"
	}
	return "other"
}

// kvmQEMUOptions judges the options of one VM. source is where they come
// from, such as "qemu:commandline".
func (h *kvmHost) kvmQEMUOptions(vm *kvmVM, tokens []string, source string) {
	options := kvmOptions(tokens)
	chardevs := map[string]map[string]string{}
	for _, o := range options {
		if o.name == "chardev" {
			kv := kvmKeyValues(o.value, "backend")
			chardevs[kv["id"]] = kv
		}
	}
	said := func(list *[]string, what string) {
		if !slices.Contains(*list, what) {
			*list = append(*list, what)
		}
	}
	rank := map[string]int{"": 0, "medium": 1, "high": 2}
	raise := func(s string) {
		if rank[s] > rank[vm.OptionsSeverity] {
			vm.OptionsSeverity = s
		}
	}
	unclear := func(kind, option string) {
		h.gap(kind, "%s of VM %s has a value that was not judged", option, vm.ID)
	}
	// overTCP files a monitor under what can reach it.
	overTCP := func(option, host string) {
		list := &vm.Monitor
		if kvmListen(host) == "loopback" {
			list = &vm.MonitorLocal
		}
		said(list, option+" over TCP or UDP without TLS and client authorization")
	}
	// network judges a character device that carries a monitor.
	network := func(option, id string) {
		c, ok := chardevs[id]
		if !ok {
			h.gap(model.KindKVMMonitor, "%s of VM %s uses a character device that %s does not define", option, vm.ID, source)
			return
		}
		switch c["backend"] {
		case "socket":
			switch {
			case c["path"] != "":
			case c["fd"] != "":
				h.gap(model.KindKVMMonitor, "%s of VM %s uses a socket that was opened elsewhere", option, vm.ID)
			case c["tls-creds"] == "" || c["tls-authz"] == "":
				overTCP(option, c["host"])
			}
		case "udp":
			said(&vm.Monitor, option+" over TCP or UDP without TLS and client authorization")
		case "braille", "console", "dbus", "file", "memory", "msmouse", "null", "parallel", "parport", "pipe", "pty",
			"ringbuf", "serial", "spiceport", "spicevmc", "stdio", "testdev", "tty", "vc", "wctablet":
		default:
			unclear(model.KindKVMMonitor, option)
		}
	}
	// legacy judges the short form of a character device.
	var legacy func(option, device string)
	legacy = func(option, device string) {
		scheme, rest, _ := strings.Cut(device, ":")
		switch scheme {
		case "tcp", "telnet", "websocket":
			address, _, _ := strings.Cut(rest, ",")
			overTCP(option, address[:max(0, strings.LastIndexByte(address, ':'))])
		case "udp":
			said(&vm.Monitor, option+" over TCP or UDP without TLS and client authorization")
		case "mon":
			legacy(option, rest)
		case "chardev":
			id, _, _ := strings.Cut(rest, ",")
			network(option, id)
		case "braille", "con", "file", "msmouse", "none", "null", "pipe", "pty", "stdio", "unix", "vc", "wctablet":
		default:
			if !strings.HasPrefix(device, "/dev/") {
				unclear(model.KindKVMMonitor, option)
			}
		}
	}

	var named []string
	other := false
	var nodes []map[string]string // the -blockdev options
	attached := map[string]bool{} // what a -device has as its drive
	opaque := false               // a -blockdev that could use any node
	for _, o := range options {
		name := "-" + o.name
		switch {
		case o.name == "":
			said(&named, "a disk image without an option")
		case slices.Contains(kvmValueOptions, o.name) || slices.Contains(kvmFlags, o.name):
			said(&named, name)
		default:
			other = true
			h.blind("VM %s has a QEMU option that is not known here, so what it gives the VM was not judged", vm.ID)
		}
		if slices.Contains(kvmHostOptions, o.name) {
			raise("medium")
		}
		switch o.name {
		case "s", "gdb":
			// The GDB socket has no authentication:
			// https://www.qemu.org/docs/master/system/gdb.html
			switch scheme, _, _ := strings.Cut(o.value, ":"); {
			case o.name == "gdb" && scheme == "none":
			case o.name == "gdb" && (scheme == "unix" || scheme == "stdio" || scheme == "pty"):
				raise("medium")
			default:
				raise("high")
			}
		case "monitor", "qmp", "qmp-pretty":
			legacy(name, o.value)
		case "serial", "parallel":
			if strings.HasPrefix(o.value, "mon:") || strings.HasPrefix(o.value, "chardev:") && kvmOn(chardevs[strings.TrimPrefix(o.value, "chardev:")]["mux"]) {
				legacy(name, o.value)
			}
		case "mon":
			network(name, kvmKeyValues(o.value, "chardev")["chardev"])
		case "readconfig":
			h.blind("VM %s reads more QEMU options from a file that is not in the folder", vm.ID)
		case "set":
			h.blind("-set of VM %s changes other options and was not judged", vm.ID)
		case "accel":
			switch kvmKeyValues(o.value, "accel")["accel"] {
			case "tcg":
				said(&vm.Machine, "-accel runs it without KVM")
			case "kvm":
			default:
				unclear(model.KindKVMMachine, name)
			}
		case "machine", "M":
			kv := kvmKeyValues(o.value, "type")
			if a := kv["accel"]; a != "" && !strings.HasPrefix(a, "kvm") {
				said(&vm.Machine, name+" runs it without KVM")
			}
			if t := kv["type"]; t != "" && !kvmSecureMachine("", t) {
				said(&vm.Machine, name+" sets a machine type outside the policy")
			}
		case "device":
			if strings.HasPrefix(o.value, "{") {
				h.gap(model.KindKVMArgs, "-device of VM %s is written as JSON and was not judged", vm.ID)
				h.gap(model.KindKVMIOMMU, "-device of VM %s is written as JSON and was not judged", vm.ID)
				h.gap(model.KindKVMDisks, "-device of VM %s is written as JSON and was not judged", vm.ID)
				continue
			}
			kv := kvmKeyValues(o.value, "driver")
			driver := kv["driver"]
			attached[kv["drive"]] = true
			switch {
			case strings.HasPrefix(driver, "vfio-pci"):
				raise("medium")
				h.kvmVFIOArg(vm, kv)
			case strings.HasPrefix(driver, "vfio-"):
				raise("medium")
				unclear(model.KindKVMIOMMU, name)
			case kvm3D(driver) || strings.HasPrefix(driver, "virtio-") && kvmOn(kv["virgl"]):
				said(&vm.Graphics3D, "-device adds a virtio GPU with 3D")
			case strings.HasPrefix(driver, "vhost-user-gpu"), strings.HasPrefix(driver, "vhost-user-vga"):
				// Whether it does 3D is set in the program behind it.
				raise("medium")
				unclear(model.KindKVMVideo, name)
			case strings.HasPrefix(driver, "usb-host"), strings.HasPrefix(driver, "vhost-"), strings.HasPrefix(driver, "scsi-generic"):
				raise("medium")
			}
		case "object":
			if strings.HasPrefix(o.value, "memory-backend-file") {
				raise("medium")
				if kvmOn(kvmKeyValues(o.value, "type")["share"]) {
					h.sharedMemory++
				}
			}
		case "net", "netdev", "nic":
			// The user network can share a folder of the host over SMB.
			if dir := kvmKeyValues(o.value, "type")["smb"]; dir != "" {
				vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(dir), where: "option " + name, writable: true, folder: true})
			}
		case "vnc":
			h.kvmVNCArg(vm, name, o.value)
		case "display":
			if v, ok := strings.CutPrefix(o.value, "vnc="); ok {
				h.kvmVNCArg(vm, "-display vnc", v)
				continue
			}
			switch kind, _, _ := strings.Cut(o.value, ","); kind {
			case "cocoa", "curses", "dbus", "egl-headless", "gtk", "none", "sdl", "spice-app":
			default:
				unclear(model.KindKVMArgs, name)
			}
		case "spice":
			kv := kvmKeyValues(o.value, "")
			// A ticket is asked for unless it is turned off.
			if kvmOn(kv["unix"]) || !kvmOn(kv["disable-ticketing"]) || kvmOn(kv["sasl"]) || kv["port"] == "" && kv["tls-port"] != "" {
				continue
			}
			switch kvmListen(kv["addr"]) {
			case "all":
				said(&vm.Display, "-spice without a password or TLS")
			case "unknown":
				unclear(model.KindKVMDisplay, name)
			}
		case "blockdev":
			if strings.HasPrefix(o.value, "{") {
				opaque = true
				h.gap(model.KindKVMDisks, "-blockdev of VM %s is written as JSON and was not compared", vm.ID)
				continue
			}
			nodes = append(nodes, kvmKeyValues(o.value, "driver"))
		case "", "drive", "virtfs", "fsdev", "hda", "hdb", "hdc", "hdd", "cdrom", "fda", "fdb", "pflash", "sd", "mtdblock":
			h.kvmDiskArg(vm, o)
		}
	}
	h.kvmBlockdevs(vm, nodes, attached, opaque)
	if other {
		named = append(named, "options that are not in the list")
	}
	if len(named) > 0 {
		said(&vm.Options, source+" sets "+strings.Join(named, ", "))
	}
}

func kvm3D(driver string) bool {
	return (strings.HasPrefix(driver, "virtio-gpu") || strings.HasPrefix(driver, "virtio-vga")) &&
		(strings.Contains(driver, "-gl") || strings.Contains(driver, "rutabaga"))
}

// kvmVFIOArg takes a device that is handed over past the manager into the
// IOMMU groups.
func (h *kvmHost) kvmVFIOArg(vm *kvmVM, kv map[string]string) {
	address := kv["host"]
	if dev, ok := strings.CutPrefix(kv["sysfsdev"], "/sys/bus/pci/devices/"); ok {
		address = dev
	}
	if a, ok := kvmAddress(address); ok && strings.Contains(a, ".") {
		vm.devices = append(vm.devices, a)
		return
	}
	h.gap(model.KindKVMIOMMU, "the PCI address of a vfio-pci device in the options of VM %s was not read", vm.ID)
}

// kvmVNCArg judges a -vnc value: host:display, unix:path or none.
func (h *kvmHost) kvmVNCArg(vm *kvmVM, option, value string) {
	where, rest, _ := strings.Cut(value, ",")
	if where == "none" || strings.HasPrefix(where, "unix:") {
		return
	}
	i := strings.LastIndexByte(where, ':')
	if i < 0 {
		h.gap(model.KindKVMDisplay, "%s of VM %s was not understood", option, vm.ID)
		return
	}
	if _, err := strconv.Atoi(where[i+1:]); err != nil {
		h.gap(model.KindKVMDisplay, "%s of VM %s was not understood", option, vm.ID)
		return
	}
	kv := kvmKeyValues(rest, "")
	if kvmOn(kv["password"]) || kv["password-secret"] != "" || kvmOn(kv["sasl"]) || kv["tls-creds"] != "" {
		return
	}
	switch kvmListen(where[:i]) {
	case "all":
		if what := option + " without a password or TLS"; !slices.Contains(vm.Display, what) {
			vm.Display = append(vm.Display, what)
		}
	case "unknown":
		h.gap(model.KindKVMDisplay, "%s of VM %s listens on an address given by name, which was not judged", option, vm.ID)
	}
}

// kvmDiskArg takes a disk or folder that -drive, -virtfs, -fsdev or an option
// of its own gives past the manager. -blockdev is judged by kvmBlockdevs.
func (h *kvmHost) kvmDiskArg(vm *kvmVM, o kvmOption) {
	where := "option -" + o.name
	if o.name == "" {
		where = "a disk image without an option"
	}
	writable := o.name != "cdrom"
	switch o.name {
	case "virtfs", "fsdev":
		kv := kvmKeyValues(o.value, "")
		switch {
		case kv["path"] != "":
			vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(kv["path"]), where: where, writable: !kvmOn(kv["readonly"]), folder: true})
		case kv["synth"] == "":
			h.kvmNotCompared(vm, where)
		}
	case "drive":
		if strings.HasPrefix(o.value, "{") {
			h.gap(model.KindKVMDisks, "-drive of VM %s is written as JSON and was not compared", vm.ID)
			return
		}
		kv := kvmKeyValues(o.value, "")
		if kvmOn(kv["readonly"]) || kvmOn(kv["read-only"]) || kv["media"] == "cdrom" {
			writable = false
		}
		found, elsewhere := false, false
		for _, k := range slices.Sorted(maps.Keys(kv)) {
			segs := strings.Split(k, ".")
			last := segs[len(segs)-1]
			below := writable && !slices.Contains(segs, "backing")
			switch {
			case k == "file" || last == "filename":
				found = true
				h.kvmImage(vm, where, kv[k], below, false)
			case last == "dir":
				found = true
				h.kvmImage(vm, where, kv[k], below, true)
			case last == "driver" && !slices.Contains(kvmLocalDrivers, kv[k]):
				elsewhere = true
			}
		}
		if !found && (elsewhere || slices.ContainsFunc(slices.Collect(maps.Keys(kv)), func(k string) bool { return strings.HasPrefix(k, "file.") })) {
			h.kvmNotCompared(vm, where)
		}
	default:
		h.kvmImage(vm, where, o.value, writable, false)
	}
}

func (h *kvmHost) kvmNotCompared(vm *kvmVM, where string) {
	h.gap(model.KindKVMDisks, "%s of VM %s names storage in a form that was not compared", where, vm.ID)
}

// kvmImage takes a file, device or folder named in the options.
func (h *kvmHost) kvmImage(vm *kvmVM, where, file string, writable, folder bool) {
	scheme, rest, ok := strings.Cut(file, ":")
	switch {
	case !ok || strings.Contains(scheme, "/"):
	case scheme == "file" || scheme == "host_device" || scheme == "host_cdrom":
		file = rest
	case scheme == "fat":
		file, folder = rest[strings.LastIndexByte(rest, ':')+1:], true
	case slices.Contains(kvmProtocols, scheme):
		h.kvmNotCompared(vm, where)
		return
	}
	if file != "" {
		vm.disks = append(vm.disks, kvmDisk{key: kvmPathKey(file), where: where, writable: writable, folder: folder})
	}
}

// kvmRef is one node that uses another node by its name.
type kvmRef struct {
	from int
	// read is set when the use can't write: through backing=, or below a
	// part of the node that is read only.
	read bool
}

// kvmBelow reports whether what the keys name is only read: it is a backing
// file, or it or something above it is read only.
func kvmBelow(node map[string]string, prefix []string) bool {
	if slices.Contains(prefix, "backing") {
		return true
	}
	for i := 0; i <= len(prefix); i++ {
		if kvmOn(node[strings.Join(append(slices.Clone(prefix[:i]), "read-only"), ".")]) {
			return true
		}
	}
	return false
}

// kvmChild reports whether the keys name a child of a node.
func kvmChild(segs []string) bool {
	switch segs[len(segs)-1] {
	case "backing", "data-file", "file", "image", "raw", "target", "test":
		return true
	}
	if n := len(segs); n >= 2 && segs[n-2] == "children" {
		_, err := strconv.Atoi(segs[n-1])
		return err == nil
	}
	return false
}

// kvmLoop reports whether a node uses itself through others.
func kvmLoop(parents [][]kvmRef) bool {
	state := make([]byte, len(parents)) // 1 on the path, 2 done
	var visit func(i int) bool
	visit = func(i int) bool {
		if state[i] == 0 {
			state[i] = 1
			for _, p := range parents[i] {
				if visit(p.from) {
					return true
				}
			}
			state[i] = 2
		}
		return state[i] == 1
	}
	for i := range parents {
		if visit(i) {
			return true
		}
	}
	return false
}

// kvmBlockdevs takes the files and folders of the -blockdev nodes. A node can
// use another one by name, so whether a file is written depends on all of them:
// https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#qapi-definition-QMP-block-core.BlockdevOptions
func (h *kvmHost) kvmBlockdevs(vm *kvmVM, nodes []map[string]string, attached map[string]bool, opaque bool) {
	unresolved := func() {
		h.gap(model.KindKVMDisks, "the -blockdev nodes of VM %s can't be put together, so a disk of it was not compared", vm.ID)
	}
	for _, n := range nodes {
		for k := range n {
			if strings.Count(k, ".") >= kvmMaxKeyParts {
				// What is left out could use any node.
				delete(n, k)
				opaque = true
				h.kvmNotCompared(vm, "option -blockdev")
			}
		}
	}
	names, twice := map[string]int{}, map[string]bool{}
	for i, n := range nodes {
		if name := n["node-name"]; name != "" {
			if _, ok := names[name]; ok {
				twice[name] = true
				unresolved()
			}
			names[name] = i
		}
	}
	parents := make([][]kvmRef, len(nodes))
	for i, n := range nodes {
		for _, k := range slices.Sorted(maps.Keys(n)) {
			segs := strings.Split(k, ".")
			if to := n[k]; to != "" && to != "null" && kvmChild(segs) {
				if j, ok := names[to]; ok {
					parents[j] = append(parents[j], kvmRef{from: i, read: kvmBelow(n, segs)})
				} else {
					unresolved()
				}
			}
		}
	}
	if kvmLoop(parents) {
		// QEMU starts no such VM, so nothing about its nodes is taken.
		unresolved()
		return
	}
	// written reports whether something can write to a node, and whether
	// that can be told.
	type answer struct{ written, known bool }
	memo := map[int]answer{}
	var written func(i int) answer
	written = func(i int) answer {
		if a, ok := memo[i]; ok {
			return a
		}
		memo[i] = answer{}
		name := nodes[i]["node-name"]
		a := answer{known: true}
		switch {
		case twice[name]:
			a.known = false
		case kvmOn(nodes[i]["read-only"]):
		case name != "" && attached[name]:
			a.written = true
		case len(parents[i]) == 0:
			// Nothing here uses it, unless something that was not read does.
			a.written, a.known = !opaque, !opaque
		default:
			for _, p := range parents[i] {
				if p.read {
					continue
				}
				from := written(p.from)
				a.written = a.written || from.written
				a.known = a.known && from.known
			}
			a.known = a.known || a.written
		}
		memo[i] = a
		return a
	}
	const where = "option -blockdev"
	for i, n := range nodes {
		top := written(i)
		for _, k := range slices.Sorted(maps.Keys(n)) {
			segs := strings.Split(k, ".")
			prefix, last := segs[:len(segs)-1], segs[len(segs)-1]
			at := func(key string) string { return n[strings.Join(append(slices.Clone(prefix), key), ".")] }
			switch {
			case last == "driver" && !slices.Contains(kvmLocalDrivers, n[k]):
				// Only a file name or a path says what the host holds.
				if at("filename") == "" && at("dir") == "" && (at("path") == "" || !slices.Contains(kvmPathDrivers, n[k])) {
					h.gap(model.KindKVMDisks, "-blockdev of VM %s names storage without a file name and was not compared", vm.ID)
				}
			case last == "driver" && (n[k] == "file" || n[k] == "host_device" || n[k] == "host_cdrom") && at("filename") == "",
				last == "driver" && n[k] == "vvfat" && at("dir") == "":
				h.kvmNotCompared(vm, where)
			case last == "filename" || last == "dir" || last == "path" && slices.Contains(kvmPathDrivers, at("driver")):
				read := kvmBelow(n, prefix)
				switch {
				case !read && !top.known:
					unresolved()
				default:
					h.kvmImage(vm, where, n[k], !read && top.written, last == "dir")
				}
			}
		}
	}
}

// kvmSecureMachine reports whether QEMU's security policy covers the machine
// type. arch is "" when it is not known, and then any listed type passes.
// https://www.qemu.org/docs/master/system/security.html
func kvmSecureMachine(arch, machine string) bool {
	is := func(base string) bool {
		return machine == base || strings.HasPrefix(machine, base+"-") || strings.HasPrefix(machine, base+"+")
	}
	x86 := is("pc") || is("q35") || is("microvm") || is("xenfv") || is("xenpv") || is("xenpvh")
	switch arch {
	case "x86_64", "i686":
		return x86
	case "aarch64", "riscv32", "riscv64", "loongarch64":
		return is("virt")
	case "s390x":
		return is("s390-ccw-virtio")
	case "ppc64", "ppc64le":
		return is("pseries")
	case "":
		return x86 || is("virt") || is("s390-ccw-virtio") || is("pseries")
	}
	return false
}
