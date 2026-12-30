// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"encoding/binary"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var kvmIDs = []string{"kvm-acs", "kvm-gpu-reset", "kvm-cpu-mitigations", "kvm-vfio-params", "kvm-ksm", "kvm-libvirt-socket", "kvm-vfio-device"}

const vulns = "sys/devices/system/cpu/vulnerabilities/"

// kvm makes the node one with a virtual machine running.
func (n *node) kvm() {
	n.mkdir("sys/module/kvm")
	n.proc(500, 64055, "qemu-system-x86", "0::/machine.slice", "/dev/kvm", "anon_inode:kvm-vm")
}

// badHost has every setting the VM checks report.
func (n *node) badHost() {
	n.file(vulns+"vmscape", "Vulnerable\n", 0o444)
	n.file("sys/kernel/mm/ksm/run", "1\n", 0o444)
	n.param("vfio_iommu_type1", "allow_unsafe_interrupts", "Y")
}

// An ordinary GPU, Kubernetes or Slurm node is not judged, whatever its
// kernel settings are.
func TestKVMChecksOnOrdinaryHost(t *testing.T) {
	for name, setup := range map[string]func(n *node){
		"gpu":        func(n *node) { n.pci("0000:41:00.0", "0x10de", "0x030200", "nvidia") },
		"kvm loaded": func(n *node) { n.mkdir("sys/module/kvm"); n.proc(200, 1000, "bash", "0::/user.slice") },
		"slurm":      func(n *node) { n.mkdir("sys/module/kvm"); n.slurm("ConstrainDevices=yes\n", "task/cgroup") },
		"kubernetes": func(n *node) { n.proc(200, 0, "kubelet", "0::/system.slice") },
		"emulator":   func(n *node) { n.proc(200, 1000, "qemu-system-x86", "0::/user.slice") },
		"a tenant's program with the name": func(n *node) {
			n.mkdir("sys/module/kvm")
			n.proc(200, 1000, "kvm", "0::/user.slice", "/dev/null")
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.badHost()
			setup(n)
			rep := Run(n.options())
			for _, id := range kvmIDs {
				want(t, rep, id, NotApplicable)
			}
		})
	}
}

// Without the right to read a hypervisor's files nothing is known, and without
// a sign of one the node is an ordinary one.
func TestKVMUnreadableProcesses(t *testing.T) {
	for _, c := range []struct {
		comm  string
		state State
	}{{"qemu-system-x86", Unknown}, {"kvm", Unknown}, {"bash", NotApplicable}} {
		n := newNode(t)
		n.badHost()
		n.mkdir("sys/module/kvm")
		n.proc(500, 64055, c.comm, "0::/machine.slice", "anon_inode:kvm-vm")
		opt := n.options()
		opt.readLink = func(path string) (string, error) {
			if strings.Contains(path, "/500/") {
				return "", fs.ErrPermission
			}
			return os.Readlink(path)
		}
		rep := Run(opt)
		for _, id := range []string{"kvm-cpu-mitigations", "kvm-vfio-params", "kvm-ksm"} {
			want(t, rep, id, c.state)
		}
	}
}

func TestKVMCPUMitigations(t *testing.T) {
	for name, c := range map[string]struct {
		file, text string
		state      State
		says       string
	}{
		"mitigated":                      {"vmscape", "Mitigation: IBPB before exit to userspace", OK, "no listed CPU flaw"},
		"not affected":                   {"vmscape", "Not affected", OK, ""},
		"vmscape":                        {"vmscape", "Vulnerable", Warning, "vmscape (the kernel was started with mitigations=off)"},
		"no microcode":                   {"mds", "Vulnerable: Clear CPU buffers attempted, no microcode; SMT vulnerable", Warning, "mds"},
		"smt alone":                      {"mds", "Mitigation: Clear CPU buffers; SMT vulnerable", OK, ""},
		"l1tf guest":                     {"l1tf", "Mitigation: PTE Inversion; VMX: vulnerable", Warning, "l1tf"},
		"l1tf smt alone":                 {"l1tf", "Mitigation: PTE Inversion; VMX: conditional cache flushes, SMT vulnerable", OK, ""},
		"multihit":                       {"itlb_multihit", "KVM: Vulnerable", Warning, "itlb_multihit"},
		"spectre_v2":                     {"spectre_v2", "Vulnerable; IBPB: disabled; STIBP: disabled; PBRSB-eIBRS: Not affected; BHI: Not affected", Warning, "spectre_v2"},
		"bhi":                            {"spectre_v2", "Mitigation: Enhanced / Automatic IBRS; BHI: Vulnerable", Warning, "spectre_v2"},
		"bhi with kvm covered":           {"spectre_v2", "Mitigation: Enhanced / Automatic IBRS; BHI: Vulnerable, KVM: SW loop", OK, ""},
		"ebpf":                           {"spectre_v2", "Vulnerable: eIBRS with unprivileged eBPF", Warning, "spectre_v2"},
		"its without kvm":                {"indirect_target_selection", "Mitigation: Vulnerable, KVM: Not affected", OK, ""},
		"the kernel does not know":       {"mmio_stale_data", "Unknown: No mitigations", OK, "the kernel says Unknown for mmio_stale_data"},
		"gds in a vm":                    {"gather_data_sampling", "Unknown: Dependent on hypervisor status", OK, "the kernel says Unknown for gather_data_sampling"},
		"srbds in a vm":                  {"srbds", "Unknown: Dependent on hypervisor status", OK, "the kernel says Unknown for srbds"},
		"4.19 retpoline":                 {"spectre_v2", "Mitigation: Full generic retpoline, IBPB: conditional, IBRS_FW, STIBP: conditional, RSB filling", OK, ""},
		"5.10 amd retpoline":             {"spectre_v2", "Mitigation: Full AMD retpoline, IBPB: conditional, RSB filling", OK, ""},
		"lfence is not a mitigation":     {"spectre_v2", "Mitigation: LFENCE", Unknown, "spectre_v2"},
		"6.6 safe ret, no microcode":     {"spec_rstack_overflow", "Mitigation: safe RET, no microcode", Warning, "spec_rstack_overflow"},
		"6.6 microcode only":             {"spec_rstack_overflow", "Mitigation: microcode", Warning, "spec_rstack_overflow"},
		"6.5 ibpb, no microcode":         {"spec_rstack_overflow", "Mitigation: IBPB, no microcode", Warning, "spec_rstack_overflow"},
		"6.6 safe ret":                   {"spec_rstack_overflow", "Mitigation: safe RET", OK, ""},
		"a new text":                     {"vmscape", "Mitigation: something new", Unknown, "vmscape"},
		"a new part":                     {"spectre_v2", "Mitigation: Retpolines; SOMETHING: else", Unknown, "spectre_v2"},
		"ibpb off":                       {"spectre_v2", "Mitigation: Retpolines; IBPB: disabled; STIBP: disabled; RSB filling", Warning, "spectre_v2"},
		"ibpb off, older":                {"spectre_v2", "Mitigation: Retpolines, IBPB: disabled, IBRS_FW, RSB filling", Warning, "spectre_v2"},
		"older parts":                    {"spectre_v2", "Mitigation: Enhanced IBRS, IBPB: conditional, RSB filling, PBRSB-eIBRS: SW sequence", OK, ""},
		"bhi syscall":                    {"spectre_v2", "Mitigation: Enhanced / Automatic IBRS; BHI: Vulnerable (Syscall hardening enabled)", Warning, "spectre_v2"},
		"arm without bhb":                {"spectre_v2", "Mitigation: CSV2, but not BHB", Warning, "spectre_v2"},
		"arm with bhb":                   {"spectre_v2", "Mitigation: Branch predictor hardening, BHB", OK, ""},
		"pbrsb":                          {"spectre_v2", "Mitigation: Enhanced / Automatic IBRS; PBRSB-eIBRS: Vulnerable; BHI: BHI_DIS_S", Warning, "spectre_v2"},
		"6.6 commas":                     {"spectre_v2", "Mitigation: Enhanced / Automatic IBRS, IBPB: conditional, RSB filling, PBRSB-eIBRS: SW sequence; BHI: BHI_DIS_S", OK, ""},
		"5.15 ibpb off":                  {"spectre_v2", "Mitigation: Retpolines, IBPB: disabled, IBRS_FW, STIBP: disabled, RSB filling", Warning, "spectre_v2"},
		"5.15 pbrsb":                     {"spectre_v2", "Mitigation: IBRS, IBPB: conditional, RSB filling, PBRSB-eIBRS: Vulnerable", Warning, "spectre_v2"},
		"sw loop":                        {"spectre_v2", "Mitigation: Retpolines, IBPB: conditional; BHI: SW loop, KVM: SW loop", OK, ""},
		"bad module":                     {"spectre_v2", "Mitigation: Retpolines - vulnerable module loaded", Warning, "spectre_v2"},
		"tsa host only":                  {"tsa", "Mitigation: Clear CPU buffers: user/kernel boundary", Warning, "tsa"},
		"tsa vm":                         {"tsa", "Mitigation: Clear CPU buffers: VM", OK, ""},
		"tsx off":                        {"tsx_async_abort", "Mitigation: TSX disabled", OK, ""},
		"avx off":                        {"gather_data_sampling", "Mitigation: AVX disabled, no microcode", OK, ""},
		"retbleed smt":                   {"retbleed", "Mitigation: untrained return thunk; SMT enabled with STIBP protection", OK, ""},
		"spectre_v1 is not a guest flaw": {"spectre_v1", "Vulnerable: __user pointer sanitization", OK, ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.kvm()
			n.file("proc/cmdline", "root=/dev/sda1 mitigations=off\n", 0o444)
			n.file(vulns+c.file, c.text+"\n", 0o444)
			if c.file != "tsa" {
				n.file(vulns+"tsa", "Not affected\n", 0o444)
			}
			says(t, Run(n.options()), "kvm-cpu-mitigations", c.state, c.says)
		})
	}
	n := newNode(t)
	n.kvm()
	says(t, Run(n.options()), "kvm-cpu-mitigations", Unknown, "could not be read")
	n.file(vulns+"vmscape", "Not affected\n", 0o444)
	n.mkdir(vulns + "mds")
	says(t, Run(n.options()), "kvm-cpu-mitigations", Unknown, "not read: mds")
}

func TestKVMKSM(t *testing.T) {
	for name, c := range map[string]struct {
		run, shared string
		state       State
	}{
		"off": {"0", "0", OK}, "on": {"1", "0", Warning}, "unmerged": {"2", "", OK},
		"stopped with pages": {"0", "12", Warning}, "stopped, pages unread": {"0", "", Unknown},
		"odd": {"7", "", Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.kvm()
			n.file("sys/kernel/mm/ksm/run", c.run+"\n", 0o444)
			if c.shared != "" {
				n.file("sys/kernel/mm/ksm/pages_shared", c.shared+"\n", 0o444)
			}
			want(t, Run(n.options()), "kvm-ksm", c.state)
		})
	}
	n := newNode(t)
	n.kvm()
	n.mkdir("sys/kernel/mm/ksm/run")
	want(t, Run(n.options()), "kvm-ksm", Unknown)
	if err := os.RemoveAll(n.path("sys/kernel/mm/ksm")); err != nil {
		t.Fatal(err)
	}
	want(t, Run(n.options()), "kvm-ksm", NotApplicable)
}

func TestKVMVFIOParams(t *testing.T) {
	n := newNode(t)
	n.kvm()
	want(t, Run(n.options()), "kvm-vfio-params", NotApplicable)
	n.param("vfio_iommu_type1", "allow_unsafe_interrupts", "N")
	n.param("vfio", "enable_unsafe_noiommu_mode", "N")
	n.param("vfio_pci", "disable_denylist", "N")
	want(t, Run(n.options()), "kvm-vfio-params", OK)
	n.mkdir("sys/module/vfio_pci/parameters/x")
	n.param("vfio", "enable_unsafe_noiommu_mode", "?")
	says(t, Run(n.options()), "kvm-vfio-params", Unknown, "vfio.enable_unsafe_noiommu_mode")
	n.param("vfio_pci", "disable_denylist", "Y")
	says(t, Run(n.options()), "kvm-vfio-params", Warning, "vfio_pci.disable_denylist is on")
}

func TestKVMVFIODevice(t *testing.T) {
	n := newNode(t)
	n.file("dev/vfio/vfio", "", 0o666)
	want(t, Run(n.options()), "kvm-vfio-device", NotApplicable)
	n.file("dev/vfio/12", "", 0o660)
	want(t, Run(n.options()), "kvm-vfio-device", OK)
	for _, open := range []string{"dev/vfio/12", "dev/vfio/noiommu-0", "dev/vfio/devices/vfio3"} {
		n.file(open, "", 0o666)
		says(t, Run(n.options()), "kvm-vfio-device", Critical, "/"+open)
		n.file(open, "", 0o600)
	}
}

func TestKVMLibvirtSocket(t *testing.T) {
	const sock, header = "run/libvirt/libvirt-sock", tcpHeader
	listen := func(addr string) string {
		return header + "   0: " + addr + ":407D 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1\n"
	}
	for name, c := range map[string]struct {
		setup func(n *node)
		state State
		says  string
	}{
		"no libvirt": {func(n *node) { n.file("proc/1/net/tcp", listen("00000000"), 0o444) }, NotApplicable, ""},
		"polkit":     {func(n *node) { n.file(sock, "", 0o666) }, OK, "polkit decides"},
		"group only": {func(n *node) {
			n.file(sock, "", 0o660)
			n.file("etc/libvirt/libvirtd.conf", "auth_unix_rw = \"none\"\n", 0o644)
		}, OK, "no libvirt socket"},
		"open and no auth": {func(n *node) {
			n.file(sock, "", 0o666)
			n.file("etc/libvirt/libvirtd.conf", "#x\nauth_unix_rw = \"none\"\n", 0o644)
		}, Critical, "root through libvirt"},
		"modular daemon": {func(n *node) {
			n.file("run/libvirt/virtqemud-sock", "", 0o777)
			n.file("etc/libvirt/virtqemud.conf", "auth_unix_rw='none'\n", 0o644)
		}, Critical, "virtqemud.conf"},
		"commented out": {func(n *node) {
			n.file(sock, "", 0o666)
			n.file("etc/libvirt/libvirtd.conf", "#auth_unix_rw = \"none\"\n", 0o644)
		}, OK, ""},
		"settings unreadable": {func(n *node) { n.file(sock, "", 0o666); n.mkdir("etc/libvirt/libvirtd.conf") }, Unknown, "settings"},
		"tcp without auth": {func(n *node) {
			n.file("etc/libvirt/libvirtd.conf", "auth_tcp = \"none\"\n", 0o644)
			n.file("proc/1/net/tcp", listen("00000000"), 0o444)
		}, Critical, "16509"},
		"tcp with sasl": {func(n *node) { n.mkdir("etc/libvirt"); n.file("proc/1/net/tcp", listen("0A01A8C0"), 0o444) }, Warning, "GSSAPI"},
		"tcp with gssapi": {func(n *node) {
			n.mkdir("etc/libvirt")
			n.file("etc/sasl2/libvirt.conf", "mech_list: gssapi\n", 0o644)
			n.file("proc/1/net/tcp", listen("00000000"), 0o444)
		}, OK, ""},
		"tcp on loopback": {func(n *node) {
			n.file("etc/libvirt/libvirtd.conf", "auth_tcp = \"none\"\n", 0o644)
			n.file("proc/1/net/tcp", listen("0100007F"), 0o444)
			n.file("proc/1/net/tcp6", listen("00000000000000000000000001000000"), 0o444)
		}, OK, ""},
		"a tenant's listener": {func(n *node) {
			n.file("etc/libvirt/libvirtd.conf", "auth_tcp = \"none\"\n", 0o644)
			n.file("proc/1/net/tcp", strings.Replace(listen("00000000"), "     0        0", "  1000        0", 1), 0o444)
		}, OK, ""},
		"an open connection is not a listener": {func(n *node) {
			n.file("etc/libvirt/libvirtd.conf", "auth_tcp = \"none\"\n", 0o644)
			n.file("proc/1/net/tcp", strings.Replace(listen("00000000"), " 0A ", " 01 ", 1), 0o444)
		}, OK, ""},
		"others may only read": {func(n *node) {
			n.file(sock, "", 0o664)
			n.file("etc/libvirt/libvirtd.conf", "auth_unix_rw = \"none\"\n", 0o644)
		}, OK, "no libvirt socket"},
		"polkit set": {func(n *node) {
			n.file(sock, "", 0o666)
			n.file("etc/libvirt/libvirtd.conf", "auth_unix_rw = \"polkit\"\n", 0o644)
		}, OK, "polkit decides"},
		"unquoted with a comment": {func(n *node) {
			n.file(sock, "", 0o666)
			n.file("etc/libvirt/libvirtd.conf", "auth_unix_rw = none # open\n", 0o644)
		}, Critical, "libvirtd.conf"},
		"triple quotes": {func(n *node) {
			n.file(sock, "", 0o666)
			n.file("etc/libvirt/libvirtd.conf", "auth_unix_rw = \"\"\"none\"\"\"\n", 0o644)
		}, Critical, "libvirtd.conf"},
		"old libvirtd.conf beside virtproxyd": {func(n *node) {
			n.file(sock, "", 0o666)
			n.file("run/libvirt/virtqemud-sock", "", 0o666)
			n.file("etc/libvirt/libvirtd.conf", "auth_unix_rw = \"none\"\nauth_tcp = \"none\"\n", 0o644)
			n.file("etc/libvirt/virtproxyd.conf", "auth_unix_rw = \"polkit\"\n", 0o644)
			n.file("etc/sasl2/libvirt.conf", "mech_list: gssapi\n", 0o644)
			n.file("proc/1/net/tcp", listen("00000000"), 0o444)
		}, OK, "polkit decides"},
		"tcp table unreadable": {func(n *node) { n.mkdir("etc/libvirt"); n.mkdir("proc/1/net/tcp/x") }, Unknown, "/proc/1/net/tcp"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			if name == "tcp table unreadable" {
				if err := os.Remove(n.path("proc/1/net/tcp")); err != nil {
					t.Fatal(err)
				}
			}
			c.setup(n)
			says(t, Run(n.options()), "kvm-libvirt-socket", c.state, c.says)
		})
	}
}

// config makes configuration space for a PCIe port of a type, with ACS where
// have is not zero.
func config(kind byte, have, ctrl uint16) []byte {
	c := make([]byte, 4096)
	c[0x06] = 0x10 // a capability list
	c[0x34] = 0x40
	c[0x40] = pciExpressCap
	c[0x42] = kind << 4
	if have != 0 {
		// One other capability first.
		binary.LittleEndian.PutUint32(c[0x100:], 0x0001|1<<16|0x140<<20)
		binary.LittleEndian.PutUint32(c[0x140:], acsExtCap|1<<16)
		binary.LittleEndian.PutUint16(c[0x144:], have)
		binary.LittleEndian.PutUint16(c[0x146:], ctrl)
	}
	return c
}

// below adds a GPU under PCIe ports and binds it to a driver.
func (n *node) below(driver string, ports map[string][]byte) string {
	dir := "sys/devices/pci0000:00"
	for _, p := range []string{"0000:00:01.0", "0000:01:00.0", "0000:02:00.0"} {
		if c, ok := ports[p]; ok {
			dir += "/" + p
			n.file(dir+"/config", string(c), 0o444)
		}
	}
	dir += "/0000:41:00.0"
	n.file(dir+"/vendor", "0x10de\n", 0o444)
	n.file(dir+"/class", "0x030200\n", 0o444)
	n.link(dir+"/driver", "../../../bus/pci/drivers/"+driver)
	rel, err := filepath.Rel("sys/bus/pci/devices", dir)
	if err != nil {
		n.t.Fatal(err)
	}
	n.link("sys/bus/pci/devices/0000:41:00.0", rel)
	return dir
}

func TestKVMACS(t *testing.T) {
	const all = 0x5f // every protection a port can have
	root, up, down := "0000:00:01.0", "0000:01:00.0", "0000:02:00.0"
	for name, c := range map[string]struct {
		driver string
		ports  map[string][]byte
		state  State
		says   string
	}{
		"on":                {"vfio-pci", map[string][]byte{root: config(rootPort, all, 0x1d), up: config(5, 0, 0), down: config(downstream, all, 0x1d)}, OK, "2 PCIe ports"},
		"redirect off":      {"vfio-pci", map[string][]byte{root: config(rootPort, all, 0x1d), down: config(downstream, all, 0x11)}, Warning, down + " (request redirect, completion redirect)"},
		"all off":           {"vfio-pci", map[string][]byte{root: config(rootPort, all, 0)}, Warning, "source validation"},
		"not implemented":   {"vfio-pci", map[string][]byte{root: config(rootPort, 0x01, 0x01)}, OK, ""},
		"no ACS":            {"vfio-pci", map[string][]byte{root: config(rootPort, 0, 0)}, NotApplicable, "1 ports above the GPUs have no ACS"},
		"no bridge":         {"vfio-pci", nil, NotApplicable, "no PCIe port with ACS"},
		"without root":      {"vfio-pci", map[string][]byte{root: config(rootPort, all, 0x1d)[:64]}, Unknown, "not judged, needs root"},
		"no extended space": {"vfio-pci", map[string][]byte{root: config(rootPort, all, 0x1d)[:256]}, Unknown, "not judged, needs root"},
		"not passed on":     {"nvidia", map[string][]byte{root: config(rootPort, all, 0)}, NotApplicable, "no NVIDIA GPU is bound to VFIO"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.below(c.driver, c.ports)
			says(t, Run(n.options()), "kvm-acs", c.state, c.says)
		})
	}
	t.Run("in a virtual machine", func(t *testing.T) {
		n := newNode(t)
		n.cpu("GenuineIntel", "hypervisor")
		n.below("vfio-pci", map[string][]byte{root: config(rootPort, all, 0)})
		want(t, Run(n.options()), "kvm-acs", NotApplicable)
		want(t, Run(n.options()), "kvm-gpu-reset", NotApplicable)
	})
}

// A port that does not read as one is not left out beside a good one.
func TestKVMACSBrokenPorts(t *testing.T) {
	good := config(rootPort, 0x1f, 0x1d)
	for name, broken := range map[string]func(c []byte) []byte{
		"all ones": func(c []byte) []byte { return []byte(strings.Repeat("\xff", len(c))) },
		"no list":  func(c []byte) []byte { c[0x06] = 0; return c },
		"no first": func(c []byte) []byte { c[0x34] = 0; return c },
		"loop": func(c []byte) []byte {
			c[0x40], c[0x41] = 0x01, 0x40
			return c
		},
		"into the header": func(c []byte) []byte { c[0x40], c[0x41] = 0x01, 0x20; return c },
		"extended loop": func(c []byte) []byte {
			binary.LittleEndian.PutUint32(c[0x140:], 0x0001|1<<16|0x100<<20)
			return c
		},
		"extended into zeros": func(c []byte) []byte {
			binary.LittleEndian.PutUint32(c[0x100:], 0x0001|1<<16|0x200<<20)
			return c
		},
		"ACS past the end": func(c []byte) []byte {
			binary.LittleEndian.PutUint32(c[0x100:], 0x0001|1<<16|0xffc<<20)
			binary.LittleEndian.PutUint32(c[0xffc:], acsExtCap|1<<16)
			return c
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.below("vfio-pci", map[string][]byte{"0000:00:01.0": good, "0000:02:00.0": broken(config(downstream, 0x1f, 0x1d))})
			says(t, Run(n.options()), "kvm-acs", Unknown, "could not be read")
		})
	}
	// Eight bytes are enough for ACS, so the last place it fits counts.
	c := config(rootPort, 0, 0)
	binary.LittleEndian.PutUint32(c[0x100:], 0x0001|1<<16|0xff8<<20)
	binary.LittleEndian.PutUint32(c[0xff8:], acsExtCap|1<<16)
	binary.LittleEndian.PutUint16(c[0xffc:], 0x1f)
	if b := parseBridge(c, false); !b.acs || len(b.off) != 4 {
		t.Errorf("%+v", b)
	}
}

// What can't be read is not taken as absent.
func TestKVMUnreadThings(t *testing.T) {
	t.Run("PCI device", func(t *testing.T) {
		n := newNode(t)
		n.pci("0000:41:00.0", "0x10de", "0x030200", "")
		n.file("sys/devices/pci0000:00/0000:41:00.0/driver", "x", 0o444)
		rep := Run(n.options())
		for _, id := range []string{"kvm-acs", "kvm-gpu-reset", "kvm-ksm"} {
			want(t, rep, id, Unknown)
		}
	})
	t.Run("open files of a hypervisor", func(t *testing.T) {
		n := newNode(t)
		n.mkdir("sys/module/kvm")
		n.proc(500, 64055, "qemu-system-x86", "0::/machine.slice")
		if err := os.Remove(n.path("proc/500/fd")); err != nil {
			t.Fatal(err)
		}
		n.link("proc/500/fd", "fd")
		want(t, Run(n.options()), "kvm-ksm", Unknown)
	})
}

// The Intel chipset ports of 100 and 200 series boards keep the ACS control
// register four bytes further.
func TestKVMACSIntelChipsetPort(t *testing.T) {
	c := config(rootPort, 0x1f, 0)
	binary.LittleEndian.PutUint16(c[0x148:], 0x1d)
	if b := parseBridge(c, sptPort("0x8086", "0xa110")); len(b.off) != 0 || !b.acs {
		t.Errorf("%+v", b)
	}
	if b := parseBridge(c, sptPort("0x8086", "0x1234")); len(b.off) == 0 {
		t.Errorf("%+v", b)
	}
}

func FuzzParseBridge(f *testing.F) {
	f.Add(config(rootPort, 0x1f, 0x1d), false)
	f.Add(config(downstream, 0x1f, 0)[:256], true)
	f.Fuzz(func(_ *testing.T, data []byte, spt bool) { parseBridge(data, spt) })
}

func TestKVMGPUReset(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		state State
	}{
		"flr":            {map[string]string{"reset_method": "flr bus\n", "reset": ""}, OK},
		"older kernel":   {map[string]string{"reset": ""}, OK},
		"empty":          {map[string]string{"reset_method": "", "reset": ""}, Warning},
		"no reset":       {nil, Warning},
		"unreadable dir": {map[string]string{"reset_method/x": ""}, Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			dir := n.below("vfio-pci", nil)
			for file, content := range c.files {
				n.file(dir+"/"+file, content, 0o644)
			}
			r := result(t, Run(n.options()), "kvm-gpu-reset")
			if r.State != c.state {
				t.Errorf("%s (%s), want %s", r.State, r.Message, c.state)
			}
			if r.State == OK && !strings.Contains(r.Message, "does not show that its memory is cleared") {
				t.Errorf("message %q", r.Message)
			}
		})
	}
}

// A GPU bound to VFIO makes the node one for virtual machines while none runs.
func TestKVMHostByPassthroughGPU(t *testing.T) {
	n := newNode(t)
	n.badHost()
	n.below("vfio-pci", nil)
	rep := Run(n.options())
	says(t, rep, "kvm-ksm", Warning, "an NVIDIA GPU is bound to VFIO")
	says(t, rep, "kvm-cpu-mitigations", Warning, "vmscape")
	says(t, rep, "kvm-vfio-params", Warning, "allow_unsafe_interrupts")
}

// count writes how many references the vendor module of KVM has.
func (n *node) count(value string) {
	n.mkdir("sys/module/kvm")
	n.file("sys/module/kvm_intel/refcnt", value+"\n", 0o444)
}

// The reference count is readable by every user and decides alone.
func TestKVMReferenceCount(t *testing.T) {
	for name, c := range map[string]struct {
		count string
		state State
	}{"unused": {"0", NotApplicable}, "in use": {"3", Warning}} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.badHost()
			n.count(c.count)
			n.proc(500, 64055, "qemu-system-x86", "0::/machine.slice", "anon_inode:kvm-vm")
			opt := n.options()
			opt.readLink = func(string) (string, error) { return "", fs.ErrPermission }
			rep := Run(opt)
			for _, id := range []string{"kvm-cpu-mitigations", "kvm-vfio-params", "kvm-ksm"} {
				want(t, rep, id, c.state)
			}
		})
	}
}

// listed returns the names of a folder in the order they are read.
func (n *node) listed(dir string) []string {
	f, err := os.Open(n.path(dir))
	if err != nil {
		n.t.Fatal(err)
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		n.t.Fatal(err)
	}
	return names
}

// A list of processes or of files that is cut must not read as clean.
func TestKVMLongLists(t *testing.T) {
	t.Run("processes", func(t *testing.T) {
		n := newNode(t)
		n.badHost()
		n.mkdir("sys/module/kvm")
		for i := range maxEntries + 100 {
			n.mkdir("proc/" + strconv.Itoa(1000+i))
		}
		pids := n.listed("proc")
		last := ""
		for _, p := range pids {
			if _, err := strconv.Atoi(p); err == nil && p != "1" {
				last = p
			}
		}
		n.link("proc/"+last+"/fd/0", "anon_inode:kvm-vm")
		want(t, Run(n.options()), "kvm-ksm", Warning)
	})
	t.Run("open files", func(t *testing.T) {
		n := newNode(t)
		n.badHost()
		n.mkdir("sys/module/kvm")
		n.proc(500, 1000, "train", "0::/user.slice", fdList(maxFDs+100, "")...)
		fds := n.listed("proc/500/fd")
		n.relink("proc/500/fd/"+fds[len(fds)-1], "anon_inode:kvm-vm")
		want(t, Run(n.options()), "kvm-ksm", Warning)
	})
	t.Run("out of time", func(t *testing.T) {
		n := newNode(t)
		n.mkdir("sys/module/kvm")
		h := newHost(n.options())
		h.stopBy = time.Now().Add(-time.Second)
		if _, early := h.vmHost(); early == nil || early.State != Unknown {
			t.Errorf("%+v", early)
		}
	})
}

func TestKVMPartlyReadHost(t *testing.T) {
	// One module's count can't be read: the other one's 0 does not say that no
	// machine runs.
	t.Run("reference count", func(t *testing.T) {
		n := newNode(t)
		n.kvm()
		n.mkdir("sys/module/kvm_intel/refcnt")
		n.file("sys/module/kvm_amd/refcnt", "0\n", 0o444)
		if why, early := newHost(n.options()).vmHost(); early != nil || why == "" {
			t.Errorf("%q %+v", why, early)
		}
	})
	t.Run("out of time in one process", func(t *testing.T) {
		n := newNode(t)
		n.mkdir("sys/module/kvm")
		if err := os.RemoveAll(n.path("proc/1")); err != nil {
			t.Fatal(err)
		}
		n.proc(500, 1000, "train", "0::/user.slice", "/dev/null", "/dev/null")
		var h *host
		opt := n.options()
		opt.readLink = func(path string) (string, error) {
			h.stopBy = time.Now().Add(-time.Second)
			return os.Readlink(path)
		}
		h = newHost(opt)
		if _, early := h.vmHost(); early == nil || early.State != Unknown {
			t.Errorf("%+v", early)
		}
	})
	t.Run("process list", func(t *testing.T) {
		n := newNode(t)
		n.mkdir("sys/module/kvm")
		if err := os.RemoveAll(n.path("proc")); err != nil {
			t.Fatal(err)
		}
		n.file("proc", "", 0o444)
		_, early := newHost(n.options()).vmHost()
		if early == nil || early.State != Unknown || !strings.Contains(early.Message, "/proc could not be read") {
			t.Errorf("%+v", early)
		}
	})
	t.Run("PCI device beside a GPU", func(t *testing.T) {
		n := newNode(t)
		n.below("vfio-pci", map[string][]byte{"0000:00:01.0": config(rootPort, 0x5f, 0x1d)})
		n.pci("0000:42:00.0", "0x10de", "0x030200", "")
		n.file("sys/devices/pci0000:00/0000:42:00.0/driver", "x", 0o444)
		says(t, Run(n.options()), "kvm-acs", Unknown, "a PCI device could not be read")
	})
}

// Linux gives sibling switch ports their own IOMMU groups, with or without ACS.
func TestKVMACSSwitchPortWithoutACS(t *testing.T) {
	const gpuGroup, otherGroup = "../../kernel/iommu_groups/9", "../../kernel/iommu_groups/10"
	ports := map[string][]byte{
		"0000:00:01.0": config(rootPort, 0x5f, 0x1d), "0000:01:00.0": config(5, 0, 0), "0000:02:00.0": config(downstream, 0, 0),
	}
	for name, c := range map[string]struct {
		gpu, other, deeper string
		state              State
		says               string
	}{
		"another group":       {gpuGroup, otherGroup, "", Warning, "no ACS on the PCIe switch port 0000:02:00.0 above"},
		"one group":           {gpuGroup, gpuGroup, "", OK, "see gpu-iommu"},
		"further down":        {gpuGroup, gpuGroup, otherGroup, Warning, "no ACS on the PCIe switch port"},
		"nothing beside":      {gpuGroup, "", "", OK, "1 ports above the GPUs have no ACS"},
		"GPU group unread":    {"unreadable", otherGroup, "", Unknown, "IOMMU group"},
		"GPU has no group":    {"", otherGroup, "", OK, "has no IOMMU group, see gpu-iommu"},
		"other group unread":  {gpuGroup, "none", "", Unknown, "IOMMU group"},
		"other port unlisted": {gpuGroup, "file", "", Unknown, "IOMMU group"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			dir := n.below("vfio-pci", ports)
			switch c.gpu {
			case "":
			case "unreadable":
				n.file(dir+"/iommu_group", "", 0o444)
			default:
				n.link(dir+"/iommu_group", c.gpu)
			}
			beside := filepath.Dir(filepath.Dir(dir)) + "/0000:02:01.0"
			switch c.other {
			case "":
				n.mkdir(beside)
			case "file":
				n.file(beside, "", 0o444)
			case "none":
				n.mkdir(beside + "/0000:42:00.0")
			default:
				n.link(beside+"/0000:42:00.0/iommu_group", c.other)
			}
			if c.deeper != "" {
				n.link(beside+"/0000:42:00.0/0000:43:00.0/iommu_group", c.deeper)
			}
			says(t, Run(n.options()), "kvm-acs", c.state, c.says)
		})
	}
	t.Run("another group beside an unread one", func(t *testing.T) {
		n := newNode(t)
		dir := n.below("vfio-pci", ports)
		n.link(dir+"/iommu_group", gpuGroup)
		beside := filepath.Dir(filepath.Dir(dir)) + "/0000:02:01.0"
		n.link(beside+"/0000:42:00.0/iommu_group", otherGroup)
		n.mkdir(beside + "/0000:42:00.1")
		says(t, Run(n.options()), "kvm-acs", Warning, "no ACS on the PCIe switch port")
	})
	t.Run("two functions of the GPU", func(t *testing.T) {
		n := newNode(t)
		dir := n.below("vfio-pci", ports)
		n.link(dir+"/iommu_group", gpuGroup)
		n.link(filepath.Dir(dir)+"/0000:41:00.1/iommu_group", otherGroup)
		says(t, Run(n.options()), "kvm-acs", OK, "1 ports above the GPUs have no ACS")
	})
	t.Run("and ACS off higher up", func(t *testing.T) {
		n := newNode(t)
		both := maps.Clone(ports)
		both["0000:00:01.0"] = config(rootPort, 0x5f, 0)
		dir := n.below("vfio-pci", both)
		n.link(dir+"/iommu_group", gpuGroup)
		n.link(filepath.Dir(filepath.Dir(dir))+"/0000:02:01.0/0000:42:00.0/iommu_group", otherGroup)
		rep := Run(n.options())
		says(t, rep, "kvm-acs", Warning, "ACS is off on the PCIe port 0000:00:01.0")
		says(t, rep, "kvm-acs", Warning, "no ACS on the PCIe switch port 0000:02:00.0")
	})
	t.Run("no switch above the port", func(t *testing.T) {
		n := newNode(t)
		dir := n.below("vfio-pci", map[string][]byte{"0000:02:00.0": config(downstream, 0, 0)})
		n.link(dir+"/iommu_group", gpuGroup)
		says(t, Run(n.options()), "kvm-acs", Unknown, "IOMMU group")
	})
}
