// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"
)

var ccIDs = []string{
	"cc-cpu-host", "cc-cpu-guest", "cc-host-memory", "cc-iommu-mode", "cc-kata-config",
	"cc-gpu-binding", "cc-gpu-state", "cc-swap", "cc-disk",
}

const swapHeader = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n"

func (n *node) cpu(vendor, flags string) {
	n.file("proc/cpuinfo", "processor\t: 0\nvendor_id\t: "+vendor+"\nflags\t\t: fpu "+flags+"\n\n", 0o444)
}

func (n *node) param(module, name, value string) {
	n.file("sys/module/"+module+"/parameters/"+name, value+"\n", 0o444)
}

func (n *node) amd(sev, es, snp string) {
	n.cpu("AuthenticAMD", "sme sev sev_es sev_snp")
	n.param("kvm_amd", "sev", sev)
	n.param("kvm_amd", "sev_es", es)
	n.param("kvm_amd", "sev_snp", snp)
}

func (n *node) snp() { n.amd("Y", "Y", "Y") }

func (n *node) run(expect bool) Report {
	opt := n.options()
	opt.ExpectConfidential = expect
	return Run(opt)
}

func (n *node) runFile(expect bool, file string) Report {
	opt := n.options()
	opt.ExpectConfidential = expect
	opt.ConfComputeFile = file
	return Run(opt)
}

func says(t *testing.T, rep Report, id string, state State, parts ...string) {
	t.Helper()
	r := result(t, rep, id)
	if r.State != state {
		t.Errorf("%s: got %s (%s), want %s", id, r.State, r.Message, state)
	}
	for _, p := range parts {
		if !strings.Contains(r.Message, p) {
			t.Errorf("%s: message %q does not contain %q", id, r.Message, p)
		}
	}
}

// wording keeps the messages to what was read.
func wording(t *testing.T, rep Report) {
	t.Helper()
	for _, r := range rep.Checks {
		if !strings.HasPrefix(r.ID, "cc-") {
			continue
		}
		s := strings.ToLower(r.Message)
		s = strings.ReplaceAll(s, "--expect-confidential", "")
		s = strings.ReplaceAll(s, "confidential_guest", "")
		for _, bad := range []string{"encrypted", "secure", "confidential", "anonym"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s says %q: %s", r.ID, bad, r.Message)
			}
		}
	}
}

func TestPlainHostHasNoConfidentialResults(t *testing.T) {
	for name, setup := range map[string]func(n *node){
		"amd":   func(n *node) { n.cpu("AuthenticAMD", "sme svm") },
		"intel": func(n *node) { n.cpu("GenuineIntel", "vmx"); n.param("kvm_intel", "tdx", "N") },
		"vm":    func(n *node) { n.cpu("GenuineIntel", "hypervisor") },
		"arm":   func(n *node) { n.file("proc/cpuinfo", "processor\t: 0\nFeatures\t: fp asimd\n", 0o444) },
		"tools": func(n *node) {
			// Things a plain GPU node often has.
			n.file("proc/cmdline", "root=/dev/sda1 iommu=pt\n", 0o444)
			n.file("proc/swaps", swapHeader+"/dev/sda2 partition 1 0 -2\n", 0o444)
			n.kata("opt/kata/share/defaults/kata-containers/configuration-qemu-snp.toml",
				"[hypervisor.qemu]\nconfidential_guest = true\n[agent.kata]\ndebug_console_enabled = true\n")
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			setup(n)
			rep := n.run(false)
			if rep.State != OK {
				t.Errorf("state = %s: %+v", rep.State, rep.Checks)
			}
			for _, id := range ccIDs {
				want(t, rep, id, NotApplicable)
			}
		})
	}
}

func TestExpectConfidentialOnPlainHost(t *testing.T) {
	n := newNode(t)
	n.cpu("AuthenticAMD", "sme svm")
	rep := n.run(true)
	says(t, rep, "cc-cpu-host", Critical, "node reports no SEV-SNP or TDX")
	says(t, rep, "cc-cpu-guest", NotApplicable)
	if rep.State != Critical {
		t.Errorf("state = %s", rep.State)
	}
	wording(t, rep)

	vm := newNode(t)
	vm.cpu("AuthenticAMD", "hypervisor")
	rep = vm.run(true)
	says(t, rep, "cc-cpu-guest", Critical, "hypervisor")
	says(t, rep, "cc-cpu-host", NotApplicable)
	wording(t, rep)
}

func TestCPUHost(t *testing.T) {
	for _, c := range []struct {
		sev, es, snp string
		expect       bool
		state        State
	}{
		{"Y", "Y", "Y", false, OK},
		{"Y", "Y", "Y", true, OK},
		{"Y", "Y", "N", false, NotApplicable},
		{"Y", "N", "N", false, NotApplicable},
		{"Y", "Y", "N", true, Critical},
		{"N", "N", "N", false, NotApplicable},
		{"N", "N", "N", true, Critical},
		{"Y", "Y", "maybe", false, Unknown},
		{"", "Y", "Y", false, Unknown},
		{"1", "1", "1", false, OK},
	} {
		n := newNode(t)
		n.amd(c.sev, c.es, c.snp)
		rep := n.run(c.expect)
		if r := result(t, rep, "cc-cpu-host"); r.State != c.state {
			t.Errorf("%+v: got %s (%s)", c, r.State, r.Message)
		}
		wording(t, rep)
	}
	n := newNode(t)
	n.cpu("GenuineIntel", "tdx_host_platform")
	n.param("kvm_intel", "tdx", "Y")
	rep := n.run(true)
	says(t, rep, "cc-cpu-host", OK, "node reports TDX host support")
	says(t, rep, "cc-iommu-mode", NotApplicable)
	wording(t, rep)
}

// claim adds a configuration in use that asks for a confidential guest.
func (n *node) claim() { n.kata("etc/kata-containers/configuration.toml", kataGood) }

// KVM turns SEV and SEV-ES on by itself, so on their own they say nothing.
func TestSEVOnlyHost(t *testing.T) {
	sevOnly := func() *node {
		n := newNode(t)
		n.cpu("AuthenticAMD", "sev sev_es")
		n.param("kvm_amd", "sev", "Y")
		n.param("kvm_amd", "sev_es", "Y")
		n.param("kvm_amd", "sev_snp", "N")
		n.file("proc/cmdline", "iommu=pt\n", 0o444)
		n.file("proc/swaps", swapHeader+"/swap.img file 1 0 -2\n", 0o444)
		return n
	}
	rep := sevOnly().run(false)
	for _, id := range ccIDs {
		want(t, rep, id, NotApplicable)
	}
	says(t, rep, "cc-cpu-host", NotApplicable, "node reports SEV-ES host support without SEV-SNP")
	wording(t, rep)

	n := sevOnly()
	rep = n.run(true)
	says(t, rep, "cc-cpu-host", Critical, "without SEV-SNP")
	says(t, rep, "cc-iommu-mode", Warning)

	n = sevOnly()
	n.claim()
	rep = n.run(false)
	says(t, rep, "cc-cpu-host", Warning, "node reports SEV-ES host support without SEV-SNP")
	says(t, rep, "cc-iommu-mode", Warning)
	wording(t, rep)

	// kata-deploy ships files it has not set up. They claim nothing.
	n = sevOnly()
	n.kata(kataDefaults+"configuration-qemu-snp.toml", kataGood)
	n.mkdir(kataDefaults + "runtimes")
	rep = n.run(false)
	want(t, rep, "cc-cpu-host", NotApplicable)
	want(t, rep, "cc-iommu-mode", NotApplicable)

	n = sevOnly()
	n.kata("etc/kata-containers/configuration.toml", "[hypervisor.qemu\n")
	// On a plain host a file that can't be judged is not a claim, and says why.
	rep = n.run(false)
	says(t, rep, "cc-cpu-host", NotApplicable, "could not be read or parsed")
	says(t, rep, "cc-iommu-mode", NotApplicable, "could not be read or parsed")
	rep = n.run(true)
	want(t, rep, "cc-cpu-host", Critical)
	want(t, rep, "cc-kata-config", Unknown)
	n.param("kvm_amd", "sev_snp", "Y")
	want(t, n.run(false), "cc-kata-config", Unknown)
}

// A CPU that reports sev_snp with SNP off matters only where somebody asks
// for it.
func TestIOMMUModeNeedsSNPOrAClaim(t *testing.T) {
	node := func() *node {
		n := newNode(t)
		n.amd("N", "N", "N")
		n.file("proc/cmdline", "iommu=pt\n", 0o444)
		return n
	}
	want(t, node().run(false), "cc-iommu-mode", NotApplicable)
	want(t, node().run(true), "cc-iommu-mode", Warning)
	n := node()
	n.claim()
	want(t, n.run(false), "cc-iommu-mode", Warning)
}

// An ordinary EPYC node ends up as it did without the cc checks.
func TestPlainEPYCIsUnchanged(t *testing.T) {
	n := newNode(t)
	n.amd("Y", "Y", "N")
	n.file("proc/cmdline", "root=/dev/sda2 iommu=pt\n", 0o444)
	n.file("proc/swaps", swapHeader+"/swap.img file 1 0 -2\n", 0o444)
	n.file("proc/1/mountinfo", mountLine("8:2", "/", "ext4", "/dev/sda2"), 0o444)
	rep := n.run(false)
	opt := n.options()
	opt.Skip = ccIDs
	without := Run(opt)
	if rep.State != OK || rep.State != without.State {
		t.Errorf("state = %s, without the cc checks %s: %+v", rep.State, without.State, rep.Checks)
	}
	for _, format := range []string{FormatNagios, FormatJSON, FormatNPD, FormatNHC} {
		for _, failOn := range []string{"", "critical", "warning", "unknown", "never"} {
			if got, was := ExitCode(rep, format, failOn), ExitCode(without, format, failOn); got != 0 || got != was {
				t.Errorf("%s --fail-on %q: exit %d, without the cc checks %d", format, failOn, got, was)
			}
		}
	}
}

func TestCPUGuest(t *testing.T) {
	for name, c := range map[string]struct {
		setup func(n *node)
		kind  string
	}{
		"snp sysfs":  {func(n *node) { n.cpu("AuthenticAMD", "hypervisor"); n.mkdir("sys/devices/system/cpu/sev") }, "SEV-SNP"},
		"snp device": {func(n *node) { n.cpu("AuthenticAMD", "hypervisor"); n.file("dev/sev-guest", "", 0o600) }, "SEV-SNP"},
		"tdx flag":   {func(n *node) { n.cpu("GenuineIntel", "hypervisor tdx_guest") }, "TDX"},
		"tdx device": {func(n *node) { n.cpu("GenuineIntel", "hypervisor"); n.file("dev/tdx_guest", "", 0o600) }, "TDX"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			c.setup(n)
			for _, expect := range []bool{false, true} {
				rep := n.run(expect)
				says(t, rep, "cc-cpu-guest", OK, "node reports", c.kind+" guest")
				says(t, rep, "cc-cpu-host", NotApplicable)
				says(t, rep, "cc-iommu-mode", NotApplicable)
				wording(t, rep)
			}
		})
	}
}

func TestCPUInfoThatCannotBeJudged(t *testing.T) {
	for name, content := range map[string]string{
		"empty":     "",
		"truncated": "processor\t: 0\nvendor_id\t: AuthenticAMD\ncpu fam",
		"huge line": "vendor_id\t: AuthenticAMD\nflags\t\t: " + strings.Repeat("x ", maxFileSize),
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.file("proc/cpuinfo", content, 0o444)
			rep := n.run(false)
			for _, id := range []string{"cc-cpu-host", "cc-cpu-guest", "cc-host-memory", "cc-swap", "cc-disk"} {
				want(t, rep, id, Unknown)
			}
		})
	}
	n := newNode(t)
	if err := os.Remove(n.path("proc/cpuinfo")); err != nil {
		t.Fatal(err)
	}
	want(t, n.run(false), "cc-cpu-host", Unknown)

	// A machine with many CPUs has a cpuinfo past the size limit. Only the
	// first CPU is read.
	n = newNode(t)
	block := "processor\t: 0\nvendor_id\t: AuthenticAMD\nflags\t\t: sev_snp\n\n"
	n.file("proc/cpuinfo", strings.Repeat(block, 2*maxFileSize/len(block)), 0o444)
	n.param("kvm_amd", "sev_snp", "Y")
	want(t, n.run(false), "cc-cpu-host", OK)
}

func TestHostMemory(t *testing.T) {
	for _, c := range []struct {
		vendor, flags, cmdline string
		expect                 bool
		state                  State
	}{
		{"AuthenticAMD", "sme sev_snp", "", false, OK},
		{"GenuineIntel", "tme", "", false, OK},
		{"AuthenticAMD", "sev_snp", "", false, NotApplicable},
		{"AuthenticAMD", "sev_snp", "", true, Warning},
		{"AuthenticAMD", "sev_snp", "mem_encrypt=on", false, Warning},
		{"AuthenticAMD", "sev_snp", "mem_encrypt=on mem_encrypt=off", false, NotApplicable},
		{"GenuineIntel", "", "", true, NotApplicable},
	} {
		n := newNode(t)
		n.cpu(c.vendor, c.flags)
		n.file("proc/cmdline", c.cmdline+"\n", 0o444)
		if c.vendor == "AuthenticAMD" {
			n.param("kvm_amd", "sev_snp", "Y")
		} else {
			n.param("kvm_intel", "tdx", "Y")
		}
		rep := n.run(c.expect)
		if r := result(t, rep, "cc-host-memory"); r.State != c.state {
			t.Errorf("%+v: got %s (%s)", c, r.State, r.Message)
		}
		wording(t, rep)
	}
}

func TestIOMMUMode(t *testing.T) {
	for _, c := range []struct {
		snp, cmdline string
		state        State
	}{
		{"N", "ro iommu=pt", Warning},
		{"N", "iommu.passthrough=1", Warning},
		{"N", "amd_iommu=off", Warning},
		{"N", "amd-iommu=fullflush,off", Warning},
		{"N", "iommu=off", Warning},
		{"N", "iommu=nopt,pt", Warning},
		{"N", "iommu=pt iommu=nopt", OK},
		{"N", "iommu.passthrough=1 iommu.passthrough=0", OK},
		{"N", "ro quiet", OK},
		{"Y", "iommu=pt", OK},
		{"Y", "iommu=pt\r\n", OK},
		{"Y", "amd_iommu=off", Warning},
	} {
		n := newNode(t)
		n.amd("Y", "Y", c.snp)
		n.claim()
		n.file("proc/cmdline", c.cmdline+"\n", 0o444)
		rep := n.run(false)
		if r := result(t, rep, "cc-iommu-mode"); r.State != c.state {
			t.Errorf("%+v: got %s (%s)", c, r.State, r.Message)
		}
		wording(t, rep)
	}
	n := newNode(t)
	n.snp()
	if err := os.Remove(n.path("proc/cmdline")); err != nil {
		t.Fatal(err)
	}
	want(t, n.run(false), "cc-iommu-mode", Unknown)
}

const kataDefaults = "opt/kata/share/defaults/kata-containers/"

// snpSetUp is a file kata-deploy has set up, and not only shipped.
const snpSetUp = kataDefaults + "runtimes/qemu-snp/configuration-qemu-snp.toml"

const kataGood = `# a comment
[hypervisor.qemu]
path = "/opt/kata/bin/qemu"  # trailing comment
confidential_guest = true
shared_fs = "none"
enable_debug = false
guest_hook_path = ""
enable_annotations = ["enable_iommu", "kernel_params", "kernel_verity_params", "default_vcpus"]
numa_mapping = []
[[hypervisor.qemu.guest_extension_images]]
name = "x"
[agent.kata]
enable_debug = false
debug_console_enabled = false
kernel_modules=[
  "a",  # one
]
[runtime]
enable_debug = false
experimental = []
`

func (n *node) kata(path, content string) { n.file(path, content, 0o644) }

func TestKataConfig(t *testing.T) {
	base := snpSetUp
	dropIn := path.Dir(snpSetUp) + "/config.d/"
	for name, c := range map[string]struct {
		files map[string]string
		state State
		says  string
	}{
		"good":          {map[string]string{base: kataGood}, OK, "node reports"},
		"good crlf":     {map[string]string{base: strings.ReplaceAll(kataGood, "\n", "\r\n")}, OK, ""},
		"console":       {map[string]string{base: strings.Replace(kataGood, "debug_console_enabled = false", "debug_console_enabled = true", 1)}, Critical, "debug_console_enabled"},
		"console param": {map[string]string{base: kataGood, dropIn + "30.toml": "[hypervisor.qemu]\nkernel_params = \"a=1 agent.debug_console\"\n"}, Critical, "agent.debug_console"},
		"debug drop-in": {map[string]string{base: kataGood, dropIn + "20-debug.toml": "[hypervisor.qemu]\nenable_debug = true\n"}, Critical, "enable_debug"},
		"later wins": {map[string]string{base: kataGood,
			dropIn + "20.toml": "[agent.kata]\nenable_debug = true\n",
			dropIn + "50.toml": "[agent.kata]\nenable_debug = false\n"}, OK, ""},
		"later overrides safe": {map[string]string{base: kataGood,
			dropIn + "20.toml":  "[agent.kata]\nenable_debug = false\n",
			dropIn + "9-x.conf": "agent.kata.enable_debug = true\n"}, Critical, "enable_debug"},
		"inline table":               {map[string]string{base: kataGood, dropIn + "1": "agent = { kata = { debug_console_enabled = true } }\n"}, Critical, "debug_console_enabled"},
		"hook":                       {map[string]string{base: kataGood, dropIn + "a.toml": "[hypervisor.qemu]\nguest_hook_path = '/usr/share/oci/hooks'\n"}, Critical, "guest_hook_path"},
		"shared fs":                  {map[string]string{base: kataGood, dropIn + "a.toml": "[hypervisor.qemu]\nshared_fs = \"virtio-fs\"\n"}, Critical, "shared_fs"},
		"no shared fs key":           {map[string]string{base: "[hypervisor.qemu]\nconfidential_guest = true\n"}, Critical, "shared_fs"},
		"annotation":                 {map[string]string{base: kataGood, dropIn + "a.toml": "[hypervisor.qemu]\nenable_annotations = [\"kern\"]\n"}, Warning, "kernel"},
		"annotation any":             {map[string]string{base: kataGood, dropIn + "a.toml": "[hypervisor.qemu]\nenable_annotations = [\".*\"]\n"}, Warning, "firmware"},
		"bad annotation":             {map[string]string{base: kataGood, dropIn + "a.toml": "[hypervisor.qemu]\nenable_annotations = [\"(\"]\n"}, Unknown, ""},
		"bad annotation and console": {map[string]string{base: kataGood, dropIn + "a.toml": "[hypervisor.qemu]\nenable_annotations = [\"(\"]\nenable_debug = true\n"}, Critical, "enable_debug"},
		"coco-dev":                   {map[string]string{base: kataGood, kataDefaults + "runtimes/c/configuration-qemu-coco-dev.toml": "[hypervisor.qemu]\n"}, Warning, "coco-dev"},
		"duplicate key":              {map[string]string{base: kataGood + "enable_debug = true\nenable_debug = false\n"}, Unknown, ""},
		"duplicate table":            {map[string]string{base: kataGood + "[agent.kata]\nenable_debug = false\n"}, Unknown, ""},
		"other spelling":             {map[string]string{base: kataGood, dropIn + "a.toml": "[Agent.kata]\nEnable_Debug = true\n"}, Unknown, ""},
		"wrong type":                 {map[string]string{base: kataGood, dropIn + "a.toml": "[agent.kata]\nenable_debug = \"false\"\n"}, Unknown, ""},
		"truncated":                  {map[string]string{base: kataGood[:strings.Index(kataGood, "\"/opt")+4]}, Unknown, ""},
		"broken drop-in":             {map[string]string{base: kataGood, dropIn + "a.toml": "[agent.kata\n"}, Unknown, ""},
		"drop-in folder":             {map[string]string{base: kataGood, dropIn + "sub/a.toml": ""}, Unknown, ""},
		"huge":                       {map[string]string{base: kataGood + strings.Repeat("#", maxFileSize)}, Unknown, ""},
		"deep":                       {map[string]string{base: "a = " + strings.Repeat("[", 100000)}, Unknown, ""},
		"bad and broken": {map[string]string{base: strings.Replace(kataGood, "enable_debug = false", "enable_debug = true", 1),
			kataDefaults + "configuration-qemu-tdx.toml": "[["}, Critical, "enable_debug"},
		"etc":               {map[string]string{"etc/kata-containers/configuration.toml": "[hypervisor.clh]\nconfidential_guest = true\nshared_fs = \"none\"\nenable_debug = true\n"}, Critical, "/etc/kata-containers/configuration.toml"},
		"none confidential": {map[string]string{base: "[hypervisor.qemu]\nenable_debug = true\n"}, NotApplicable, ""},
		"no kata":           {map[string]string{}, NotApplicable, ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			for p, content := range c.files {
				n.kata(p, content)
			}
			rep := n.run(false)
			says(t, rep, "cc-kata-config", c.state, c.says)
			wording(t, rep)
		})
	}
}

func TestKataExpected(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata(kataDefaults+"configuration-qemu.toml", "[hypervisor.qemu]\n")
	says(t, n.run(true), "cc-kata-config", Critical, "confidential_guest")
}

// kata-deploy ships every file and sets up the ones it was asked for below
// runtimes/, with a link from the shipped place.
func TestKataDeployLayout(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata(kataDefaults+"configuration-qemu-coco-dev.toml", "[hypervisor.qemu]\n")
	n.kata(kataDefaults+"runtimes/qemu-snp/configuration-qemu-snp.toml", kataGood)
	n.link(kataDefaults+"configuration-qemu-snp.toml", "runtimes/qemu-snp/configuration-qemu-snp.toml")
	want(t, n.run(false), "cc-kata-config", OK)

	n.kata(kataDefaults+"runtimes/qemu-snp/config.d/20.toml", "[agent.kata]\nenable_debug = true\n")
	says(t, n.run(false), "cc-kata-config", Critical, "enable_debug")
	if err := os.Remove(n.path(kataDefaults + "runtimes/qemu-snp/config.d/20.toml")); err != nil {
		t.Fatal(err)
	}

	n.kata(kataDefaults+"runtimes/qemu-coco-dev/configuration-qemu-coco-dev.toml", "[hypervisor.qemu]\n")
	says(t, n.run(false), "cc-kata-config", Warning, "coco-dev")
}

func TestKataLinks(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.link("etc/kata-containers/configuration.toml", "/nowhere.toml")
	want(t, n.run(false), "cc-kata-config", Unknown)

	n = newNode(t)
	n.snp()
	n.link("etc/kata-containers/loop", "/etc/kata-containers")
	n.link("etc/kata-containers/self.toml", "self.toml")
	want(t, n.run(false), "cc-kata-config", Unknown)

	// A link with an absolute target stays below the root.
	n = newNode(t)
	n.snp()
	n.kata("srv/kata.toml", strings.Replace(kataGood, "enable_debug = false", "enable_debug = true", 1))
	n.link("etc/kata-containers/configuration.toml", "/srv/kata.toml")
	says(t, n.run(false), "cc-kata-config", Critical, "enable_debug")
}

func (n *node) pci(addr, vendor, class, driver string) {
	dir := "sys/devices/pci0000:00/" + addr
	n.file(dir+"/vendor", vendor+"\n", 0o444)
	n.file(dir+"/class", class+"\n", 0o444)
	if driver != "" {
		n.link(dir+"/driver", "../../../bus/pci/drivers/"+driver)
	}
	n.link("sys/bus/pci/devices/"+addr, "../../../devices/pci0000:00/"+addr)
}

func TestGPUBinding(t *testing.T) {
	for name, c := range map[string]struct {
		drivers []string
		state   State
	}{
		"mixed":         {[]string{"vfio-pci", "nvidia"}, Warning},
		"vfio variant":  {[]string{"nvgrace-gpu-vfio-pci", "nouveau"}, Warning},
		"all vfio":      {[]string{"vfio-pci", "vfio-pci"}, OK},
		"all nvidia":    {[]string{"nvidia"}, OK},
		"unbound":       {[]string{"vfio-pci", ""}, Unknown},
		"mixed unbound": {[]string{"vfio-pci", "nvidia", ""}, Warning},
		"none":          {nil, NotApplicable},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			n.kata(snpSetUp, kataGood)
			n.pci("0000:00:01.0", "0x1a03", "0x030000", "ast")
			n.pci("0000:00:02.0", "0x10de", "0x068000", "")
			for i, d := range c.drivers {
				n.pci("0000:0"+string(rune('1'+i))+":00.0", "0x10de", "0x030200", d)
			}
			rep := n.run(false)
			want(t, rep, "cc-gpu-binding", c.state)
			wording(t, rep)
		})
	}
	n := newNode(t)
	n.snp()
	n.pci("0000:01:00.0", "0x10de", "0x030200", "vfio-pci")
	n.pci("0000:02:00.0", "0x10de", "0x030200", "nvidia")
	want(t, n.run(false), "cc-gpu-binding", NotApplicable) // no Kata files
}

const ccOn = `
==============NVSMI CONF-COMPUTE LOG==============

    CC State                   : ON
    Multi-GPU Mode             : None
    CPU CC Capabilities        : AMD SEV-SNP
    GPU CC Capabilities        : CC Capable
    CC GPUs Ready State        : Ready
DevTools Mode: OFF
`

func TestGPUState(t *testing.T) {
	sub := func(old, new string) string { return strings.Replace(ccOn, old, new, 1) }
	for name, c := range map[string]struct {
		content string
		expect  bool
		state   State
		says    string
	}{
		"on":               {ccOn, false, OK, "node reports"},
		"on crlf bom":      {"\ufeff" + strings.ReplaceAll(ccOn, "\n", "\r\n"), false, OK, ""},
		"off":              {sub("CC State                   : ON", "CC State : OFF"), false, Warning, "off"},
		"off expected":     {sub("CC State                   : ON", "CC State : OFF"), true, Critical, "off"},
		"not ready":        {sub(": Ready", ": Not Ready"), false, Warning, "not ready"},
		"ready while off":  {sub(": ON", ": OFF"), false, Warning, "ready"},
		"devtools":         {sub("DevTools Mode: OFF", "DevTools Mode: ON"), false, Critical, "DevTools"},
		"devtools state":   {sub(": ON", ": DevTools"), false, Critical, "DevTools"},
		"no devtools line": {sub("DevTools Mode: OFF\n", ""), false, Unknown, "conf-compute -d"},
		"duplicate off":    {ccOn + "    CC State : OFF\n", false, Warning, ""},
		"duplicate dev":    {ccOn + "DevTools Mode: ON\n", false, Critical, ""},
		"duplicate odd":    {ccOn + "    CC State : N/A\n", false, Unknown, ""},
		"unsupported":      {sub(": ON", ": N/A"), false, Unknown, ""},
		"error":            {"Unable to determine the device handle: Unknown Error\n", false, Unknown, ""},
		"no header":        {sub("==============NVSMI CONF-COMPUTE LOG==============", ""), false, Unknown, ""},
		"truncated":        {ccOn[:strings.Index(ccOn, "CC GPUs")], false, Unknown, ""},
		"empty":            {"", false, Unknown, ""},
		"huge":             {ccOn + strings.Repeat("\n", maxFileSize), false, Unknown, ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.file("tmp/cc.txt", c.content, 0o600)
			rep := n.runFile(c.expect, n.path("tmp/cc.txt"))
			says(t, rep, "cc-gpu-state", c.state, c.says)
			wording(t, rep)
		})
	}
}

func TestGPUStateFile(t *testing.T) {
	n := newNode(t)
	file := n.path("cc.txt")
	says(t, n.runFile(false, file), "cc-gpu-state", Unknown)

	n.file("cc.txt", ccOn, 0o666)
	says(t, n.runFile(false, file), "cc-gpu-state", Unknown, "can change it")

	for name, at := range map[string]time.Time{
		"old":    time.Now().Add(-confComputeMaxAge - time.Hour),
		"future": time.Now().Add(time.Hour),
	} {
		n.file("cc.txt", ccOn, 0o600)
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) { says(t, n.runFile(false, file), "cc-gpu-state", Unknown) })
		n.file("cc.txt", strings.Replace(ccOn, ": ON", ": OFF", 1), 0o600)
		if err := os.Chtimes(file, at, at); err != nil {
			t.Fatal(err)
		}
		says(t, n.runFile(false, file), "cc-gpu-state", Warning, "off")
	}

	// Written before the node last started.
	n.file("cc.txt", ccOn, 0o600)
	at := time.Now().Add(-time.Hour)
	if err := os.Chtimes(file, at, at); err != nil {
		t.Fatal(err)
	}
	n.file("proc/stat", "cpu 1\nbtime "+strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)+"\n", 0o444)
	says(t, n.runFile(false, file), "cc-gpu-state", Unknown, "last start")

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o755); err != nil {
		t.Fatal(err)
	}
	want(t, n.runFile(false, file), "cc-gpu-state", Unknown)
}

func TestGPUStateWithoutFile(t *testing.T) {
	n := newNode(t)
	n.cpu("AuthenticAMD", "hypervisor")
	n.mkdir("sys/devices/system/cpu/sev")
	n.file("dev/nvidia0", "", 0o666)
	says(t, n.run(false), "cc-gpu-state", NotApplicable)
	says(t, n.run(true), "cc-gpu-state", Unknown, "--conf-compute-file")

	host := newNode(t)
	host.snp()
	host.file("dev/nvidia0", "", 0o666)
	says(t, host.run(true), "cc-gpu-state", NotApplicable)
}

// disk adds a block device with its dm uuid and the devices below it.
func (n *node) disk(name, devno, uuid string, slaves ...string) {
	dir := "sys/devices/virtual/block/" + name
	n.mkdir(dir + "/slaves")
	if uuid != "" {
		n.file(dir+"/dm/uuid", uuid+"\n", 0o444)
		n.file(dir+"/dm/name", "map-"+name+"\n", 0o444)
	}
	for _, s := range slaves {
		n.link(dir+"/slaves/"+s, "../../"+s)
	}
	n.link("sys/class/block/"+name, "../../devices/virtual/block/"+name)
	n.link("sys/dev/block/"+devno, "../../devices/virtual/block/"+name)
	n.file("dev/"+name, "", 0o600)
}

func TestSwap(t *testing.T) {
	line := func(name, kind string) string { return swapHeader + name + "\t\t" + kind + "\t\t100\t\t0\t\t-2\n" }
	for name, c := range map[string]struct {
		swaps string
		state State
	}{
		"none":               {swapHeader, OK},
		"plain":              {line("/dev/sda2", "partition"), Warning},
		"crypt":              {line("/dev/dm-0", "partition"), OK},
		"crypt by name":      {line("/dev/mapper/link", "partition"), OK},
		"crypt node by name": {line("/dev/mapper/map-dm-0", "partition"), OK},
		"lvm on crypt":       {line("/dev/dm-1", "partition"), OK},
		"verity only":        {line("/dev/dm-2", "partition"), Warning},
		"half":               {line("/dev/dm-3", "partition"), Warning},
		"file":               {line("/swapfile", "file"), Unknown},
		"file and plain":     {line("/swapfile", "file") + "/dev/sda2 partition 1 0 -3\n", Warning},
		"gone device":        {line("/dev/sdz", "partition"), Unknown},
		"truncated":          {swapHeader + "/dev/dm-0 part", Unknown},
		"no header":          {"/dev/dm-0 partition 1 0 -2\n", Unknown},
		"empty":              {"", Unknown},
		"huge":               {swapHeader + strings.Repeat("x", maxFileSize), Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			n.disk("sda2", "8:2", "")
			n.disk("dm-0", "253:0", "CRYPT-LUKS2-abc-swap", "sda2")
			n.disk("dm-1", "253:1", "LVM-abc", "dm-0")
			n.disk("dm-2", "253:2", "CRYPT-VERITY-abc-root", "sda2")
			n.disk("dm-3", "253:3", "LVM-def", "dm-0", "sda2")
			n.file("dev/mapper/map-dm-0", "", 0o600)
			n.link("dev/mapper/link", "../dm-0")
			n.file("proc/swaps", c.swaps, 0o444)
			rep := n.run(false)
			want(t, rep, "cc-swap", c.state)
			wording(t, rep)
		})
	}
}

func mountLine(devno, at, fstype, source string) string {
	return "30 1 " + devno + " / " + at + " rw,relatime shared:1 - " + fstype + " " + source + " rw\n"
}

func TestDisk(t *testing.T) {
	root := mountLine("253:0", "/", "ext4", "/dev/mapper/root")
	plain := mountLine("8:2", "/", "ext4", "/dev/sda2")
	for name, c := range map[string]struct {
		mounts string
		expect bool
		state  State
		says   string
	}{
		"crypt":          {root, false, OK, "node reports"},
		"crypt expected": {root, true, OK, ""},
		"plain":          {plain, false, NotApplicable, "not on a dm-crypt mapping"},
		"plain expected": {plain, true, Warning, "not on a dm-crypt mapping"},
		"kubelet plain":  {root + mountLine("8:2", "/var/lib/kubelet", "xfs", "/dev/sda2"), true, Warning, "/var/lib/kubelet"},
		"over mounted":   {plain + root, true, OK, ""},
		"data link":      {root + mountLine("8:2", "/data", "xfs", "/dev/sda2"), true, Warning, "/var/lib/containerd"},
		"spaces":         {root + mountLine("8:2", `/var/lib/kube\040let`, "xfs", "/dev/sda2"), true, OK, ""},
		"tmpfs":          {root + mountLine("0:30", "/var/lib/kubelet", "tmpfs", "tmpfs"), true, OK, "memory"},
		"nfs":            {root + mountLine("0:40", "/var/lib/kubelet", "nfs4", "h:/x"), true, Unknown, "/var/lib/kubelet"},
		"nfs unexpected": {root + mountLine("0:40", "/var/lib/kubelet", "nfs4", "h:/x"), false, NotApplicable, ""},
		"empty source":   {plain + "31 30 0:50 / /home/u/mnt rw - fuse  rw\n", true, Warning, ""},
		"unknown device": {mountLine("9:9", "/", "ext4", "/dev/sdz"), false, Unknown, ""},
		"no root":        {mountLine("8:2", "/boot", "ext4", "/dev/sda2"), false, Unknown, ""},
		"truncated":      {root + "31 1 8:2 / /var", false, Unknown, ""},
		"empty":          {"", false, Unknown, ""},
		"huge":           {root + strings.Repeat("x", 2*maxFileSize), false, Unknown, ""},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			n.disk("sda2", "8:2", "")
			n.disk("dm-0", "253:0", "CRYPT-LUKS2-abc-root", "sda2")
			n.mkdir("var/lib/kubelet")
			n.mkdir("data/containerd")
			n.link("var/lib/containerd", "/data/containerd")
			n.file("proc/1/mountinfo", c.mounts, 0o444)
			rep := n.run(c.expect)
			says(t, rep, "cc-disk", c.state, c.says)
			wording(t, rep)
		})
	}
}

func TestDiskSlurmFolders(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.disk("sda2", "8:2", "")
	n.disk("dm-0", "253:0", "CRYPT-LUKS2-abc-root", "sda2")
	n.mkdir("scratch")
	n.mkdir("var/nvme")
	n.file("etc/slurm/slurm.conf", "TmpFS=/scratch\n", 0o644)
	n.file("etc/slurm/job_container.conf",
		"NodeName=a BasePath=/var/nvme/%n/jobs\nNodeName=b BasePath=/scratch\n", 0o644)
	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r")+
		mountLine("8:2", "/var/nvme", "xfs", "/dev/sda2"), 0o444)
	says(t, n.run(true), "cc-disk", Warning, "/var/nvme")

	// A link where the scratch folder should be does not hide the disk it is
	// written on.
	n.file("etc/slurm/slurm.conf", "TmpFS=/var/nvme/scratch\n", 0o644)
	n.file("etc/slurm/job_container.conf", "", 0o644)
	n.link("var/nvme/scratch", "/scratch")
	says(t, n.run(true), "cc-disk", Warning, "/var/nvme/scratch")

	n.file("etc/slurm/slurm.conf", "TmpFS=/scratch\n", 0o666)
	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r"), 0o444)
	says(t, n.run(true), "cc-disk", Unknown, "slurm.conf")
}

func FuzzKataTOML(f *testing.F) {
	f.Add([]byte(kataGood))
	f.Add([]byte("a.b = { c = [\"\"\"\nx\"\"\", '''y''', 1979-05-27 07:32:00Z] }\n[[d]]\n"))
	f.Add([]byte("[\"a\\u0041\"]\r\nk='v'"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		v, err := parseTOML(data)
		if err == nil && v == nil {
			t.Fatal("no table and no error")
		}
	})
}

func FuzzConfCompute(f *testing.F) {
	f.Add([]byte(ccOn))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, expect := range []bool{false, true} {
			r := judgeConfCompute(data, expect)
			// Spaces in a key don't count, as for the parser.
			low := strings.Join(strings.Fields(strings.ToLower(string(data))), " ")
			if r.State == OK && (!strings.Contains(low, "devtools") || !strings.Contains(low, "cc state")) {
				t.Fatalf("ok for %q", data)
			}
			if r.State == NotApplicable || r.State == "" {
				t.Fatalf("state %q for %q", r.State, data)
			}
		}
	})
}

// cryptRoot is a node with SNP on and / on a dm-crypt mapping.
func cryptRoot(t *testing.T) *node {
	n := newNode(t)
	n.snp()
	n.disk("sda2", "8:2", "")
	n.disk("dm-0", "253:0", "CRYPT-LUKS2-abc-root", "sda2")
	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r"), 0o444)
	return n
}

func TestDiskWithIncludedSlurmFiles(t *testing.T) {
	n := cryptRoot(t)
	n.file("etc/slurm/slurm.conf", "Include more.conf\n", 0o644)
	says(t, n.run(false), "cc-disk", Unknown, "includes")

	// An included file can change what is set before its line.
	n.file("etc/slurm/slurm.conf", "TmpFS=/tmp\nInclude more.conf\n", 0o644)
	says(t, n.run(false), "cc-disk", Unknown, "includes")

	// A value after the last Include line wins, as gpu-fencing takes it.
	n.file("etc/slurm/slurm.conf", "Include more.conf\nTmpFS=/tmp\n", 0o644)
	want(t, n.run(false), "cc-disk", OK)

	n.file("etc/slurm/job_container.conf", "BasePath=/var/nvme\nInclude more.conf\n", 0o644)
	says(t, n.run(false), "cc-disk", Unknown, "job_container.conf")
	n.mkdir("var/nvme")
	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r")+mountLine("8:2", "/var/nvme", "xfs", "d"), 0o444)
	says(t, n.run(true), "cc-disk", Warning, "/var/nvme")

	// A job_container.conf that can't be trusted does not hide TmpFS.
	n.file("etc/slurm/slurm.conf", "TmpFS=/var/nvme\n", 0o644)
	n.file("etc/slurm/job_container.conf", "", 0o666)
	says(t, n.run(true), "cc-disk", Warning, "/var/nvme")
}

func TestDiskSlurmFolderNotKnown(t *testing.T) {
	n := cryptRoot(t)
	n.proc(10, 0, "slurmd", "0::/system.slice/slurmd.service")
	says(t, n.run(false), "cc-disk", Unknown, "slurm.conf")

	n.file("etc/slurm/slurm.conf", "TmpFS=scratch\n", 0o644)
	says(t, n.run(false), "cc-disk", Unknown, "scratch")

	// The node's name is part of the path, and something is mounted below.
	n.file("etc/slurm/slurm.conf", "TmpFS=/var/nvme/%n\n", 0o644)
	n.mkdir("var/nvme")
	want(t, n.run(false), "cc-disk", OK)
	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r")+mountLine("8:2", "/var/nvme/a", "xfs", "d"), 0o444)
	says(t, n.run(false), "cc-disk", Unknown, "/var/nvme")
}

func TestGPUStateBootTime(t *testing.T) {
	n := newNode(t)
	n.file("cc.txt", ccOn, 0o600)
	file := n.path("cc.txt")
	for _, stat := range []string{"cpu 1\n", "btime soon\n", ""} {
		n.file("proc/stat", stat, 0o444)
		says(t, n.runFile(false, file), "cc-gpu-state", Unknown, "boot time")
	}
	if err := os.Remove(n.path("proc/stat")); err != nil {
		t.Fatal(err)
	}
	says(t, n.runFile(false, file), "cc-gpu-state", Unknown, "boot time")
	// Many CPUs and interrupts make a long file with a long line.
	n.file("proc/stat", strings.Repeat("cpu 1 2 3\n", 100000)+"intr"+strings.Repeat(" 0", 1<<20)+"\nbtime 1\n", 0o444)
	want(t, n.runFile(false, file), "cc-gpu-state", OK)

	n.owners[file] = 4000
	says(t, n.runFile(false, file), "cc-gpu-state", Unknown, "another user")
}

func TestKataWhoMayWrite(t *testing.T) {
	const dir = "etc/kata-containers"
	chmod := func(n *node, p string, mode os.FileMode) {
		if err := os.Chmod(n.path(p), mode); err != nil {
			n.t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		change func(n *node)
		state  State
	}{
		"as it should be":   {func(n *node) {}, OK},
		"file":              {func(n *node) { chmod(n, dir+"/configuration.toml", 0o666) }, Unknown},
		"file owner":        {func(n *node) { n.owners[n.path(dir+"/configuration.toml")] = 999 }, Unknown},
		"drop-in":           {func(n *node) { chmod(n, dir+"/config.d/10.toml", 0o646) }, Unknown},
		"drop-in owner":     {func(n *node) { n.owners[n.path(dir+"/config.d/10.toml")] = 4000 }, Unknown},
		"config.d":          {func(n *node) { chmod(n, dir+"/config.d", 0o777) }, Unknown},
		"config.d sticky":   {func(n *node) { chmod(n, dir+"/config.d", 0o777|os.ModeSticky) }, OK},
		"config.d owner":    {func(n *node) { n.owners[n.path(dir+"/config.d")] = 4000 }, Unknown},
		"folder":            {func(n *node) { chmod(n, dir, 0o757) }, Unknown},
		"folder above":      {func(n *node) { chmod(n, "etc", 0o777) }, Unknown},
		"link owner":        {func(n *node) { n.owners[n.path(dir+"/config.d/20.toml")] = 4000 }, Unknown},
		"link target":       {func(n *node) { chmod(n, "srv/20.toml", 0o666) }, Unknown},
		"link target above": {func(n *node) { chmod(n, "srv", 0o777) }, Unknown},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			n.kata(dir+"/configuration.toml", kataGood)
			n.kata(dir+"/config.d/10.toml", "")
			n.kata("srv/20.toml", "")
			n.link(dir+"/config.d/20.toml", "/srv/20.toml")
			c.change(n)
			want(t, n.run(false), "cc-kata-config", c.state)
		})
	}
}

func TestKataExpectedIgnoresFilesNotSetUp(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata(kataDefaults+"configuration-qemu-snp.toml", kataGood)
	n.mkdir(kataDefaults + "runtimes")
	says(t, n.run(true), "cc-kata-config", Critical, "confidential_guest")
	want(t, n.run(false), "cc-kata-config", NotApplicable)

	n.kata(kataDefaults+"runtimes/qemu/configuration-qemu.toml", "[hypervisor.qemu]\n")
	n.link(kataDefaults+"configuration-qemu.toml", "runtimes/qemu/configuration-qemu.toml")
	says(t, n.run(true), "cc-kata-config", Critical, "confidential_guest")

	// Nor are their settings judged.
	n.kata(kataDefaults+"configuration-qemu-tdx.toml", strings.Replace(kataGood, "enable_debug = false", "enable_debug = true", 1))
	n.kata("etc/kata-containers/configuration.toml", kataGood)
	want(t, n.run(true), "cc-kata-config", OK)
}

// An error on the way is not the same as nothing there.
func TestDroppedErrors(t *testing.T) {
	for _, link := range []string{"etc/kata-containers/more", kataDefaults + "runtimes"} {
		n := newNode(t)
		n.snp()
		n.claim()
		n.link(link, "/"+link)
		want(t, n.run(false), "cc-kata-config", Unknown)
	}

	n := cryptRoot(t)
	n.link("sys/devices/virtual/block/sda2/partition", "partition")
	n.file("proc/swaps", swapHeader+"/dev/sda2 partition 1 0 -2\n", 0o444)
	want(t, n.run(false), "cc-swap", Unknown)

	n = cryptRoot(t)
	n.disk("sda3", "8:3", "")
	n.file("proc/swaps", swapHeader+"/dev/sda3 partition 1 0 -2\nnonsense\n", 0o444)
	says(t, n.run(false), "cc-swap", Warning, "/dev/sda3")
	n.file("proc/swaps", swapHeader+"/dev/sda3 partition 1 0 -2\n/dev/sd", 0o444)
	says(t, n.run(false), "cc-swap", Warning, "/dev/sda3")

	n = newNode(t)
	n.snp()
	n.claim()
	n.pci("0000:00:01.0", "0x10de", "0x030200", "vfio-pci")
	n.mkdir("sys/devices/pci0000:00/0000:00:02.0") // no vendor file
	n.link("sys/bus/pci/devices/0000:00:02.0", "../../../devices/pci0000:00/0000:00:02.0")
	n.mkdir("sys/devices/pci0000:00/0000:00:02.0/vendor")
	n.pci("0000:00:03.0", "0x10de", "0x030200", "nvidia")
	want(t, n.run(false), "cc-gpu-binding", Warning)
}

func TestProtectedPCIe(t *testing.T) {
	// The values of NVIDIA's own example of a guest in this mode, with the
	// DevTools line that -d prints.
	const example = `
==============NVSMI CONF-COMPUTE LOG==============

    CC State                   : OFF
    Multi-GPU Mode             : Protected PCIe
    CPU CC Capabilities        : INTEL TDX
    GPU CC Capabilities        : CC Capable
    CC GPUs Ready State        : Not Ready

DevTools Mode: OFF
`
	ready := strings.Replace(example, "Not Ready", "Ready", 1)
	sub := func(old, new string) string { return strings.Replace(ready, old, new, 1) }
	n := newNode(t)
	for _, c := range []struct {
		content string
		state   State
		says    string
	}{
		{example, Warning, "Protected PCIe mode on but not ready"},
		{ready, OK, "Protected PCIe mode on and ready, DevTools off"},
		{sub("DevTools Mode: OFF", "DevTools Mode: ON"), Critical, "DevTools"},
		{sub("DevTools Mode: OFF", ""), Unknown, "DevTools"},
		{sub("CC GPUs Ready State        : Ready", ""), Unknown, "ready"},
		{sub("CC State                   : OFF", ""), Unknown, "CC state"},
		{sub("CC State                   : OFF", "CC State : ON"), Unknown, "Protected PCIe"},
		{sub("CC State                   : OFF", "CC State : OFF\n    Multi-GPU Mode : None"), Warning, "off"},
	} {
		n.file("cc.txt", c.content, 0o600)
		for _, expect := range []bool{false, true} {
			state := c.state
			if expect && c.says == "off" {
				state = Critical
			}
			says(t, n.runFile(expect, n.path("cc.txt")), "cc-gpu-state", state, c.says)
		}
	}
}

func TestGroupWritable(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata("etc/kata-containers/configuration.toml", kataGood)
	n.kata("etc/kata-containers/config.d/10.toml", "")
	n.file("cc.txt", ccOn, 0o600)
	file := n.path("cc.txt")
	run := func(id string, state State) {
		t.Helper()
		want(t, n.runFile(false, file), id, state)
	}
	for _, c := range []struct{ id, path string }{
		{"cc-gpu-state", "cc.txt"},
		{"cc-kata-config", "etc/kata-containers/configuration.toml"},
		{"cc-kata-config", "etc/kata-containers/config.d/10.toml"},
		{"cc-kata-config", "etc/kata-containers/config.d"},
		{"cc-kata-config", "etc/kata-containers"},
	} {
		info, err := os.Stat(n.path(c.path))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(n.path(c.path), info.Mode().Perm()|0o020); err != nil {
			t.Fatal(err)
		}
		run(c.id, OK) // root's group
		n.groups[n.path(c.path)] = 100
		run(c.id, Unknown)
		delete(n.groups, n.path(c.path))
		if err := os.Chmod(n.path(c.path), info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
	n.owners[file] = 999 // a system account
	run("cc-gpu-state", OK)
}

func TestZramSwap(t *testing.T) {
	n := cryptRoot(t)
	n.disk("zram0", "252:0", "")
	n.disk("sdb", "8:16", "")
	n.file("proc/swaps", swapHeader+"/dev/zram0 partition 1 0 100\n", 0o444)
	want(t, n.run(false), "cc-swap", OK)
	backing := "sys/devices/virtual/block/zram0/backing_dev"
	n.file(backing, "none\n", 0o644)
	want(t, n.run(false), "cc-swap", OK)
	n.file(backing, "/dev/sdb\n", 0o644)
	says(t, n.run(false), "cc-swap", Warning, "/dev/sdb")
	n.file(backing, "/dev/dm-0\n", 0o644)
	want(t, n.run(false), "cc-swap", OK)
	n.file(backing, "/dev/gone\n", 0o644)
	want(t, n.run(false), "cc-swap", Unknown)
}

func TestSwapDeviceKinds(t *testing.T) {
	for name, c := range map[string]struct {
		build func(n *node) string
		state State
	}{
		"plain dm-crypt": {func(n *node) string {
			n.disk("dm-1", "253:1", "CRYPT-PLAIN-swap", "sda2")
			return "dm-1"
		}, OK},
		"OPAL": {func(n *node) string {
			n.disk("dm-1", "253:1", "CRYPT-LUKS2-OPAL-abc-swap", "sda2")
			return "dm-1"
		}, Unknown},
		"partition of a mapping": {func(n *node) string {
			n.disk("md0", "9:0", "", "dm-0")
			dir := "sys/devices/virtual/block/md0/md0p1"
			n.file(dir+"/partition", "1\n", 0o444)
			n.link("sys/class/block/md0p1", "../../devices/virtual/block/md0/md0p1")
			n.file("dev/md0p1", "", 0o600)
			return "md0p1"
		}, OK},
		"one disk of two plain": {func(n *node) string {
			n.disk("md0", "9:0", "", "dm-0", "sda2")
			return "md0"
		}, Warning},
	} {
		t.Run(name, func(t *testing.T) {
			n := cryptRoot(t)
			dev := c.build(n)
			n.file("proc/swaps", swapHeader+"/dev/"+dev+" partition 1 0 -2\n", 0o444)
			want(t, n.run(false), "cc-swap", c.state)
		})
	}
}

func TestDiskRancherAndWritableJobContainer(t *testing.T) {
	n := cryptRoot(t)
	n.mkdir("var/lib/rancher")
	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r")+mountLine("8:2", "/var/lib/rancher", "xfs", "d"), 0o444)
	says(t, n.run(true), "cc-disk", Warning, "/var/lib/rancher")

	n.file("proc/1/mountinfo", mountLine("253:0", "/", "ext4", "r"), 0o444)
	n.file("etc/slurm/slurm.conf", "TmpFS=/tmp\n", 0o644)
	n.file("etc/slurm/job_container.conf", "BasePath=/tmp\n", 0o666)
	says(t, n.run(false), "cc-disk", Unknown, "job_container.conf")
}

func TestIOMMUSpellings(t *testing.T) {
	n := newNode(t)
	n.amd("N", "N", "N")
	for line, says_ := range map[string]string{
		"iommu=\"pt\"":                         "passthrough",
		"\"iommu=pt\"":                         "passthrough",
		"amd_iommu=pgtbl_v2":                   "pgtbl_v2",
		"amd_iommu=\"fullflush,pgtbl_v2\"":     "pgtbl_v2",
		"amd_iommu=pgtbl_v2 amd_iommu=\"off\"": "turned off",
	} {
		n.file("proc/cmdline", "ro "+line+"\n", 0o444)
		says(t, n.run(true), "cc-iommu-mode", Warning, says_)
	}
	for _, line := range []string{"amd_iommu=pgtbl_v2 amd_iommu=pgtbl_v1", "note=\"a iommu=pt\""} {
		n.file("proc/cmdline", "ro "+line+"\n", 0o444)
		want(t, n.run(true), "cc-iommu-mode", OK)
	}
	n.snp()
	n.file("proc/cmdline", "ro amd_iommu=pgtbl_v2\n", 0o444)
	want(t, n.run(true), "cc-iommu-mode", OK) // it did start
}

func TestHostMemorySaysFlag(t *testing.T) {
	for _, flag := range []string{"sme", "tme"} {
		n := newNode(t)
		n.cpu("AuthenticAMD", "sev sev_es sev_snp "+flag)
		n.param("kvm_amd", "sev_snp", "Y")
		says(t, n.run(false), "cc-host-memory", OK, "node reports the "+flag+" CPU flag")
	}
}

func TestGuestGPUWithoutDeviceFile(t *testing.T) {
	n := newNode(t)
	n.cpu("GenuineIntel", "hypervisor tdx_guest")
	want(t, n.run(true), "cc-gpu-state", NotApplicable)
	n.pci("0000:01:00.0", "0x10de", "0x030000", "")
	says(t, n.run(true), "cc-gpu-state", Unknown, "no /dev/nvidia")
	want(t, n.run(false), "cc-gpu-state", NotApplicable)
	n.mkdir("sys/devices/pci0000:00/0000:00:02.0/vendor")
	n.link("sys/bus/pci/devices/0000:00:02.0", "../../../devices/pci0000:00/0000:00:02.0")
	want(t, n.run(true), "cc-gpu-state", Unknown)
}

func TestGPUBindingCountsDisplayControllers(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.claim()
	n.pci("0000:01:00.0", "0x10de", "0x030000", "vfio-pci")
	n.pci("0000:02:00.0", "0x10de", "0x030200", "nvidia")
	want(t, n.run(false), "cc-gpu-binding", Warning)
}

func TestKataLimits(t *testing.T) {
	for name, build := range map[string]func(n *node){
		"files": func(n *node) {
			for i := range maxKataFiles + 1 {
				n.kata(fmt.Sprintf("etc/kata-containers/f%03d.toml", i), "")
			}
		},
		"depth": func(n *node) { n.kata("etc/kata-containers/a/b/c/d/e/f.toml", "") },
		"closed folder": func(n *node) {
			if os.Geteuid() == 0 {
				n.t.Skip("root reads any folder")
			}
			n.kata("secret/in/bad.toml", "")
			n.link("etc/kata-containers/site", "/secret/in")
			if err := os.Chmod(n.path("secret"), 0); err != nil {
				n.t.Fatal(err)
			}
			n.t.Cleanup(func() { os.Chmod(n.path("secret"), 0o755) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			n.kata(snpSetUp, kataGood)
			build(n)
			want(t, n.run(false), "cc-kata-config", Unknown)
		})
	}
}

func TestKataRuntimeDebug(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata("etc/kata-containers/configuration.toml", kataGood)
	n.kata("etc/kata-containers/config.d/10.toml", "[runtime]\nenable_debug = true\n")
	says(t, n.run(false), "cc-kata-config", Critical, "enable_debug = true in [runtime]")
}

// The owner and mode have to be those of the file that was read, not of what
// the path leads to a moment later.
func TestGPUStateSwappedFile(t *testing.T) {
	n := newNode(t)
	n.file("cc.txt", ccOn, 0o600)
	file := n.path("cc.txt")
	opt := n.options()
	opt.ConfComputeFile = file
	opened := opt.statOpen
	opt.statOpen = func(f *os.File) (fileStat, error) {
		st, err := opened(f)
		st.uid = 4000 // the one that was read; the path now leads to root's
		return st, err
	}
	says(t, Run(opt), "cc-gpu-state", Unknown, "another user")
}

func TestGPUStateFolders(t *testing.T) {
	n := newNode(t)
	n.file("out/saved/cc.txt", ccOn, 0o600)
	n.link("good/cc.txt", "../out/saved/cc.txt")
	n.mkdir("tenant")
	n.link("tenant/cc.txt", "../out/saved/cc.txt")
	chmod := func(p string, mode os.FileMode) {
		if err := os.Chmod(n.path(p), mode); err != nil {
			t.Fatal(err)
		}
	}
	chmod("tenant", 0o777)
	run := func(file string, state State) {
		t.Helper()
		want(t, n.runFile(false, file), "cc-gpu-state", state)
	}
	file := n.path("out/saved/cc.txt")
	run(file, OK)
	run(n.path("good/cc.txt"), OK)
	run(n.path("good")+"/../out/saved/cc.txt", OK)
	run(n.path("tenant/cc.txt"), Unknown) // the tenant can point it anywhere
	for _, folder := range []string{"out/saved", "out"} {
		chmod(folder, 0o777)
		run(file, Unknown)
		chmod(folder, 0o777|os.ModeSticky)
		run(file, OK)
		chmod(folder, 0o775)
		run(file, OK)
		n.groups[n.path(folder)] = 100
		run(file, Unknown)
		delete(n.groups, n.path(folder))
		chmod(folder, 0o755)
		n.owners[n.path(folder)] = 4000
		run(file, Unknown)
		n.owners[n.path(folder)] = 999
		run(file, OK)
		delete(n.owners, n.path(folder))
	}
	t.Chdir(n.path("out"))
	run("saved/cc.txt", OK)
}

func TestKataWalkOrder(t *testing.T) {
	debug := strings.Replace(kataGood, "[agent.kata]\nenable_debug = false", "[agent.kata]\nenable_debug = true", 1)
	template := kataDefaults + "configuration-snp.toml"
	for name, link := range map[string]string{
		"link first":                   "etc/kata-containers/configuration.toml",
		"template first":               "usr/share/defaults/kata-containers/configuration.toml",
		"link first in one folder":     kataDefaults + "a/configuration.toml",
		"template first in one folder": kataDefaults + "configuration.toml",
	} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			n.snp()
			n.kata(template, debug)
			n.link(link, "/"+template)
			says(t, n.run(false), "cc-kata-config", Critical, "enable_debug")
			says(t, n.run(true), "cc-kata-config", Critical, "enable_debug")
		})
	}
}

// A folder first met too deep is still read when it is met again higher up.
func TestKataFolderMetTwice(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata("etc/kata-containers/a/b/c/d/e/f.toml", strings.Replace(kataGood, "debug_console_enabled = false", "debug_console_enabled = true", 1))
	n.link("usr/share/defaults/kata-containers/e", "/etc/kata-containers/a/b/c/d/e")
	says(t, n.run(false), "cc-kata-config", Critical, "debug_console_enabled")
}

// What the release ships is a template until something sets it up.
func TestKataTemplatesAreNoClaim(t *testing.T) {
	sev := func(t *testing.T) *node {
		n := newNode(t)
		n.amd("Y", "Y", "N")
		n.file("proc/cmdline", "iommu=pt\n", 0o444)
		return n
	}
	for _, dir := range []string{
		kataDefaults, kataDefaults + "runtime-rs/",
		"usr/share/defaults/kata-containers/", "usr/share/defaults/kata-containers/runtime-rs/",
	} {
		tmpl := dir + "configuration-qemu-snp.toml"
		n := sev(t)
		n.kata(tmpl, kataGood)
		n.link(dir+"configuration-alias.toml", "configuration-qemu-snp.toml")
		rep := n.run(false)
		for _, id := range []string{"cc-cpu-host", "cc-iommu-mode", "cc-kata-config"} {
			want(t, rep, id, NotApplicable)
		}
		rep = n.run(true)
		want(t, rep, "cc-cpu-host", Critical)
		says(t, rep, "cc-kata-config", Critical, "confidential_guest")

		n = newNode(t)
		n.snp()
		n.kata(tmpl, kataGood)
		want(t, n.run(false), "cc-kata-config", NotApplicable)
		says(t, n.run(true), "cc-kata-config", Critical, "confidential_guest")
	}
	for name, build := range map[string]func(n *node){
		"configuration.toml": func(n *node) { n.kata(kataDefaults+"configuration.toml", kataGood) },
		"link into runtimes": func(n *node) {
			n.kata("srv/x", "")
			n.kata(snpSetUp, kataGood)
			n.link(kataDefaults+"configuration-qemu-snp.toml", "runtimes/qemu-snp/configuration-qemu-snp.toml")
		},
		"runtimes": func(n *node) { n.kata(snpSetUp, kataGood) },
		"custom runtimes": func(n *node) {
			n.kata(kataDefaults+"custom-runtimes/c/configuration-c.toml", kataGood)
		},
		"etc": func(n *node) { n.kata("etc/kata-containers/configuration-qemu-snp.toml", kataGood) },
		"configuration.toml to a template": func(n *node) {
			n.kata(kataDefaults+"configuration-qemu-snp.toml", kataGood)
			n.link(kataDefaults+"configuration.toml", "configuration-qemu-snp.toml")
		},
		"a folder that is a link": func(n *node) {
			n.kata("srv/kata/share/defaults/kata-containers/configuration.toml", kataGood)
			n.link("opt/kata", "/srv/kata")
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := sev(t)
			build(n)
			want(t, n.run(false), "cc-cpu-host", Warning)
		})
	}
	// Also where the whole of kata is somewhere else.
	n := sev(t)
	n.kata("srv/kata/share/defaults/kata-containers/configuration-qemu-snp.toml", kataGood)
	n.link("opt/kata", "/srv/kata")
	want(t, n.run(false), "cc-cpu-host", NotApplicable)
}

// The sticky bit keeps others from renaming what is in a folder. On a file it
// protects nothing.
func TestStickyIsForFoldersOnly(t *testing.T) {
	n := newNode(t)
	n.snp()
	n.kata("etc/kata-containers/configuration.toml", kataGood)
	n.file("cc.txt", ccOn, 0o600)
	for _, p := range []string{"etc/kata-containers/configuration.toml", "cc.txt"} {
		if err := os.Chmod(n.path(p), 0o666|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
	}
	rep := n.runFile(false, n.path("cc.txt"))
	want(t, rep, "cc-kata-config", Unknown)
	want(t, rep, "cc-gpu-state", Unknown)
}

// A link below runtimes/ that leads to a shipped file is a setup in use.
func TestKataRuntimeLinkToShippedFileIsJudged(t *testing.T) {
	for _, dir := range []string{"runtimes/qemu-snp/", "custom-runtimes/c/"} {
		n := newNode(t)
		n.snp()
		n.kata(kataDefaults+"configuration-qemu-snp.toml", strings.Replace(kataGood, "enable_debug = false", "enable_debug = true", 1))
		n.link(kataDefaults+dir+"configuration-qemu-snp.toml", "../../configuration-qemu-snp.toml")
		says(t, n.run(false), "cc-kata-config", Critical, "enable_debug")
	}
}
