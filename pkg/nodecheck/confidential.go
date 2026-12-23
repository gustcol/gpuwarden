// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

// The cc checks look for a confidential computing setup (AMD SEV-SNP, Intel
// TDX and the NVIDIA GPU mode). All they can say is what the node reports,
// and root on the node can fake every bit of it.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

const (
	// confComputeMaxAge is how old the saved nvidia-smi output may be. A
	// change of GPU mode needs a GPU reset, so a day covers a daily job.
	confComputeMaxAge = 24 * time.Hour
	clockSlack        = 5 * time.Minute

	maxKataFiles = 500
	maxKataDepth = 4
	maxMountData = 32 << 20
)

// ccFacts is what the node reports about its CPU.
type ccFacts struct {
	err    string // what could not be read
	vendor string
	flags  map[string]bool

	sev, sevES, snp, tdx bool // host support, as KVM reports it
	kvmAMD, kvmIntel     bool
	snpGuest, tdxGuest   bool
}

func (f ccFacts) guest() bool { return f.snpGuest || f.tdxGuest }

// active says that the node reports a setup of this kind. SEV and SEV-ES alone
// do not count: KVM turns them on by itself where the firmware allows it.
// cc-cpu-host still reports them.
func (f ccFacts) active() bool { return f.guest() || f.snp || f.tdx }

// ccState returns the facts, or the Unknown result when they can't be read.
func (h *host) ccState() (ccFacts, *Result) {
	f := h.cc()
	if f.err != "" {
		r := unknown(f.err + " could not be read")
		return f, &r
	}
	return f, nil
}

// ccRelevant is ccState for checks that only matter with such a setup, or when
// one is expected.
func (h *host) ccRelevant() (ccFacts, *Result) {
	f, early := h.ccState()
	if early == nil && !f.active() && !h.opt.ExpectConfidential {
		early = &Result{State: NotApplicable}
	}
	return f, early
}

// missingState is the state of something that a setup of this kind needs.
func (h *host) missingState() State {
	if h.opt.ExpectConfidential {
		return Critical
	}
	return Warning
}

func (h *host) readCC() ccFacts {
	f := ccFacts{}
	var err error
	if f.vendor, f.flags, err = h.cpuFlags(); err != nil {
		f.err = "/proc/cpuinfo"
		return f
	}
	if _, err := h.stat("sys/module"); err != nil {
		f.err = "/sys/module"
		return f
	}
	for _, p := range []struct {
		module, name string
		to           *bool
	}{
		{"kvm_amd", "sev", &f.sev}, {"kvm_amd", "sev_es", &f.sevES},
		{"kvm_amd", "sev_snp", &f.snp}, {"kvm_intel", "tdx", &f.tdx},
	} {
		rel := "sys/module/" + p.module + "/parameters/" + p.name
		if *p.to, err = h.boolParam(rel); err != nil {
			f.err = "/" + rel
			return f
		}
	}
	there := func(rel string) bool {
		_, err := h.stat(rel)
		if err != nil && !missing(err) {
			f.err = "/" + rel
		}
		return err == nil
	}
	f.kvmAMD, f.kvmIntel = there("sys/module/kvm_amd"), there("sys/module/kvm_intel")
	if _, err := h.stat("dev"); err != nil {
		f.err = "/dev"
		return f
	}
	// The sysfs folder is only there in an SEV-SNP guest. The kernel names the
	// TDX device tdx_guest.
	sysfs, dev := there("sys/devices/system/cpu/sev"), there("dev/sev-guest")
	f.snpGuest = sysfs || dev
	device := there("dev/tdx_guest")
	f.tdxGuest = f.flags["tdx_guest"] || device
	return f
}

// cpuFlags reads the first processor of /proc/cpuinfo. The file grows with the
// number of CPUs, so the rest is left alone. A CPU that is not x86 has no
// flags line.
func (h *host) cpuFlags() (vendor string, flags map[string]bool, err error) {
	full, err := h.resolve("proc/cpuinfo")
	if err != nil {
		return "", nil, err
	}
	file, _, err := openRegular(full)
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	lines := bufio.NewScanner(io.LimitReader(file, maxFileSize))
	other := false
	for lines.Scan() {
		key, value, _ := strings.Cut(lines.Text(), ":")
		switch strings.TrimSpace(key) {
		case "vendor_id":
			vendor = strings.TrimSpace(value)
		case "flags":
			flags = map[string]bool{}
			for _, f := range strings.Fields(value) {
				flags[f] = true
			}
			return vendor, flags, nil
		case "processor", "Features":
			other = true
		}
	}
	if err := lines.Err(); err != nil {
		return "", nil, err
	}
	if vendor == "AuthenticAMD" || vendor == "GenuineIntel" || !other {
		return "", nil, errors.New("no flags line")
	}
	return vendor, map[string]bool{}, nil
}

// boolParam reads a module parameter. One that is not there is off.
func (h *host) boolParam(rel string) (bool, error) {
	data, _, err := h.read(rel)
	if missing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(data)) {
	case "Y", "1":
		return true, nil
	case "N", "0":
		return false, nil
	}
	return false, errors.New("not a boolean")
}

func (h *host) ccCPUHost() Result {
	f, early := h.ccState()
	if early != nil {
		return *early
	}
	switch {
	case f.guest():
		return Result{State: NotApplicable}
	case f.snp:
		return Result{State: OK, Message: "node reports SEV-SNP host support on (kvm_amd sev_snp)"}
	case f.tdx:
		return Result{State: OK, Message: "node reports TDX host support on (kvm_intel tdx)"}
	case f.sev || f.sevES:
		kind := "SEV"
		if f.sevES {
			kind = "SEV-ES"
		}
		return Result{State: h.missingState(), Message: "node reports " + kind +
			" host support without SEV-SNP: no integrity protection and no attestation report"}
	case !h.opt.ExpectConfidential:
		return Result{State: NotApplicable}
	case f.flags["hypervisor"] && !f.kvmAMD && !f.kvmIntel:
		return Result{State: NotApplicable} // a virtual machine, see cc-cpu-guest
	}
	why := "no KVM module is loaded"
	if f.kvmAMD || f.kvmIntel {
		why = "KVM has sev_snp and tdx off"
	}
	return Result{State: Critical, Message: "node reports no SEV-SNP or TDX host support: " + why}
}

func (h *host) ccCPUGuest() Result {
	f, early := h.ccState()
	if early != nil {
		return *early
	}
	switch {
	case f.snpGuest:
		return Result{State: OK, Message: "node reports that it is an SEV-SNP guest"}
	case f.tdxGuest:
		return Result{State: OK, Message: "node reports that it is a TDX guest"}
	case h.opt.ExpectConfidential && f.flags["hypervisor"] && !f.snp && !f.tdx:
		return Result{State: Critical, Message: "node reports that it runs under a hypervisor and not as an SEV-SNP or TDX guest"}
	}
	return Result{State: NotApplicable}
}

// cmdline returns the kernel command line up to "--".
func (h *host) cmdline() ([]string, error) {
	data, _, err := h.read("proc/cmdline")
	if err != nil {
		return nil, err
	}
	words := strings.Fields(string(data))
	if i := slices.Index(words, "--"); i >= 0 {
		words = words[:i]
	}
	return words, nil
}

func (h *host) ccHostMemory() Result {
	f, early := h.ccRelevant()
	if early != nil {
		return *early
	}
	if f.guest() {
		return Result{State: NotApplicable}
	}
	// The kernel drops these flags when the feature is not on.
	switch {
	case f.flags["sme"]:
		return Result{State: OK, Message: "node reports AMD SME active"}
	case f.flags["tme"]:
		return Result{State: OK, Message: "node reports Intel TME turned on by the firmware"}
	case f.vendor != "AuthenticAMD":
		return Result{State: NotApplicable, Message: "node does not report Intel TME; not judged"}
	}
	words, err := h.cmdline()
	if err != nil {
		return unknown("/proc/cmdline could not be read")
	}
	asked := false
	for _, w := range words {
		if v, ok := strings.CutPrefix(w, "mem_encrypt="); ok {
			asked = v == "on"
		}
	}
	switch {
	case asked:
		return Result{State: Warning, Message: "node reports mem_encrypt=on on the command line but no SME"}
	case h.opt.ExpectConfidential:
		return Result{State: Warning, Message: "node reports no SME; a transparent mode set in the firmware does not show here"}
	}
	return Result{State: NotApplicable, Message: "node reports no SME"}
}

// iommuSettings reads what the command line asks of the IOMMU. Later words
// win.
func iommuSettings(words []string) (off, passthrough bool) {
	for _, w := range words {
		key, value, _ := strings.Cut(w, "=")
		switch strings.ReplaceAll(key, "-", "_") {
		case "iommu":
			for _, o := range strings.Split(value, ",") {
				switch {
				case strings.HasPrefix(o, "off"):
					off = true
				case strings.HasPrefix(o, "nopt"):
					passthrough = false
				case strings.HasPrefix(o, "pt"):
					passthrough = true
				}
			}
		case "amd_iommu":
			for _, o := range strings.Split(value, ",") {
				off = off || strings.HasPrefix(o, "off")
			}
		case "iommu.passthrough":
			switch strings.ToLower(value) {
			case "1", "y", "yes", "on", "true":
				passthrough = true
			case "0", "n", "no", "off", "false":
				passthrough = false
			}
		}
	}
	return off, passthrough
}

func (h *host) ccIOMMUMode() Result {
	f, early := h.ccState()
	if early != nil {
		return *early
	}
	if f.vendor != "AuthenticAMD" || f.guest() ||
		!(f.flags["sev_snp"] || f.snp || h.opt.ExpectConfidential) {
		return Result{State: NotApplicable}
	}
	words, err := h.cmdline()
	if err != nil {
		return unknown("/proc/cmdline could not be read")
	}
	off, passthrough := iommuSettings(words)
	switch {
	case off:
		return Result{State: Warning, Message: "node reports the IOMMU turned off on the command line; SEV-SNP needs it"}
	case passthrough && !f.snp:
		return Result{State: Warning, Message: "node reports IOMMU passthrough on the command line; " +
			"SEV-SNP does not start with it on some CPUs"}
	case passthrough:
		return Result{State: OK, Message: "node reports SEV-SNP host support on with IOMMU passthrough, which some CPUs allow"}
	}
	return Result{State: OK, Message: "node reports no command line setting that turns the IOMMU off or to passthrough"}
}

// kataRoots are where the runtime looks for its configuration and where
// kata-deploy puts it.
var kataRoots = []string{
	"etc/kata-containers", "opt/kata/share/defaults/kata-containers", "usr/share/defaults/kata-containers",
}

type kataConfig struct {
	path string // as found, below the root
	conf tomlTable
	// installed is false for a file kata-deploy ships but has not set up.
	installed    bool
	confidential []string // hypervisor tables with confidential_guest = true
	cocoDev      bool
}

type kataScan struct {
	files  []kataConfig
	unread []string // paths that could not be read or parsed
}

func (s kataScan) confidential() (n int) {
	for _, f := range s.files {
		if len(f.confidential) > 0 {
			n++
		}
	}
	return n
}

// readKata reads every Kata configuration file with the drop-ins next to it.
func (h *host) readKata() kataScan {
	var s kataScan
	seen := map[string]bool{}
	entries := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		names, err := h.names(dir)
		if err != nil {
			if !missing(err) {
				s.unread = append(s.unread, dir)
			}
			return
		}
		slices.Sort(names)
		for _, name := range names {
			if name == "config.d" {
				continue
			}
			p := path.Join(dir, name)
			if entries++; entries > maxKataFiles || time.Now().After(h.stopBy) {
				s.unread = append(s.unread, dir)
				return
			}
			isTOML := strings.HasSuffix(name, ".toml")
			full, err := h.resolve(p)
			var info fs.FileInfo
			if err == nil {
				info, err = os.Lstat(full)
			}
			if err != nil {
				if isTOML {
					s.unread = append(s.unread, p)
				}
				continue
			}
			if seen[full] || (!info.IsDir() && !isTOML) {
				continue
			}
			seen[full] = true
			if info.IsDir() {
				if depth >= maxKataDepth {
					s.unread = append(s.unread, p)
					continue
				}
				walk(p, depth+1)
				continue
			}
			s.add(h, p, full)
		}
	}
	for _, root := range kataRoots {
		if full, err := h.resolve(root); err == nil {
			if !seen[full] {
				seen[full] = true
				walk(root, 0)
			}
		} else if !missing(err) {
			s.unread = append(s.unread, root)
		}
	}
	return s
}

func (s *kataScan) add(h *host, listed, full string) {
	c := kataConfig{path: listed, installed: true}
	rel, err := filepath.Rel(h.opt.Root, full)
	if err == nil {
		c.conf, err = h.kataMerged(rel)
	}
	if err == nil {
		c.confidential, err = confidentialTables(c.conf)
	}
	if err != nil {
		s.unread = append(s.unread, listed)
		return
	}
	if dir, err := h.resolve(path.Dir(listed)); err == nil && full == filepath.Join(dir, path.Base(listed)) {
		if info, err := h.stat(path.Join(path.Dir(listed), "runtimes")); err == nil && info.IsDir() {
			c.installed = false
		}
	}
	c.cocoDev = strings.Contains(path.Base(listed), "coco-dev") || strings.Contains(path.Base(rel), "coco-dev")
	s.files = append(s.files, c)
}

// kataMerged is a file with the drop-ins of the config.d folder next to it,
// in the order of their names, as both Kata runtimes read them.
func (h *host) kataMerged(rel string) (tomlTable, error) {
	read := func(rel string) (tomlTable, error) {
		data, _, err := h.read(rel)
		if err != nil {
			return nil, err
		}
		t, err := parseTOML(data)
		if err == nil {
			err = checkSpelling(t)
		}
		return t, err
	}
	conf, err := read(rel)
	if err != nil {
		return nil, err
	}
	dir := path.Join(path.Dir(rel), "config.d")
	names, err := h.names(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return conf, nil
	}
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	for _, n := range names {
		if time.Now().After(h.stopBy) {
			return nil, errors.New("time ran out")
		}
		over, err := read(path.Join(dir, n))
		if err != nil {
			return nil, err
		}
		mergeTOML(conf, over)
	}
	return conf, nil
}

// checkSpelling refuses a key that the Go runtime would take for one that is
// judged here, since it ignores case.
func checkSpelling(t tomlTable) error {
	judged := []string{"hypervisor", "agent", "runtime", "confidential_guest", "enable_debug",
		"debug_console_enabled", "guest_hook_path", "shared_fs", "enable_annotations", "kernel_params"}
	var walk func(t tomlTable, depth int) error
	walk = func(t tomlTable, depth int) error {
		for k, v := range t {
			for _, j := range judged {
				if k != j && strings.EqualFold(k, j) {
					return errors.New("unexpected spelling")
				}
			}
			if sub, ok := v.(tomlTable); ok && depth < 2 {
				if err := walk(sub, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(t, 0)
}

var errType = errors.New("a value has another type than expected")

// valueOf returns a value of a table, or the zero value when it is not there.
func valueOf[T any](t tomlTable, key string) (T, error) {
	var zero T
	v, ok := t[key]
	if !ok {
		return zero, nil
	}
	typed, ok := v.(T)
	if !ok {
		return zero, errType
	}
	return typed, nil
}

// subTables returns the tables below a table such as [hypervisor] or [agent],
// by name.
func subTables(conf tomlTable, key string) (names []string, tables map[string]tomlTable, err error) {
	parent, err := valueOf[tomlTable](conf, key)
	if err != nil {
		return nil, nil, err
	}
	tables = map[string]tomlTable{}
	for name, v := range parent {
		if name == defined {
			continue
		}
		t, ok := v.(tomlTable)
		if !ok {
			return nil, nil, errType
		}
		names, tables[name] = append(names, name), t
	}
	slices.Sort(names)
	return names, tables, nil
}

func confidentialTables(conf tomlTable) ([]string, error) {
	names, tables, err := subTables(conf, "hypervisor")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		on, err := valueOf[bool](tables[n], "confidential_guest")
		if err != nil {
			return nil, err
		}
		if on {
			out = append(out, n)
		}
	}
	return out, nil
}

// Annotations with which a pod picks what runs in its guest.
var guestAnnotations = []string{"kernel", "image", "initrd", "firmware", "guest_hook_path"}

type finding struct {
	state State
	text  string
}

// judgeKata lists the weak settings of one file that has confidential_guest.
func judgeKata(c kataConfig) ([]finding, error) {
	var out []finding
	var failed error
	add := func(state State, format string, args ...any) {
		out = append(out, finding{state, fmt.Sprintf("node reports that /%s ", collect.Quoted(c.path)) +
			fmt.Sprintf(format, args...)})
	}
	flag := func(t tomlTable, table, key string) {
		on, err := valueOf[bool](t, key)
		if err != nil {
			failed = err
		}
		if on {
			add(Critical, "sets %s = true in [%s]", key, collect.Quoted(table))
		}
	}
	text := func(t tomlTable, key string) string {
		s, err := valueOf[string](t, key)
		if err != nil {
			failed = err
		}
		return s
	}
	_, hypervisors, err := subTables(c.conf, "hypervisor")
	if err != nil {
		return nil, err
	}
	for _, name := range c.confidential {
		t, table := hypervisors[name], "hypervisor."+name
		flag(t, table, "enable_debug")
		if text(t, "guest_hook_path") != "" {
			add(Critical, "sets guest_hook_path in [%s]", collect.Quoted(table))
		}
		// Both runtimes take an empty or absent shared_fs as virtio-fs.
		if text(t, "shared_fs") != "none" {
			add(Critical, "does not set shared_fs = \"none\" in [%s]", collect.Quoted(table))
		}
		if slices.Contains(strings.Fields(text(t, "kernel_params")), "agent.debug_console") {
			add(Critical, "has agent.debug_console in the kernel_params of [%s]", collect.Quoted(table))
		}
		list, err := valueOf[[]any](t, "enable_annotations")
		if err != nil || len(list) > 100 {
			return out, errType
		}
		var open []string
		for _, v := range list {
			// Each entry is a regular expression.
			s, ok := v.(string)
			if !ok || len(s) > 256 {
				return out, errType
			}
			re, err := regexp.Compile(s)
			if err != nil {
				return out, err
			}
			for _, a := range guestAnnotations {
				if re.MatchString(a) && !slices.Contains(open, a) {
					open = append(open, a)
				}
			}
		}
		if len(open) > 0 {
			slices.Sort(open)
			add(Warning, "lets pod annotations set %s", strings.Join(open, ", "))
		}
	}
	names, agents, err := subTables(c.conf, "agent")
	if err != nil {
		return out, err
	}
	for _, n := range names {
		flag(agents[n], "agent."+n, "enable_debug")
		flag(agents[n], "agent."+n, "debug_console_enabled")
	}
	run, err := valueOf[tomlTable](c.conf, "runtime")
	if err != nil {
		return out, err
	}
	flag(run, "runtime", "enable_debug")
	return out, failed
}

// worst turns findings into one result that names the first of the worst.
func (h *host) worst(found []finding) Result {
	slices.SortStableFunc(found, func(a, b finding) int { return rank(b.state) - rank(a.state) })
	r := Result{State: found[0].state, Message: found[0].text}
	if len(found) > 1 {
		r.Message += fmt.Sprintf(" (and %d more)", len(found)-1)
	}
	if h.opt.Details {
		for _, f := range found {
			r.Details = append(r.Details, f.text)
		}
	}
	return r
}

func (h *host) ccKataConfig() Result {
	f, early := h.ccRelevant()
	if early != nil {
		return *early
	}
	s := h.kata()
	var found []finding
	cannot := func(p string) {
		found = append(found, finding{Unknown, "/" + collect.Quoted(p) + " could not be read or parsed"})
	}
	for _, p := range s.unread {
		cannot(p)
	}
	withSetup := 0 // files in use with confidential_guest
	var dev string
	for _, c := range s.files {
		if c.cocoDev && c.installed && len(c.confidential) == 0 {
			dev = c.path
		}
		if len(c.confidential) == 0 {
			continue
		}
		if c.installed {
			withSetup++
		}
		more, err := judgeKata(c)
		if err != nil {
			cannot(c.path)
		}
		found = append(found, more...)
	}
	if dev != "" && withSetup > 0 {
		found = append(found, finding{Warning, "node reports that /" + collect.Quoted(dev) +
			", which needs no TEE, is installed next to files with confidential_guest = true"})
	}
	if s.confidential() == 0 && len(s.files) > 0 && len(found) == 0 && h.opt.ExpectConfidential && !f.guest() {
		return Result{State: Critical, Message: "node reports Kata configuration files and none sets confidential_guest = true"}
	}
	switch {
	case len(found) > 0:
		return h.worst(found)
	case s.confidential() == 0:
		return Result{State: NotApplicable}
	}
	return Result{State: OK, Message: fmt.Sprintf("node reports %d Kata files with confidential_guest = true and none of the settings looked for", s.confidential())}
}

// ccGPUBinding looks for GPUs of one host that are split between passthrough
// and the host's own driver.
func (h *host) ccGPUBinding() Result {
	_, early := h.ccRelevant()
	if early != nil {
		return *early
	}
	if s := h.kata(); s.confidential() == 0 {
		if len(s.unread) > 0 {
			return unknown("the Kata configuration could not be read")
		}
		return Result{State: NotApplicable}
	}
	const dir = "sys/bus/pci/devices"
	names, err := h.names(dir)
	if missing(err) {
		return Result{State: NotApplicable}
	}
	if err != nil {
		return unknown("/" + dir + " could not be read")
	}
	var vfio, other, unbound int
	for _, name := range names {
		full, err := h.resolve(dir + "/" + name)
		if err != nil {
			return unknown("a PCI device could not be read")
		}
		read := func(file string) (string, error) {
			data, _, err := readFile(filepath.Join(full, file))
			return strings.TrimSpace(string(data)), err
		}
		vendor, err := read("vendor")
		if err != nil {
			return unknown("a PCI device could not be read")
		}
		if vendor != "0x10de" {
			continue
		}
		class, err := read("class")
		if err != nil {
			return unknown("a PCI device could not be read")
		}
		if !strings.HasPrefix(class, "0x03") { // display controllers
			continue
		}
		driver, err := os.Readlink(filepath.Join(full, "driver"))
		switch {
		case missing(err):
			unbound++
		case err != nil:
			return unknown("a PCI device could not be read")
		case strings.HasSuffix(filepath.Base(driver), "vfio-pci"):
			vfio++
		default:
			other++
		}
	}
	switch {
	case vfio > 0 && other > 0:
		return Result{State: Warning, Message: fmt.Sprintf(
			"node reports %d NVIDIA GPUs bound to vfio-pci and %d to a driver of the host", vfio, other)}
	case unbound > 0:
		return unknown(fmt.Sprintf("%d NVIDIA GPUs have no driver", unbound))
	case vfio > 0:
		return Result{State: OK, Message: fmt.Sprintf("node reports all %d NVIDIA GPUs bound to vfio-pci", vfio)}
	case other > 0:
		return Result{State: OK, Message: fmt.Sprintf("node reports all %d NVIDIA GPUs bound to a driver of the host", other)}
	}
	return Result{State: NotApplicable}
}

const addDevTools = "add the output of nvidia-smi conf-compute -d"

// judgeConfCompute reads saved output of nvidia-smi conf-compute -q, with that
// of -d after it. A value that is there twice counts when any copy is bad.
func judgeConfCompute(data []byte, expect bool) Result {
	values := map[string][]string{}
	header := false
	for _, line := range strings.Split(strings.TrimPrefix(string(data), "\ufeff"), "\n") {
		header = header || strings.Contains(line, "NVSMI CONF-COMPUTE LOG")
		if k, v, ok := strings.Cut(line, ":"); ok {
			k = strings.ToLower(strings.Join(strings.Fields(k), " "))
			values[k] = append(values[k], strings.ToUpper(strings.TrimSpace(v)))
		}
	}
	state, ready, devtools := values["cc state"], values["cc gpus ready state"], values["devtools mode"]
	states := slices.Concat(state, values["cc status"]) // -f prints "CC status"
	only := func(list []string, v string) bool {
		return len(list) > 0 && !slices.ContainsFunc(list, func(s string) bool { return s != v })
	}
	switch {
	case slices.Contains(devtools, "ON") || slices.ContainsFunc(states, func(s string) bool { return strings.Contains(s, "DEVTOOLS") }):
		return Result{State: Critical, Message: "node reports the GPU DevTools mode on"}
	case slices.Contains(states, "OFF"):
		r := Result{State: Warning, Message: "node reports the GPU CC state off"}
		if expect {
			r.State = Critical
		}
		if slices.Contains(ready, "READY") {
			r.Message += " while the GPUs are marked ready"
		}
		return r
	case !header || !only(states, "ON") || len(state) == 0:
		return unknown("the file does not read as nvidia-smi conf-compute -q output with a CC state; a GPU without the mode may print that")
	case slices.Contains(ready, "NOT READY"):
		return Result{State: Warning, Message: "node reports the GPU CC state on but not ready"}
	case !only(ready, "READY"):
		return unknown("the file does not say whether the GPUs are ready")
	case !only(devtools, "OFF"):
		return unknown("the file does not say whether DevTools mode is on; " + addDevTools)
	}
	return Result{State: OK, Message: "node reports the GPU CC state on and ready, DevTools off"}
}

func (h *host) ccGPUState() Result {
	file := h.opt.ConfComputeFile
	if file == "" {
		if !h.opt.ExpectConfidential {
			return Result{State: NotApplicable}
		}
		f, early := h.ccState()
		if early != nil {
			return *early
		}
		if !f.guest() {
			return Result{State: NotApplicable}
		}
		gpus, err := h.gpuDevices()
		switch {
		case err != nil:
			return unknown("/dev could not be read")
		case len(gpus) == 0:
			return Result{State: NotApplicable}
		}
		return unknown("the GPU mode was not looked at: no --conf-compute-file")
	}
	// The file is the operator's, so it is not looked for below the root.
	name := collect.Quoted(file)
	data, info, err := readFile(file)
	if err != nil {
		return unknown(name + " could not be read")
	}
	if info.Mode().Perm()&0o002 != 0 {
		return unknown(name + " is not used: any user can change it")
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || (st.Uid >= h.opt.MinUID && int(st.Uid) != os.Geteuid()) {
		return unknown(name + " is not used: it belongs to another user")
	}
	r := judgeConfCompute(data, h.opt.ExpectConfidential)
	old := h.staleness(info.ModTime())
	switch {
	case old == "":
	case r.State == OK:
		return unknown(name + " " + old)
	default:
		r.Message += "; the file " + old
	}
	return r
}

// staleness says why a saved output may no longer describe the node.
func (h *host) staleness(written time.Time) string {
	age := time.Since(written)
	switch {
	case age < -clockSlack:
		return "has a time in the future, so its age can't be judged"
	case age > confComputeMaxAge:
		return "is older than 24 hours"
	}
	data, _, err := h.read("proc/stat")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if boot, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && written.Unix() < boot {
				return "was written before the node's last start"
			}
		}
	}
	return ""
}

// dm-crypt mappings that cryptsetup makes for encryption. Its verity and
// integrity mappings start with CRYPT- too.
var cryptTypes = []string{"LUKS1", "LUKS2", "PLAIN", "LOOPAES", "TCRYPT", "BITLK", "FVAULT2"}

// onDmCrypt says whether a block device is a dm-crypt mapping or is made of
// such mappings only, as an LVM volume on one is.
func (h *host) onDmCrypt(name string, budget *int) (bool, error) {
	if *budget--; *budget < 0 {
		return false, errors.New("too many devices")
	}
	dir := "sys/class/block/" + name
	full, err := h.resolve(dir)
	if err != nil {
		return false, err
	}
	uuid, _, err := h.read(dir + "/dm/uuid")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if rest, ok := strings.CutPrefix(string(uuid), "CRYPT-"); ok {
		kind, _, _ := strings.Cut(rest, "-")
		if slices.Contains(cryptTypes, kind) {
			return true, nil
		}
	}
	below, err := h.names(dir + "/slaves")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if len(below) == 0 {
		if _, err := h.stat(dir + "/partition"); err != nil {
			return false, nil
		}
		return h.onDmCrypt(filepath.Base(filepath.Dir(full)), budget)
	}
	for _, n := range below {
		on, err := h.onDmCrypt(n, budget)
		if err != nil || !on {
			return false, err
		}
	}
	return true, nil
}

// blockName finds the block device behind a path such as /dev/mapper/swap.
func (h *host) blockName(dev string) (string, error) {
	full, err := h.resolve(dev)
	if err != nil {
		return "", err
	}
	name := filepath.Base(full)
	if _, err := h.stat("sys/class/block/" + name); !missing(err) {
		return name, err
	}
	all, err := h.names("sys/class/block")
	if err != nil {
		return "", err
	}
	for _, n := range all {
		if data, _, err := h.read("sys/class/block/" + n + "/dm/name"); err == nil && strings.TrimSpace(string(data)) == name {
			return n, nil
		}
	}
	return "", fs.ErrNotExist
}

// octal undoes the \040 style escapes of /proc/swaps and mountinfo.
func octal(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				out.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

func (h *host) ccSwap() Result {
	_, early := h.ccRelevant()
	if early != nil {
		return *early
	}
	data, _, err := h.read("proc/swaps")
	text := string(data)
	if err != nil || !strings.HasPrefix(text, "Filename") || !strings.HasSuffix(text, "\n") {
		return unknown("/proc/swaps could not be read")
	}
	var found []finding
	areas := strings.Split(strings.TrimSuffix(text, "\n"), "\n")[1:]
	budget := maxEntries
	for _, line := range areas {
		f := strings.Fields(line)
		if len(f) != 5 || (f[1] != "partition" && f[1] != "file") {
			return unknown("/proc/swaps has a line that can't be parsed")
		}
		name := octal(f[0])
		shown := collect.Quoted(name)
		if f[1] == "file" {
			found = append(found, finding{Unknown, "swap on the file " + shown + " is not judged"})
			continue
		}
		on := false
		dev, err := h.blockName(strings.TrimPrefix(name, "/"))
		if err == nil {
			on, err = h.onDmCrypt(dev, &budget)
		}
		switch {
		case err != nil:
			found = append(found, finding{Unknown, "the swap device " + shown + " could not be looked up"})
		case !on:
			found = append(found, finding{Warning, "node reports swap on " + shown + ", which is not on a dm-crypt mapping"})
		}
	}
	switch {
	case len(found) > 0:
		return h.worst(found)
	case len(areas) == 0:
		return Result{State: OK, Message: "node reports no swap"}
	}
	return Result{State: OK, Message: "node reports swap on dm-crypt mappings only"}
}

// Folders that hold what workloads write and pull.
var runtimeFolders = []string{
	"/var/lib/kubelet", "/var/lib/containerd", "/var/lib/containers", "/var/lib/docker",
}

type mount struct{ at, devno, fstype string }

type target struct {
	label, at string // as configured, and with links followed
	mount     mount  // the one the path is on
}

// existing follows the links of an absolute path. ok is false when it is not
// there.
func (h *host) existing(p string) (string, bool, error) {
	full, err := h.resolve(strings.TrimPrefix(p, "/"))
	if missing(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	rel, err := filepath.Rel(h.opt.Root, full)
	if err != nil {
		return "", false, err
	}
	return path.Join("/", rel), true, nil
}

// slurmFolders returns TmpFS and the BasePath values of job_container/tmpfs.
func (h *host) slurmFolders() ([]string, error) {
	dirs := slurmConfDirs
	if h.opt.SlurmConfDir != "" {
		dirs = []string{strings.Trim(h.opt.SlurmConfDir, "/")}
	}
	for _, dir := range dirs {
		slurm, _, err := h.config(dir + "/slurm.conf")
		if missing(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("/%s/slurm.conf cannot be read or any user can change it", dir)
		}
		out := []string{"/tmp"}
		if v := slurm["tmpfs"]; v != "" {
			out = []string{v}
		}
		data, info, err := h.read(dir + "/job_container.conf")
		if missing(err) {
			return out, nil
		}
		if err != nil || info.Mode().Perm()&0o002 != 0 {
			return nil, fmt.Errorf("/%s/job_container.conf cannot be read or any user can change it", dir)
		}
		// Every line can name another folder, one per group of nodes.
		for _, line := range slurmLines(string(data)) {
			for m := slurmPairRe.FindStringSubmatch(line); m != nil; m = slurmPairRe.FindStringSubmatch(line) {
				if strings.EqualFold(m[1], "basepath") {
					out = append(out, m[2]+m[3])
				}
				line = line[len(m[0]):]
			}
		}
		return out, nil
	}
	return nil, nil
}

// diskTargets lists the folders whose disks are looked at.
func (h *host) diskTargets() ([]*target, []finding) {
	var out []*target
	var problems []finding
	// A path is looked at both where its links lead and as it is written, so a
	// link that somebody else can make only adds to what is judged.
	add := func(label, at string) {
		for _, at := range []string{at, label} {
			if !slices.ContainsFunc(out, func(t *target) bool { return t.label == label && t.at == at }) {
				out = append(out, &target{label: label, at: at})
			}
		}
	}
	add("/", "/")
	for _, p := range runtimeFolders {
		at, ok, err := h.existing(p)
		if err != nil {
			problems = append(problems, finding{Unknown, p + " could not be read"})
		} else if ok {
			add(p, at)
		}
	}
	slurm, err := h.slurmFolders()
	if err != nil {
		problems = append(problems, finding{Unknown, err.Error()})
	}
	for _, p := range slurm {
		if !path.IsAbs(p) {
			continue // "none" turns the plugin off
		}
		// %h and %n stand for the node's name, so look at the folder above.
		if i := strings.IndexByte(p, '%'); i >= 0 {
			p = path.Dir(p[:i] + "x")
		}
		// A folder that is not there yet will be made on the one above it.
		for p = path.Clean(p); ; p = path.Dir(p) {
			at, ok, err := h.existing(p)
			if err != nil {
				problems = append(problems, finding{Unknown, collect.Quoted(p) + " could not be read"})
				break
			}
			if ok || p == "/" {
				add(p, at)
				break
			}
		}
	}
	return out, problems
}

// mountsOf finds the mount each target is on, in the mounts of process 1. The
// table grows with the number of containers, so it is read line by line.
func (h *host) mountsOf(targets []*target) error {
	full, err := h.resolve("proc/1/mountinfo")
	if err != nil {
		return err
	}
	f, _, err := openRegular(full)
	if err != nil {
		return err
	}
	defer f.Close()
	limited := &io.LimitedReader{R: f, N: maxMountData}
	lines := bufio.NewScanner(limited)
	lines.Buffer(make([]byte, 0, 4<<10), maxFileSize)
	for n := 0; lines.Scan(); n++ {
		if n%1024 == 1023 && time.Now().After(h.stopBy) {
			return errors.New("time ran out")
		}
		fields := strings.Fields(lines.Text())
		sep := slices.Index(fields, "-")
		if sep < 6 || len(fields) < sep+2 {
			return errors.New("a line that can't be parsed")
		}
		m := mount{at: octal(fields[4]), devno: fields[2], fstype: fields[sep+1]}
		for _, t := range targets {
			under := m.at == "/" || t.at == m.at || strings.HasPrefix(t.at, m.at+"/")
			// A later mount on the same place hides the one before.
			if under && len(m.at) >= len(t.mount.at) {
				t.mount = m
			}
		}
	}
	if limited.N == 0 {
		return errors.New("file too large")
	}
	return lines.Err()
}

func (h *host) ccDisk() Result {
	_, early := h.ccRelevant()
	if early != nil {
		return *early
	}
	targets, found := h.diskTargets()
	if err := h.mountsOf(targets); err != nil {
		return unknown("/proc/1/mountinfo could not be read")
	}
	var on, off, memory, unjudged []string
	budget := maxEntries
	for _, t := range targets {
		label := collect.Quoted(t.label)
		major, _, _ := strings.Cut(t.mount.devno, ":")
		switch {
		case t.mount.at == "":
			found = append(found, finding{Unknown, "no mount is listed for " + label})
		case t.mount.fstype == "tmpfs" || t.mount.fstype == "ramfs":
			memory = append(memory, label)
		case major == "0": // network, overlay, zfs, btrfs and others
			unjudged = append(unjudged, label+" ("+collect.Quoted(t.mount.fstype)+")")
		default:
			crypt := false
			full, err := h.resolve("sys/dev/block/" + t.mount.devno)
			if err == nil {
				crypt, err = h.onDmCrypt(filepath.Base(full), &budget)
			}
			switch {
			case err != nil:
				found = append(found, finding{Unknown, "the disk of " + label + " could not be looked up"})
			case crypt:
				on = append(on, label)
			default:
				off = append(off, label)
			}
		}
	}
	on, off, memory, unjudged = unique(on), unique(off), unique(memory), unique(unjudged)
	quiet := ""
	if len(off) > 0 {
		text := "node reports " + strings.Join(off, ", ") + " not on a dm-crypt mapping"
		if h.opt.ExpectConfidential {
			found = append(found, finding{Warning, text})
		} else {
			quiet = text
		}
	}
	if len(unjudged) > 0 {
		text := "the disk below " + strings.Join(unjudged, ", ") + " can't be judged"
		if h.opt.ExpectConfidential {
			found = append(found, finding{Unknown, text})
		} else if quiet == "" {
			quiet = text
		}
	}
	switch {
	case len(found) > 0:
		return h.worst(found)
	case quiet != "":
		return Result{State: NotApplicable, Message: quiet}
	}
	var parts []string
	if len(on) > 0 {
		parts = append(parts, strings.Join(on, ", ")+" on dm-crypt mappings")
	}
	if len(memory) > 0 {
		parts = append(parts, strings.Join(memory, ", ")+" in memory (tmpfs)")
	}
	return Result{State: OK, Message: "node reports " + strings.Join(parts, "; ")}
}

// unique drops repeats and keeps the order.
func unique(list []string) []string {
	var out []string
	for _, v := range list {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
