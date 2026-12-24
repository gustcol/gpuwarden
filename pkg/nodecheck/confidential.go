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
	"unicode"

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
	maxStatData  = 16 << 20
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

// claimed says that a Kata configuration in use asks for a confidential
// guest. It is only asked where SNP is off and nothing is expected, so a file
// that can't be judged is no claim there; unjudged says which.
func (h *host) claimed() (yes bool, unjudged string) {
	s := h.kata()
	if s.confidential() > 0 {
		return true, ""
	}
	if len(s.unread) > 0 {
		unjudged = "; " + s.unread[0]
	}
	return false, unjudged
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
		// KVM turns both on by itself, so they only matter where somebody
		// expects or claims more.
		r := Result{State: Critical, Message: "node reports " + kind +
			" host support without SEV-SNP: no integrity protection and no attestation report"}
		if h.opt.ExpectConfidential {
			return r
		}
		claimed, unjudged := h.claimed()
		if claimed {
			r.State = Warning
			return r
		}
		return Result{State: NotApplicable, Message: "node reports " + kind +
			" host support without SEV-SNP, and no Kata configuration in use sets confidential_guest = true" + unjudged}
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
	words := cmdlineWords(string(data))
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
	// A flag says what the CPU and firmware offer. The sme flag does not show
	// that the kernel uses it.
	switch {
	case f.flags["sme"]:
		return Result{State: OK, Message: "node reports the sme CPU flag, which does not show that SME is in use"}
	case f.flags["tme"]:
		return Result{State: OK, Message: "node reports the tme CPU flag, which the firmware sets for Intel TME"}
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

// cmdlineWords splits a kernel command line as the kernel does: spaces inside
// quotes do not end a word, and the quotes around a word or a value are
// dropped.
func cmdlineWords(line string) []string {
	quoted := false
	words := strings.FieldsFunc(line, func(r rune) bool {
		if r == '"' {
			quoted = !quoted
		}
		return !quoted && unicode.IsSpace(r)
	})
	for i, w := range words {
		if inner, ok := strings.CutPrefix(w, `"`); ok {
			w = strings.TrimSuffix(inner, `"`)
		}
		if key, value, ok := strings.Cut(w, `="`); ok {
			w = key + "=" + strings.TrimSuffix(value, `"`)
		}
		words[i] = w
	}
	return words
}

// iommuSettings reads what the command line asks of the IOMMU. Later words
// win.
func iommuSettings(words []string) (off, passthrough, v2 bool) {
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
				switch {
				case strings.HasPrefix(o, "pgtbl_v1"):
					v2 = false
				case strings.HasPrefix(o, "pgtbl_v2"):
					v2 = true
				}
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
	return off, passthrough, v2
}

func (h *host) ccIOMMUMode() Result {
	f, early := h.ccState()
	if early != nil {
		return *early
	}
	if f.vendor != "AuthenticAMD" || f.guest() {
		return Result{State: NotApplicable}
	}
	// A CPU that only could do SEV-SNP is left alone unless somebody asks.
	if !f.snp && !h.opt.ExpectConfidential {
		if !f.flags["sev_snp"] && !f.sev && !f.sevES {
			return Result{State: NotApplicable}
		}
		if claimed, unjudged := h.claimed(); !claimed {
			return Result{State: NotApplicable, Message: strings.TrimPrefix(unjudged, "; ")}
		}
	}
	words, err := h.cmdline()
	if err != nil {
		return unknown("/proc/cmdline could not be read")
	}
	off, passthrough, v2 := iommuSettings(words)
	switch {
	case off:
		return Result{State: Warning, Message: "node reports the IOMMU turned off on the command line; SEV-SNP needs it"}
	case passthrough && !f.snp:
		return Result{State: Warning, Message: "node reports IOMMU passthrough on the command line; " +
			"SEV-SNP does not start with it on some CPUs"}
	case v2 && !f.snp:
		return Result{State: Warning, Message: "node reports amd_iommu=pgtbl_v2 on the command line; " +
			"kernels from 6.11 do not start SEV-SNP with it on some CPUs"}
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
	real string // with links followed
	path string // as found, below the root
	conf tomlTable
	// installed is false for a file that is shipped and not set up.
	installed    bool
	confidential []string // hypervisor tables with confidential_guest = true
	cocoDev      bool
}

type kataScan struct {
	files  []kataConfig
	unread []string // why a path was not judged
}

var errUntrusted = errors.New("another user can change it")

func (s *kataScan) cannot(p string, err error) {
	why := " could not be read or parsed"
	if errors.Is(err, errUntrusted) {
		why = " is not used: it, or a folder on the way, belongs to a user other than root or can be changed by others"
	}
	s.unread = append(s.unread, "/"+collect.Quoted(p)+why)
}

// othersWrite says whether users outside root's group, or a group other than
// root's, can write by the permission bits.
func othersWrite(st fileStat) bool {
	return st.mode&0o002 != 0 || (st.mode&0o020 != 0 && st.gid != 0)
}

// rootOnly checks that only root can change what a path leads to: every
// folder, link and file on the way belongs to root, and no file, and no folder
// without the sticky bit, is writable by another group or by everybody.
func (h *host) rootOnly(rel string) error {
	visit := func(full string, info fs.FileInfo) error {
		st, err := h.opt.statEntry(full)
		if err != nil {
			return err
		}
		link := info.Mode()&fs.ModeSymlink != 0
		sticky := info.IsDir() && st.mode&syscall.S_ISVTX != 0
		if st.uid != 0 || (!link && !sticky && othersWrite(st)) {
			return errUntrusted
		}
		return nil
	}
	info, err := os.Stat(h.opt.Root)
	if err == nil {
		err = visit(h.opt.Root, info)
	}
	if err == nil {
		_, err = h.follow(rel, visit)
	}
	return err
}

// confidential counts the files in use that have confidential_guest = true.
func (s kataScan) confidential() (n int) {
	for _, f := range s.files {
		if f.installed && len(f.confidential) > 0 {
			n++
		}
	}
	return n
}

// readKata reads every Kata configuration file with the drop-ins next to it.
func (h *host) readKata() kataScan {
	var s kataScan
	seen := map[string]int{}
	entries := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		err := h.rootOnly(dir)
		var names []string
		if err == nil {
			names, err = h.names(dir)
		}
		if err != nil {
			if !missing(err) {
				s.cannot(dir, err)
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
				s.cannot(dir, errTooMany)
				return
			}
			isTOML := strings.HasSuffix(name, ".toml")
			full, err := h.resolve(p)
			var info fs.FileInfo
			if err == nil {
				info, err = os.Lstat(full)
			}
			if err != nil {
				if isTOML || !missing(err) {
					s.cannot(p, err)
				}
				continue
			}
			if !info.IsDir() {
				// Every name of a file counts: one may be how it is set up.
				if isTOML {
					s.add(h, p, full)
				}
				continue
			}
			if depth >= maxKataDepth {
				s.cannot(p, errTooMany)
				continue
			}
			// A folder met again higher up is read again, further down.
			if at, ok := seen[full]; !ok || depth+1 < at {
				seen[full] = depth + 1
				walk(p, depth+1)
			}
		}
	}
	for _, root := range kataRoots {
		if full, err := h.resolve(root); err == nil {
			if at, ok := seen[full]; !ok || at > 0 {
				seen[full] = 0
				walk(root, 0)
			}
		} else if !missing(err) {
			s.cannot(root, err)
		}
	}
	return s
}

func (s *kataScan) add(h *host, listed, full string) {
	c := kataConfig{path: listed, installed: !h.shipped(listed, full)}
	rel, err := filepath.Rel(h.opt.Root, full)
	if err == nil {
		err = h.rootOnly(listed)
	}
	known := slices.IndexFunc(s.files, func(f kataConfig) bool { return f.real == full })
	if err == nil && known < 0 {
		c.conf, err = h.kataMerged(rel)
		if err == nil {
			c.confidential, err = confidentialTables(c.conf)
		}
	}
	if err != nil {
		s.cannot(listed, err)
		return
	}
	c.cocoDev = strings.Contains(path.Base(listed), "coco-dev") || strings.Contains(path.Base(rel), "coco-dev")
	c.real = full
	if known < 0 {
		s.files = append(s.files, c)
		return
	}
	f := &s.files[known]
	if c.installed && !f.installed {
		f.path, f.installed = c.path, true
	}
	f.cocoDev = f.cocoDev || c.cocoDev
}

// shipped says whether a file is only what the release put there: a
// configuration-*.toml in a share/defaults folder, or in its runtime-rs folder,
// that nothing has set up. configuration.toml is the one the runtime takes by
// itself, whatever it leads to, and a name under /etc was put there by
// somebody. kata-deploy sets up a file below runtimes/ or custom-runtimes/.
func (h *host) shipped(listed, full string) bool {
	if path.Base(listed) == "configuration.toml" || strings.HasPrefix(listed, "etc/") {
		return false
	}
	if !strings.HasPrefix(filepath.Base(full), "configuration-") {
		return false
	}
	// The name must be in the shipped folder too: a link below runtimes/ that
	// leads to a shipped file sets it up.
	in, err := h.resolve(path.Dir(listed))
	if err != nil || in != filepath.Dir(full) {
		return false
	}
	for _, root := range kataRoots[1:] {
		for _, dir := range []string{root, root + "/runtime-rs"} {
			// A folder that can't be resolved holds no file that was.
			if at, err := h.resolve(dir); err == nil && at == in {
				return true
			}
		}
	}
	return false
}

// kataMerged is a file with the drop-ins of the config.d folder next to it,
// in the order of their names, as both Kata runtimes read them.
func (h *host) kataMerged(rel string) (tomlTable, error) {
	read := func(rel string) (tomlTable, error) {
		if err := h.rootOnly(rel); err != nil {
			return nil, err
		}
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
	err = h.rootOnly(dir)
	var names []string
	if err == nil {
		names, err = h.names(dir)
	}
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
	for _, text := range s.unread {
		found = append(found, finding{Unknown, text})
	}
	var dev string
	for _, c := range s.files {
		if !c.installed {
			continue
		}
		if len(c.confidential) == 0 {
			if c.cocoDev {
				dev = c.path
			}
			continue
		}
		more, err := judgeKata(c)
		if err != nil {
			found = append(found, finding{Unknown, "/" + collect.Quoted(c.path) + " could not be read or parsed"})
		}
		found = append(found, more...)
	}
	if dev != "" && s.confidential() > 0 {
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
	if err != nil && !errors.Is(err, errTooMany) {
		return unknown("/" + dir + " could not be read")
	}
	var vfio, other, unbound, unread int
	if err != nil {
		unread++
	}
	for _, name := range names {
		full, err := h.resolve(dir + "/" + name)
		if err != nil {
			unread++
			continue
		}
		read := func(file string) (string, error) {
			data, _, err := readFile(filepath.Join(full, file))
			return strings.TrimSpace(string(data)), err
		}
		vendor, err := read("vendor")
		if err != nil {
			unread++
			continue
		}
		if vendor != "0x10de" {
			continue
		}
		class, err := read("class")
		if err != nil {
			unread++
			continue
		}
		if !strings.HasPrefix(class, "0x03") { // display controllers
			continue
		}
		driver, err := os.Readlink(filepath.Join(full, "driver"))
		switch {
		case missing(err):
			unbound++
		case err != nil:
			unread++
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
	case unread > 0:
		return unknown("a PCI device could not be read")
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

var errOtherUser = errors.New("belongs to another user")

// readGiven reads a file named by the operator. The file and every folder and
// link on the way must belong to root, a system account or the user running
// the check, and nobody else may be able to write them. The file is judged by
// its open descriptor, so it is the one the content came from.
func (h *host) readGiven(file string) ([]byte, fs.FileInfo, error) {
	trust := func(st fileStat) error {
		switch {
		case st.uid >= h.opt.MinUID && int(st.uid) != os.Geteuid():
			return errOtherUser
		case st.mode&syscall.S_IFMT == syscall.S_IFLNK:
			return nil
		case st.mode&syscall.S_IFMT == syscall.S_IFDIR && st.mode&syscall.S_ISVTX != 0:
			return nil
		case othersWrite(st):
			return errUntrusted
		}
		return nil
	}
	visit := func(full string, _ fs.FileInfo) error {
		st, err := h.opt.statEntry(full)
		if err != nil {
			return err
		}
		return trust(st)
	}
	if !filepath.IsAbs(file) {
		wd, err := os.Getwd()
		if err != nil {
			return nil, nil, err
		}
		file = wd + "/" + file // not cleaned: ".." comes after the links
	}
	anywhere := &host{opt: h.opt}
	anywhere.opt.Root = "/"
	if err := visit("/", nil); err != nil {
		return nil, nil, err
	}
	full, err := anywhere.follow(file, visit)
	if err != nil {
		return nil, nil, err
	}
	f, info, err := openRegular(full)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := h.opt.statOpen(f)
	if err == nil {
		err = trust(st)
	}
	if err != nil {
		return nil, nil, err
	}
	data, err := readLimited(f)
	return data, info, err
}

// nvidiaPCI says whether an NVIDIA display device is on the PCI bus.
func (h *host) nvidiaPCI() (bool, error) {
	const dir = "sys/bus/pci/devices"
	names, err := h.names(dir)
	if missing(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var failed error
	for _, name := range names {
		vendor, _, err := h.read(dir + "/" + name + "/vendor")
		var class []byte
		if err == nil {
			class, _, err = h.read(dir + "/" + name + "/class")
		}
		if err != nil {
			failed = err
		} else if strings.TrimSpace(string(vendor)) == "0x10de" && strings.HasPrefix(string(class), "0x03") {
			return true, nil
		}
	}
	return false, failed
}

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
	multi := values["multi-gpu mode"]
	only := func(list []string, v string) bool {
		return len(list) > 0 && !slices.ContainsFunc(list, func(s string) bool { return s != v })
	}
	switch {
	case slices.Contains(devtools, "ON") || slices.ContainsFunc(states, func(s string) bool { return strings.Contains(s, "DEVTOOLS") }):
		return Result{State: Critical, Message: "node reports the GPU DevTools mode on"}
	// Protected PCIe is a mode of its own, and nvidia-smi reports the CC state
	// as off in it.
	case header && only(multi, "PROTECTED PCIE") && len(state) > 0:
		if !only(states, "OFF") {
			return unknown("the file reports Protected PCIe mode and a CC state other than OFF")
		}
		return judgeReady("Protected PCIe mode on", ready, devtools)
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
	}
	return judgeReady("CC state on", ready, devtools)
}

// judgeReady looks at the rest once the mode of the GPUs is on.
func judgeReady(mode string, ready, devtools []string) Result {
	only := func(list []string, v string) bool {
		return len(list) > 0 && !slices.ContainsFunc(list, func(s string) bool { return s != v })
	}
	switch {
	case slices.Contains(ready, "NOT READY"):
		return Result{State: Warning, Message: "node reports the GPU " + mode + " but not ready"}
	case !only(ready, "READY"):
		return unknown("the file does not say whether the GPUs are ready")
	case !only(devtools, "OFF"):
		return unknown("the file does not say whether DevTools mode is on; " + addDevTools)
	}
	return Result{State: OK, Message: "node reports the GPU " + mode + " and ready, DevTools off"}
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
			there, err := h.nvidiaPCI()
			switch {
			case err != nil:
				return unknown("a PCI device could not be read")
			case there:
				return unknown("node reports an NVIDIA GPU on the PCI bus and no /dev/nvidia device, so no driver shows it")
			}
			return Result{State: NotApplicable}
		}
		return unknown("the GPU mode was not looked at: no --conf-compute-file")
	}
	return h.judgeSaved(file, func(data []byte) Result { return judgeConfCompute(data, h.opt.ExpectConfidential) })
}

// judgeSaved judges the saved output of a command in a file the operator
// named. One that is too old can still report a problem but is never OK.
func (h *host) judgeSaved(file string, judge func([]byte) Result) Result {
	// The file is the operator's, so it is not looked for below the root.
	name := collect.Quoted(file)
	data, info, err := h.readGiven(file)
	switch {
	case errors.Is(err, errOtherUser):
		return unknown(name + " is not used: it, or a folder on the way, belongs to another user")
	case errors.Is(err, errUntrusted):
		return unknown(name + " is not used: a user other than its owner and root can change it or a folder on the way")
	case err != nil:
		return unknown(name + " could not be read")
	}
	r := judge(data)
	old := h.staleness(info.ModTime())
	switch {
	case old == "":
	case r.State == OK || r.State == NotApplicable:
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
	boot, err := h.bootTime()
	switch {
	case err != nil:
		return "can't be dated against the node's last start: /proc/stat gives no boot time"
	case written.Unix() < boot:
		return "was written before the node's last start"
	}
	return ""
}

// bootTime reads btime from /proc/stat. The lines before it grow with the
// number of CPUs and interrupts, so the file is read line by line.
func (h *host) bootTime() (int64, error) {
	full, err := h.resolve("proc/stat")
	if err != nil {
		return 0, err
	}
	f, _, err := openRegular(full)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	lines := bufio.NewScanner(io.LimitReader(f, maxStatData))
	lines.Buffer(make([]byte, 0, 4<<10), maxStatData)
	for lines.Scan() {
		if v, ok := strings.CutPrefix(lines.Text(), "btime "); ok {
			return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	if err := lines.Err(); err != nil {
		return 0, err
	}
	return 0, errors.New("no btime")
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
	// An OPAL mapping may leave all of the work to the drive.
	if strings.HasPrefix(string(uuid), "CRYPT-LUKS2-OPAL-") {
		return false, errors.New("OPAL")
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
			if missing(err) {
				return false, nil
			}
			return false, err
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
	if err != nil || !strings.HasPrefix(text, "Filename") {
		return unknown("/proc/swaps could not be read")
	}
	var found []finding
	if !strings.HasSuffix(text, "\n") {
		found = append(found, finding{Unknown, "/proc/swaps is cut off"})
	}
	areas := strings.Split(strings.TrimSuffix(text, "\n"), "\n")[1:]
	budget := maxEntries
	for _, line := range areas {
		f := strings.Fields(line)
		if len(f) != 5 || (f[1] != "partition" && f[1] != "file") {
			found = append(found, finding{Unknown, "/proc/swaps has a line that can't be parsed"})
			continue
		}
		name := octal(f[0])
		shown := collect.Quoted(name)
		if f[1] == "file" {
			found = append(found, finding{Unknown, "swap on the file " + shown + " is not judged"})
			continue
		}
		on := false
		dev, err := h.blockName(strings.TrimPrefix(name, "/"))
		if err == nil && strings.HasPrefix(dev, "zram") {
			// zram stays in memory unless it was given a disk to write to.
			var data []byte
			data, _, err = h.read("sys/class/block/" + dev + "/backing_dev")
			backing := strings.TrimSpace(string(data))
			if errors.Is(err, fs.ErrNotExist) || (err == nil && backing == "none") {
				continue
			}
			if err == nil {
				shown += ", which can write to " + collect.Quoted(backing) + ","
				dev, err = h.blockName(strings.TrimPrefix(backing, "/"))
			}
		}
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
	return Result{State: OK, Message: "node reports swap in memory or on dm-crypt mappings only"}
}

// Folders that hold what workloads write and pull.
var runtimeFolders = []string{
	"/var/lib/kubelet", "/var/lib/containerd", "/var/lib/containers", "/var/lib/docker",
	"/var/lib/rancher",
}

type mount struct{ at, devno, fstype string }

type target struct {
	label, at string // as configured, and with links followed
	mount     mount  // the one the path is on
	// varies is set when the folder below label has the node's name in it,
	// and below when something is mounted there.
	varies, below bool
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

// slurmFolders returns TmpFS and the BasePath values of job_container/tmpfs,
// and why some folder may be missing from them.
func (h *host) slurmFolders() (folders, unsure []string) {
	dirs := slurmConfDirs
	if h.opt.SlurmConfDir != "" {
		dirs = []string{strings.Trim(h.opt.SlurmConfDir, "/")}
	}
	const included = " may be set in a file that %s includes, which node-check does not read"
	for _, dir := range dirs {
		slurm, includes, err := h.config(dir + "/slurm.conf")
		if missing(err) {
			continue
		}
		if err != nil {
			return nil, []string{"/" + dir + "/slurm.conf cannot be read or any user can change it"}
		}
		switch v := slurm["tmpfs"]; {
		case v != "":
			folders = []string{v}
		case includes:
			unsure = append(unsure, "TmpFS"+fmt.Sprintf(included, "slurm.conf"))
		default:
			folders = []string{"/tmp"}
		}
		data, info, err := h.read(dir + "/job_container.conf")
		if missing(err) {
			return folders, unsure
		}
		if err != nil || info.Mode().Perm()&0o002 != 0 {
			return folders, append(unsure, "/"+dir+"/job_container.conf cannot be read or any user can change it")
		}
		// Every line can name another folder, one per group of nodes.
		includes = false
		for _, line := range slurmLines(string(data)) {
			if f := strings.Fields(line); len(f) > 1 && strings.EqualFold(f[0], "include") {
				includes = true
				continue
			}
			for m := slurmPairRe.FindStringSubmatch(line); m != nil; m = slurmPairRe.FindStringSubmatch(line) {
				if strings.EqualFold(m[1], "basepath") {
					folders = append(folders, m[2]+m[3])
				}
				line = line[len(m[0]):]
			}
		}
		if includes {
			unsure = append(unsure, "BasePath"+fmt.Sprintf(included, "job_container.conf"))
		}
		return folders, unsure
	}
	const unfound = "the job scratch folder is not known: no slurm.conf found (see --slurm-conf-dir)"
	node, err := h.node()
	switch {
	case node.isSlurm || h.opt.SlurmConfDir != "":
		return nil, []string{unfound}
	case err != nil:
		return nil, []string{"no slurm.conf found, and whether this is a Slurm node could not be told"}
	}
	return nil, nil
}

// diskTargets lists the folders whose disks are looked at.
func (h *host) diskTargets() ([]*target, []finding) {
	var out []*target
	var problems []finding
	// A path is looked at both where its links lead and as it is written, so a
	// link that somebody else can make only adds to what is judged.
	add := func(label, at string, varies bool) {
		for _, at := range []string{at, label} {
			i := slices.IndexFunc(out, func(t *target) bool { return t.label == label && t.at == at })
			if i < 0 {
				i, out = len(out), append(out, &target{label: label, at: at})
			}
			out[i].varies = out[i].varies || varies
		}
	}
	add("/", "/", false)
	for _, p := range runtimeFolders {
		at, ok, err := h.existing(p)
		if err != nil {
			problems = append(problems, finding{Unknown, p + " could not be read"})
		} else if ok {
			add(p, at, false)
		}
	}
	slurm, unsure := h.slurmFolders()
	for _, why := range unsure {
		problems = append(problems, finding{Unknown, why})
	}
	for _, p := range slurm {
		if strings.EqualFold(p, "none") { // turns the plugin off
			continue
		}
		if !path.IsAbs(p) {
			problems = append(problems, finding{Unknown, "the folder " + collect.Quoted(p) + " is not an absolute path"})
			continue
		}
		// %h and %n stand for the node's name, so look at the folder above.
		i := strings.IndexByte(p, '%')
		if i >= 0 {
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
				add(p, at, i >= 0)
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
			t.below = t.below || (t.varies && m.at != t.at && strings.HasPrefix(m.at, strings.TrimSuffix(t.at, "/")+"/"))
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
		if t.below {
			found = append(found, finding{Unknown, "a mount lies below " + label + ", where the folder name varies by node"})
		}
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
