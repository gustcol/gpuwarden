// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

type host struct {
	opt Options
	// stopBy is when a long check gives up and reports what it has, a little
	// before the hard timeout.
	stopBy time.Time
	procs  func() ([]process, error)
	node   func() (slurmNode, error)
	cc     func() ccFacts
	kata   func() kataScan
	kvm    func() kvmFacts
}

var (
	gpuDevRe  = regexp.MustCompile(`^nvidia[0-9]+$`)
	ipmiRe    = regexp.MustCompile(`^ipmi[0-9]+$`)
	rshimRe   = regexp.MustCompile(`^rshim[0-9]*$`)
	madRe     = regexp.MustCompile(`^(umad|issm)[0-9]+$`)
	channelRe = regexp.MustCompile(`^channel[0-9]+$`)
)

func unknown(msg string) Result { return Result{State: Unknown, Message: msg} }

// entries returns the paths in a folder below the root whose names match. A
// missing folder is empty, but a missing /dev is an error.
func (h *host) entries(dir string, re *regexp.Regexp) ([]string, error) {
	if _, err := h.stat("dev"); err != nil {
		return nil, err
	}
	names, err := h.names(dir)
	if err != nil {
		if missing(err) {
			return nil, nil
		}
		return nil, err
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		if re == nil || re.MatchString(n) {
			out = append(out, path.Join(dir, n))
		}
	}
	return out, nil
}

// openToAll reports the device files every local user can read or write.
func (h *host) openToAll(paths []string, state State, risk string) Result {
	if len(paths) == 0 {
		return Result{State: NotApplicable}
	}
	var open []string
	failed := false
	for _, p := range paths {
		info, err := h.stat(p)
		switch {
		case err != nil:
			failed = failed || !missing(err)
		case info.Mode().Perm()&0o006 != 0 && !info.IsDir():
			open = append(open, fmt.Sprintf("/%s (mode %04o)", collect.Quoted(p), info.Mode().Perm()))
		}
	}
	if len(open) == 0 {
		if failed {
			return unknown("a device file could not be read")
		}
		return Result{State: OK}
	}
	more := ""
	if len(open) > 1 {
		more = fmt.Sprintf(" and %d more", len(open)-1)
	}
	return Result{State: state, Message: open[0] + more + " is open to every user: " + risk}
}

// devices collects the matching entries of several folders.
func (h *host) devices(re *regexp.Regexp, dirs ...string) ([]string, error) {
	var out []string
	for _, d := range dirs {
		p, err := h.entries(d, re)
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	return out, nil
}

func (h *host) bmcDevice() Result {
	p, err := h.devices(ipmiRe, "dev")
	if err == nil {
		var more []string
		more, err = h.devices(regexp.MustCompile(`^[0-9]+$`), "dev/ipmi", "dev/ipmidev")
		p = append(p, more...)
	}
	if err != nil {
		return unknown("/dev could not be read")
	}
	return h.openToAll(p, Critical, "any tenant can talk to the BMC")
}

func (h *host) dpuDevice() Result {
	dirs, err := h.devices(rshimRe, "dev")
	if err != nil {
		return unknown("/dev could not be read")
	}
	var p []string
	for _, d := range dirs {
		info, err := h.stat(d)
		if err != nil || !info.IsDir() {
			p = append(p, d)
			continue
		}
		in, err := h.entries(d, nil)
		if err != nil {
			return unknown("/" + d + " could not be read")
		}
		p = append(p, in...)
	}
	return h.openToAll(p, Critical, "any tenant can take over the DPU")
}

func (h *host) ibDevice() Result {
	p, err := h.devices(madRe, "dev/infiniband")
	if err != nil {
		return unknown("/dev/infiniband could not be read")
	}
	return h.openToAll(p, Critical, "any tenant can send InfiniBand management datagrams")
}

func (h *host) imexChannel() Result {
	p, err := h.devices(channelRe, "dev/nvidia-caps-imex-channels")
	if err != nil {
		return unknown("/dev/nvidia-caps-imex-channels could not be read")
	}
	return h.openToAll(p, Warning, "jobs that share an IMEX channel can share GPU memory across nodes")
}

func (h *host) gpuDevices() ([]string, error) { return h.devices(gpuDevRe, "dev") }

// driverParams reads the NVIDIA module parameters that change what one tenant
// can see of another.
func (h *host) driverParams() Result {
	data, _, err := h.read("proc/driver/nvidia/params")
	if err != nil {
		// Not applicable only when there is no trace of the driver at all.
		_, procErr := h.stat("proc")
		if _, drvErr := h.stat("proc/driver/nvidia"); procErr == nil && missing(drvErr) {
			gpus, devErr := h.gpuDevices()
			if devErr == nil && len(gpus) == 0 {
				return Result{State: NotApplicable}
			}
		}
		return unknown("/proc/driver/nvidia/params could not be read")
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			values[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	var bad, gone []string
	for _, p := range []struct{ key, risk string }{
		{"RmProfilingAdminOnly", "every user can read GPU performance counters (NVreg_RestrictProfilingToAdminUsers=0)"},
		{"InitializeSystemMemoryAllocations", "the driver does not clear system memory it hands out (NVreg_InitializeSystemMemoryAllocations=0)"},
	} {
		switch v, ok := values[p.key]; {
		case !ok:
			gone = append(gone, p.key)
		case v == "0":
			bad = append(bad, p.risk)
		}
	}
	switch {
	case len(bad) > 0:
		return Result{State: Warning, Message: strings.Join(bad, ", ")}
	case len(gone) > 0:
		return unknown("the driver does not report " + strings.Join(gone, " and "))
	}
	return Result{State: OK}
}

// Ports of monitoring programs that answer without a login by default.
var monitoringPortNames = map[uint64]string{
	9400: "DCGM exporter",
	5555: "DCGM host engine",
	1778: "dynolog",
}

// monitoringPorts looks for those ports listening on every address. It reads
// the network namespace of process 1, which is the node's also when /proc is
// mounted into a container. The tables grow with the connections of tenants, so
// they are read line by line and what was found is kept.
func (h *host) monitoringPorts() Result {
	found := map[uint64]bool{}
	failed := ""
	for _, f := range []string{"proc/1/net/tcp", "proc/1/net/tcp6"} {
		err := h.listening(f, found)
		if err != nil && !(f == "proc/1/net/tcp6" && missing(err)) { // IPv6 is off
			failed = f
		}
	}
	if len(found) == 0 {
		if failed != "" {
			return unknown("/" + failed + " could not be read to the end")
		}
		return Result{State: OK}
	}
	var list []string
	for p := range found {
		list = append(list, fmt.Sprintf("%d (%s)", p, monitoringPortNames[p]))
	}
	slices.Sort(list)
	return Result{State: Warning, Message: "port " + strings.Join(list, ", ") +
		" listens on every address; by default it asks for no login"}
}

// listening adds the monitoring ports of one table to found. The kernel lists
// listening sockets first.
func (h *host) listening(rel string, found map[uint64]bool) error {
	full, err := h.resolve(rel)
	if err != nil {
		return err
	}
	f, _, err := openRegular(full)
	if err != nil {
		return err
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	for n := 0; lines.Scan(); n++ {
		if n%1024 == 1023 && time.Now().After(h.stopBy) {
			return errors.New("time ran out")
		}
		fields := strings.Fields(lines.Text())
		if len(fields) < 4 || fields[3] != "0A" { // 0A is LISTEN
			continue
		}
		addr, port, ok := strings.Cut(fields[1], ":")
		if !ok || !anyAddress(addr) {
			continue
		}
		if p, err := strconv.ParseUint(port, 16, 16); err == nil && monitoringPortNames[p] != "" {
			found[p] = true
		}
	}
	return lines.Err()
}

// anyAddress says whether a hex address from /proc/net/tcp is 0.0.0.0, :: or
// ::ffff:0.0.0.0.
func anyAddress(hex string) bool {
	return strings.Trim(hex, "0") == "" || hex == "0000000000000000FFFF000000000000"
}

// Folders that may hold the configuration slurmd uses, configless first.
var slurmConfDirs = []string{
	"run/slurm/conf", "etc/slurm", "etc/slurm-llnl", "usr/local/etc",
	"var/spool/slurmd/conf-cache", "var/spool/slurm/d/conf-cache",
}

// config reads a Slurm configuration file, and the files it includes, into
// lower case keys. The last value of a key wins. Where an included file cannot
// be read or trusted, includes is true and only what comes after it is
// returned, since it can change anything before.
func (h *host) config(rel string) (values map[string]string, includes bool, err error) {
	lines, err := h.slurmConfLines(rel)
	if err != nil {
		return nil, false, err
	}
	values = map[string]string{}
	for _, line := range lines {
		if line == slurmUnread {
			includes = true
			clear(values)
			continue
		}
		for {
			m := slurmPairRe.FindStringSubmatch(line)
			if m == nil {
				break
			}
			values[strings.ToLower(m[1])] = m[2] + m[3]
			line = line[len(m[0]):]
		}
	}
	return values, includes, nil
}

// slurmUnread stands for an included file that was not read, or for a line
// that makes Slurm refuse the file.
const slurmUnread = "\x00unread"

// Bounds on include lines.
const (
	slurmIncludeDepth = 8
	slurmIncludeFiles = 1024
	slurmIncludeBytes = 8 << 20
)

// slurmConfLines returns the lines of a configuration file with each included
// file in the place of its line, as Slurm parses them. A relative path is
// below the folder of slurm.conf, whatever file names it, and %c is the
// cluster name read so far:
// https://github.com/SchedMD/slurm/blob/slurm-26-11-1-1/src/common/parse_config.c
func (h *host) slurmConfLines(rel string) ([]string, error) {
	var out []string
	var open []string // the files being read, to stop a loop
	files, size, cluster, slurmDir := 0, 0, "", path.Dir(rel)
	refused := false // Slurm does not load a file with such a line
	var read func(rel string) error
	read = func(rel string) error {
		if len(open) > slurmIncludeDepth || files > slurmIncludeFiles || size > slurmIncludeBytes {
			return errors.New("too many included files")
		}
		// Whoever can write a folder on the way can put another file there.
		// The main file is checked as before.
		full, err := h.follow(rel, func(_ string, info fs.FileInfo) error {
			if len(open) > 0 && info.IsDir() && info.Mode().Perm()&0o002 != 0 {
				return fs.ErrPermission
			}
			return nil
		})
		if err != nil {
			return err
		}
		if slices.Contains(open, full) {
			return errors.New("an include loop")
		}
		data, info, err := readFile(full)
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o002 != 0 {
			return fs.ErrPermission
		}
		files++
		if size += len(data); size > slurmIncludeBytes {
			return errors.New("the included files are too large")
		}
		open = append(open, full)
		defer func() { open = open[:len(open)-1] }()
		for _, line := range slurmLines(string(data)) {
			f := strings.Fields(line)
			// Slurm takes an include only at the start of a line, with one
			// name after it.
			if len(f) > 0 && (strings.HasPrefix(strings.ToLower(f[0]), "include=") ||
				strings.EqualFold(f[0], "include") && len(f) > 1 &&
					(len(f) > 2 || !strings.HasPrefix(line, f[0]))) {
				refused = true
				continue
			}
			if len(f) < 2 || !strings.EqualFold(f[0], "include") {
				if m := slurmPairRe.FindStringSubmatch(line); m != nil && strings.EqualFold(m[1], "clustername") {
					cluster = strings.ToLower(m[2] + m[3])
				}
				out = append(out, line)
				continue
			}
			target := f[1]
			if cluster != "" {
				target = strings.ReplaceAll(target, "%c", cluster)
			}
			// Slurm does not expand patterns, and fails without a cluster name.
			if strings.Contains(target, "*") || strings.Contains(target, "%c") {
				out = append(out, slurmUnread)
				continue
			}
			if !strings.HasPrefix(target, "/") {
				target = slurmDir + "/" + target
			}
			if read(target) != nil {
				out = append(out, slurmUnread)
			}
		}
		return nil
	}
	if err := read(rel); err != nil {
		return nil, err
	}
	if refused {
		out = append(out, slurmUnread)
	}
	return out, nil
}

// slurmPairRe is one key and value of a line. A line may hold several.
var slurmPairRe = regexp.MustCompile(`^\s*([[:alnum:]_.]+)\s*[-*+/]?=\s*(?:"([^"]*)"|(\S+))(?:\s|$)`)

// slurmLines splits a configuration file into logical lines the way Slurm
// does: a comment ends at the end of its line, a line ending in an odd number
// of backslashes goes on in the next one, and a backslash escapes what
// follows.
func slurmLines(data string) []string {
	var out []string
	var pending strings.Builder
	for _, line := range strings.Split(data, "\n") {
		backslashes := 0
		for i, c := range line {
			if c == '#' && backslashes%2 == 0 {
				line = line[:i]
				break
			}
			if c == '\\' {
				backslashes++
			} else {
				backslashes = 0
			}
		}
		trimmed := strings.TrimRight(line, " \t\r\v\f")
		if (len(trimmed)-len(strings.TrimRight(trimmed, `\`)))%2 == 1 {
			pending.WriteString(trimmed[:len(trimmed)-1])
			continue
		}
		pending.WriteString(line)
		out = append(out, unescape(pending.String()))
		pending.Reset()
	}
	if pending.Len() > 0 {
		out = append(out, unescape(pending.String()))
	}
	return out
}

func unescape(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			if i++; i == len(s) {
				break
			}
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// gpuFencing checks that Slurm is set to limit each job to the devices it was
// given. It reads configuration, so it does not prove that the kernel filter
// is attached.
func (h *host) gpuFencing() Result {
	node, err := h.node()
	if err != nil {
		return unknown("the process list could not be read")
	}
	if !node.isSlurm {
		return Result{State: NotApplicable}
	}
	gpus, err := h.gpuDevices()
	if err != nil {
		return unknown("/dev could not be read")
	}
	if len(gpus) == 0 {
		return Result{State: NotApplicable}
	}
	dirs := slurmConfDirs
	if h.opt.SlurmConfDir != "" {
		dirs = []string{strings.Trim(h.opt.SlurmConfDir, "/")}
	}
	for _, dir := range dirs {
		slurm, slurmIncludes, err := h.config(dir + "/slurm.conf")
		if missing(err) {
			continue
		}
		if err != nil {
			return unknown("/" + dir + "/slurm.conf cannot be read or any user can change it")
		}
		cgroup, cgroupIncludes, err := h.config(dir + "/cgroup.conf")
		if err != nil && !missing(err) {
			return unknown("/" + dir + "/cgroup.conf cannot be read or any user can change it")
		}
		var problems []string
		unsure := false
		if !strings.EqualFold(cgroup["constraindevices"], "yes") {
			if _, set := cgroup["constraindevices"]; !set && cgroupIncludes {
				unsure = true
			} else {
				problems = append(problems, "ConstrainDevices is not yes in cgroup.conf")
			}
		}
		if !hasTaskCgroup(slurm["taskplugin"]) {
			if _, set := slurm["taskplugin"]; !set && slurmIncludes {
				unsure = true
			} else {
				problems = append(problems, "TaskPlugin has no task/cgroup")
			}
		}
		switch {
		case len(problems) > 0:
			return Result{State: Critical, Message: "jobs are not fenced to their own GPUs: " + strings.Join(problems, " and ")}
		case unsure:
			return unknown("an Include line that node-check cannot follow or Slurm refuses may change the setting")
		}
		return Result{State: OK}
	}
	return unknown("no slurm.conf found (see --slurm-conf-dir)")
}

// hasTaskCgroup reads a TaskPlugin list, in which "task/" is optional.
func hasTaskCgroup(list string) bool {
	for _, p := range strings.Split(strings.ToLower(list), ",") {
		if strings.TrimPrefix(strings.TrimSpace(p), "task/") == "cgroup" {
			return true
		}
	}
	return false
}
