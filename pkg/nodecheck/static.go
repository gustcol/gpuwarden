// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type host struct {
	opt Options
	// stopBy is when a long check gives up and reports what it has, a little
	// before the hard timeout.
	stopBy time.Time
	procs  func() ([]process, error)
	node   func() (slurmNode, error)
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
			open = append(open, fmt.Sprintf("/%s (mode %04o)", p, info.Mode().Perm()))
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
// mounted into a container.
func (h *host) monitoringPorts() Result {
	found := map[uint64]bool{}
	for _, f := range []string{"proc/1/net/tcp", "proc/1/net/tcp6"} {
		data, _, err := h.read(f)
		if err != nil {
			if f == "proc/1/net/tcp6" && missing(err) {
				continue // IPv6 is off
			}
			return unknown("/" + f + " could not be read")
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[3] != "0A" { // 0A is LISTEN
				continue
			}
			addr, port, ok := strings.Cut(fields[1], ":")
			if !ok || !anyAddress(addr) {
				continue
			}
			if n, err := strconv.ParseUint(port, 16, 16); err == nil && monitoringPortNames[n] != "" {
				found[n] = true
			}
		}
	}
	if len(found) == 0 {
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

// config reads a Slurm configuration file into lower case keys. A file any
// user can write is not trusted.
func (h *host) config(rel string) (values map[string]string, includes bool, err error) {
	data, info, err := h.read(rel)
	if err != nil {
		return nil, false, err
	}
	if info.Mode().Perm()&0o002 != 0 {
		return nil, false, fs.ErrPermission
	}
	values = map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "include ") {
			includes = true
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			values[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return values, includes, nil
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
			return unknown("the setting is in an included file, which node-check does not read")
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
