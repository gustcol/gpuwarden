// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package rdma reads the RDMA port counters of a node from sysfs, the owner of
// each RDMA resource from saved `rdma resource show -j` output of iproute2,
// and where that owner runs from /proc. It writes them as events
// (docs/events-schema.md). Everything is read below a root folder, so a test
// can use a made-up tree. It runs no program and changes nothing.
//
// The layouts were taken from the Linux and iproute2 sources and documents
// linked at each reader. None was tried on a real RDMA device.
package rdma

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Sources written in heartbeats, and their states.
const (
	SourceCounters = "rdma_counters"
	SourceQP       = "rdma_qp"
	SourceCMID     = "rdma_cm_id"

	StateOK    = "ok"
	StateError = "error"
	StateOff   = "off"
)

// The counters the rules read: partition and memory access errors, and link
// errors. Collect returns only these counters.
var (
	AccessCounters = []string{"port_rcv_constraint_errors", "port_xmit_constraint_errors", "resp_remote_access_errors", "req_remote_access_errors"}
	LinkCounters   = []string{"symbol_error", "link_error_recovery", "link_downed", "port_rcv_errors", "port_rcv_remote_physical_errors", "local_link_integrity_errors", "excessive_buffer_overrun_errors"}
)

// readlink is replaced by a test, which cannot make a mount namespace.
var readlink = os.Readlink

// Cgroup classes of the owner of a resource. Empty means unknown.
const (
	CgroupPod      = "kubepods"
	CgroupSlurm    = "slurm"
	CgroupHost     = "host"
	CgroupUnjudged = telemetry.CgroupUnjudged
)

// Limits. The input is untrusted.
const (
	maxDevices  = 64
	maxPorts    = 256
	maxCounters = 512 // files in one counters folder
	maxValue    = 64  // bytes of a counter file
	// MaxToolBytes is the largest saved `rdma resource show` output read.
	MaxToolBytes = 64 << 20
	maxResources = 200_000
	maxProcFile  = 1 << 20
	maxStat      = 64 << 20
	maxComm      = 64
	userHZ       = 100 // clock ticks of /proc/<pid>/stat, 100 on Linux for every program
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

// ReadCounters reads root/sys/class/infiniband/<dev>/ports/<n>/counters and
// hw_counters. A counter that is missing or cannot be read as a number is left
// out, never written as 0. An error says what could not be read; the events
// read until then are returned with it.
//
// https://github.com/torvalds/linux/blob/master/Documentation/ABI/stable/sysfs-class-infiniband
func ReadCounters(root, node string, at time.Time) ([]events.Event, error) {
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, errors.New("the root folder cannot be opened")
	}
	defer r.Close()
	fsys := r.FS()
	const base = "sys/class/infiniband"
	devs, err := readDir(fsys, base, maxDevices)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", base, err)
	}
	var out []events.Event
	var bad []string
	for _, dev := range devs {
		if !nameRe.MatchString(dev) {
			bad = append(bad, "a device with an unexpected name")
			continue
		}
		ports, err := readDir(fsys, path.Join(base, dev, "ports"), maxPorts)
		if err != nil {
			bad = append(bad, dev+"/ports")
			continue
		}
		for _, p := range ports {
			port, err := strconv.Atoi(p)
			if err != nil || port < 0 {
				continue
			}
			found := false
			for _, group := range []string{"counters", "hw_counters"} {
				dir := path.Join(base, dev, "ports", p, group)
				names, err := readDir(fsys, dir, maxCounters)
				if errors.Is(err, fs.ErrNotExist) {
					continue // not every driver has both
				}
				if err != nil {
					bad = append(bad, dev+"/ports/"+p+"/"+group)
					continue
				}
				for _, name := range names {
					if name == "lifespan" || !nameRe.MatchString(name) {
						continue
					}
					// "N/A (no PMA)" and read errors leave the counter unknown.
					data, err := readSmall(fsys, path.Join(dir, name), maxValue)
					if err != nil {
						continue
					}
					v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
					if err != nil {
						continue
					}
					found = true
					out = append(out, events.Event{Kind: events.KindRDMACounter, Source: "rdma_sysfs", Time: at, Node: node,
						RDMACounter: &events.RDMACounter{Device: dev, Port: port, Group: group, Name: name, Value: v}})
				}
			}
			if !found {
				bad = append(bad, dev+"/ports/"+p+" (no counter)")
			}
		}
	}
	if len(devs) == 0 {
		bad = append(bad, "no device")
	}
	if len(bad) > 0 {
		if len(bad) > 5 {
			bad = append(bad[:5], "...")
		}
		return out, fmt.Errorf("counters not read: %s", strings.Join(bad, ", "))
	}
	return out, nil
}

func readDir(fsys fs.FS, dir string, limit int) ([]string, error) {
	f, err := fsys.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, errors.New("not a folder")
	}
	entries, err := d.ReadDir(limit + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > limit {
		return nil, errors.New("too many entries")
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	slices.Sort(out)
	return out, nil
}

func readSmall(fsys fs.FS, name string, limit int64) ([]byte, error) {
	// A pipe in place of a file would block the open.
	if st, err := fs.Stat(fsys, name); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a readable file")
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("too large")
	}
	return data, err
}

// toolRow is one entry of `rdma resource show qp|cm_id -j`.
type toolRow struct {
	IfName string  `json:"ifname"`
	Port   int     `json:"port"`
	LQPN   *uint32 `json:"lqpn"`
	CMIDN  *uint32 `json:"cm-idn"`
	Type   string  `json:"type"`    // qp
	QPType string  `json:"qp-type"` // cm_id
	State  string  `json:"state"`
	PS     string  `json:"ps"` // cm_id
	PID    *int    `json:"pid"`
	Comm   string  `json:"comm"`
}

var word = regexp.MustCompile(`^[A-Za-z0-9_-]{0,32}$`)

// ParseResources reads the output of `rdma resource show qp -j` (kind "qp") or
// `rdma resource show cm_id -j` (kind "cm_id"). at is when it was saved. An
// output that is cut or has an entry of another shape is an error as a whole.
//
// The kernel sends a kernel name and no PID for its own resources (NFS over
// RDMA, IPoIB, storage clients), and a PID for those of a process. It sends
// neither when the process is not visible in the PID namespace of the caller.
// A process sets its own comm, but comm without a PID is only ever the
// kernel's name.
//
// https://github.com/iproute2/iproute2/blob/main/rdma/res-qp.c
// https://github.com/iproute2/iproute2/blob/main/rdma/res-cmid.c
// https://github.com/torvalds/linux/blob/master/drivers/infiniband/core/nldev.c (fill_res_name_pid)
func ParseResources(data []byte, kind, node string, at time.Time) ([]events.Event, error) {
	if kind != "qp" && kind != "cm_id" {
		return nil, fmt.Errorf("unknown resource kind %q", kind)
	}
	if len(data) > MaxToolBytes {
		return nil, fmt.Errorf("output is larger than %d MiB", MaxToolBytes>>20)
	}
	clean := sanitize(data)
	dec := json.NewDecoder(bytes.NewReader(clean))
	var rows []toolRow
	if err := dec.Decode(&rows); err != nil || rows == nil {
		return nil, errors.New("not a complete JSON array of resources (save it with -j)")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("there is more after the JSON array")
	}
	if len(rows) > maxResources {
		return nil, fmt.Errorf("more than %d resources", maxResources)
	}
	seen := map[string]bool{}
	var out []events.Event
	for i, row := range rows {
		id, qpType := row.LQPN, row.Type
		if kind == "cm_id" {
			id, qpType = row.CMIDN, row.QPType
		}
		if !nameRe.MatchString(row.IfName) || row.State == "" || !word.MatchString(row.State) || !word.MatchString(qpType) ||
			(kind == "qp" && (row.LQPN == nil || row.Type == "")) || (kind == "cm_id" && row.PS == "") ||
			row.Port < 0 || (row.PID != nil && (*row.PID <= 0 || *row.PID > math.MaxInt32)) {
			return nil, fmt.Errorf("entry %d is not a %s of `rdma resource show`", i+1, kind)
		}
		res := &events.RDMAResource{Device: row.IfName, Port: row.Port, Type: kind, QPType: qpType, State: row.State, PID: row.PID, Comm: cut(row.Comm)}
		if id != nil {
			res.ID = strconv.FormatUint(uint64(*id), 10)
		}
		res.Kernel = row.PID == nil && row.Comm != ""
		// A cm_id that is not bound to a port is listed once for every port.
		key, _ := json.Marshal(res)
		if id != nil && seen[string(key)] {
			continue
		}
		seen[string(key)] = true
		out = append(out, events.Event{Kind: events.KindRDMAResource, Source: "rdma_tool", Time: at, Node: node, RDMAResource: res})
	}
	return out, nil
}

// sanitize keeps a process name from making the whole file invalid JSON, so
// that one process could hide all others. iproute2 writes some control
// characters as they are, and up to version 6.0 it writes an apostrophe as
// \', which JSON does not have (lib/json_writer.c). Line breaks and tabs are
// the layout. Escapes are read in pairs, so \\' stays a backslash and a quote.
func sanitize(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); i++ {
		b := data[i]
		switch {
		case b == '\\' && i+1 < len(data):
			i++
			switch next := data[i]; {
			case next == '\'':
				out = append(out, next)
			case next < 0x20:
				out = append(out, '?')
			default:
				out = append(out, b, next)
			}
		case b < 0x20 && b != '\n' && b != '\r' && b != '\t':
			out = append(out, '?')
		default:
			out = append(out, b)
		}
	}
	return out
}

func cut(s string) string {
	if len(s) > maxComm {
		s = strings.ToValidUTF8(s[:maxComm], "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	return s
}

// AddOwners fills, from root/proc, where the process of each resource runs:
// the pod UID or Slurm job of its cgroup, the cgroup class and the
// executable. The PIDs must be of the same PID namespace as root/proc. e.Time
// is when the resource list was saved: a process that started after it only
// reuses the PID and is left unknown, as is one that is gone. It returns how
// many resources of processes stay unknown.
func AddOwners(root string, evs []events.Event) (unknown int) {
	boot, bootErr := bootTime(root)
	for i := range evs {
		e := &evs[i]
		res := e.RDMAResource
		if res == nil || res.Kernel {
			continue
		}
		if res.PID == nil || bootErr != nil || !owner(root, filepath.Join(root, "proc", strconv.Itoa(*res.PID)), boot, e) {
			unknown++
		}
	}
	return unknown
}

func owner(root, dir string, boot int64, e *events.Event) bool {
	started := startTicks(dir)
	// btime is cut to a whole second, so one second of margin.
	if started == 0 || boot+started/userHZ+1 > e.Time.Unix() {
		return false
	}
	cg, err := readFile(filepath.Join(dir, "cgroup"), maxProcFile)
	if err != nil {
		return false
	}
	exe, _ := readlink(filepath.Join(dir, "exe"))
	verified := sameFile(filepath.Join(dir, "exe"), filepath.Join(root, exe))
	if startTicks(dir) != started {
		return false // the PID was taken over while it was read
	}
	class, uid, job := Classify(string(cg))
	if class == "" {
		return false
	}
	e.RDMAResource.Cgroup, e.PodUID = class, uid
	if job != "" {
		e.JobID = "slurm:" + job
	}
	if len(exe) <= 4096 && utf8.ValidString(exe) {
		e.RDMAResource.Exe = exe
		e.RDMAResource.ExeVerified = exe != "" && verified
	}
	return true
}

// sameFile reports whether the running program, which /proc/<pid>/exe opens
// whatever its path says, is the file at that path below the root.
func sameFile(running, onDisk string) bool {
	a, errA := os.Stat(running)
	b, errB := os.Stat(onDisk)
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// Classify reads a /proc/<pid>/cgroup file. The class is empty when it cannot
// say: a pod or job that is not recognized, or only the root or a path that
// leaves the reader's cgroup namespace.
func Classify(content string) (class, podUID, slurmJob string) {
	// A user names the units of a login session, so a name there says nothing
	// and must not move a process out of "host".
	for _, line := range strings.Split(content, "\n") {
		if f := strings.SplitN(line, ":", 3); len(f) == 3 && (f[1] == "" || f[1] == "name=systemd") && strings.HasPrefix(f[2], "/user.slice/") {
			return CgroupHost, "", ""
		}
	}
	uid, _, kind := telemetry.PodCgroup(content)
	if uid != "" {
		return CgroupPod, uid, ""
	}
	// Where Slurm put a process wins over names made below it.
	if job := telemetry.ParseSlurmCgroup(content); job != "" {
		return CgroupSlurm, "", job
	}
	switch kind {
	case telemetry.CgroupUnjudged:
		return CgroupUnjudged, "", ""
	case telemetry.CgroupKubepods:
		return "", "", "" // a pod that can't be named
	}
	outside := false
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		// A job in its own place that is not recognized, or a path that leaves
		// the reader's cgroup namespace.
		for _, marker := range []string{"slurmstepd", "job_"} {
			if _, i := telemetry.RealSegment(f[2], marker); i >= 0 {
				return "", "", ""
			}
		}
		if strings.Contains(f[2], "/..") {
			return "", "", ""
		}
		outside = outside || f[2] != "/"
	}
	if outside {
		return CgroupHost, "", ""
	}
	return "", "", ""
}

// startTicks is field 22 of /proc/<pid>/stat, or 0.
func startTicks(dir string) int64 {
	data, err := readFile(filepath.Join(dir, "stat"), maxProcFile)
	if err != nil {
		return 0
	}
	// The name in field 2 may hold spaces and brackets.
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return 0
	}
	f := strings.Fields(string(data[i+1:]))
	if len(f) <= 19 {
		return 0
	}
	v, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func bootTime(root string) (int64, error) {
	data, err := readFile(filepath.Join(root, "proc", "stat"), maxStat)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			return strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, errors.New("no btime")
}

func readFile(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("too large")
	}
	return data, err
}

// Saturation returns the value at which a counter of the group "counters"
// stops counting, or the largest 64-bit value. The widths are those of the
// PortCounters attribute in drivers/infiniband/core/sysfs.c. A driver that
// offers the extended data and packet counters reports them in 64 bits.
//
// https://github.com/torvalds/linux/blob/master/drivers/infiniband/core/sysfs.c
func Saturation(group, name string) uint64 {
	if group == "counters" {
		switch name {
		case "local_link_integrity_errors", "excessive_buffer_overrun_errors":
			return 1<<4 - 1
		case "link_error_recovery", "link_downed", "port_xmit_constraint_errors", "port_rcv_constraint_errors":
			return 1<<8 - 1
		case "symbol_error", "port_rcv_errors", "port_rcv_remote_physical_errors", "port_rcv_switch_relay_errors",
			"port_xmit_discards", "VL15_dropped":
			return 1<<16 - 1
		case "port_xmit_wait":
			return 1<<32 - 1
		}
	}
	return math.MaxUint64
}
