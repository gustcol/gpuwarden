// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// How a process was matched to an NVIDIA device.
const (
	MatchDevice = "device" // the fd target is a char device with an NVIDIA major
	MatchPath   = "path"   // stat failed, so the path prefix /dev/nvidia was used
)

// Cgroup classes of a process.
const (
	CgroupKubepods = "kubepods"
	CgroupHost     = "host"
)

// ProcHit is a process that holds at least one NVIDIA device open.
type ProcHit struct {
	PID         int
	Devices     []string // fd targets, for example /dev/nvidia0, /dev/nvidiactl
	Match       string   // MatchDevice, or MatchPath if any device was matched by path only
	PodUID      string   // from the cgroup path, empty for host processes
	ContainerID string
	Cgroup      string // CgroupKubepods or CgroupHost
	Comm, Exe   string // /proc/<pid>/comm and the target of /proc/<pid>/exe
}

// ProcScan is the result of one pass over /proc.
type ProcScan struct {
	Hits       []ProcHit
	Unreadable int // processes whose fd directory could not be read
	Scanned    int
}

// DevNode is what stat says about a file: whether it is a character device
// and, if so, its major number.
type DevNode struct {
	CharDev bool
	Major   uint32
}

// ScanOptions makes the system calls of a scan replaceable in tests.
type ScanOptions struct {
	// Stat follows the link at path and describes the file it ends at.
	Stat func(path string) (DevNode, error)
	// ReadFile reads a file such as /proc/devices.
	ReadFile func(path string) ([]byte, error)
}

var errNoStat = errors.New("device stat not available")

// nvidiaMajor is the fixed major of nvidia<N> and nvidiactl.
const nvidiaMajor = 195

// dynamicNvidiaNames are the names in /proc/devices whose (dynamic) major
// numbers also count as NVIDIA devices.
var dynamicNvidiaNames = map[string]bool{
	"nvidia-uvm": true, "nvidia-caps": true, "nvidia-nvlink": true,
	"nvidia-nvswitch": true, "nvidia-modeset": true,
}

var (
	podUIDRe = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
	ctrIDRe  = regexp.MustCompile(`(?:^|[-/])([0-9a-f]{64})(?:\.scope)?(?:/|$)`)
)

// ParseCgroup extracts the pod UID and container ID from the contents of
// /proc/<pid>/cgroup. It understands the systemd driver
// (kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope, crio-, docker-)
// and the cgroupfs driver (kubepods/burstable/pod<uid>/<id>), on cgroup v1
// and v2. Both values are empty for a process outside a pod.
func ParseCgroup(content string) (podUID, containerID string) {
	for _, line := range strings.Split(content, "\n") {
		if !strings.Contains(line, "kubepods") {
			continue
		}
		if m := podUIDRe.FindStringSubmatch(line); m != nil {
			podUID = strings.ReplaceAll(m[1], "_", "-")
		}
		if m := ctrIDRe.FindStringSubmatch(line); m != nil {
			containerID = m[1]
		}
		if podUID != "" {
			return podUID, containerID
		}
	}
	return "", ""
}

// nvidiaMajors reads the character device section of /proc/devices and
// returns the majors that belong to NVIDIA drivers.
func nvidiaMajors(data []byte) map[uint32]bool {
	m := map[uint32]bool{nvidiaMajor: true}
	inChar := false
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Character devices"):
			inChar = true
		case strings.HasPrefix(line, "Block devices"):
			inChar = false
		case inChar:
			f := strings.Fields(line)
			if len(f) != 2 || !dynamicNvidiaNames[f[1]] {
				continue
			}
			if n, err := strconv.ParseUint(f[0], 10, 32); err == nil {
				m[uint32(n)] = true
			}
		}
	}
	return m
}

// ScanProc walks root (normally /proc) and reports processes that hold an
// NVIDIA device open, using the real stat and file reads.
func ScanProc(root string) (ProcScan, error) {
	return ScanProcWith(root, ScanOptions{})
}

// ScanProcWith is ScanProc with replaceable system calls. A file descriptor
// counts when stat on /proc/<pid>/fd/<n> (which follows the link to the real
// file) gives a character device with an NVIDIA major. The name of the link
// target is not trusted: a tenant can create a device node under any name.
// Only when stat fails does the path prefix /dev/nvidia decide, and the hit
// says so in Match. Without hostPID the agent only sees its own container's
// processes. As a non-root user, processes of other UIDs cannot be inspected
// and are counted in Unreadable.
func ScanProcWith(root string, opt ScanOptions) (ProcScan, error) {
	if opt.Stat == nil {
		opt.Stat = statDevice
	}
	if opt.ReadFile == nil {
		opt.ReadFile = os.ReadFile
	}
	var res ProcScan
	entries, err := os.ReadDir(root)
	if err != nil {
		return res, err
	}
	majors := map[uint32]bool{nvidiaMajor: true}
	if data, err := opt.ReadFile(filepath.Join(root, "devices")); err == nil {
		majors = nvidiaMajors(data)
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		res.Scanned++
		fdDir := filepath.Join(root, e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			res.Unreadable++
			continue
		}
		seen := map[string]bool{}
		method := MatchDevice
		for _, fd := range fds {
			link := filepath.Join(fdDir, fd.Name())
			target, err := os.Readlink(link)
			if err != nil {
				continue
			}
			node, err := opt.Stat(link)
			switch {
			case err == nil:
				if node.CharDev && majors[node.Major] {
					seen[target] = true
				}
			case strings.HasPrefix(target, "/dev/nvidia"):
				seen[target] = true
				method = MatchPath
			}
		}
		if len(seen) == 0 {
			continue
		}
		hit := ProcHit{PID: pid, Match: method, Cgroup: CgroupHost}
		for d := range seen {
			hit.Devices = append(hit.Devices, d)
		}
		sort.Strings(hit.Devices)
		if cg, err := opt.ReadFile(filepath.Join(root, e.Name(), "cgroup")); err == nil {
			hit.PodUID, hit.ContainerID = ParseCgroup(string(cg))
			if strings.Contains(string(cg), "kubepods") {
				hit.Cgroup = CgroupKubepods
			}
		}
		if b, err := opt.ReadFile(filepath.Join(root, e.Name(), "comm")); err == nil {
			hit.Comm = strings.TrimSpace(string(b))
		}
		hit.Exe, _ = os.Readlink(filepath.Join(root, e.Name(), "exe"))
		res.Hits = append(res.Hits, hit)
	}
	sort.Slice(res.Hits, func(i, j int) bool { return res.Hits[i].PID < res.Hits[j].PID })
	return res, nil
}
