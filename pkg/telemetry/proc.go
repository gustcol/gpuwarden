// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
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
	SlurmJob    string // Slurm job cgroup, see ParseSlurmCgroup
	GPUMinors   []int  // device numbers of the GPUs held, from stat
	CapMinors   []int  // device numbers of the nvidia-caps devices held
}

// ProcScan is the result of one pass over /proc.
type ProcScan struct {
	Hits       []ProcHit
	Unreadable int // processes whose fd directory or links could not be read
	// UnreadablePods counts those of them in a pod, by pod UID from the
	// cgroup, which stays readable.
	UnreadablePods map[string]int
	Scanned        int
}

// DevNode is what stat says about a file: whether it is a character device
// and, if so, its major number.
type DevNode struct {
	CharDev bool
	Major   uint32
	Minor   uint32
}

// ScanOptions makes the system calls of a scan replaceable in tests.
type ScanOptions struct {
	// Stat follows the link at path and describes the file it ends at.
	Stat func(path string) (DevNode, error)
	// ReadFile reads a file such as /proc/devices.
	ReadFile func(path string) ([]byte, error)
	// ReadDir and Readlink list a process's fd directory and its links.
	ReadDir  func(path string) ([]os.DirEntry, error)
	Readlink func(path string) (string, error)
}

var errNoStat = errors.New("device stat not available")

// nvidiaMajor is the fixed major of nvidia<N> and nvidiactl.
const nvidiaMajor = 195

// Minors of the nvidia major that are not a GPU: nvidia-modeset and
// nvidiactl.
const minorModeset, minorControl = 254, 255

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

var (
	slurmScopeRe = regexp.MustCompile(`^(?:.+_)?slurmstepd\.scope$`)
	slurmV1Re    = regexp.MustCompile(`^/slurm(?:_[^/]+)?/uid_[0-9]+/job_([0-9]+)(?:/|$)`)
	slurmJobRe   = regexp.MustCompile(`^(?:job_([0-9]+)|(s[0-9A-HJKMNP-TV-Z]{13}))$`)
)

// cgroupPath removes the leading "/.." steps of a path that climbs out of the
// reader's own cgroup namespace, and says whether there were any.
func cgroupPath(p string) (string, bool) {
	climbed := false
	for strings.HasPrefix(p, "/../") {
		p, climbed = p[3:], true
	}
	return p, climbed
}

// ParseSlurmCgroup returns the job of the Slurm job cgroup in the contents of
// /proc/<pid>/cgroup: the number of a job_<id> directory, or the SLUID that
// names the directory from Slurm 26.05 on with cgroup v2. It is empty for a
// process outside a job, and when two hierarchies name different jobs.
//
// Only the places where Slurm itself creates job cgroups count, because a
// user with a delegated cgroup can make a directory called job_1 elsewhere:
//
//	cgroup v2  /<slice>.slice/[<node>_]slurmstepd.scope/<job>/step_<id>/...
//	cgroup v1  /slurm[_<node>]/uid_<uid>/job_<id>/...
//
// An agent in its own cgroup namespace sees such a path from its own place,
// with "/.." in front. When that leaves out the slice, the agent sits beside
// slurmstepd.scope in the same slice, where only root creates cgroups.
//
// A changed CgroupPrepend, or slurmd inside a container, is not recognized.
func ParseSlurmCgroup(content string) string {
	job := ""
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		found := ""
		path, climbed := cgroupPath(f[2])
		if f[0] == "0" && f[1] == "" {
			seg := strings.Split(path, "/")
			if climbed && len(seg) > 1 && slurmScopeRe.MatchString(seg[1]) {
				seg = slices.Insert(seg, 1, "system.slice")
			}
			if len(seg) >= 5 && seg[0] == "" && strings.HasSuffix(seg[1], ".slice") && seg[1] != "user.slice" && !strings.HasPrefix(seg[1], "user-") &&
				slurmScopeRe.MatchString(seg[2]) && strings.HasPrefix(seg[4], "step_") {
				if m := slurmJobRe.FindStringSubmatch(seg[3]); m != nil {
					found = m[1] + m[2]
				}
			}
		} else if m := slurmV1Re.FindStringSubmatch(path); m != nil {
			found = m[1]
		}
		if found == "" {
			continue
		}
		if job != "" && job != found {
			return ""
		}
		job = found
	}
	return job
}

// capsMajor returns the major of the nvidia-caps devices, 0 if there is none.
func capsMajor(data []byte) uint32 {
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == "nvidia-caps" {
			if n, err := strconv.ParseUint(f[0], 10, 32); err == nil {
				return uint32(n)
			}
		}
	}
	return 0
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
// processes.
//
// For a process of another user, listing /proc/<pid>/fd needs
// CAP_DAC_READ_SEARCH and reading its links needs CAP_SYS_PTRACE, and a
// security module can refuse the links anyway. Either refusal counts the
// process in Unreadable. A process that has exited is not counted.
func ScanProcWith(root string, opt ScanOptions) (ProcScan, error) {
	if opt.Stat == nil {
		opt.Stat = statDevice
	}
	if opt.ReadFile == nil {
		opt.ReadFile = os.ReadFile
	}
	if opt.ReadDir == nil {
		opt.ReadDir = os.ReadDir
	}
	if opt.Readlink == nil {
		opt.Readlink = os.Readlink
	}
	var res ProcScan
	entries, err := os.ReadDir(root)
	if err != nil {
		return res, err
	}
	majors := map[uint32]bool{nvidiaMajor: true}
	caps := uint32(0)
	if data, err := opt.ReadFile(filepath.Join(root, "devices")); err == nil {
		majors, caps = nvidiaMajors(data), capsMajor(data)
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		res.Scanned++
		fdDir := filepath.Join(root, e.Name(), "fd")
		blind := func() {
			res.Unreadable++
			cg, err := opt.ReadFile(filepath.Join(root, e.Name(), "cgroup"))
			if err != nil {
				return
			}
			if uid, _ := ParseCgroup(string(cg)); uid != "" {
				if res.UnreadablePods == nil {
					res.UnreadablePods = map[string]int{}
				}
				res.UnreadablePods[uid]++
			}
		}
		fds, err := opt.ReadDir(fdDir)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ESRCH) {
				blind()
			}
			continue
		}
		refused := false
		seen := map[string]bool{}
		minors, capMinors := map[int]bool{}, map[int]bool{}
		method := MatchDevice
		for _, fd := range fds {
			link := filepath.Join(fdDir, fd.Name())
			target, err := opt.Readlink(link)
			if err != nil {
				refused = refused || errors.Is(err, fs.ErrPermission)
				continue
			}
			node, err := opt.Stat(link)
			switch {
			case err == nil:
				if node.CharDev && majors[node.Major] {
					seen[target] = true
					switch {
					case node.Major == nvidiaMajor && node.Minor < minorModeset:
						minors[int(node.Minor)] = true
					case caps != 0 && node.Major == caps:
						capMinors[int(node.Minor)] = true
					}
				}
			case strings.HasPrefix(target, "/dev/nvidia"):
				seen[target] = true
				method = MatchPath
			}
		}
		if refused {
			blind()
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
			} else {
				// Only here: a pod is judged by its request, and its
				// records stay as they were.
				hit.SlurmJob = ParseSlurmCgroup(string(cg))
				hit.GPUMinors, hit.CapMinors = sortedKeys(minors), sortedKeys(capMinors)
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

func sortedKeys(m map[int]bool) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
