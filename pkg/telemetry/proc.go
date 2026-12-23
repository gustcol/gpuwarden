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
	"time"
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
	Unreadable int // processes whose open files were not all read
	Skipped    int // those of them the time budget left out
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
	// SameFiles says whether two threads share one file table. False when it
	// cannot be told.
	SameFiles func(a, b int) bool
	// Budget bounds the closer look at pod processes, 2s if zero.
	Budget time.Duration
	Now    func() time.Time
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
// A process in a pod cgroup with no GPU among those files gets a closer look:
// the files of threads that do not share the main thread's table, and the
// device paths in maps, which stay after the descriptor is closed. That look
// stops at Budget, processes with few threads first.
//
// For a process of another user, listing /proc/<pid>/fd needs
// CAP_DAC_READ_SEARCH and reading its links needs CAP_SYS_PTRACE, and a
// security module can refuse the links anyway. A refusal, and a closer look
// that did not fit in the budget, count the process in Unreadable. A process
// that has exited is not counted.
func ScanProcWith(root string, opt ScanOptions) (ProcScan, error) {
	opt.defaults()
	var res ProcScan
	entries, err := os.ReadDir(root)
	if err != nil {
		return res, err
	}
	s := scanner{root: root, opt: opt, majors: map[uint32]bool{nvidiaMajor: true}}
	if data, err := opt.ReadFile(filepath.Join(root, "devices")); err == nil {
		s.majors, s.caps = nvidiaMajors(data), capsMajor(data)
	}
	var procs, pods []*process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		res.Scanned++
		p := &process{pid: pid, dir: filepath.Join(root, e.Name()), seen: map[string]bool{},
			minors: map[int]bool{}, capMinors: map[int]bool{}, match: MatchDevice}
		cg, err := opt.ReadFile(filepath.Join(p.dir, "cgroup"))
		p.cgroup, p.hasCgroup = string(cg), err == nil
		procs = append(procs, p)
		s.files(p, filepath.Join(p.dir, "fd"))
		// Only the cgroup says what a pod is: names and claims are the
		// tenant's.
		if uid, _ := ParseCgroup(p.cgroup); !p.blind && len(p.minors) == 0 && (uid != "" || strings.Contains(p.cgroup, "kubepods")) {
			tasks, err := opt.ReadDir(filepath.Join(p.dir, "task"))
			if err == nil {
				for _, t := range tasks {
					if tid, err := strconv.Atoi(t.Name()); err == nil && tid != pid {
						p.threads = append(p.threads, tid)
					}
				}
			}
			pods = append(pods, p)
		}
	}
	sort.SliceStable(pods, func(i, j int) bool { return len(pods[i].threads) < len(pods[j].threads) })
	deadline := opt.Now().Add(opt.Budget)
	for _, p := range pods {
		if !s.closer(p, deadline) && !p.blind {
			p.blind = true
			res.Skipped++
		}
	}
	for _, p := range procs {
		if p.blind {
			res.Unreadable++
			if uid, _ := ParseCgroup(p.cgroup); uid != "" {
				if res.UnreadablePods == nil {
					res.UnreadablePods = map[string]int{}
				}
				res.UnreadablePods[uid]++
			}
		}
		if len(p.seen) > 0 {
			res.Hits = append(res.Hits, s.hit(p))
		}
	}
	sort.Slice(res.Hits, func(i, j int) bool { return res.Hits[i].PID < res.Hits[j].PID })
	return res, nil
}

// defaultBudget bounds the closer look of one round.
const defaultBudget = 2 * time.Second

func (opt *ScanOptions) defaults() {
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
	if opt.SameFiles == nil {
		opt.SameFiles = sameFiles
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Budget == 0 {
		opt.Budget = defaultBudget
	}
}

type scanner struct {
	root   string
	opt    ScanOptions
	majors map[uint32]bool
	caps   uint32
}

type process struct {
	pid               int
	dir, cgroup       string
	hasCgroup, blind  bool
	threads           []int // other than the main one, of pod processes only
	match             string
	seen              map[string]bool
	minors, capMinors map[int]bool
}

func gone(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) }

// files adds the NVIDIA devices among the links of one fd directory.
func (s *scanner) files(p *process, dir string) {
	fds, err := s.opt.ReadDir(dir)
	if err != nil {
		p.blind = p.blind || !gone(err)
		return
	}
	for _, fd := range fds {
		link := filepath.Join(dir, fd.Name())
		target, err := s.opt.Readlink(link)
		if err != nil {
			p.blind = p.blind || errors.Is(err, fs.ErrPermission)
			continue
		}
		node, err := s.opt.Stat(link)
		switch {
		case err == nil:
			if node.CharDev && s.majors[node.Major] {
				p.seen[target] = true
				switch {
				case node.Major == nvidiaMajor && node.Minor < minorModeset:
					p.minors[int(node.Minor)] = true
				case s.caps != 0 && node.Major == s.caps:
					p.capMinors[int(node.Minor)] = true
				}
			}
		case strings.HasPrefix(target, "/dev/nvidia"):
			p.seen[target] = true
			p.match = MatchPath
		}
	}
}

// closer reads the other threads' files and the mappings of a process. It is
// false when the deadline came first.
func (s *scanner) closer(p *process, deadline time.Time) bool {
	late := func() bool { return !s.opt.Now().Before(deadline) }
	if late() {
		return false
	}
	// Threads that share a table already read need no second look.
	read := []int{p.pid}
	for _, tid := range p.threads {
		if late() {
			return false
		}
		if slices.ContainsFunc(read, func(r int) bool { return s.opt.SameFiles(r, tid) }) {
			continue
		}
		s.files(p, filepath.Join(p.dir, "task", strconv.Itoa(tid), "fd"))
		if len(read) < 4 {
			read = append(read, tid)
		}
	}
	if len(p.minors) > 0 {
		return true
	}
	// An exited main thread has no mappings left; its threads do.
	paths := []string{filepath.Join(p.dir, "maps")}
	for _, tid := range p.threads {
		paths = append(paths, filepath.Join(p.dir, "task", strconv.Itoa(tid), "maps"))
	}
	for _, path := range paths {
		if late() {
			return false
		}
		data, err := s.opt.ReadFile(path)
		if err != nil {
			p.blind = p.blind || !gone(err)
			continue
		}
		if len(data) == 0 {
			continue
		}
		for _, dev := range mappedDevices(string(data)) {
			if !p.seen[dev] {
				p.seen[dev] = true
				p.match = MatchPath
			}
		}
		break
	}
	return true
}

// mappedDevices returns the /dev/nvidia paths in the contents of a maps file.
// A mapping names the file system of the node, not the device, so only the
// path can tell.
func mappedDevices(maps string) []string {
	var out []string
	for _, line := range strings.Split(maps, "\n") {
		i := strings.Index(line, "/")
		if i < 0 || len(strings.Fields(line[:i])) != 5 {
			continue
		}
		if path := strings.TrimSuffix(line[i:], " (deleted)"); strings.HasPrefix(path, "/dev/nvidia") {
			out = append(out, path)
		}
	}
	return out
}

func (s *scanner) hit(p *process) ProcHit {
	hit := ProcHit{PID: p.pid, Match: p.match, Cgroup: CgroupHost}
	for d := range p.seen {
		hit.Devices = append(hit.Devices, d)
	}
	sort.Strings(hit.Devices)
	if p.hasCgroup {
		hit.PodUID, hit.ContainerID = ParseCgroup(p.cgroup)
		if strings.Contains(p.cgroup, "kubepods") {
			hit.Cgroup = CgroupKubepods
		} else {
			// Only here: a pod is judged by its request, and its
			// records stay as they were.
			hit.SlurmJob = ParseSlurmCgroup(p.cgroup)
			hit.GPUMinors, hit.CapMinors = sortedKeys(p.minors), sortedKeys(p.capMinors)
		}
	}
	if b, err := s.opt.ReadFile(filepath.Join(p.dir, "comm")); err == nil {
		hit.Comm = strings.TrimSpace(string(b))
	}
	hit.Exe, _ = os.Readlink(filepath.Join(p.dir, "exe"))
	return hit
}

func sortedKeys(m map[int]bool) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
