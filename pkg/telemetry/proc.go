// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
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
	// CgroupUnjudged: the cgroup names a pod where no kubelet puts pods. It
	// is not known to be a pod's, and it is not called a host process.
	CgroupUnjudged = "unjudged"
)

// ProcHit is a process that holds at least one NVIDIA device open.
type ProcHit struct {
	PID         int
	Devices     []string // fd targets, for example /dev/nvidia0, /dev/nvidiactl
	Match       string   // MatchDevice, or MatchPath if any device was matched by path only
	PodUID      string   // from the cgroup path, empty for host processes
	ContainerID string
	Cgroup      string // CgroupKubepods, CgroupHost or CgroupUnjudged
	Comm, Exe   string // /proc/<pid>/comm and the target of /proc/<pid>/exe
	// ExeVerified: the running program is the node's file at Exe.
	ExeVerified, ExeMismatch bool
	SlurmJob                 string // Slurm job cgroup, see ParseSlurmCgroup
	GPUMinors                []int  // device numbers of the GPUs held, from stat
	CapMinors                []int  // device numbers of the nvidia-caps devices held
	// Only with ScanOptions.Slurm: the step of the job cgroup, why a cgroup
	// that looks like Slurm's names no job, and when the process started.
	SlurmStep, SlurmReason string
	Start                  *time.Time
	// UID is the real user ID, from /proc/<pid>/status, nil if not read. The
	// real one, so that a setuid program keeps the ID of who ran it.
	UID *int
	// MountNS is the number of the mount namespace, 0 if not read.
	MountNS uint64
	// SystemdUnit is set when the cgroup is exactly
	// /system.slice/<name>.service of the node's systemd.
	SystemdUnit string
}

// ProcScan is the result of one pass over /proc.
type ProcScan struct {
	Hits       []ProcHit
	Unreadable int // processes whose open files were not all read
	Skipped    int // those of them the time budget left out
	// UnreadablePods counts those of them in a pod, by pod UID from the
	// cgroup, which stays readable.
	UnreadablePods map[string]int
	// UnreadableJobs counts those in a Slurm job cgroup, by job, only with
	// ScanOptions.Slurm.
	UnreadableJobs map[string]int
	Scanned        int
	// HostMountNS is the number of the mount namespace of the node's init,
	// 0 if PID 1 is not known to be that init or cannot be read.
	HostMountNS uint64
}

// initPIDNS is the link target of the first PID namespace of a kernel, fixed
// as PROC_PID_INIT_INO (0xEFFFFFFC) in include/linux/proc_ns.h.
const initPIDNS = "pid:[4026531836]"

// DevNode is what stat says about a file: whether it is a character device
// and, if so, its numbers, and which file it is: the numbers of the file system
// that holds it and its inode there.
type DevNode struct {
	CharDev bool
	Major   uint32
	Minor   uint32

	DevMajor, DevMinor uint32
	Inode              uint64
}

// ScanOptions makes the system calls of a scan replaceable in tests.
type ScanOptions struct {
	// Stat follows the link at path and describes the file it ends at.
	Stat func(path string) (DevNode, error)
	// ReadFile reads the start of a small file such as /proc/devices.
	ReadFile func(path string) ([]byte, error)
	// Open opens a maps file.
	Open func(path string) (io.ReadCloser, error)
	// OpenDir and Readlink list an fd or task directory and read its links.
	OpenDir  func(path string) (Dir, error)
	Readlink func(path string) (string, error)
	// SameFiles says whether two threads share one file table. False when it
	// cannot be told.
	SameFiles func(a, b int) bool
	// SameFile says whether the two paths end at one file (device and inode),
	// and whether that could be told.
	SameFile func(running, onDisk string) (same, checked bool)
	// FilesBudget bounds the look at all fd directories, 4s if zero, and
	// Budget the closer look at pod processes, 2s if zero. Below zero there
	// is no time at all.
	FilesBudget, Budget time.Duration
	// Turn counts the rounds, so that another pod goes first each time.
	Turn int
	Now  func() time.Time
	// Slurm gives the processes of Slurm jobs the closer look of pod
	// processes and fills the fields that are only for them.
	Slurm bool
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

// climbedPodRe is where the cgroupfs driver puts a pod, seen from another pod:
// the climb leaves out the word kubepods. Only that place counts, so that a
// cgroup made deeper down cannot pass for a pod.
var climbedPodRe = regexp.MustCompile(`^/(?:(?:besteffort|burstable)/)?pod[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)`)

// relativePod says whether a line of /proc/<pid>/cgroup is such a path.
func relativePod(line string) bool {
	f := strings.SplitN(line, ":", 3)
	if len(f) != 3 {
		return false
	}
	path, climbed := cgroupPath(f[2])
	return climbed && climbedPodRe.MatchString(path)
}

// podDirRe is the name of a pod's own directory, whatever form its UID has: a
// static pod has one without dashes.
var podDirRe = regexp.MustCompile(`(?:^|-)pod[0-9a-f]{8}`)

// runtimeUnits are the services that hold pods on some setups.
var runtimeUnits = map[string]bool{"containerd.service": true, "k3s.service": true, "k3s-agent.service": true, "rke2-agent.service": true, "rke2-server.service": true}

// RealSegment splits a cgroup path and returns the index of the first segment
// that contains marker, or -1. It is -1 too when that segment lies below a
// service, a scope or a user's slice: what runs there can make directories of
// any name, so only the place where kubelet or Slurm creates one counts.
func RealSegment(path, marker string) ([]string, int) {
	path, _ = cgroupPath(path)
	seg := strings.Split(path, "/")
	for i, s := range seg {
		if strings.Contains(s, marker) {
			return seg, i
		}
		// A runtime without SystemdCgroup, beside a kubelet with the systemd
		// driver, puts pods below its own unit, as <slice>:cri-containerd:<id>.
		// k3s and RKE2 run containerd in their own units, and may also keep a
		// kubepods directory there. Only root makes these units. No real node
		// was seen with the k3s or RKE2 layouts.
		if i == 2 && seg[1] == "system.slice" && runtimeUnits[s] && i+1 < len(seg) &&
			(strings.Contains(seg[i+1], ".slice:cri-containerd:") || seg[i+1] == "kubepods" && s != "containerd.service") {
			continue
		}
		// Container runtimes with the cgroupfs driver make plain directories.
		if strings.HasSuffix(s, ".service") || strings.HasSuffix(s, ".scope") || s == "user.slice" ||
			s == "docker" || strings.HasPrefix(s, "lxc") {
			break
		}
	}
	return seg, -1
}

// ParseCgroup extracts the pod UID and container ID from the contents of
// /proc/<pid>/cgroup. Both are empty for a process that PodCgroup does not
// place in a pod it can name.
func ParseCgroup(content string) (podUID, containerID string) {
	podUID, containerID, _ = PodCgroup(content)
	return podUID, containerID
}

// PodCgroup is the one rule for what a cgroup file says about pods. It
// understands the systemd driver
// (kubepods-burstable-pod<uid>.slice/cri-containerd-<id>.scope, crio-, docker-)
// and the cgroupfs driver (kubepods/burstable/pod<uid>/<id>), on cgroup v1
// and v2. kind is CgroupKubepods for a kubepods name where kubelet puts pods,
// with podUID empty when the pod can't be named. It is CgroupUnjudged for one
// elsewhere, such as below a container or a service: a cluster run inside a
// Docker container, seen from the host, or a name someone made. It is empty
// without such a name, and for one below the node's user.slice, where kubelet
// never puts pods and users make directories of any name.
func PodCgroup(content string) (podUID, containerID, kind string) {
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		var seg []string
		from := 0
		if relativePod(line) {
			path, _ := cgroupPath(f[2])
			seg = strings.Split(path, "/")
		} else if seg, from = RealSegment(f[2], "kubepods"); from < 0 {
			i := slices.IndexFunc(seg, func(s string) bool { return strings.Contains(s, "kubepods") })
			// seg[0] is empty, so seg[1] is the first directory. A
			// user.slice deeper down is one that a container made.
			if i >= 0 && !(i > 1 && seg[1] == "user.slice") {
				if kind == "" {
					kind = CgroupUnjudged
				}
			}
			continue
		}
		kind = CgroupKubepods
		for i := from; i < len(seg); i++ {
			if !podDirRe.MatchString(seg[i]) {
				continue
			}
			// The first pod directory is the pod; one below it is not.
			if m := podUIDRe.FindStringSubmatch(seg[i]); m != nil {
				podUID = strings.ReplaceAll(m[1], "_", "-")
				if i+1 < len(seg) {
					if c := ctrIDRe.FindStringSubmatch(seg[i+1]); c != nil {
						containerID = c[1]
					}
				}
				return podUID, containerID, kind
			}
			break
		}
	}
	return "", "", kind
}

var (
	slurmScopeRe = regexp.MustCompile(`^(?:.+_)?slurmstepd\.scope$`)
	slurmV1Re    = regexp.MustCompile(`^/slurm(?:_[^/]+)?/uid_[0-9]+/job_([0-9]+)(?:/|$)`)
	slurmJobRe   = regexp.MustCompile(`^(?:job_([0-9]+)|(s[0-9A-HJKMNP-TV-Z]{13}))$`)
	slurmStepRe  = regexp.MustCompile(`^step_([0-9]{1,10}|batch|extern|interactive)$`)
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
	job, _, _ := parseSlurm(content)
	return job
}

// Why a cgroup that looks like Slurm's names no job.
const (
	slurmConflict = "conflict"       // two hierarchies name different jobs
	slurmLayout   = "unknown-layout" // not a place where Slurm creates job cgroups
)

// parseSlurm is ParseSlurmCgroup with the step of the job, "" when the path
// names none or the hierarchies disagree on it. reason is set when there is no
// job although the path looks like one of Slurm.
func parseSlurm(content string) (job, step, reason string) {
	steps, looks := map[string]bool{}, false
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		found, rest := "", ""
		path, climbed := cgroupPath(f[2])
		looks = looks || strings.Contains(path, "slurmstepd.scope") || strings.HasPrefix(path, "/slurm/") || strings.HasPrefix(path, "/slurm_")
		if f[0] == "0" && f[1] == "" {
			seg := strings.Split(path, "/")
			if climbed && len(seg) > 1 && slurmScopeRe.MatchString(seg[1]) {
				seg = slices.Insert(seg, 1, "system.slice")
			}
			if len(seg) >= 5 && seg[0] == "" && strings.HasSuffix(seg[1], ".slice") && seg[1] != "user.slice" && !strings.HasPrefix(seg[1], "user-") &&
				slurmScopeRe.MatchString(seg[2]) && strings.HasPrefix(seg[4], "step_") {
				if m := slurmJobRe.FindStringSubmatch(seg[3]); m != nil {
					found, rest = m[1]+m[2], seg[4]
				}
			}
		} else if m := slurmV1Re.FindStringSubmatch(path); m != nil {
			found = m[1]
			rest, _, _ = strings.Cut(path[len(m[0]):], "/")
		}
		if found == "" {
			continue
		}
		if job != "" && job != found {
			return "", "", slurmConflict
		}
		job = found
		if m := slurmStepRe.FindStringSubmatch(rest); m != nil {
			steps[m[1]] = true
		}
	}
	if job == "" && looks {
		reason = slurmLayout
	}
	if len(steps) == 1 {
		for s := range steps {
			step = s
		}
	}
	return job, step, reason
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
// device paths in maps, which stay after the descriptor is closed. With
// opt.Slurm the processes of Slurm jobs get it too, and their threads are read
// also when a GPU was seen, because which GPU a job holds matters.
//
// A tenant decides how many files, threads and mappings its processes have, so
// all of them are read a few at a time, what is kept of them is bounded, and
// both looks stop at a budget that the pods share.
//
// For a process of another user, listing /proc/<pid>/fd needs
// CAP_DAC_READ_SEARCH and reading its links needs CAP_SYS_PTRACE, and a
// security module can refuse the links anyway. A refusal, a look that did not
// fit in the budget and a cut at one of the bounds count the process in
// Unreadable. A process that has exited is not counted.
func ScanProcWith(root string, opt ScanOptions) (ProcScan, error) {
	opt.defaults()
	var res ProcScan
	entries, err := os.ReadDir(root)
	if err != nil {
		return res, err
	}
	s := scanner{root: root, opt: opt, majors: map[uint32]bool{nvidiaMajor: true}, initClimb: [2]int{-1, -1}}
	if data, err := opt.ReadFile(filepath.Join(root, "devices")); err == nil {
		s.majors, s.caps = nvidiaMajors(data), capsMajor(data)
	}
	var procs []*process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		res.Scanned++
		p := &process{pid: pid, match: MatchDevice}
		s.cgroup(p)
		procs = append(procs, p)
	}
	s.share(groups(procs, func(*process) bool { return true }), opt.FilesBudget, func(p *process, deadline time.Time) bool {
		return s.files(p, filepath.Join(s.dir(p), "fd"), deadline) != fdLate
	})
	// A pod is judged by whether it holds a GPU, so one found is enough. A
	// Slurm job is judged by which GPUs it holds, so its threads are read
	// also when one was found, and after a failed read.
	deeper := groups(procs, func(p *process) bool {
		return p.pod && !p.blind && len(p.minors) == 0 || opt.Slurm && p.slurmJob != ""
	})
	for _, g := range deeper {
		for _, p := range g {
			p.threads = s.countThreads(p)
		}
		// Those with no GPU seen first, then those with few threads: they
		// are quick.
		sort.SliceStable(g, func(i, j int) bool {
			if a, b := len(g[i].minors) > 0, len(g[j].minors) > 0; a != b {
				return b
			}
			return g[i].threads < g[j].threads
		})
	}
	s.share(deeper, opt.Budget, s.closer)
	// In a PID namespace of its own, PID 1 is a container's first process.
	// Neither its number nor its systemd may pass for the node's.
	if ns, err := opt.Readlink(filepath.Join(root, "1", "ns", "pid")); err == nil && ns == initPIDNS {
		s.nodeInit = true
		if mnt, err := opt.Readlink(filepath.Join(root, "1", "ns", "mnt")); err == nil {
			res.HostMountNS = mountNS(mnt)
		}
	}
	for _, p := range procs {
		if p.blind || p.late {
			res.Unreadable++
			if p.late {
				res.Skipped++
			}
			if p.uid != "" {
				if res.UnreadablePods == nil {
					res.UnreadablePods = map[string]int{}
				}
				res.UnreadablePods[p.uid]++
			}
			if opt.Slurm && p.slurmJob != "" {
				if res.UnreadableJobs == nil {
					res.UnreadableJobs = map[string]int{}
				}
				res.UnreadableJobs[p.slurmJob]++
			}
		}
		if len(p.seen) > 0 {
			res.Hits = append(res.Hits, s.hit(p))
		}
	}
	sort.Slice(res.Hits, func(i, j int) bool { return res.Hits[i].PID < res.Hits[j].PID })
	return res, nil
}

// Bounds of one round.
const (
	filesBudget  = 4 * time.Second // the fd directories of all processes
	closerBudget = 2 * time.Second // the closer look at pod processes
	minShare     = 5 * time.Millisecond

	dirBatch     = 256
	maxSmall     = 16 << 10 // cgroup, comm, status and devices
	maxMapsLine  = 16 << 10 // longer than a path can be
	maxDevices   = 64       // device names kept of a process, GPUs and others each
	maxDeviceLen = 256
	maxNames     = 4 << 20 // bytes of device names and exe paths kept
	maxStat      = 1 << 20 // of /proc/stat
	// File systems with GPU device nodes that maps lines are looked up in.
	maxNodeSystems = 16
)

// Dir is an open directory, read a batch at a time.
type Dir interface {
	ReadDir(n int) ([]os.DirEntry, error)
	Close() error
}

func openDir(path string) (Dir, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// readSmall reads the start of a file.
func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxSmall))
}

func (opt *ScanOptions) defaults() {
	if opt.Stat == nil {
		opt.Stat = statDevice
	}
	if opt.ReadFile == nil {
		opt.ReadFile = readSmall
	}
	if opt.Open == nil {
		opt.Open = func(path string) (io.ReadCloser, error) { return os.Open(path) }
	}
	if opt.OpenDir == nil {
		opt.OpenDir = openDir
	}
	if opt.Readlink == nil {
		opt.Readlink = os.Readlink
	}
	if opt.SameFiles == nil {
		opt.SameFiles = sameFiles
	}
	if opt.SameFile == nil {
		opt.SameFile = sameFile
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.FilesBudget == 0 {
		opt.FilesBudget = filesBudget
	}
	if opt.Budget == 0 {
		opt.Budget = closerBudget
	}
}

type scanner struct {
	// Whether PID 1 is the node's init, and its initClimbs.
	nodeInit  bool
	initClimb [2]int
	gpuNodes  map[fileID]int // the files of GPU device nodes, see nodeOf
	nodesRead bool
	// nodeSystems is how maps names the file systems of gpuNodes.
	nodeSystems [][]byte
	root        string
	opt         ScanOptions
	majors      map[uint32]bool
	caps        uint32
	names       int // bytes of names kept
	boot        int64
	booted      bool // boot was looked up
}

type process struct {
	// start is the start time of the process when it was first read, "" if it
	// could not be read.
	start             string
	units             [2]serviceUnit
	pid               int
	uid, container    string
	slurmJob          string
	slurmStep         string
	slurmReason       string
	pod, kubepods     bool
	unjudged          bool // see CgroupUnjudged
	hasCgroup         bool
	blind, late       bool // not all read; late: for lack of time
	threads           int
	match             string
	seen              map[string]bool
	gpuNames          int
	minors, capMinors map[int]bool
}

func (s *scanner) dir(p *process) string { return filepath.Join(s.root, strconv.Itoa(p.pid)) }

// cgroup keeps what the cgroup says, not its text. Only the cgroup says what
// a pod is: names and claims are the tenant's.
func (s *scanner) cgroup(p *process) {
	// Before anything else of the process is read, see hit.
	p.start = s.startTime(p)
	data, err := s.opt.ReadFile(filepath.Join(s.dir(p), "cgroup"))
	if err != nil {
		return
	}
	cg := string(data)
	p.hasCgroup = true
	if p.pid == 1 {
		s.initClimb = initClimbs(cg)
	}
	p.units = serviceUnits(cg)
	var kind string
	p.uid, p.container, kind = PodCgroup(cg)
	if p.uid == "" {
		p.slurmJob, p.slurmStep, p.slurmReason = parseSlurm(cg)
	}
	// A job in Slurm's own place stays a job, whatever it made below it.
	if p.slurmJob == "" {
		p.kubepods, p.unjudged = kind == CgroupKubepods, kind == CgroupUnjudged
	}
	// Either may be a pod's, so both get the closer look a pod gets.
	p.pod = p.kubepods || p.unjudged
}

// groups sorts the processes that want into those of one pod, of one Slurm
// job, and the rest of the host.
func groups(procs []*process, want func(*process) bool) [][]*process {
	by := map[string][]*process{}
	for _, p := range procs {
		if want(p) {
			key := p.uid
			if key == "" && p.slurmJob != "" {
				key = "job " + p.slurmJob
			}
			by[key] = append(by[key], p)
		}
	}
	out := make([][]*process, 0, len(by))
	for _, k := range slices.Sorted(maps.Keys(by)) {
		out = append(out, by[k])
	}
	return out
}

// share visits every process within budget, each group having its part of
// what is left, so that one cannot use up the time of the others. A group that
// runs out goes on after the others with what they did not use. visit is false
// when the deadline came first. Turn moves the group that goes first.
func (s *scanner) share(todo [][]*process, budget time.Duration, visit func(*process, time.Time) bool) {
	if len(todo) == 0 {
		return
	}
	first := s.opt.Turn % len(todo)
	todo = append(slices.Clone(todo[first:]), todo[:first]...)
	end := s.opt.Now().Add(budget)
	for again := false; len(todo) > 0 && budget > 0 && (!again || s.opt.Now().Before(end)); again = true {
		var rest [][]*process
		for i, g := range todo {
			part := max(end.Sub(s.opt.Now())/time.Duration(len(todo)-i), minShare)
			deadline := s.opt.Now().Add(part)
			for j, p := range g {
				if !s.opt.Now().Before(deadline) || !visit(p, deadline) {
					rest = append(rest, g[j:])
					break
				}
			}
		}
		todo = rest
	}
	for _, g := range todo {
		for _, p := range g {
			p.late = true
		}
	}
}

func gone(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH) }

// each calls f with the entries of a directory until it says no.
func (s *scanner) each(dir string, f func(name string) bool) error {
	d, err := s.opt.OpenDir(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	for {
		entries, err := d.ReadDir(dirBatch)
		for _, e := range entries {
			if !f(e.Name()) {
				return nil
			}
		}
		if errors.Is(err, io.EOF) || (err == nil && len(entries) == 0) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// keep adds a device name to what is held of p, within the bounds. The names
// of GPUs have room of their own, so that others cannot crowd them out.
func (s *scanner) keep(p *process, name string, gpu bool) {
	// Of a Slurm job a name that is too long is kept cut, so that the record
	// with the job and the device numbers is still written.
	if len(name) > maxDeviceLen && s.opt.Slurm && p.slurmJob != "" {
		p.blind = true
		name = strings.ToValidUTF8(name[:maxDeviceLen], "")
	}
	if p.seen[name] {
		return
	}
	others := len(p.seen) - p.gpuNames
	if len(name) > maxDeviceLen || (gpu && p.gpuNames >= maxDevices) || (!gpu && others >= maxDevices) ||
		(len(p.seen) > 0 && s.names+len(name) > maxNames) {
		p.blind = true
		return
	}
	if p.seen == nil {
		p.seen = map[string]bool{}
	}
	p.seen[name] = true
	s.names += len(name)
	if gpu {
		p.gpuNames++
	}
}

var gpuNameRe = regexp.MustCompile(`^/dev/nvidia[0-9]{1,5}$`)

// What reading one fd directory gave.
const (
	fdRead  = iota
	fdGone  // nothing was seen of its table
	fdEmpty // no entries: an empty table, or a thread on its way out
	fdLate
)

// files adds the NVIDIA devices among the links of one fd directory.
func (s *scanner) files(p *process, dir string, deadline time.Time) int {
	n, late := 0, false
	err := s.each(dir, func(fd string) bool {
		if late = !s.opt.Now().Before(deadline); late {
			return false
		}
		n++
		link := filepath.Join(dir, fd)
		target, err := s.opt.Readlink(link)
		if err != nil {
			p.blind = p.blind || errors.Is(err, fs.ErrPermission)
			return true
		}
		node, err := s.opt.Stat(link)
		switch {
		case err == nil:
			if node.CharDev && s.majors[node.Major] {
				gpu := node.Major == nvidiaMajor && node.Minor < minorModeset
				switch {
				case gpu:
					p.holds(int(node.Minor))
					// The node's own /dev first, so that its file system
					// has a place whatever the containers hold.
					if s.opt.Slurm {
						s.readNodes()
					}
					s.learn(node)
				case s.caps != 0 && node.Major == s.caps && len(p.capMinors) < maxDevices:
					if p.capMinors == nil {
						p.capMinors = map[int]bool{}
					}
					p.capMinors[int(node.Minor)] = true
				}
				s.keep(p, target, gpu)
			}
		case strings.HasPrefix(target, "/dev/nvidia"):
			s.keep(p, target, gpuNameRe.MatchString(target))
			p.match = MatchPath
		}
		return true
	})
	switch {
	case late:
		return fdLate
	case err != nil && !gone(err):
		p.blind = true
	case err != nil:
		return fdGone
	case n == 0:
		return fdEmpty
	}
	return fdRead
}

// countThreads counts the threads of p, as far as it matters for the order.
func (s *scanner) countThreads(p *process) int {
	n := 0
	_ = s.each(filepath.Join(s.dir(p), "task"), func(string) bool { n++; return n < 1000 })
	return n
}

// closer reads the other threads' files and the mappings of a process. It is
// false when the deadline came first.
func (s *scanner) closer(p *process, deadline time.Time) bool {
	if !s.threadFiles(p, deadline) {
		return false
	}
	// A pod is judged by whether it holds a GPU. Of a job it matters which,
	// and it can hold one open and another only as a mapping.
	if len(p.minors) > 0 && !s.inJob(p) {
		return true
	}
	return s.mappings(p, deadline)
}

// threadFiles reads the file tables that the threads do not share with one
// already read. A thread can hand a device on to a new one and exit, so the
// threads are listed again after they were read. A listed thread that is gone
// before it could be compared or read, or that shows no files, leaves a table
// that may never have been seen (one still there and still empty at the next
// listing has no files): the threads are listed once more, and after a few such listings the
// process counts as unread. New threads that share a table already read, as
// in a program that starts threads all the time, cost nothing.
func (s *scanner) threadFiles(p *process, deadline time.Time) bool {
	const listings = 4
	task := filepath.Join(s.dir(p), "task")
	done, read, empty := map[int]bool{p.pid: true}, []int{p.pid}, map[int]bool{}
	for listing := 1; ; listing++ {
		lost, late := false, false
		err := s.each(task, func(name string) bool {
			tid, err := strconv.Atoi(name)
			if err != nil || done[tid] {
				return true
			}
			if late = !s.opt.Now().Before(deadline); late {
				return false
			}
			if !slices.ContainsFunc(read, func(r int) bool { return s.opt.SameFiles(r, tid) }) {
				switch s.files(p, filepath.Join(task, name, "fd"), deadline) {
				case fdLate:
					late = true
					return false
				case fdGone:
					lost = true
					return true
				case fdEmpty:
					if !empty[tid] {
						empty[tid], lost = true, true
						return true
					}
				}
				if len(read) < 4 {
					read = append(read, tid)
				}
			}
			done[tid] = true
			return true
		})
		switch {
		case late:
			return false
		case err != nil:
			p.blind = p.blind || !gone(err)
			return true
		case listing > 1 && !lost:
			return true
		case listing == listings:
			p.blind = true
			return true
		}
	}
}

// mappings adds the device paths of maps. An exited main thread has none left;
// its threads do.
func (s *scanner) mappings(p *process, deadline time.Time) bool {
	found, ok := s.maps(p, filepath.Join(s.dir(p), "maps"), deadline)
	if found || !ok {
		return ok
	}
	task := filepath.Join(s.dir(p), "task")
	_ = s.each(task, func(name string) bool {
		if name != strconv.Itoa(p.pid) {
			found, ok = s.maps(p, filepath.Join(task, name, "maps"), deadline)
		}
		return !found && ok
	})
	return ok
}

// maps reads one maps file, a line at a time. found says that it held any
// line, ok is false when the deadline came first.
func (s *scanner) maps(p *process, path string, deadline time.Time) (found, ok bool) {
	f, err := s.opt.Open(path)
	if err != nil {
		p.blind = p.blind || !gone(err)
		return false, true
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, maxMapsLine)
	long := false // the rest of a line that did not fit
	for {
		if !s.opt.Now().Before(deadline) {
			return found, false
		}
		line, err := r.ReadSlice('\n')
		if len(line) > 0 && !long {
			found = true
			if dev := mappedDevice(line); dev != "" {
				if errors.Is(err, bufio.ErrBufferFull) {
					p.blind = true
				} else {
					s.mapped(p, line, dev)
				}
			} else if s.inJob(p) {
				s.mappedByOtherName(p, line)
			}
		}
		long = errors.Is(err, bufio.ErrBufferFull)
		switch {
		case errors.Is(err, io.EOF):
			return found, true
		case err != nil && !long:
			p.blind = p.blind || !gone(err)
			return found, true
		}
	}
}

// mapped adds the device of one line of maps. A mapping does not name the
// device number: it names the file, by file system and inode. Of a job that file
// is looked up among the GPU device nodes. A GPU mapping that is none of them may
// be of any GPU, so the process counts as not read.
func (s *scanner) mapped(p *process, line []byte, dev string) {
	gpu := gpuNameRe.MatchString(dev)
	if s.inJob(p) {
		if gpu {
			if minor, ok := s.nodeOf(line); ok {
				p.holds(minor)
				s.keep(p, dev, true)
				return
			}
			p.blind, p.match = true, MatchPath
		} else if len(p.minors) > 0 {
			// nvidiactl and the like say no more than the GPU did.
			return
		}
	}
	if !p.seen[dev] {
		s.keep(p, dev, gpu)
		p.match = MatchPath
	}
}

func (s *scanner) inJob(p *process) bool { return s.opt.Slurm && p.slurmJob != "" }

func (p *process) holds(minor int) {
	if p.minors == nil {
		p.minors = map[int]bool{}
	}
	p.minors[minor] = true
}

// mappedByOtherName adds the GPU of a line of maps whose path does not say that
// it is one: a device node can be bound or made under any name. Only lines on a
// file system that holds a GPU device node are looked at closer, which leaves
// out nearly all of them. The path is the tenant's and is not kept.
func (s *scanner) mappedByOtherName(p *process, line []byte) {
	s.readNodes()
	if !slices.ContainsFunc(s.nodeSystems, func(key []byte) bool { return bytes.Contains(line, key) }) {
		return
	}
	if minor, ok := s.nodeOf(line); ok && !p.minors[minor] {
		p.holds(minor)
		s.keep(p, "/dev/nvidia"+strconv.Itoa(minor), true)
	}
}

// fileID is which file a descriptor or a mapping is of.
type fileID struct {
	major, minor uint32
	inode        uint64
}

// learn keeps which GPU the file of a device node is.
func (s *scanner) learn(n DevNode) {
	if n.Inode == 0 {
		return
	}
	if s.gpuNodes == nil {
		s.gpuNodes = map[fileID]int{}
	}
	s.gpuNodes[fileID{n.DevMajor, n.DevMinor, n.Inode}] = int(n.Minor)
	// As maps writes it.
	key := []byte(fmt.Sprintf(" %02x:%02x ", n.DevMajor, n.DevMinor))
	if len(s.nodeSystems) < maxNodeSystems && !slices.ContainsFunc(s.nodeSystems, func(k []byte) bool { return bytes.Equal(k, key) }) {
		s.nodeSystems = append(s.nodeSystems, key)
	}
}

// readNodes learns the GPU device nodes of the node, in the /dev that the first
// process sees.
func (s *scanner) readNodes() {
	if s.nodesRead {
		return
	}
	s.nodesRead = true
	for i := range maxDevices {
		n, err := s.opt.Stat(filepath.Join(s.root, "1", "root", "dev", "nvidia"+strconv.Itoa(i)))
		if err == nil && n.CharDev && n.Major == nvidiaMajor && n.Minor < minorModeset {
			s.learn(n)
		}
	}
}

// nodeOf says which GPU the file of a line of maps is. It knows the device
// nodes of the node, in the /dev that the first process sees, and those that a
// descriptor of any process was open on.
func (s *scanner) nodeOf(line []byte) (int, bool) {
	s.readNodes()
	f := bytes.Fields(line)
	if len(f) < 5 {
		return 0, false
	}
	major, minor, ok := strings.Cut(string(f[3]), ":")
	a, errA := strconv.ParseUint(major, 16, 32)
	b, errB := strconv.ParseUint(minor, 16, 32)
	inode, errI := strconv.ParseUint(string(f[4]), 10, 64)
	if !ok || errA != nil || errB != nil || errI != nil {
		return 0, false
	}
	n, found := s.gpuNodes[fileID{uint32(a), uint32(b), inode}]
	return n, found
}

// mappedDevice returns the /dev/nvidia path of a line of maps, or "".
func mappedDevice(line []byte) string {
	i := bytes.IndexByte(line, '/')
	if i < 0 || !bytes.HasPrefix(line[i:], []byte("/dev/nvidia")) || len(bytes.Fields(line[:i])) != 5 {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line[i:]), "\n"), " (deleted)")
}

func (s *scanner) hit(p *process) ProcHit {
	hit := ProcHit{PID: p.pid, Match: p.match, Cgroup: CgroupHost}
	for d := range p.seen {
		hit.Devices = append(hit.Devices, d)
	}
	sort.Strings(hit.Devices)
	if p.hasCgroup {
		hit.PodUID, hit.ContainerID = p.uid, p.container
		if p.kubepods {
			hit.Cgroup = CgroupKubepods
		} else {
			// Only here: a pod is judged by its request, and its
			// records stay as they were.
			hit.SlurmJob = p.slurmJob
			hit.GPUMinors, hit.CapMinors = sortedKeys(p.minors), sortedKeys(p.capMinors)
			if p.unjudged {
				hit.Cgroup = CgroupUnjudged
			}
			if s.opt.Slurm {
				hit.SlurmStep, hit.SlurmReason = p.slurmStep, p.slurmReason
			}
		}
	}
	if s.opt.Slurm {
		hit.Start = s.startedAt(p)
	}
	// The pod, job and device fields keep what was read earlier in the round,
	// also when the process is gone by now: without them the process of a pod
	// or job would be reported as one of the host.
	uid := s.uid(p)
	if b, err := s.opt.ReadFile(filepath.Join(s.dir(p), "comm")); err == nil {
		hit.Comm = strings.TrimSpace(string(b))
	}
	if exe, err := os.Readlink(filepath.Join(s.dir(p), "exe")); err == nil && s.names+len(exe) <= maxNames {
		hit.Exe = exe
		s.names += len(exe)
		// A path under /usr/bin counts only if the program is the node's
		// file there. Other paths are not asked about: a tenant could name
		// one that hangs.
		if s.opt.Slurm && hit.PodUID == "" && hit.SlurmJob == "" && strings.HasPrefix(exe, "/usr/bin/") && path.Clean(exe) == exe {
			same, checked := s.opt.SameFile(filepath.Join(s.dir(p), "exe"), filepath.Join(s.root, "1", "root", exe))
			hit.ExeVerified, hit.ExeMismatch = checked && same, checked && !same
		}
	}
	if ns, err := s.opt.Readlink(filepath.Join(s.dir(p), "ns", "mnt")); err == nil {
		hit.MountNS = mountNS(ns)
	}
	// The ID can change without a new process, by an execve or setuid.
	if again := s.uid(p); uid != nil && again != nil && *again == *uid {
		hit.UID = uid
	}
	// The cgroup was read at the start of the round, and a process can move:
	// the unit is kept only while the cgroup still says so.
	if unit := s.unit(p); unit != "" {
		if data, err := s.opt.ReadFile(filepath.Join(s.dir(p), "cgroup")); err == nil {
			again := process{units: serviceUnits(string(data))}
			if s.unit(&again) == unit {
				hit.SystemdUnit = unit
			}
		}
	}
	// Last. A start time that differs means that the process ended and its PID
	// was taken again, so what was read here may be another process's.
	if p.start == "" || s.startTime(p) != p.start {
		hit.Comm, hit.Exe, hit.UID, hit.MountNS = "", "", nil, 0
		hit.SystemdUnit = ""
		hit.ExeVerified, hit.ExeMismatch = false, false
	}
	return hit
}

// sameFile reports whether the running program, which /proc/<pid>/exe opens
// whatever its path says, is the file at onDisk. No file there is an answer;
// any other failure to look is none.
func sameFile(running, onDisk string) (same, checked bool) {
	a, err := os.Stat(running)
	if err != nil {
		return false, false
	}
	b, err := os.Stat(onDisk)
	if err != nil {
		return false, errors.Is(err, fs.ErrNotExist)
	}
	return os.SameFile(a, b), true
}

// userHZ is the unit of the start time in /proc/<pid>/stat: 100 a second on
// Linux for amd64 and arm64.
const userHZ = 100

// startedAt is when p started: the boot time of /proc/stat plus the start time
// of /proc/<pid>/stat (proc_pid_stat(5),
// https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html). It is nil when
// either cannot be read.
func (s *scanner) startedAt(p *process) *time.Time {
	if !s.booted {
		s.booted = true
		s.boot = s.bootTime()
	}
	data, err := s.opt.ReadFile(filepath.Join(s.dir(p), "stat"))
	if err != nil || s.boot == 0 {
		return nil
	}
	// The name in parentheses may hold anything, so count from its end.
	// Field 3 comes first after it, and the start time is field 22.
	f := strings.Fields(string(data[bytes.LastIndexByte(data, ')')+1:]))
	if len(f) < 20 {
		return nil
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil || ticks < 0 || ticks >= 1<<40 {
		return nil
	}
	t := time.Unix(s.boot+ticks/userHZ, ticks%userHZ*int64(time.Second/userHZ)).UTC()
	return &t
}

// bootTime reads the btime line of /proc/stat, 0 if there is none. The line
// comes after those of the CPUs and interrupts, which are long on a large
// node.
func (s *scanner) bootTime() int64 {
	f, err := s.opt.Open(filepath.Join(s.root, "stat"))
	if err != nil {
		return 0
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxStat))
	if err != nil {
		return 0
	}
	_, rest, ok := strings.Cut("\n"+string(data), "\nbtime ")
	if !ok {
		return 0
	}
	line, _, _ := strings.Cut(rest, "\n")
	// The bound keeps the time within the years that JSON can hold.
	if n, err := strconv.ParseInt(line, 10, 64); err == nil && n > 0 && n < 1<<36 {
		return n
	}
	return 0
}

// The two hierarchies systemd may keep its units in.
const (
	hierarchyV1 = iota // cgroup v1, name=systemd
	hierarchyV2
)

// systemdPaths returns the path of each of the two hierarchies in the contents
// of /proc/<pid>/cgroup, without the leading "/.." steps, and their number. A
// line without its newline may have been cut, and is left out.
func systemdPaths(content string) (path [2]string, climb [2]int) {
	for _, line := range strings.SplitAfter(content, "\n") {
		line, whole := strings.CutSuffix(line, "\n")
		f := strings.SplitN(line, ":", 3)
		if !whole || len(f) != 3 {
			continue
		}
		h := hierarchyV1
		switch {
		case f[1] == "name=systemd":
		case f[0] == "0" && f[1] == "":
			h = hierarchyV2
		default:
			continue
		}
		p, n := f[2], 0
		for strings.HasPrefix(p, "/../") {
			p, n = p[3:], n+1
		}
		path[h], climb[h] = p, n
	}
	return path, climb
}

// initClimbs says, from the cgroup file of PID 1, how many "/.." steps lead to
// the root in each hierarchy, -1 where PID 1 is not in systemd's init.scope.
// An agent in its own cgroup namespace sees every path from its own place.
func initClimbs(content string) [2]int {
	path, climb := systemdPaths(content)
	for h := range path {
		if path[h] != "/init.scope" {
			climb[h] = -1
		}
	}
	return climb
}

// systemd puts a "_" before a unit name that would clash with a file of the
// cgroup, such as _memory.service, and before one that starts with "_".
var serviceRe = regexp.MustCompile(`^/system\.slice/_?([A-Za-z0-9:_.@\\-]{1,247}\.service)$`)

// serviceUnit is a service directly in system.slice, as one hierarchy names it.
type serviceUnit struct {
	name  string
	climb int
}

func serviceUnits(content string) (units [2]serviceUnit) {
	path, climb := systemdPaths(content)
	for h := range path {
		if m := serviceRe.FindStringSubmatch(path[h]); m != nil {
			units[h] = serviceUnit{m[1], climb[h]}
		}
	}
	return units
}

// unit returns the service of the node's systemd the process is in, "" if it
// is not certain to be in one. Only root can put a process directly in a
// service of system.slice. The path counts from the root only when it climbs
// as far as the path of PID 1 does: with fewer steps it starts somewhere below,
// where a container may run a systemd of its own.
func (s *scanner) unit(p *process) string {
	if !s.nodeInit {
		return ""
	}
	for h, climb := range s.initClimb {
		if climb >= 0 {
			if u := p.units[h]; u.climb == climb {
				return u.name
			}
			return ""
		}
	}
	return ""
}

func (s *scanner) uid(p *process) *int {
	b, err := s.opt.ReadFile(filepath.Join(s.dir(p), "status"))
	if err != nil {
		return nil
	}
	return realUID(b)
}

// startTime reads field 22 of /proc/<pid>/stat, "" if it can't be read. An
// execve keeps it; a process that takes over the PID has its own. The name in
// field 2 may hold spaces and parentheses, so the fields count from the last ")".
func (s *scanner) startTime(p *process) string {
	b, err := s.opt.ReadFile(filepath.Join(s.dir(p), "stat"))
	if err != nil {
		return ""
	}
	i := bytes.LastIndexByte(b, ')')
	if f := bytes.Fields(b[i+1:]); i >= 0 && len(f) > 19 {
		return string(f[19])
	}
	return ""
}

// realUID reads the first ID of the Uid line of /proc/<pid>/status. The kernel
// escapes newlines in the process name, so a name cannot add such a line.
func realUID(status []byte) *int {
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "Uid:"); ok {
			if f := strings.Fields(v); len(f) > 0 {
				// An ID that does not fit an int, on a 32-bit system, is not
				// read rather than turned into another one.
				if n, err := strconv.Atoi(f[0]); err == nil && n >= 0 && int64(n) <= math.MaxUint32 {
					return ip(n)
				}
			}
			break
		}
	}
	return nil
}

// mountNS reads the number of a "mnt:[4026531840]" link target.
func mountNS(target string) uint64 {
	v, ok := strings.CutPrefix(target, "mnt:[")
	v, closed := strings.CutSuffix(v, "]")
	if !ok || !closed {
		return 0
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0
	}
	return n
}

func sortedKeys(m map[int]bool) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
