// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/collect"
)

const (
	maxDetails  = 20
	maxFDs      = 4096    // open files read per table of files
	maxProcFDs  = 1 << 16 // open files read per process, over all its threads
	maxTasks    = 512     // threads whose files are read, per process
	maxMapLines = 1 << 17 // lines of maps read per process
	maxCgroups  = 1024    // groups looked at under one job with cgroup v1
)

type process struct {
	pid    int
	uid    uint32
	name   string // only used to find slurmd and slurmstepd, never printed
	cgroup string
	// placeholder marks the "slurmstepd infinity" that only keeps the cgroup
	// scope alive and runs no job.
	placeholder bool
	origin      origin // only set for root's slurmd and slurmstepd
	start       string // start time, to tell a process from a later one with its ID
	zombie      bool   // ended, with no thread left, waiting to be collected
}

// Whether a root process named slurmd or slurmstepd is this node's own.
type origin int

const (
	foreign    origin = iota // another program, or a container's
	genuine                  // the program, in the pid namespace of process 1
	apart                    // the program, in another pid namespace
	unverified               // its program or namespace cannot be read
)

// slurmNode is what the node itself says about Slurm and its running jobs.
type slurmNode struct {
	isSlurm bool
	users   map[uint32]bool     // users that have a job here
	live    map[string]bool     // jobs that still run
	loose   bool                // a slurmstepd that may belong to any job
	unclear bool                // there may be a job whose user cannot be told
	dirs    map[string][]string // job ID to its cgroup folders
	alive   map[string]bool     // jobs with a slurmstepd, the ending one too
}

var (
	// Cgroups that slurmd makes, matched from the start of the path, so a
	// group a user named themselves under their own session does not count.
	jobCgroupV2 = regexp.MustCompile(`^/[^/]+\.slice/[^/]*slurmstepd\.scope/job_([0-9]+)(?:/|$)`)
	jobCgroupV1 = regexp.MustCompile(`^/slurm[^/]*/uid_([0-9]+)/job_([0-9]+)(?:/|$)`)
	// Where Slurm puts its slurmstepd, to which no process of a tenant can
	// move: a leaf of its own with cgroup v2, and the job's freezer group,
	// above the steps, with cgroup v1.
	stepdCgroupV2 = regexp.MustCompile(`^/[^/]+\.slice/[^/]*slurmstepd\.scope/job_([0-9]+)/step_[^/]+/slurm$`)
	stepdCgroupV1 = regexp.MustCompile(`^/slurm[^/]*/uid_[0-9]+/job_([0-9]+)$`)
)

// readProcs lists the processes. It fails when process 1 cannot be seen, as
// under hidepid, because the list would then be partial.
func (h *host) readProcs() ([]process, error) {
	if _, _, err := h.read("proc/1/status"); err != nil {
		return nil, err
	}
	dir, err := h.resolve("proc")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		base := filepath.Join(dir, e.Name())
		status, _, err := readFile(filepath.Join(base, "status"))
		if err != nil {
			if gone(err) {
				continue
			}
			return nil, err
		}
		p := process{pid: pid}
		found, threads := false, 0
		for _, line := range strings.Split(string(status), "\n") {
			key, value, _ := strings.Cut(line, ":")
			f := strings.Fields(value)
			switch {
			case key == "Name":
				p.name = strings.TrimSpace(value)
			case len(f) == 0:
			case key == "State":
				p.zombie = f[0] == "Z"
			case key == "Threads":
				threads, _ = strconv.Atoi(f[0])
			case key == "Uid":
				uid, err := strconv.ParseUint(f[0], 10, 32)
				p.uid, found = uint32(uid), err == nil
			}
		}
		if !found {
			return nil, errors.New("process status without a user")
		}
		p.zombie = p.zombie && threads <= 1
		if p.uid >= h.opt.MinUID {
			p.start = startTime(base)
		}
		cgroup, _, err := readFile(filepath.Join(base, "cgroup"))
		if err != nil && !gone(err) {
			return nil, err
		}
		p.cgroup = string(cgroup)
		if p.uid == 0 && (p.name == "slurmd" || p.name == "slurmstepd") {
			p.origin = originOf(dir, base, p.name)
			// The one command line that is read, of root's slurmstepd only.
			args, _, err := readFile(filepath.Join(base, "cmdline"))
			if err == nil {
				f := strings.Split(strings.TrimRight(string(args), "\x00"), "\x00")
				p.placeholder = p.name == "slurmstepd" && len(f) == 2 && f[1] == "infinity"
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// startTime is field 22 of /proc/<pid>/stat, or "" when it cannot be read.
func startTime(base string) string {
	data, _, err := readFile(filepath.Join(base, "stat"))
	if err != nil {
		return ""
	}
	return startTimeOf(data)
}

func startTimeOf(stat []byte) string {
	// The name in field 2 may hold spaces and brackets.
	_, rest, _ := strings.Cut(string(stat), "(")
	if i := strings.LastIndex(rest, ")"); i >= 0 {
		if f := strings.Fields(rest[i+1:]); len(f) > 19 {
			return f[19]
		}
	}
	return ""
}

// originOf tells the node's own slurmd or slurmstepd from a process that only
// has its name, in a pod or given by a tenant to another program. The mount
// namespace is not compared: a slurmstepd can be in that of its job, and a
// unit can give slurmd one of its own.
func originOf(proc, base, name string) origin {
	exe, err := os.Readlink(filepath.Join(base, "exe"))
	if err != nil {
		return unverified
	}
	if filepath.Base(strings.TrimSuffix(exe, " (deleted)")) != name {
		return foreign
	}
	own, err := os.Readlink(filepath.Join(base, "ns/pid"))
	first, err1 := os.Readlink(filepath.Join(proc, "1", "ns/pid"))
	switch {
	case err != nil || err1 != nil:
		return unverified
	case own != first:
		return apart
	}
	return genuine
}

// containerCgroup matches the groups that container runtimes and the kubelet
// make.
var containerCgroup = regexp.MustCompile(`/([^/]*kubepods[^/]*|docker|docker-[0-9a-f]+\.scope|(cri-containerd|crio|nerdctl)-[^/]+|libpod[^/]*|lxc[^/]*)(/|$)`)

// contained says whether a /proc/<pid>/cgroup file places a process in a
// container.
func contained(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		_, rest, _ := strings.Cut(line, ":")
		if _, cg, _ := strings.Cut(rest, ":"); containerCgroup.MatchString(cg) {
			return true
		}
	}
	return false
}

// stepdJob returns the job whose slurmstepd a process in this cgroup is, or "".
func stepdJob(content string) string {
	for _, line := range strings.Split(content, "\n") {
		id, rest, _ := strings.Cut(line, ":")
		controllers, cg, _ := strings.Cut(rest, ":")
		var m []string
		switch {
		case id == "0" && controllers == "":
			m = stepdCgroupV2.FindStringSubmatch(cg)
		case slices.Contains(strings.Split(controllers, ","), "freezer"):
			m = stepdCgroupV1.FindStringSubmatch(cg)
		}
		if m != nil {
			return m[1]
		}
	}
	return ""
}

// folders expands a path below the root in which a part may be a pattern.
func (h *host) folders(pattern string) ([]string, error) {
	found := []string{""}
	for _, part := range strings.Split(pattern, "/") {
		var next []string
		for _, dir := range found {
			if !strings.ContainsAny(part, "*?[") {
				p := path.Join(dir, part)
				if _, err := h.stat(p); err == nil {
					next = append(next, p)
				} else if !missing(err) {
					return nil, err
				}
				continue
			}
			names, err := h.names(dir)
			if err != nil && !missing(err) {
				return nil, err
			}
			for _, n := range names {
				if ok, _ := path.Match(part, n); !ok {
					continue
				}
				p := path.Join(dir, n)
				if info, err := h.stat(p); err == nil && info.IsDir() {
					next = append(next, p)
				}
			}
		}
		found = next
	}
	return found, nil
}

// jobCgroup returns the job a /proc/<pid>/cgroup file places a process in,
// and with cgroup v1 the job's user.
func jobCgroup(content string) (job string, uid uint32, hasUID bool) {
	for _, line := range strings.Split(content, "\n") {
		_, rest, _ := strings.Cut(line, ":")
		_, cg, _ := strings.Cut(rest, ":")
		if m := jobCgroupV2.FindStringSubmatch(cg); m != nil {
			return m[1], 0, false
		}
		if m := jobCgroupV1.FindStringSubmatch(cg); m != nil {
			n, err := strconv.ParseUint(m[1], 10, 32)
			return m[2], uint32(n), err == nil
		}
	}
	return "", 0, false
}

// readNode finds the jobs on the node from the cgroups slurmd made and the
// processes in them. A cgroup or a process in it does not show that a job
// still runs, because both can be left behind. The proof is a slurmstepd run
// by root in the place Slurm gives it inside the job's cgroup.
func (h *host) readNode(list func() ([]process, error)) (slurmNode, error) {
	node := slurmNode{users: map[uint32]bool{}, live: map[string]bool{}, dirs: map[string][]string{}}
	procs, err := list()
	if err != nil {
		return node, err
	}
	jobs := map[string][]uint32{} // job ID to the users seen for it
	add := func(job string, uid uint32, known bool) {
		if known {
			jobs[job] = append(jobs[job], uid)
		} else if _, seen := jobs[job]; !seen {
			jobs[job] = nil
		}
	}
	patterns := []string{"sys/fs/cgroup/*.slice/*slurmstepd.scope/job_*"}
	for _, c := range []string{"freezer", "cpuset", "memory", "devices", "cpu", "cpuacct"} {
		patterns = append(patterns, "sys/fs/cgroup/"+c+"/slurm*/uid_*/job_*")
	}
	for _, pattern := range patterns {
		dirs, err := h.folders(pattern)
		if err != nil {
			return node, err
		}
		for _, d := range dirs {
			job := strings.TrimPrefix(path.Base(d), "job_")
			uid, err := strconv.ParseUint(strings.TrimPrefix(path.Base(path.Dir(d)), "uid_"), 10, 32)
			add(job, uint32(uid), err == nil)
			node.dirs[job] = append(node.dirs[job], d)
		}
	}
	// A slurmstepd of this node that is not in such a place is starting or
	// ending a job, or this Slurm does not put it there. Then no job can be
	// ruled out. The same holds when a process cannot be checked.
	alive := map[string]bool{}
	hostSlurmd, containedStepd := false, false
	for _, p := range procs {
		job, uid, hasUID := jobCgroup(p.cgroup)
		if job != "" {
			if !hasUID {
				uid, hasUID = p.uid, p.uid != 0
			}
			add(job, uid, hasUID)
		}
		if p.uid != 0 || p.zombie || (p.name != "slurmd" && p.name != "slurmstepd") {
			continue
		}
		if in := stepdJob(p.cgroup); in != "" && p.name == "slurmstepd" {
			alive[in] = true
			continue
		}
		if contained(p.cgroup) {
			// Not this node's. A pod can name any process slurmstepd, so only
			// Slurm's own program is remembered, for after the loop.
			containedStepd = containedStepd || (p.name == "slurmstepd" && p.origin != foreign && !p.placeholder)
			continue
		}
		if p.origin == foreign || p.origin == apart {
			continue
		}
		node.isSlurm = true
		hostSlurmd = hostSlurmd || (p.name == "slurmd" && p.origin == genuine)
		if p.origin == unverified || (p.name == "slurmstepd" && !p.placeholder) {
			node.loose = true
		}
	}
	// Without a slurmd of the node's own, Slurm may run in containers, and then
	// the jobs on the node must not look ended.
	node.loose = node.loose || (containedStepd && !hostSlurmd && len(jobs) > 0)
	node.isSlurm = node.isSlurm || len(jobs) > 0 || len(alive) > 0
	if !node.isSlurm {
		// With cgroup v2 the scope of the slurmstepd processes stays on an idle
		// node, also while slurmd is down.
		scopes, err := h.folders("sys/fs/cgroup/*.slice/*slurmstepd.scope")
		if err != nil {
			return node, err
		}
		node.isSlurm = len(scopes) > 0
	}
	node.unclear = node.loose
	node.alive = alive
	for job := range alive {
		if job != h.opt.EndingJob {
			node.live[job] = true
		}
	}
	for job := range node.live {
		for _, uid := range jobs[job] {
			node.users[uid] = true
		}
		node.unclear = node.unclear || len(jobs[job]) == 0
	}
	return node, nil
}

// tenant says whether a user needs a job to have anything on the node.
func (h *host) tenant(node slurmNode, uid uint32) bool {
	switch {
	case uid < h.opt.MinUID, uid == 65534, uid >= 61184 && uid <= 65519: // nobody, systemd dynamic users
		return false
	}
	return !node.users[uid] && !slices.Contains(h.opt.AllowUIDs, uid)
}

// certain says whether a process is a leftover even though the user of some job
// cannot be told: it sits in the cgroup of a job that no longer runs.
func (h *host) certain(node slurmNode, p process) bool {
	job, _, _ := jobCgroup(p.cgroup)
	return job != "" && !node.live[job] && (!node.loose || job == h.opt.EndingJob)
}

// leftover turns what was found into a result. sure holds what is a leftover
// whatever the jobs are, unsure what could belong to a job whose user cannot
// be told. When nothing is there, the jobs do not matter.
func (h *host) leftover(node slurmNode, state State, what string, sure, unsure []string) Result {
	if !node.unclear {
		sure, unsure = append(sure, unsure...), nil
	}
	var r Result
	switch {
	case len(sure) > 0:
		r = Result{State: state, Message: fmt.Sprintf("%d %s of users with no job on this node", len(sure), what)}
		if len(unsure) > 0 {
			r.Message += fmt.Sprintf(", and %d more that may belong to a job", len(unsure))
		}
	case len(unsure) > 0:
		r = unknown(fmt.Sprintf("%d %s found, but the users of the jobs on this node cannot be told", len(unsure), what))
	default:
		return Result{State: OK}
	}
	if h.opt.Details {
		all := append(sure, unsure...)
		r.Details = all[:min(len(all), maxDetails)]
	}
	return r
}

// split sorts processes into those leftover reports for sure and the others.
func (h *host) split(node slurmNode, procs []process) (sure, unsure []string) {
	for _, p := range procs {
		line := fmt.Sprintf("pid %d uid %d", p.pid, p.uid)
		if h.certain(node, p) {
			sure = append(sure, line)
		} else {
			unsure = append(unsure, line)
		}
	}
	return sure, unsure
}

// slurmState is the start of every leftover check: they only mean something on
// a Slurm compute node.
func (h *host) slurmState() (slurmNode, *Result) {
	node, err := h.node()
	switch {
	case err != nil:
		r := unknown("the processes or cgroups could not be read")
		return node, &r
	case !node.isSlurm:
		return node, &Result{State: NotApplicable}
	}
	return node, nil
}

// same says whether the process is still the one that was listed: a job that
// ends takes its processes with it, and their IDs can be given out again.
func (h *host) same(p process) bool {
	dir, err := h.resolve("proc")
	if err != nil {
		return true
	}
	data, _, err := readFile(filepath.Join(dir, strconv.Itoa(p.pid), "stat"))
	if err != nil {
		return !gone(err)
	}
	// Not the user: a process can change it and is still there.
	return startTimeOf(data) == p.start
}

// strays lists the processes of users with no job. A process inside the cgroup
// of a running job is never one, whatever user it runs as: rootless containers
// use subordinate users.
func (h *host) strays(node slurmNode) []process {
	procs, _ := h.procs() // the error was handled by slurmState
	var out []process
	for _, p := range procs {
		if job, _, _ := jobCgroup(p.cgroup); node.live[job] || p.zombie || !h.tenant(node, p.uid) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// fresh reads the processes and jobs again, to tell a leftover from a job that
// started while the node was being read.
func (h *host) fresh() (slurmNode, error) {
	if h.opt.rereading != nil {
		h.opt.rereading()
	}
	return h.readNode(h.readProcs)
}

// populated says whether a cgroup of a job has processes, in it or below. With
// cgroup v2 the kernel says so; with v1 every group is looked at.
func (h *host) populated(dir string) (bool, error) {
	if strings.Contains(dir, ".slice/") {
		events, _, err := h.read(dir + "/cgroup.events")
		if err != nil {
			if gone(err) {
				return false, nil
			}
			return false, err
		}
		return slices.Contains(strings.Split(string(events), "\n"), "populated 1"), nil
	}
	queue := []string{dir}
	for i := 0; i < len(queue); i++ {
		if i >= maxCgroups {
			return false, errTooMany
		}
		procs, _, err := h.read(queue[i] + "/cgroup.procs")
		if err != nil && !gone(err) {
			return false, err
		}
		if len(strings.TrimSpace(string(procs))) > 0 {
			return true, nil
		}
		below, err := h.folders(queue[i] + "/*")
		if err != nil {
			return false, err
		}
		queue = append(queue, below...)
	}
	return false, nil
}

// deadJobs lists the jobs that do not run and whose cgroups still have
// processes. A process that keeps forking is in no list of processes, but its
// cgroup is never empty. The job whose Epilog runs is left alone while its
// slurmstepd is there, which is in the cgroup itself.
func (h *host) deadJobs(node slurmNode) (jobs []string, err error) {
	for job, dirs := range node.dirs {
		if node.alive[job] {
			continue
		}
		for _, d := range dirs {
			busy, err := h.populated(d)
			if err != nil {
				return nil, err
			}
			if busy {
				jobs = append(jobs, job)
				break
			}
		}
	}
	slices.Sort(jobs)
	return jobs, nil
}

func (h *host) leftoverProcesses() Result {
	node, early := h.slurmState()
	if early != nil {
		return *early
	}
	left := slices.DeleteFunc(h.strays(node), func(p process) bool { return !h.same(p) })
	sure, unsure := h.split(node, left)
	r := h.leftover(node, Warning, "processes", sure, unsure)

	jobs, err := h.deadJobs(node)
	if err == nil && len(jobs) > 0 {
		var now slurmNode
		if now, err = h.fresh(); err == nil {
			var again []string
			again, err = h.deadJobs(now)
			// Only a job seen both times: with jobs starting all the time, each
			// look can catch another one before its slurmstepd is in place.
			jobs = slices.DeleteFunc(jobs, func(job string) bool { return !slices.Contains(again, job) })
			node = now
		}
	}
	switch {
	case err != nil && r.State == OK:
		return unknown("the cgroups of ended jobs could not be read")
	case err != nil || len(jobs) == 0:
		return r
	}
	text := fmt.Sprintf("%d cgroups of ended jobs still hold processes", len(jobs))
	// A slurmstepd that is starting or ending may be that of any of them.
	certain := !node.loose || slices.Contains(jobs, h.opt.EndingJob)
	switch {
	case r.State == Warning:
		r.Message += "; " + text
	case certain:
		r = Result{State: Warning, Message: text}
	case r.State == OK:
		r = unknown(text + ", which may be of a job that is starting or ending")
	default:
		r.Message += "; " + text
	}
	return r
}

// otherIPCNamespace says whether this process may see other System V segments
// than the node's, as in a container without hostIPC. The table it reads is that
// of its own IPC namespace, whichever /proc it is read from. A node without the
// namespace link has no such namespaces.
func (h *host) otherIPCNamespace() bool {
	dir, err := h.resolve("proc/1")
	if err != nil {
		return !missing(err)
	}
	first, err := os.Readlink(filepath.Join(dir, "ns/ipc"))
	if err != nil {
		return !missing(err)
	}
	own, err := os.Readlink("/proc/self/ns/ipc")
	return err != nil || own != first
}

// leftoverShm looks at the owners of POSIX shared memory files and System V
// segments. It never opens them or follows a link.
func (h *host) leftoverShm() Result {
	node, early := h.slurmState()
	if early != nil {
		return *early
	}
	names, err := h.names("dev/shm")
	full := errors.Is(err, errTooMany)
	if err != nil && !full {
		return unknown("/dev/shm could not be read")
	}
	slices.Sort(names)
	dir, err := h.resolve("dev/shm")
	if err != nil {
		return unknown("/dev/shm could not be read")
	}
	type object struct {
		uid  uint32
		text string
	}
	var found []object
	unread := ""
	for _, name := range names {
		st, err := h.opt.statEntry(filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			unread = "a file in /dev/shm could not be read"
			continue
		}
		if h.tenant(node, st.uid) {
			found = append(found, object{st.uid, fmt.Sprintf("uid %d /dev/shm/%s", st.uid, collect.Quoted(name))})
		}
	}
	segments, _, err := h.read("proc/sysvipc/shm")
	if err != nil && !missing(err) { // missing: the kernel has no System V IPC
		unread = "/proc/sysvipc/shm could not be read"
	}
	if h.otherIPCNamespace() {
		unread = "cannot tell that the System V segments seen here are the node's (no hostIPC?)"
	}
	column := -1
	for i, line := range strings.Split(string(segments), "\n") {
		f := strings.Fields(line)
		if i == 0 {
			column = slices.Index(f, "uid")
			continue
		}
		if column < 0 || column >= len(f) {
			continue
		}
		if uid, err := strconv.ParseUint(f[column], 10, 32); err == nil && h.tenant(node, uint32(uid)) {
			found = append(found, object{uint32(uid), fmt.Sprintf("uid %d System V segment", uid)})
		}
	}
	if full {
		unread = "/dev/shm holds too many files to check"
	}
	if len(found) > 0 {
		// A job may have started, and made its objects, since the jobs were read.
		if node, err = h.fresh(); err != nil {
			return unknown("the processes or cgroups could not be read")
		}
	}
	var lines []string
	for _, o := range found {
		if h.tenant(node, o.uid) {
			lines = append(lines, o.text)
		}
	}
	if len(lines) == 0 && unread != "" {
		return unknown(unread)
	}
	return h.leftover(node, Warning, "shared memory objects", nil, lines)
}
