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
)

const (
	maxDetails = 20
	maxFDs     = 4096 // open files read per process
)

type process struct {
	pid    int
	uid    uint32
	name   string // only used to find slurmd and slurmstepd, never printed
	cgroup string
	// placeholder marks the "slurmstepd infinity" that only keeps the cgroup
	// scope alive and runs no job.
	placeholder bool
}

// slurmNode is what the node itself says about Slurm and its running jobs.
type slurmNode struct {
	isSlurm bool
	users   map[uint32]bool // users that have a job here
	unclear bool            // there may be a job whose user cannot be told
}

var (
	// Cgroups that slurmd makes, matched from the start of the path, so a
	// group a user named themselves under their own session does not count.
	jobCgroupV2 = regexp.MustCompile(`^/[^/]+\.slice/[^/]*slurmstepd\.scope/job_([0-9]+)(?:/|$)`)
	jobCgroupV1 = regexp.MustCompile(`^/slurm[^/]*/uid_([0-9]+)/job_([0-9]+)(?:/|$)`)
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
		found := false
		for _, line := range strings.Split(string(status), "\n") {
			switch key, value, _ := strings.Cut(line, ":"); key {
			case "Name":
				p.name = strings.TrimSpace(value)
			case "Uid":
				if f := strings.Fields(value); len(f) > 0 {
					uid, err := strconv.ParseUint(f[0], 10, 32)
					p.uid, found = uint32(uid), err == nil
				}
			}
		}
		if !found {
			return nil, errors.New("process status without a user")
		}
		cgroup, _, err := readFile(filepath.Join(base, "cgroup"))
		if err != nil && !gone(err) {
			return nil, err
		}
		p.cgroup = string(cgroup)
		// The one command line that is read, of root's slurmstepd only.
		if p.uid == 0 && p.name == "slurmstepd" {
			args, _, err := readFile(filepath.Join(base, "cmdline"))
			if err != nil && !gone(err) {
				args = nil
			}
			f := strings.Split(strings.TrimRight(string(args), "\x00"), "\x00")
			p.placeholder = len(f) == 2 && f[1] == "infinity"
		}
		out = append(out, p)
	}
	return out, nil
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
// by root inside the job's cgroup, where Slurm keeps it with cgroup v1 and v2.
func (h *host) readNode() (slurmNode, error) {
	node := slurmNode{users: map[uint32]bool{}}
	procs, err := h.procs()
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
		}
	}
	alive := map[string]bool{}
	// A slurmstepd outside every job cgroup is starting or ending a job, or
	// this Slurm does not put it there. Then no job can be ruled out.
	loose := false
	for _, p := range procs {
		job, uid, hasUID := jobCgroup(p.cgroup)
		if p.uid == 0 && (p.name == "slurmd" || p.name == "slurmstepd") {
			node.isSlurm = true
			if p.name == "slurmstepd" {
				switch {
				case job != "":
					alive[job] = true
				case !p.placeholder:
					loose = true
				}
			}
		}
		if job != "" {
			if !hasUID {
				uid, hasUID = p.uid, p.uid != 0
			}
			add(job, uid, hasUID)
		}
	}
	node.isSlurm = node.isSlurm || len(jobs) > 0
	node.unclear = loose
	for job, users := range jobs {
		switch {
		case job == h.opt.EndingJob:
		case alive[job]:
			for _, uid := range users {
				node.users[uid] = true
			}
			node.unclear = node.unclear || len(users) == 0
		}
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

// leftover turns what was found into a result. When nothing is there, it does
// not matter which users have jobs.
func (h *host) leftover(node slurmNode, state State, what string, found []string) Result {
	if len(found) == 0 {
		return Result{State: OK}
	}
	r := Result{State: state, Message: fmt.Sprintf("%d %s of users with no job on this node", len(found), what)}
	if node.unclear {
		r = unknown(fmt.Sprintf("%d %s found, but the users of the jobs on this node cannot be told", len(found), what))
	}
	if h.opt.Details {
		r.Details = found[:min(len(found), maxDetails)]
	}
	return r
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

// strays lists the processes of users with no job that are still there. One
// that ended during the scan, as happens when a job ends, is dropped.
func (h *host) strays(node slurmNode) []process {
	procs, _ := h.procs() // the error was handled by slurmState
	dir, err := h.resolve("proc")
	var out []process
	for _, p := range procs {
		if !h.tenant(node, p.uid) {
			continue
		}
		if err == nil {
			if _, statErr := os.Lstat(filepath.Join(dir, strconv.Itoa(p.pid), "status")); gone(statErr) {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

func (h *host) leftoverProcesses() Result {
	node, early := h.slurmState()
	if early != nil {
		return *early
	}
	var found []string
	for _, p := range h.strays(node) {
		found = append(found, fmt.Sprintf("pid %d uid %d", p.pid, p.uid))
	}
	return h.leftover(node, Warning, "processes", found)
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
	var found []string
	for _, name := range names {
		p := filepath.Join(dir, name)
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return unknown("/dev/shm could not be read")
		}
		uid, ok := h.opt.owner(p, info)
		if !ok {
			return unknown("the owner of a file in /dev/shm could not be read")
		}
		if h.tenant(node, uid) {
			found = append(found, fmt.Sprintf("uid %d /dev/shm/%s", uid, strconv.QuoteToASCII(name)))
		}
	}
	segments, _, err := h.read("proc/sysvipc/shm")
	if err != nil && !missing(err) {
		return unknown("/proc/sysvipc/shm could not be read")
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
			found = append(found, fmt.Sprintf("uid %d System V segment", uid))
		}
	}
	if full && len(found) == 0 {
		return unknown("/dev/shm holds too many files to check")
	}
	return h.leftover(node, Warning, "shared memory objects", found)
}
