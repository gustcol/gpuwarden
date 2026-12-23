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

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

const maxDetails = 20

type process struct {
	pid    int
	uid    uint32
	comm   string // only used to find slurmd and slurmstepd, never printed
	cgroup string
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
		base := "proc/" + e.Name() + "/"
		status, _, err := h.read(base + "status")
		if err != nil {
			if gone(err) {
				continue
			}
			return nil, err
		}
		p := process{pid: pid}
		found := false
		for _, line := range strings.Split(string(status), "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "Uid:" {
				uid, err := strconv.ParseUint(f[1], 10, 32)
				p.uid, found = uint32(uid), err == nil
			}
		}
		if !found {
			return nil, errors.New("process status without a user")
		}
		cgroup, _, err := h.read(base + "cgroup")
		if err != nil && !gone(err) {
			return nil, err
		}
		p.cgroup = string(cgroup)
		comm, _, err := h.read(base + "comm")
		if err != nil && !gone(err) {
			return nil, err
		}
		p.comm = strings.TrimSpace(string(comm))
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

// readNode finds the jobs on the node from the cgroups slurmd made and the
// processes in them.
func (h *host) readNode() (slurmNode, error) {
	node := slurmNode{users: map[uint32]bool{}}
	procs, err := h.procs()
	if err != nil {
		return node, err
	}
	jobs := map[string]bool{}  // job ID
	owned := map[string]bool{} // job ID with a known user
	add := func(job string, uid uint32, known bool) {
		jobs[job] = true
		if known && job != h.opt.EndingJob {
			node.users[uid] = true
			owned[job] = true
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
	stepd := false
	for _, p := range procs {
		if p.uid == 0 && (p.comm == "slurmd" || p.comm == "slurmstepd") {
			node.isSlurm = true
			stepd = stepd || p.comm == "slurmstepd"
		}
		for _, line := range strings.Split(p.cgroup, "\n") {
			_, rest, _ := strings.Cut(line, ":")
			_, cg, _ := strings.Cut(rest, ":")
			if m := jobCgroupV2.FindStringSubmatch(cg); m != nil {
				add(m[1], p.uid, p.uid != 0)
			} else if m := jobCgroupV1.FindStringSubmatch(cg); m != nil {
				uid, err := strconv.ParseUint(m[1], 10, 32)
				add(m[2], uint32(uid), err == nil)
			}
		}
	}
	node.isSlurm = node.isSlurm || len(jobs) > 0
	node.unclear = stepd && len(jobs) == 0
	for job := range jobs {
		if job != h.opt.EndingJob && !owned[job] {
			node.unclear = true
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

func (h *host) strays(node slurmNode) []process {
	procs, _ := h.procs() // the error was handled by slurmState
	var out []process
	for _, p := range procs {
		if h.tenant(node, p.uid) {
			out = append(out, p)
		}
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

func (h *host) leftoverGPU() Result {
	node, early := h.slurmState()
	if early != nil {
		return *early
	}
	strays := h.strays(node)
	if len(strays) == 0 {
		return Result{State: OK}
	}
	dir, err := h.resolve("proc")
	if err != nil {
		return unknown("/proc could not be read")
	}
	scan, err := telemetry.ScanProc(dir)
	if err != nil {
		return unknown("/proc could not be read")
	}
	holds := map[int]bool{}
	for _, hit := range scan.Hits {
		holds[hit.PID] = true
	}
	var found []string
	unreadable := 0
	for _, p := range strays {
		if holds[p.pid] {
			found = append(found, fmt.Sprintf("pid %d uid %d", p.pid, p.uid))
			continue
		}
		if _, err := os.ReadDir(filepath.Join(dir, strconv.Itoa(p.pid), "fd")); err != nil && !gone(err) {
			unreadable++
		}
	}
	if len(found) == 0 && unreadable > 0 {
		return unknown(fmt.Sprintf("the open files of %d processes could not be read (run as root)", unreadable))
	}
	return h.leftover(node, Critical, "processes holding a GPU", found)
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
