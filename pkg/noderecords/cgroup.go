// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// The files are those of cgroup v2:
// https://docs.kernel.org/admin-guide/cgroup-v2.html (cpu.stat, cpu.max,
// cpuset.cpus.effective).

const (
	maxDepth   = 8
	maxDirs    = 100_000
	maxCgFile  = 64 << 10
	cpusetFile = "cpuset.cpus.effective"
)

// Group is the CPU counter of one pod or Slurm job cgroup.
type Group struct {
	PodUID string
	Static bool   // a static pod, which has no UID
	Job    string // Slurm job
	Usec   uint64
	Limit  *float64 // cores, nil when there is none
}

// Tree is one read of a cgroup v2 tree.
type Tree struct {
	Time   time.Time
	Groups map[string]Group // by path
	// clock is when the tree was read by the monotonic clock of this process,
	// or 0. A step of the wall clock does not move it.
	clock time.Duration
}

// started is what Tree.clock counts from.
var started = time.Now()

// ReadTree reads the pod and Slurm job cgroups below a cgroup v2 root. It
// does not follow links and reads nothing else.
func ReadTree(dir string, now time.Time, st *Stats) (Tree, error) {
	root := os.DirFS(dir)
	t := Tree{Time: now.UTC(), Groups: map[string]Group{}, clock: now.Sub(started)}
	all := 0
	if s, err := readSmall(dir, cpusetFile); err == nil {
		all = cpuCount(s)
	}
	dirs, known := 0, false
	err := fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			lost(st, err, "a cgroup directory that cannot be read")
			return nil
		}
		if !d.IsDir() || p == "." {
			return nil
		}
		if dirs++; dirs > maxDirs {
			return errTooBig
		}
		// Where the kubelet and Slurm put their cgroups.
		base := path.Base(p)
		known = known || base == "kubepods" || strings.HasSuffix(base, "kubepods.slice") || strings.HasSuffix(base, "slurmstepd.scope")
		g, ok, why := workload(p)
		if why != "" {
			st.skip(why)
			return fs.SkipDir
		}
		if !ok {
			if strings.Count(p, "/") >= maxDepth {
				return fs.SkipDir
			}
			return nil
		}
		stat, err := readSmall(dir, p+"/cpu.stat")
		usec, ok := statValue(stat, "usage_usec")
		if err != nil || !ok {
			// Reading a cgroup that was just removed fails in several ways,
			// so the directory is what says whether it is gone.
			if _, serr := os.Lstat(filepath.Join(dir, filepath.FromSlash(p))); serr != nil {
				err = serr
			}
			lost(st, err, "a pod or job cgroup without a readable usage_usec in cpu.stat")
			return fs.SkipDir
		}
		g.Usec = usec
		if s, err := readSmall(dir, p+"/cpu.max"); err == nil {
			f := strings.Fields(s)
			if len(f) == 2 && f[0] != "max" {
				q, qerr := strconv.ParseUint(f[0], 10, 63)
				per, perr := strconv.ParseUint(f[1], 10, 63)
				if qerr == nil && perr == nil && q > 0 && per > 0 {
					l := float64(q) / float64(per)
					g.Limit = &l
				}
			}
		}
		// A cpuset narrower than the node's is a limit too. It is how Slurm
		// confines the cores of a job.
		if s, err := readSmall(dir, p+"/"+cpusetFile); err == nil {
			if n := float64(cpuCount(s)); n > 0 && int(n) < all && (g.Limit == nil || n < *g.Limit) {
				g.Limit = &n
			}
		}
		t.Groups[p] = g
		return fs.SkipDir // the counters include everything below
	})
	// A node without pods or jobs still has these, so without them the root is
	// probably not the one of the node.
	if err == nil && !known && len(t.Groups) == 0 {
		st.skip("no cgroup of Kubernetes or Slurm was found below --cgroup-root, so nothing is known about pods and jobs")
	}
	return t, err
}

// lost counts what could not be read. A cgroup that is gone is routine on a
// live node: pods and units come and go while the tree is read.
func lost(st *Stats, err error, why string) {
	if errors.Is(err, fs.ErrNotExist) {
		st.note("cgroups that were removed while the tree was read")
		return
	}
	st.skip(why)
}

// workload says whether a directory is the cgroup of a pod or of a Slurm
// job, where Kubernetes or Slurm themselves create them. why is set for a
// directory that is named like a pod's and is not judged.
func workload(p string) (g Group, ok bool, why string) {
	// A job directory holds step_<id> directories, which the parser wants.
	if job := telemetry.ParseSlurmCgroup("0::/" + p + "/step_0"); job != "" {
		return Group{Job: job}, true, ""
	}
	if why := unreadableWhy(p); why != "" {
		return Group{}, false, why
	}
	if !podLikeRe.MatchString(path.Base(p)) {
		return Group{}, false, ""
	}
	switch uid, own := podCgroup(p); {
	case !own:
		return Group{}, false, "a cgroup named like a pod, at a place or in a layout where no kubelet is known to create one"
	case uid == "" && !staticPod(p):
		return Group{}, false, "a cgroup named like a pod whose UID cannot be read"
	default:
		return Group{PodUID: uid, Static: uid == ""}, true, ""
	}
}

func readSmall(dir, name string) (string, error) {
	// Lstat first: a link or a pipe is not a cgroup file.
	file := filepath.Join(dir, filepath.FromSlash(name))
	info, err := os.Lstat(file)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := os.Open(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCgFile+1))
	if err == nil && len(b) > maxCgFile {
		err = errTooBig
	}
	return string(b), err
}

func statValue(s, key string) (uint64, bool) {
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, key+" "); ok {
			n, err := strconv.ParseUint(v, 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// cpuCount counts a CPU list such as 0-3,8. It returns 0 for one it cannot
// read.
func cpuCount(s string) int {
	n := 0
	for _, part := range strings.Split(strings.TrimSpace(s), ",") {
		from, to, ranged := strings.Cut(part, "-")
		if !ranged {
			to = from
		}
		a, aerr := strconv.Atoi(from)
		b, berr := strconv.Atoi(to)
		if aerr != nil || berr != nil || a < 0 || b < a || b >= 1<<16 {
			return 0
		}
		if n += b - a + 1; n > 1<<16 {
			return 0
		}
	}
	return n
}

// TreeEvents returns a usage record for every pod and job that both reads
// hold. A counter that went back gives none.
func TreeEvents(node string, prev, cur Tree, st *Stats) []events.Event {
	gap := cur.Time.Sub(prev.Time)
	if prev.clock != 0 && cur.clock != 0 {
		gap = cur.clock - prev.clock
	}
	secs := gap.Seconds()
	if secs < 1 || secs > maxWindow.Seconds() {
		st.skip("two reads less than a second or more than a day apart")
		return nil
	}
	var out []events.Event
	for _, p := range sortedKeys(cur.Groups, func(a, b string) bool { return a < b }) {
		g := cur.Groups[p]
		old, ok := prev.Groups[p]
		switch {
		case !ok:
			st.note("pods or jobs seen in one read only, so nothing is known about them")
			continue
		case g.Usec < old.Usec:
			st.skip("a counter went back (a restart), so the stretch is unknown")
			continue
		}
		if g.Static {
			st.note(staticUsage)
		}
		e := events.Event{Kind: events.KindUsage, Source: "cgroup", Time: cur.Time, Node: node, PodUID: g.PodUID,
			Usage: &events.Usage{CPUCores: float64(g.Usec-old.Usec) / 1e6 / secs, CPULimitCores: g.Limit, WindowSeconds: int(math.Round(secs))}}
		if g.Job != "" {
			e.JobID = "slurm:" + g.Job
		}
		out = append(out, e)
	}
	return out
}
