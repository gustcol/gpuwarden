// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// XLR-001 per GPU on Slurm, used only with --scontrol-jobs.
//
// sacct stays the timeline: which job held which node from when to when.
// scontrol only adds, to a run sacct knows, the GPU indices it was given,
// which do not change while the run lasts. So a job that no snapshot caught
// costs silence, never a finding.

type slurmVerdict struct {
	covered bool   // the use belongs to an allocation: the node rule has nothing to add
	job     string // sacct job id(s), empty for use outside every job
	tenant  string
	gpu     string
	reason  string // set for a finding
	refs    []Ref
	weak    bool // the job comes from listpids alone, which has no time
}

type slurmUnjudged int

const (
	unknownIndices slurmUnjudged = iota // no usable scontrol record for a job
	undeclaredIndex
	sharedGPU
	contradiction
	unknownJob
	unjudgedKinds
)

var slurmUnjudgedText = [unjudgedKinds]string{
	unknownIndices:  "of jobs whose GPUs on the node no usable scontrol record gives",
	undeclaredIndex: "on nodes where --gpu-index-nodes does not say that a Slurm GPU index is the device number",
	sharedGPU:       "on GPUs that are shared (shard, MPS) or cut into MIG instances",
	contradiction:   "where the job cgroup, scontrol listpids or the GPU lists of two jobs contradict each other",
	unknownJob:      "of processes in the cgroup of a job that sacct does not show on the node at that time",
}

// slurmRun is one run of a job that has a scontrol record.
type slurmRun struct {
	alloc     map[string]ScontrolGres
	suspended bool
	ref       Ref
}

type slurmGPU struct {
	ix       *index
	runs     map[*Job]*slurmRun // nil entry: two records disagree
	byRaw    map[string][]*Job  // cgroup job name (job_<id> number or SLUID)
	pids     map[string]map[int]uint32
	declared map[string]bool
	anyGPU   bool
	unmatch  map[string][]*ScontrolJob // by node: records that match no sacct run
	unmatchN int
	verdicts map[int]slurmVerdict
	unjudged [unjudgedKinds]map[int]bool
}

func (s *slurmGPU) skip(why slurmUnjudged, i int) {
	if s.unjudged[why] == nil {
		s.unjudged[why] = map[int]bool{}
	}
	s.unjudged[why][i] = true
}

func newSlurmGPU(ix *index) *slurmGPU {
	s := &slurmGPU{
		ix: ix, runs: map[*Job]*slurmRun{}, byRaw: map[string][]*Job{}, pids: map[string]map[int]uint32{},
		declared: map[string]bool{}, unmatch: map[string][]*ScontrolJob{}, anyGPU: ix.sacctHasGPU, verdicts: map[int]slurmVerdict{},
	}
	for _, n := range ix.cfg.GPUIndexNodes {
		s.declared[n] = true
	}
	byID := map[string][]*Job{}
	for _, j := range ix.ds.merged() {
		byID[j.ID] = append(byID[j.ID], j)
	}
	data := ix.ds.scontrol
	for i := range data.jobs {
		r := &data.jobs[i]
		for _, g := range r.Alloc {
			s.anyGPU = s.anyGPU || g.Shared || len(g.GPUs) > 0 || !g.Known
		}
		if r.Start.IsZero() || len(r.Alloc) == 0 {
			continue
		}
		var match *Job
		for _, j := range byID[r.ID] {
			if s.sameRun(j, r) {
				match = j
			}
		}
		if match == nil {
			s.unmatchN++
			for name := range r.Alloc {
				s.unmatch[name] = append(s.unmatch[name], r)
			}
			continue
		}
		for _, name := range []string{strconv.FormatUint(uint64(r.RawID), 10), r.SLUID} {
			if name != "" && !slices.Contains(s.byRaw[name], match) {
				s.byRaw[name] = append(s.byRaw[name], match)
			}
		}
		old, seen := s.runs[match]
		switch {
		case !seen:
			s.runs[match] = &slurmRun{alloc: r.Alloc, suspended: r.Suspended, ref: r.Ref}
		case old != nil && sameAlloc(old.alloc, r.Alloc):
			old.suspended = old.suspended || r.Suspended
		default:
			s.runs[match] = nil
		}
	}
	for node, list := range data.pids {
		m := map[int]uint32{}
		for _, p := range list {
			if old, ok := m[p.PID]; ok && old != p.JobID {
				m[p.PID] = 0
				continue
			}
			m[p.PID] = p.JobID
		}
		s.pids[node] = m
	}
	s.judge()
	return s
}

// sameRun reports whether a scontrol record describes this run of the job.
func (s *slurmGPU) sameRun(j *Job, r *ScontrolJob) bool {
	if j.Conflict || j.Start.Sub(r.Start).Abs() > s.ix.cfg.Skew || len(j.Nodes) != len(r.Nodes) {
		return false
	}
	if (j.User != "" && j.User != r.User) || (r.Account != "" && j.Tenant != "" && j.Tenant != j.User && j.Tenant != r.Account) {
		return false
	}
	a, b := slices.Clone(j.Nodes), slices.Clone(r.Nodes)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		return false
	}
	// The GPUs of all nodes have to add up to what sacct says.
	sum := 0
	for _, n := range r.Nodes {
		g, ok := r.Alloc[n]
		if !ok || !g.Known {
			return true // cannot be summed
		}
		sum += len(g.GPUs)
	}
	return j.GPUs < 0 || sum == j.GPUs
}

func sameAlloc(a, b map[string]ScontrolGres) bool {
	if len(a) != len(b) {
		return false
	}
	for n, x := range a {
		y, ok := b[n]
		if !ok || x.Known != y.Known || x.Shared != y.Shared || x.MIGType != y.MIGType || !slices.Equal(x.GPUs, y.GPUs) {
			return false
		}
	}
	return true
}

// gres returns what the job holds on the node, or ok=false when no usable
// record says.
func (s *slurmGPU) gres(j *Job, node string) (ScontrolGres, *slurmRun, bool) {
	run := s.runs[j]
	if run == nil {
		return ScontrolGres{}, nil, false
	}
	g, ok := run.alloc[node]
	return g, run, ok && g.Known
}

// deviceGPUs returns the device numbers of the GPUs a process holds. The
// numbers the agent took from stat are preferred: a tenant with its own mount
// namespace can give a device node any name. mig is set for a process that
// also holds a MIG capability device.
func deviceGPUs(r *TRec) (gpus []int, mig bool) {
	for _, d := range r.Devices {
		if strings.HasPrefix(d, "/dev/nvidia-caps/") {
			mig = true
		}
	}
	if len(r.GPUMinors) > 0 {
		for _, m := range r.GPUMinors {
			if m >= 0 && m < maxGPUs {
				gpus = append(gpus, m)
			}
		}
	} else {
		for _, d := range r.Devices {
			rest, ok := strings.CutPrefix(d, "/dev/nvidia")
			if n, err := strconv.ParseUint(rest, 10, 16); ok && err == nil && n < maxGPUs {
				gpus = append(gpus, int(n))
			}
		}
	}
	slices.Sort(gpus)
	return slices.Compact(gpus), mig
}

func intList(v []int) string {
	var b []string
	for _, i := range v {
		b = append(b, strconv.Itoa(i))
	}
	return strings.Join(b, ",")
}

// attributed is one job's GPU processes on one node in one round.
type attributed struct {
	job  *Job
	node string
	t    time.Time
	held map[int]bool
	recs []int // telemetry records
	weak bool
	mig  bool
	done bool // a finding of its own
}

// jobOf finds the job of a process from its cgroup, and from scontrol
// listpids when the record has no cgroup job. The environment of the process
// is never read. It returns ok=false for a process of no known job.
func (s *slurmGPU) jobOf(i int, r *TRec) (j *Job, weak, ok bool) {
	name := r.SlurmJob
	if r.PID != nil {
		if raw, listed := s.pids[r.Node][*r.PID]; listed {
			other := strconv.FormatUint(uint64(raw), 10)
			switch {
			case raw == 0:
				s.skip(contradiction, i)
				return nil, false, false
			case name == "":
				name, weak = other, true
			case !strings.HasPrefix(name, "s") && name != other:
				s.skip(contradiction, i)
				return nil, false, false
			}
		}
	}
	if name == "" {
		return nil, false, false
	}
	var found []*Job
	known := s.byRaw[name]
	for _, x := range s.ix.slurmAt(r.Node, r.Time, r.Time) {
		// A job without a record is known by its number alone. That is its
		// sacct id unless it is a task of an array or a part of a job with
		// several components, which have no row under that number.
		if slices.Contains(known, x) || x.ID == name {
			found = append(found, x)
		}
	}
	if len(found) != 1 || found[0].Conflict {
		if weak {
			return nil, false, false // an old or reused PID proves nothing
		}
		s.skip(unknownJob, i)
		return nil, false, false
	}
	return found[0], weak, true
}

func (s *slurmGPU) judge() {
	type key struct {
		node string
		t    int64
		job  *Job
	}
	type devKey struct {
		node string
		t    int64
		gpu  int
	}
	groups := map[key]*attributed{}
	var order []*attributed
	var loose []int // records of no job
	ix := s.ix
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if ix.keys[i].Pod != "" || r.PodUID != "" {
			continue
		}
		switch r.Type {
		case telemetry.TypeGPUProcess:
			gpus, mig := deviceGPUs(r)
			if len(gpus) == 0 {
				continue
			}
			j, weak, ok := s.jobOf(i, r)
			if !ok {
				if r.SlurmJob == "" {
					loose = append(loose, i)
				}
				continue
			}
			k := key{r.Node, r.Time.Unix(), j}
			a := groups[k]
			if a == nil {
				a = &attributed{job: j, node: r.Node, t: r.Time, held: map[int]bool{}}
				groups[k] = a
				order = append(order, a)
			}
			for _, g := range gpus {
				a.held[g] = true
			}
			a.recs = append(a.recs, i)
			a.weak, a.mig = a.weak || weak, a.mig || mig
		case telemetry.TypeGPUUsage:
			// Memory alone is no sign of use: an idle GPU has some reserved.
			if !ix.inventory(r.Node) && r.GPUUtilPercent != nil && *r.GPUUtilPercent >= ix.cfg.MinUtil {
				loose = append(loose, i)
			}
		}
	}

	for _, a := range order {
		s.judgeJob(a)
	}

	// One exclusive GPU held by processes of two jobs.
	holders := map[devKey][]*attributed{}
	var devs []devKey
	for _, a := range order {
		for g := range a.held {
			k := devKey{a.node, a.t.Unix(), g}
			if holders[k] == nil {
				devs = append(devs, k)
			}
			holders[k] = append(holders[k], a)
		}
	}
	slices.SortFunc(devs, func(a, b devKey) int {
		if c := strings.Compare(a.node, b.node); c != 0 {
			return c
		}
		if a.t != b.t {
			return int(min(max(a.t-b.t, -1), 1))
		}
		return a.gpu - b.gpu
	})
	for _, k := range devs {
		s.judgeHolders(k.gpu, holders[k])
	}

	for _, i := range loose {
		s.judgeLoose(i)
	}
}

// judgeJob checks one job's GPU processes against what the job was given.
func (s *slurmGPU) judgeJob(a *attributed) {
	g, run, ok := s.gres(a.job, a.node)
	switch {
	case !ok:
		for _, i := range a.recs {
			s.skip(unknownIndices, i)
		}
		return
	case g.Shared || g.MIGType || a.mig:
		for _, i := range a.recs {
			s.skip(sharedGPU, i)
		}
		return
	case !s.anyGPU:
		return // the cluster may not record GPUs at all
	}
	var held []int
	for i := range a.held {
		held = append(held, i)
	}
	slices.Sort(held)
	var outside []int
	declared := s.declared[a.node]
	if declared {
		for _, x := range held {
			if !slices.Contains(g.GPUs, x) {
				outside = append(outside, x)
			}
		}
	}
	v := slurmVerdict{job: a.job.ID, tenant: a.job.Tenant, refs: []Ref{run.ref, a.job.Ref}, weak: a.weak}
	switch {
	case len(outside) > 0:
		given := "no GPU on " + a.node
		if len(g.GPUs) > 0 {
			given = fmt.Sprintf("GPU %s on %s", intList(g.GPUs), a.node)
		}
		v.gpu = intList(outside)
		v.reason = fmt.Sprintf("job %s was given %s, and its processes hold GPU %s", a.job.ID, given, v.gpu)
	case len(held) > len(g.GPUs):
		v.gpu = intList(held)
		v.reason = fmt.Sprintf("job %s was given %d GPU(s) on %s, and its processes hold %d (device numbers %s)", a.job.ID, len(g.GPUs), a.node, len(held), v.gpu)
	default:
		if !declared && len(g.GPUs) > 0 {
			for _, i := range a.recs {
				s.skip(undeclaredIndex, i)
			}
		}
		v = slurmVerdict{covered: true}
	}
	a.done = !v.covered
	for _, i := range a.recs {
		s.verdicts[i] = v
	}
}

// judgeHolders reports a GPU that processes of two jobs hold at once, when
// neither job may share it. It needs no index: the device number names one
// GPU of the node whatever Slurm calls it.
func (s *slurmGPU) judgeHolders(gpu int, holders []*attributed) {
	if len(holders) < 2 {
		return
	}
	skew := s.ix.cfg.Skew
	var ids, tenants []string
	var refs []Ref
	weak := false
	for _, a := range holders {
		if a.done {
			return // already reported for the job that was not given it
		}
		g, run, ok := s.gres(a.job, a.node)
		// Only jobs well inside their run: around a start or an end the
		// processes of the one before may still be there.
		if !ok || g.Shared || g.MIGType || a.mig || run.suspended || len(g.GPUs) == 0 ||
			a.t.Before(a.job.Start.Add(skew)) || a.t.After(jobEnd(a.job).Add(-skew)) {
			return
		}
		ids = append(ids, a.job.ID)
		tenants = append(tenants, a.job.Tenant)
		refs = append(refs, run.ref, a.job.Ref)
		weak = weak || a.weak
	}
	slices.Sort(ids)
	slices.Sort(tenants)
	v := slurmVerdict{
		job: strings.Join(ids, ", "), tenant: strings.Join(slices.Compact(tenants), ", "), gpu: strconv.Itoa(gpu), refs: refs, weak: weak,
	}
	v.reason = fmt.Sprintf("jobs %s hold GPUs of their own on %s, and processes of each hold the same GPU (device number %d)", v.job, holders[0].node, gpu)
	for _, a := range holders {
		for _, i := range a.recs {
			s.verdicts[i] = v
		}
	}
}

// judgeLoose checks GPU use that belongs to no known job against the GPUs of
// every job on the node.
func (s *slurmGPU) judgeLoose(i int) {
	ix := s.ix
	r := &ix.ds.Telemetry[i]
	var gpus []int
	mig := false
	if r.Type == telemetry.TypeGPUProcess {
		if ok, _ := ix.hostAllowed(r); ok {
			return
		}
		gpus, mig = deviceGPUs(r)
	} else if n, err := strconv.ParseUint(r.GPU, 10, 16); err == nil && n < maxGPUs {
		gpus = []int{int(n)}
	}
	if len(gpus) == 0 {
		return
	}
	jobs := ix.slurmAt(r.Node, r.Time, r.Time)
	// With no GPU job on the node the node rule already reports a process.
	if r.Type == telemetry.TypeGPUProcess && !slices.ContainsFunc(jobs, func(j *Job) bool { return j.GPUs > 0 }) {
		return
	}
	if ix.ds.sacctSkipped > 0 {
		s.skip(unknownIndices, i) // the job that holds the GPU may be a row that was left out
		return
	}
	// A job scontrol shows and sacct does not: the sacct file may be older.
	for _, x := range s.unmatch[r.Node] {
		if !r.Time.Before(x.Start.Add(-ix.cfg.Skew)) && !slices.ContainsFunc(jobs, func(j *Job) bool { return j.ID == x.ID }) &&
			(x.End.IsZero() || !r.Time.After(x.End.Add(ix.cfg.Skew))) {
			s.skip(unknownIndices, i)
			return
		}
	}
	held := map[int]bool{}
	var refs []Ref
	var ids []string
	for _, j := range jobs {
		g, run, ok := s.gres(j, r.Node)
		switch {
		case j.Conflict || !ok:
			s.skip(unknownIndices, i)
			return
		case g.Shared || g.MIGType || mig:
			s.skip(sharedGPU, i)
			return
		}
		for _, x := range g.GPUs {
			if held[x] && !oneAfterAnother(jobs) {
				s.skip(contradiction, i)
				return
			}
			held[x] = true
		}
		refs = append(refs, run.ref)
		ids = append(ids, j.ID)
	}
	if !s.declared[r.Node] {
		s.skip(undeclaredIndex, i)
		return
	}
	var free []int
	for _, x := range gpus {
		if !held[x] {
			free = append(free, x)
		}
	}
	if len(free) == 0 {
		s.verdicts[i] = slurmVerdict{covered: true}
		return
	}
	if !s.anyGPU {
		return
	}
	slices.Sort(ids)
	v := slurmVerdict{gpu: intList(free), refs: refs}
	if len(ids) == 0 {
		v.reason = fmt.Sprintf("GPU %s of %s is in use, and no Slurm job in the sacct file holds the node at that time", v.gpu, r.Node)
		v.refs = ix.nearestJobs(r.Node, r.Time)
	} else {
		v.reason = fmt.Sprintf("GPU %s of %s is in use outside the jobs that hold it, and none of the job(s) on the node (%s) was given it", v.gpu, r.Node, strings.Join(ids, ", "))
	}
	s.verdicts[i] = v
}

// oneAfterAnother reports whether the jobs on a node at one moment are only
// there together because of the clock skew: one ended as the next started.
func oneAfterAnother(jobs []*Job) bool {
	for i, a := range jobs {
		for _, b := range jobs[i+1:] {
			if a.Start.Before(jobEnd(b)) && b.Start.Before(jobEnd(a)) {
				return false
			}
		}
	}
	return true
}

// report returns what the rule could not judge.
func (s *slurmGPU) report() (notes, unjudged []string) {
	d := s.ix.ds.scontrol
	if d.problem != "" {
		unjudged = append(unjudged, "an scontrol input was not readable: "+d.problem)
	}
	if d.rejected > 0 {
		unjudged = append(unjudged, fmt.Sprintf("%d record(s) or line(s) of the scontrol output could not be read and were left out (%s)", d.rejected, strings.Join(d.at, ", ")))
	}
	for why, m := range s.unjudged {
		if len(m) > 0 {
			unjudged = append(unjudged, fmt.Sprintf("%d GPU record(s) %s were not judged per GPU", len(m), slurmUnjudgedText[why]))
		}
	}
	if s.unmatchN > 0 {
		notes = append(notes, fmt.Sprintf("%d scontrol record(s) match no job of the sacct file (same id, start, user, account, nodes and GPU count) and were not used", s.unmatchN))
	}
	return notes, unjudged
}
