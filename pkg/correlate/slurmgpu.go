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
	gpus    []int                    // the GPUs the finding is about
	reason  func(gpus string) string // set for a finding; gpus are those of all rounds
	refs    []Ref
	weak    bool   // the job comes from listpids alone, which has no time
	mig     bool   // a MIG capability is held although the records give whole GPUs
	run     string // the run(s) of the job(s): a requeued job starts again
	// unlisted is set where the reason rests on the sacct output listing every
	// job, and no stated period says it does.
	unlisted bool
	twice    string // a daemon path under which more than one process ran
	// A daemon path there from the start, on a GPU that may be a job's.
	mayBeDaemon string
	// GPUs of a daemon path for which no usage was recorded.
	blind []int
	path  string
}

type slurmUnjudged int

const (
	unknownIndices slurmUnjudged = iota // no usable scontrol record for a job
	undeclaredIndex
	sharedGPU
	contradiction
	unknownJob
	unconstrained
	unknownNode
	unrecognized
	suspendedJob
	disagreement
	unknownInterval
	unjudgedKinds
)

var slurmUnjudgedText = [unjudgedKinds]string{
	unknownIndices:  "of jobs whose GPUs on the node no usable scontrol record gives",
	undeclaredIndex: "on nodes where --gpu-index-nodes does not say that a Slurm GPU index is the device number",
	sharedGPU:       "on GPUs that are shared (shard, MPS) or cut into MIG instances",
	contradiction:   "where the job cgroup, scontrol listpids or the GPU lists of two jobs contradict each other",
	unknownJob:      "of processes whose job cannot be told (no sacct row on the node at that time, more than one, or rows that contradict each other)",
	unconstrained:   "of jobs that hold more or other GPUs than they were given, on nodes that --gpu-constrained-nodes does not name",
	unknownNode:     "of nodes that no sacct row names (check that both use the same node names)",
	unrecognized:    "of processes that cannot be told to be outside every job (an older agent, or no job cgroup was recognized on the node)",
	suspendedJob:    "of two jobs on one GPU where one is or was suspended",
	disagreement:    "of jobs whose scontrol records disagree with each other",
	unknownInterval: "of use that did not last --min-rounds rounds on a node whose collection interval cannot be told",
}

// slurmRun is one run of a job that has a scontrol record.
type slurmRun struct {
	alloc     map[string]ScontrolGres
	suspended bool
	ref       Ref
}

type slurmGPU struct {
	ix        *index
	host      *hostGPU           // NVIDIA's daemons; nil leaves none out
	runs      map[*Job]*slurmRun // nil entry: two records disagree
	byRaw     map[string][]*Job  // cgroup job name (job_<id> number or SLUID)
	pids      map[string]map[int]uint32
	declared  map[string]bool // --gpu-index-nodes
	confined  map[string]bool // --gpu-constrained-nodes
	aware     map[string]bool // nodes on which the agent recognized a job cgroup
	disagreed []string        // records that disagree about one run
	migHeld   map[int]bool    // records with a MIG capability beside whole GPUs
	running   []string        // running records that match no sacct run
	anyGPU    bool
	unmatch   map[string][]*ScontrolJob // by node: records that match no sacct run
	unmatchN  int
	seen      sacctSeen
	brief     []string // one name per record of use that did not last
	shared    bool     // some record holds shards or MPS
	verdicts  map[int]slurmVerdict
	toNode    map[int]bool                  // load with no pod that is left to the node rule
	unjudged  [unjudgedKinds]map[int]string // record to the job, if known
	// quiet counts GPU samples that were not real use.
	quiet quietUse
}

// skip counts a record as not judged, with the job if one is known.
func (s *slurmGPU) skip(why slurmUnjudged, i int, job string) {
	if s.unjudged[why] == nil {
		s.unjudged[why] = map[int]string{}
	}
	s.unjudged[why][i] = job
}

func newSlurmGPU(ix *index, host *hostGPU) *slurmGPU {
	s := &slurmGPU{
		ix: ix, host: host, seen: ix.sacctSeen(), runs: map[*Job]*slurmRun{}, byRaw: map[string][]*Job{}, pids: map[string]map[int]uint32{},
		declared: map[string]bool{}, confined: map[string]bool{}, aware: map[string]bool{}, migHeld: map[int]bool{}, toNode: map[int]bool{}, unmatch: map[string][]*ScontrolJob{}, anyGPU: ix.sacctHasGPU, verdicts: map[int]slurmVerdict{},
	}
	for _, n := range ix.cfg.GPUIndexNodes {
		s.declared[n] = true
	}
	for _, n := range ix.cfg.GPUConstrainedNodes {
		s.confined[n] = true
	}
	for i := range ix.ds.Telemetry {
		if r := &ix.ds.Telemetry[i]; r.Type == telemetry.TypeGPUProcess && r.SlurmJob != "" {
			s.aware[r.Node] = true
		}
	}
	byID := map[string][]*Job{}
	for _, j := range ix.ds.merged() {
		byID[j.ID] = append(byID[j.ID], j)
	}
	data := ix.ds.scontrol
	bad := disagreeing(data.jobs, ix.cfg.Skew)
	for i := range data.jobs {
		r := &data.jobs[i]
		for _, g := range r.Alloc {
			s.shared = s.shared || g.Shared
			s.anyGPU = s.anyGPU || g.Shared || len(g.GPUs) > 0 || (!g.Known && r.Running)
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
		if bad[i] {
			s.disagreed = append(s.disagreed, "job "+r.ID)
			// Neither the run nor its number can be trusted.
			if match != nil {
				s.runs[match] = nil
				continue
			}
			for name := range r.Alloc {
				s.unmatch[name] = append(s.unmatch[name], r)
			}
			continue
		}
		if match == nil {
			if r.Running {
				s.running = append(s.running, "job "+r.ID)
			} else {
				s.unmatchN++
			}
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
		case seen && old == nil:
			// disputed before
		case !seen:
			s.runs[match] = &slurmRun{alloc: r.Alloc, suspended: r.Suspended, ref: r.Ref}
		default:
			alloc, ok := mergeAlloc(old.alloc, r.Alloc)
			if !ok {
				s.runs[match] = nil
				continue
			}
			old.alloc, old.suspended = alloc, old.suspended || r.Suspended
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
	if host != nil {
		host.scontrol = s
	}
	return s
}

// mergeAlloc joins two records of one run. A node whose GPUs one record does
// not give (slurmctld drops them when a job ends) takes them from the other.
// ok is false when both give them and differ, or the nodes differ.
func mergeAlloc(a, b map[string]ScontrolGres) (out map[string]ScontrolGres, ok bool) {
	if len(a) != len(b) {
		return nil, false
	}
	out = map[string]ScontrolGres{}
	for n, x := range a {
		y, found := b[n]
		if !found {
			return nil, false
		}
		switch {
		case x.Known && y.Known:
			if x.Shared != y.Shared || x.MIGType != y.MIGType || !slices.Equal(x.GPUs, y.GPUs) {
				return nil, false
			}
		case y.Known:
			x, y = y, x
		}
		x.Shared, x.MIGType = x.Shared || y.Shared, x.MIGType || y.MIGType
		out[n] = x
	}
	return out, true
}

// disagreeing returns the records that tell another story than a record of the
// same run: the same job_id or the same sacct id and a start within the clock
// skew, with another id, user, account or GPU list.
func disagreeing(jobs []ScontrolJob, skew time.Duration) map[int]bool {
	groups := map[string][]int{}
	for i := range jobs {
		r := &jobs[i]
		if r.Start.IsZero() || len(r.Alloc) == 0 {
			continue
		}
		raw := "raw " + strconv.FormatUint(uint64(r.RawID), 10)
		groups[raw] = append(groups[raw], i)
		groups["id "+r.ID] = append(groups["id "+r.ID], i)
	}
	out := map[int]bool{}
	for _, g := range groups {
		slices.SortStableFunc(g, func(a, b int) int { return jobs[a].Start.Compare(jobs[b].Start) })
		// One run is a chain of starts within the skew. Each record is held
		// against all that the ones before it say.
		from, bad := 0, false
		alloc := jobs[g[0]].Alloc
		for k := 1; k <= len(g); k++ {
			if k < len(g) && jobs[g[k]].Start.Sub(jobs[g[k-1]].Start) <= skew {
				a, b := &jobs[g[from]], &jobs[g[k]]
				merged, ok := mergeAlloc(alloc, b.Alloc)
				if !ok || a.RawID != b.RawID || a.ID != b.ID || a.User != b.User || a.Account != b.Account {
					bad = true
				} else {
					alloc = merged
				}
				continue
			}
			if bad {
				for _, i := range g[from:k] {
					out[i] = true
				}
			}
			from, bad = k, false
			if k < len(g) {
				alloc = jobs[g[k]].Alloc
			}
		}
	}
	return out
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

// Minors of nvidia-caps that say nothing about MIG instances: the MIG
// configuration capability is 1 and the monitor capability 2.
const lastSharedCap = 2

// deviceGPUs returns the device numbers of the GPUs a process holds. The
// numbers the agent took from stat are preferred: a tenant with its own mount
// namespace can give a device node any name. mig is set for a process that
// also holds the capability of a MIG instance.
func deviceGPUs(r *TRec) (gpus []int, mig bool) {
	caps := r.CapMinors
	if len(r.GPUMinors) == 0 && len(caps) == 0 {
		// An older recording has the names only.
		for _, d := range r.Devices {
			if rest, ok := strings.CutPrefix(d, "/dev/nvidia-caps/nvidia-cap"); ok {
				if n, err := strconv.Atoi(rest); err == nil {
					caps = append(caps, n)
				}
			}
		}
	}
	mig = slices.ContainsFunc(caps, func(c int) bool { return c > lastSharedCap })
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
// is never read. It returns ok=false for a process of no known job, and
// outside=true when nothing puts it into a job.
func (s *slurmGPU) jobOf(i int, r *TRec) (j *Job, weak, ok, outside bool) {
	name := r.SlurmJob
	if r.PID != nil {
		if raw, listed := s.pids[r.Node][*r.PID]; listed {
			other := strconv.FormatUint(uint64(raw), 10)
			switch {
			case raw == 0:
				s.skip(contradiction, i, name)
				return nil, false, false, false
			case name == "":
				name, weak = other, true
			case !strings.HasPrefix(name, "s") && name != other:
				s.skip(contradiction, i, name)
				return nil, false, false, false
			}
		}
	}
	if name == "" {
		return nil, false, false, true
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
		// From listpids alone this may be an old or reused PID, which proves
		// nothing, and that the process is outside every job least of all.
		s.skip(unknownJob, i, name)
		return nil, false, false, false
	}
	return found[0], weak, true, false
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
			j, weak, ok, outside := s.jobOf(i, r)
			if !ok {
				if outside {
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
		why := unknownIndices
		if s.disputedJob(a.job) {
			why = disagreement
		}
		for _, i := range a.recs {
			s.skip(why, i, a.job.ID)
		}
		return
	case g.Shared || g.MIGType:
		for _, i := range a.recs {
			s.skip(sharedGPU, i, a.job.ID)
		}
		return
	case !s.anyGPU:
		return // the cluster may not record GPUs at all
	}
	// The record of whole GPUs stands; a MIG capability beside it is noted.
	mig := a.mig && len(g.GPUs) > 0
	if mig {
		for _, i := range a.recs {
			s.migHeld[i] = true
		}
	}
	held := sortedKeys(a.held)
	// With no GPU job on the node the node rule reports this as it does
	// without scontrol input, and keeps counting rounds the way it did.
	if len(g.GPUs) == 0 && !slices.ContainsFunc(s.ix.slurmAt(a.node, a.t, a.t), func(j *Job) bool { return j.GPUs > 0 }) {
		return
	}
	var outside []int
	declared := s.declared[a.node]
	if declared {
		for _, x := range held {
			if !slices.Contains(g.GPUs, x) {
				outside = append(outside, x)
			}
		}
	}
	more := len(held) > len(g.GPUs)
	if (len(outside) > 0 || more) && !s.confined[a.node] {
		// Without ConstrainDevices a program may open every GPU of the node.
		// The node rule stays as it is without scontrol input.
		for _, i := range a.recs {
			s.skip(unconstrained, i, a.job.ID)
		}
		return
	}
	job, node := a.job.ID, a.node
	v := slurmVerdict{job: job, tenant: a.job.Tenant, refs: []Ref{run.ref, a.job.Ref}, weak: a.weak, mig: mig, run: stamp(a.job.Start)}
	switch {
	case len(outside) > 0:
		given := "no GPU on " + node
		if len(g.GPUs) > 0 {
			given = fmt.Sprintf("GPU %s on %s", intList(g.GPUs), node)
		}
		v.gpus = outside
		v.reason = func(gpus string) string {
			return fmt.Sprintf("job %s was given %s, and its processes hold GPU %s", job, given, gpus)
		}
	case more:
		n := len(g.GPUs)
		v.gpus = held
		v.reason = func(gpus string) string {
			return fmt.Sprintf("job %s was given %d GPU(s) on %s, and its processes hold more than that at once (device numbers %s)", job, n, node, gpus)
		}
	default:
		if !declared && len(g.GPUs) > 0 {
			for _, i := range a.recs {
				s.skip(undeclaredIndex, i, a.job.ID)
			}
		}
		v = slurmVerdict{covered: true}
	}
	a.done = !v.covered
	for _, i := range a.recs {
		s.verdicts[i] = v
	}
}

// disputedJob reports whether the records of the run disagree.
func (s *slurmGPU) disputedJob(j *Job) bool {
	run, seen := s.runs[j]
	return seen && run == nil
}

// judgeHolders reports a GPU that processes of two jobs hold at once, when
// neither job may share it. It needs no index: the device number names one
// GPU of the node whatever Slurm calls it.
func (s *slurmGPU) judgeHolders(gpu int, holders []*attributed) {
	if len(holders) < 2 {
		return
	}
	skew := s.ix.cfg.Skew
	var ids, tenants, starts []string
	var refs []Ref
	weak, mig, suspended := false, false, false
	given := map[int]bool{}
	clash := false
	for _, a := range holders {
		if a.done {
			return // already reported for the job that was not given it
		}
		g, run, ok := s.gres(a.job, a.node)
		// Only jobs well inside their run: around a start or an end the
		// processes of the one before may still be there.
		if !ok || g.Shared || g.MIGType || len(g.GPUs) == 0 ||
			a.t.Before(a.job.Start.Add(skew)) || a.t.After(jobEnd(a.job).Add(-skew)) {
			return
		}
		for _, x := range g.GPUs {
			clash = clash || given[x]
			given[x] = true
		}
		ids = append(ids, a.job.ID)
		tenants = append(tenants, a.job.Tenant)
		starts = append(starts, stamp(a.job.Start))
		refs = append(refs, run.ref, a.job.Ref)
		weak, mig, suspended = weak || a.weak, mig || a.mig, suspended || run.suspended
	}
	node := holders[0].node
	why := unjudgedKinds
	switch {
	case suspended:
		why = suspendedJob
	case clash:
		why = contradiction // the records give one index to two of the jobs
	case !s.confined[node]:
		why = unconstrained
	}
	if why != unjudgedKinds {
		for _, a := range holders {
			for _, i := range a.recs {
				s.skip(why, i, a.job.ID)
			}
		}
		return
	}
	slices.Sort(ids)
	slices.Sort(tenants)
	slices.Sort(starts)
	v := slurmVerdict{
		job: strings.Join(ids, ", "), tenant: strings.Join(slices.Compact(tenants), ", "), gpus: []int{gpu}, refs: refs, weak: weak, mig: mig, run: strings.Join(starts, " "),
	}
	job := v.job
	v.reason = func(gpus string) string {
		return fmt.Sprintf("jobs %s hold GPUs of their own on %s, and processes of each hold the same GPU (device number %s)", job, node, gpus)
	}
	for _, a := range holders {
		for _, i := range a.recs {
			s.verdicts[i] = v
		}
	}
}

// sharedOn reports whether the scontrol records give j shards or MPS on node.
// s is nil without scontrol input.
func (s *slurmGPU) sharedOn(j *Job, node string) bool {
	if s == nil {
		return false
	}
	g, _, ok := s.gres(j, node)
	return ok && g.Shared
}

// named reports whether the cgroup job name is j: its sacct id, or the number
// or SLUID its scontrol record gives. s is nil without scontrol input.
func (s *slurmGPU) named(j *Job, name string) bool {
	return j.ID == name || s != nil && slices.Contains(s.byRaw[name], j)
}

// judgeLoose checks GPU use that belongs to no known job against the GPUs of
// every job on the node.
func (s *slurmGPU) judgeLoose(i int) {
	ix := s.ix
	r := &ix.ds.Telemetry[i]
	process := r.Type == telemetry.TypeGPUProcess
	var gpus []int
	mig := false
	if process {
		if ok, _ := ix.hostAllowed(r); ok {
			return
		}
		gpus, mig = deviceGPUs(r)
	} else if r.NoPod && len(r.GPUMinors) == 1 && r.GPUMinors[0] >= 0 && r.GPUMinors[0] < maxGPUs {
		gpus = []int{r.GPUMinors[0]} // the driver's own number
	} else if n, err := strconv.ParseUint(r.GPU, 10, 16); err == nil && n < maxGPUs {
		gpus = []int{int(n)}
	}
	if len(gpus) == 0 {
		return
	}
	jobs := ix.slurmAt(r.Node, r.Time, r.Time)
	// With no GPU job on the node the node rule already reports a process.
	if process && !slices.ContainsFunc(jobs, func(j *Job) bool { return j.GPUs > 0 }) {
		return
	}
	mayBeDaemon := ""
	if process {
		left, onJob := s.daemon(r, gpus, jobs)
		if left {
			s.verdicts[i] = slurmVerdict{covered: true}
			return
		}
		if onJob {
			mayBeDaemon = r.Exe
		}
	}
	// A node may be written one way by the agent and another way by sacct.
	if n := ix.nodes[r.Node]; n == nil || len(n.slurm) == 0 {
		s.skip(unknownNode, i, "")
		return
	}
	if ix.ds.sacctSkipped > 0 {
		s.skip(unknownIndices, i, "") // the job that holds the GPU may be a row that was left out
		return
	}
	// A job scontrol shows and sacct does not: the sacct file may be older.
	for _, x := range s.unmatch[r.Node] {
		if !r.Time.Before(x.Start.Add(-ix.cfg.Skew)) && !slices.ContainsFunc(jobs, func(j *Job) bool { return j.ID == x.ID }) &&
			(x.End.IsZero() || !r.Time.After(x.End.Add(ix.cfg.Skew))) {
			s.skip(unknownIndices, i, "")
			return
		}
	}
	held := map[int]bool{}
	var refs []Ref
	var ids []string
	for _, j := range jobs {
		g, run, ok := s.gres(j, r.Node)
		// sacct knows that a CPU job holds no GPU when no record says so.
		// Not where shards are in use, which it does not count.
		if !ok && !j.Conflict && !s.disputedJob(j) && j.GPUs == 0 && ix.sacctHasGPU && !s.shared {
			g, run, ok = ScontrolGres{Known: true}, &slurmRun{ref: j.Ref}, true
		}
		switch {
		case j.Conflict || !ok:
			s.skip(unknownIndices, i, "")
			return
		case g.Shared || g.MIGType:
			s.skip(sharedGPU, i, "")
			return
		}
		for _, x := range g.GPUs {
			if held[x] && !oneAfterAnother(jobs) {
				s.skip(contradiction, i, "")
				return
			}
			held[x] = true
		}
		refs = append(refs, run.ref)
		ids = append(ids, j.ID)
	}
	// Where no job holds a GPU, the node rule reports the processes. It gets
	// the load too, so that both layers make one finding.
	if !process && r.NoPod && (len(jobs) == 0 || ix.sacctHasGPU) &&
		!slices.ContainsFunc(jobs, func(j *Job) bool { return j.GPUs != 0 }) && len(held) == 0 {
		s.toNode[i] = true
		return
	}
	if !s.declared[r.Node] {
		s.skip(undeclaredIndex, i, "")
		return
	}
	mig = mig && len(held) > 0
	if mig {
		s.migHeld[i] = true
	}
	var free []int
	for _, x := range gpus {
		if !held[x] {
			free = append(free, x)
		}
	}
	slices.Sort(ids)
	node, on := r.Node, strings.Join(ids, ", ")
	v := slurmVerdict{gpus: free, refs: refs, mig: mig}
	unlistedHere := !s.seen.covers(r.Time, r.Time, ix.cfg.Skew)
	switch {
	case len(free) == 0:
		if !process {
			s.verdicts[i] = slurmVerdict{covered: true} // the use of the jobs themselves
			return
		}
		// A process outside every job on the GPU of a job. A record of an
		// older agent, or a node whose cgroup paths were never recognized,
		// does not show that it is outside.
		if len(r.GPUMinors) == 0 || !s.aware[node] {
			s.skip(unrecognized, i, "")
			s.verdicts[i] = slurmVerdict{covered: true}
			return
		}
		v.gpus = gpus
		v.reason = func(g string) string {
			return fmt.Sprintf("a process in no Slurm job cgroup holds GPU %s of %s, which the job(s) on the node (%s) were given", g, node, on)
		}
	case !s.anyGPU:
		return
	case len(ids) == 0:
		v.reason = func(g string) string {
			return fmt.Sprintf("GPU %s of %s is in use, and no Slurm job in the sacct file holds the node at that time", g, node)
		}
		v.refs = ix.nearestJobs(node, r.Time)
		v.unlisted = unlistedHere
	case process && len(free) < len(gpus) && len(r.GPUMinors) > 0 && s.aware[node]:
		v.gpus = gpus
		v.reason = func(g string) string {
			return fmt.Sprintf("a process in no Slurm job cgroup holds GPU %s of %s, and the job(s) on the node (%s) were given only some of these", g, node, on)
		}
	default:
		// A process in no job cgroup is outside every job, listed or not.
		v.unlisted = unlistedHere && !(process && len(r.GPUMinors) > 0 && s.aware[node])
		v.reason = func(g string) string {
			return fmt.Sprintf("GPU %s of %s is in use outside the jobs that hold it, and none of the job(s) on the node (%s) was given it", g, node, on)
		}
	}
	if process && s.host != nil && s.host.more(r) {
		v.twice = r.Exe
	}
	v.mayBeDaemon = mayBeDaemon
	if process && s.host != nil {
		if g := s.host.blind(r); len(g) > 0 {
			v.blind, v.path = g, r.Exe
		}
	}
	s.verdicts[i] = v
}

// daemon reports whether r is of one of NVIDIA's daemons and is left out. On a
// node whose indices are declared that is only so on GPUs no job was given: on
// a job's GPU the load looks like the job's, and a path is no proof. There
// onJob says that r is at such a path since the start.
func (s *slurmGPU) daemon(r *TRec, gpus []int, jobs []*Job) (left, onJob bool) {
	if s.host == nil || !s.host.from(r) {
		return false, false
	}
	// Who was given which GPU, as far as the records say.
	held, known := map[int]bool{}, true
	var ids []string
	for _, j := range jobs {
		g, _, ok := s.gres(j, r.Node)
		known = known && (ok || j.GPUs == 0)
		for _, x := range g.GPUs {
			held[x] = true
		}
		if j.GPUs != 0 {
			ids = append(ids, j.ID)
		}
	}
	// Without declared indices a number of a record says nothing about a number
	// of scontrol.
	if !s.declared[r.Node] {
		if s.host.overGiven(r, jobs) {
			return false, false
		}
		return s.host.daemon(r, "GPU "+gpuList(gpus)+" while job(s) "+strings.Join(ids, ", ")+" hold the node"), false
	}
	var loaded []int
	for _, x := range gpus {
		switch {
		case held[x] || !known:
			return false, true
		case s.host.loaded[gpuAt{r.Node, x, r.Time.Unix()}]:
			loaded = append(loaded, x)
		}
	}
	// Load on a GPU of no job may be what a job that just ended left behind,
	// on as many GPUs as it had: on those scontrol gave it.
	had := s.host.recorded(r)
	if s.host.excess(r, "slurm", jobs, 0, 0, loaded, func(j *Job) (map[int]bool, bool) {
		g, _, ok := s.gres(j, r.Node)
		if !ok {
			return had(j)
		}
		out := map[int]bool{}
		for _, x := range g.GPUs {
			out[x] = true
		}
		return out, true
	}) {
		return false, false
	}
	return s.host.daemon(r, "GPU "+gpuList(gpus)+" of no job"), false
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

// examples names up to three of the entries, each once.
func examples(names []string) string {
	slices.Sort(names)
	return some(slices.Compact(names))
}

// report returns what the rule could not judge.
func (s *slurmGPU) report() (notes, unjudged []string) {
	d := s.ix.ds.scontrol
	if d.problem != "" {
		unjudged = append(unjudged, "an scontrol input was not used: "+d.problem)
	}
	if d.rejected > 0 {
		unjudged = append(unjudged, fmt.Sprintf("%d record(s) or line(s) of the scontrol output could not be read and were left out (%s)", d.rejected, strings.Join(d.at, ", ")))
	}
	for why, m := range s.unjudged {
		if len(m) == 0 {
			continue
		}
		var names []string
		for i, job := range m {
			name := s.ix.ds.Telemetry[i].Node
			if job != "" {
				name = "job " + job + " on " + name
			}
			names = append(names, name)
		}
		unjudged = append(unjudged, fmt.Sprintf("%d GPU record(s) %s were not judged per GPU (%s)", len(m), slurmUnjudgedText[why], examples(names)))
	}
	if len(s.migHeld) > 0 {
		unjudged = append(unjudged, fmt.Sprintf("%d GPU record(s) hold a MIG capability although scontrol gives whole GPUs there; they were judged as whole GPUs, check the node", len(s.migHeld)))
	}
	if n := len(s.running); n > 0 {
		unjudged = append(unjudged, fmt.Sprintf("%d scontrol record(s) of running jobs match no job of the sacct file, so what those jobs hold was not judged (%s; is the sacct output older, or --sacct-tz wrong?)", n, examples(s.running)))
	}
	if n := len(s.disagreed); n > 0 {
		unjudged = append(unjudged, fmt.Sprintf("%d scontrol record(s) disagree with another record of the same job and were not used (%s)", n, examples(s.disagreed)))
	}
	if n := len(s.brief); n > 0 {
		notes = append(notes, fmt.Sprintf("GPU use outside an allocation was seen but did not last --min-rounds (%d) rounds, so it is not a finding: %d record(s) (%s)", s.ix.cfg.MinRounds, n, examples(s.brief)))
	}
	if note := s.quiet.note(s.ix); note != "" {
		notes = append(notes, note)
	}
	if s.unmatchN > 0 {
		notes = append(notes, fmt.Sprintf("%d scontrol record(s) match no job of the sacct file (same id, start, user, account, nodes and GPU count) and were not used", s.unmatchN))
	}
	// A mistyped node name would switch its checks off without a word.
	for _, f := range []struct {
		flag  string
		names []string
	}{{"--gpu-constrained-nodes", s.ix.cfg.GPUConstrainedNodes}, {"--gpu-index-nodes", s.ix.cfg.GPUIndexNodes}} {
		var unknown []string
		for _, n := range f.names {
			if s.ix.nodes[n] == nil {
				unknown = append(unknown, n)
			}
		}
		if len(unknown) > 0 {
			notes = append(notes, fmt.Sprintf("%s names %d node(s) that neither the telemetry nor sacct show (%s)", f.flag, len(unknown), examples(unknown)))
		}
	}
	return notes, unjudged
}

func sortedKeys(m map[int]bool) []int {
	var out []int
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
