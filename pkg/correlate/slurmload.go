// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// XLR-002 on the GPU load of a Slurm node, from gpu_usage records with noPod.
//
// The load is judged for each GPU over the whole recording, whoever held it.
// Who that was is a label put on a flat stretch afterwards, so that no change
// of job, however quick, can cut the load into pieces too short to see.
//
// The owner of a round comes from the job cgroup of the processes that held
// the same device number. A tenant cannot change that cgroup.

const (
	// certainPercent is the share of the rounds of a stretch that have to name
	// an owner before the stretch is put on it. One bad round in an hour does
	// not take the name off the rest.
	certainPercent = 90
	// maxListedJobs bounds the jobs a note lists.
	maxListedJobs = 10
	// maxFlatJobs bounds the note on flat load.
	maxFlatJobs = 20
)

// loadRound is one GPU sample and who held the GPU then.
type loadRound struct {
	t    time.Time
	jobs []*Job // every job seen, whether or not the round has one owner
	why  string // why that may not be all of them, or all that held it
}

// loadHolder is what a process record says about who holds a GPU.
type loadHolder struct {
	minors []int
	unsure []int // GPUs it names only, where the agent could not check the name
	mig    bool
	skip   bool // the node's own monitoring
	job    *Job // nil when it cannot be told
}

// addSlurmLoad adds a finding for each stretch of a GPU whose load stayed high
// and flat. It names a job, or only a tenant, when nearly every round of the
// stretch says so and none says otherwise. A finding of listed flows that is
// already put on the same job or tenant takes the load into it.
func (ix *index) addSlurmLoad(out *ruleOut) {
	type at struct {
		node string
		t    int64
	}
	who := ix.attribution(ix.sacctSeen())
	// Each process record is looked up once, however many GPUs it holds.
	held, unread := map[at][]loadHolder{}, map[at]bool{}
	daemon := ix.daemons()
	for i := range ix.ds.Telemetry {
		if r := &ix.ds.Telemetry[i]; r.Type == telemetry.TypeGPUProcess {
			k := at{r.Node, r.Time.Unix()}
			held[k] = append(held[k], ix.holderOf(who, daemon, r))
		}
	}
	for i := range ix.ds.States {
		if r := &ix.ds.States[i]; procUnread(r) {
			unread[at{r.Node, r.Time.Unix()}] = true
		}
	}
	type gpuKey struct{ node, gpu string }
	type sample struct {
		usagePt
		round loadRound
	}
	series := map[gpuKey][]sample{}
	mig := 0
	recorded := map[string]bool{} // nodes with any process record
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type == telemetry.TypeGPUProcess {
			recorded[r.Node] = true
		}
		if r.Type != telemetry.TypeGPUUsage || !r.NoPod || r.Namespace != "" || r.Pod != "" {
			continue
		}
		if r.MIG {
			mig++
			continue
		}
		if r.GPUUtilPercent == nil {
			continue
		}
		k := at{r.Node, r.Time.Unix()}
		round := loadOwner(who, r, held[k], unread[k])
		key := gpuKey{r.Node, r.GPU}
		series[key] = append(series[key], sample{usagePt{T: r.Time, Util: *r.GPUUtilPercent, Has: [2]bool{true, false}, Ref: r.Ref}, round})
	}
	if mig > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d GPU sample(s) with no pod of GPUs cut into MIG instances were not judged for flat load", mig))
	}

	ix.noValue(out, "for flat load", true, func(r *TRec) bool { return !r.MIG })

	// One subject for each job on a node, and for each GPU and tenant without
	// one job.
	type subject struct {
		node, gpu string
		job       *Job
		tenant    string
	}
	sigs := map[subject][]signal{}
	gpus, rounds := map[subject][]string{}, map[subject][]loadRound{}
	keys := slices.SortedFunc(maps.Keys(series), func(a, b gpuKey) int {
		return cmp.Or(strings.Compare(a.node, b.node), strings.Compare(a.gpu, b.gpu))
	})
	for _, k := range keys {
		ss := series[k]
		slices.SortStableFunc(ss, func(a, b sample) int { return a.T.Compare(b.T) })
		pts := make([]usagePt, len(ss))
		for i, s := range ss {
			pts[i] = s.usagePt
		}
		for _, sig := range ix.steady(pts) {
			var in []loadRound
			from := sort.Search(len(ss), func(i int) bool { return !ss[i].T.Before(sig.start) })
			for i := from; i < len(ss) && !ss[i].T.After(sig.end); i++ {
				in = append(in, ss[i].round)
			}
			job, tenant := ownerOf(in)
			s := subject{node: k.node, job: job, tenant: tenant}
			if job == nil {
				s.gpu = k.gpu
			}
			sigs[s] = append(sigs[s], sig)
			rounds[s] = append(rounds[s], in...)
			if !slices.Contains(gpus[s], k.gpu) {
				gpus[s] = append(gpus[s], k.gpu)
			}
		}
	}
	id := func(s subject) string {
		if s.job == nil {
			return ""
		}
		return s.job.ID
	}
	subjects := slices.SortedFunc(maps.Keys(sigs), func(a, b subject) int {
		return cmp.Or(strings.Compare(a.node, b.node), strings.Compare(a.gpu, b.gpu), strings.Compare(id(a), id(b)), strings.Compare(a.tenant, b.tenant))
	})
	network := len(out.findings)
	// Flat load of jobs that is not a finding, by what could be checked: no
	// second sign, a listed pool contact of the node that is not tied to a
	// job, or no flow records to check.
	var alone, pool, unchecked, unrecorded []string
	beside := &standby{ix: ix, is: daemon}
	for _, s := range subjects {
		ss := sigs[s]
		slices.SortStableFunc(ss, func(a, b signal) int { return a.start.Compare(b.start) })
		for _, f := range ix.groupSignals(wkey{Node: s.node}, ss) {
			f.Entities.GPU = strings.Join(gpus[s], ",")
			f.Entities.Job, f.Entities.Tenant = id(s), s.tenant
			var in []loadRound
			for _, r := range rounds[s] {
				if !r.t.Before(f.Window.Start) && !r.t.After(f.Window.End) {
					in = append(in, r)
				}
			}
			notes := ownerNotes(in, s.job, s.tenant)
			if note := beside.note(s.node, gpus[s], f.Window.Start, f.Window.End); note != "" {
				notes = append(notes, note)
			}
			// The listed flows were put on this job or tenant by the node and
			// the time, so the two are one story.
			i := -1
			if s.tenant != "" {
				i = slices.IndexFunc(out.findings[:network], func(n Finding) bool {
					return n.Entities.Pod == "" && n.Entities.Namespace == "" && n.Entities.Node == s.node &&
						n.Entities.Job == id(s) && n.Entities.Tenant == s.tenant && (n.flows || n.listed) &&
						!n.Window.Start.After(f.Window.End.Add(ix.cfg.Skew)) && !f.Window.Start.After(n.Window.End.Add(ix.cfg.Skew))
				})
			}
			// Training at full load is flat. On a job that alone is said, not
			// found; load that is no job's stays a finding.
			if i < 0 && s.tenant != "" {
				who := "tenant " + SafeText(s.tenant)
				if s.job != nil {
					who = "job " + SafeText(s.job.ID) + " of " + who
					if s.job.GPUs == 0 {
						who += ", for which sacct shows no GPU,"
					}
				}
				f.Notes = append(f.Notes, notes...)
				out.flat = append(out.flat, f)
				line := fmt.Sprintf("%s on GPU %s of %s from %s to %s", who, SafeText(f.Entities.GPU), SafeText(s.node), stamp(f.Window.Start), stamp(f.Window.End))
				if held := beside.note(s.node, gpus[s], f.Window.Start, f.Window.End); held != "" {
					line += " (" + held + ")"
				}
				from, to := f.Window.Start.Add(-ix.cfg.Skew), f.Window.End.Add(ix.cfg.Skew)
				switch {
				case slices.ContainsFunc(out.findings[:network], func(n Finding) bool {
					// The pool's own records, not the whole finding, which may
					// hold other flows over a longer time.
					return n.flows && n.Entities.Node == s.node && n.Entities.Pod == "" && n.Entities.Job == "" &&
						slices.ContainsFunc(n.recs, func(i int) bool {
							return !ix.flows[i].Time.After(to) && !from.After(flowEnd(ix.flows[i]))
						})
				}):
					pool = append(pool, line)
				case !slices.ContainsFunc(ix.bySrc[wkey{Node: s.node}], func(i int) bool {
					return !ix.flows[i].Time.After(to) && !from.After(flowEnd(ix.flows[i]))
				}):
					unchecked = append(unchecked, line)
				default:
					alone = append(alone, line)
				}
				continue
			}
			// With no process record on the node nothing says whose the load
			// was. Where GPU jobs held the node all the while, it is said and
			// not found, unless the node shows a second sign in that time.
			if i < 0 && !recorded[s.node] && ix.gpuJobsAllAlong(s.node, in) && !slices.ContainsFunc(out.findings[:network], func(n Finding) bool {
				return ix.signOfNode(n, s.node, f.Window)
			}) {
				f.Notes = append(f.Notes, notes...)
				unrecorded = append(unrecorded, fmt.Sprintf("GPU %s of %s from %s to %s", SafeText(f.Entities.GPU), SafeText(s.node), stamp(f.Window.Start), stamp(f.Window.End)))
				continue
			}
			if i < 0 {
				f.Notes = append(f.Notes, notes...)
				out.findings = append(out.findings, f)
				continue
			}
			n := &out.findings[i]
			n.Evidence = append(n.Evidence, f.Evidence...)
			n.Notes = append(n.Notes, notes...)
			n.Entities.GPU = f.Entities.GPU
			n.Window = Window{minTime(n.Window.Start, f.Window.Start), maxTime(n.Window.End, f.Window.End)}
			n.DetectableAt = maxTime(n.DetectableAt, f.DetectableAt)
		}
	}
	say := func(lines []string, what string) {
		if len(lines) == 0 {
			return
		}
		slices.Sort(lines)
		list := strings.Join(lines[:min(len(lines), maxFlatJobs)], "; ")
		if n := len(lines) - maxFlatJobs; n > 0 {
			list += fmt.Sprintf("; and %d more", n)
		}
		out.notes = append(out.notes, fmt.Sprintf("GPU load stayed high and flat %s: %s", what, list))
	}
	say(alone, "with no second sign on the job such as contact with a listed pool, so it is not a finding")
	say(pool, "and the node also contacted a listed pool in that time; it is not known which job did, so the load is not put on one")
	say(unchecked, "and there were no flow records of the node to check for contact with a listed pool; it is not a finding")
	say(unrecorded, "while a GPU job held the node, and no process was recorded on the node, so it cannot be told which job it was or whether it was one (an agent run with --host-pid would show it); it is not a finding")
}

// mayHoldGPU reports whether j may have been given a GPU. Where no job of the
// sacct file shows one, the accounting does not record GPUs, and a count of 0
// says nothing.
func (ix *index) mayHoldGPU(j *Job) bool { return j.GPUs != 0 || !ix.sacctHasGPU }

// gpuJobsAllAlong reports whether a job with a GPU held node at the time of
// every round.
func (ix *index) gpuJobsAllAlong(node string, rounds []loadRound) bool {
	return !slices.ContainsFunc(rounds, func(r loadRound) bool {
		return !slices.ContainsFunc(ix.slurmAt(node, r.t, r.t), ix.mayHoldGPU)
	})
}

// signOfNode reports whether n, a finding from the network, is about node in w.
// Listed flows say when by their records. Regular flows to a peer on no list
// have only the window of their finding. The operator's process list needs
// process records, which such a node has none of.
func (ix *index) signOfNode(n Finding, node string, w Window) bool {
	if n.Entities.Node != node || n.Entities.Pod != "" || n.Entities.Namespace != "" {
		return false
	}
	from, to := w.Start.Add(-ix.cfg.Skew), w.End.Add(ix.cfg.Skew)
	if n.regular && !n.Window.Start.After(to) && !from.After(n.Window.End) {
		return true
	}
	return n.flows && slices.ContainsFunc(n.recs, func(i int) bool {
		return !ix.flows[i].Time.After(to) && !from.After(flowEnd(ix.flows[i]))
	})
}

// noValue says which load of GPUs with no pod could not be judged, by the rule
// utilizationGaps has for pods: a GPU whose records go on for the steady window
// without a utilization value is not judged, and shorter holes are only a note.
// With window, so is a GPU whose records are too far apart or too few to fill
// the window. A missing value is never read as an idle GPU. counts picks the
// samples.
func (ix *index) noValue(out *ruleOut, what string, window bool, counts func(*TRec) bool) {
	records, values := map[gpuID][]time.Time{}, map[gpuID][]time.Time{}
	blank := 0
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUUsage || !r.NoPod || r.Namespace != "" || r.Pod != "" || !counts(r) {
			continue
		}
		k := gpuID{r.Node, r.GPU}
		records[k] = append(records[k], r.Time)
		if r.GPUUtilPercent == nil {
			blank++
		} else {
			values[k] = append(values[k], r.Time)
		}
	}
	win := ix.cfg.SteadyWindow
	var unknown, tooFar, tooFew int
	for k, at := range records {
		slices.SortFunc(at, time.Time.Compare)
		slices.SortFunc(values[k], time.Time.Compare)
		pause := runPause
		if n := ix.nodes[k.node]; n != nil {
			pause = max(pause, 2*n.Interval)
		}
		var is [3]bool
		from := 0
		for i := 1; i <= len(at); i++ {
			if i < len(at) && at[i].Sub(at[i-1]) <= pause {
				continue
			}
			run := [2]time.Time{at[from], at[i-1]}
			own := at[from:i]
			from = i
			switch {
			case unknownFor(run, values[k]) >= win:
				is[0] = true
			case !window || run[1].Sub(run[0]) < win || ix.fullWindow(timesIn(values[k], run)):
			case ix.fullWindow(own):
				is[1] = true
			default:
				is[2] = true
			}
		}
		switch {
		case is[0]:
			unknown++
		case is[2]:
			tooFar++
		case is[1]:
			tooFew++
		}
	}
	say := func(n int, format string) {
		if n > 0 {
			out.unjudged = append(out.unjudged, fmt.Sprintf(format, n, dur(win), what))
		}
	}
	say(unknown, "%d GPU(s) with no pod have %s or more without a utilization value, so their load then was not judged %s")
	say(tooFar, "%d GPU(s) with no pod have records too far apart to judge %s of load (a collection interval over 3 minutes), so they were not judged %s")
	say(tooFew, "%d GPU(s) with no pod have too few utilization values to judge %s of load, so they were not judged %s")
	if blank > 0 && unknown == 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d GPU sample(s) with no pod have no utilization value", blank))
	}
}

// procUnread says whether a state record tells of processes the agent could
// not read in that round.
func procUnread(r *TRec) bool {
	return r.Source == telemetry.SourceProc && (r.State == telemetry.StateError || r.UnreadableProcesses > 0)
}

// holderOf reads a gpu_process record for who holds which GPU.
func (ix *index) holderOf(who *attribution, daemon func(*TRec) bool, r *TRec) loadHolder {
	minors, mig := deviceGPUs(r)
	h := loadHolder{minors: minors, mig: mig}
	if r.Match == telemetry.MatchPath {
		for _, d := range r.Devices {
			rest, ok := strings.CutPrefix(d, "/dev/nvidia")
			if n, err := strconv.ParseUint(rest, 10, 16); ok && err == nil && !slices.Contains(r.GPUMinors, int(n)) {
				h.unsure = append(h.unsure, int(n))
			}
		}
	}
	// The node's own monitoring holds the device without loading it. A job of
	// a tenant is not that, whatever its program is called.
	// NVIDIA's daemons hold every GPU, so they say nothing about whose it was.
	// Their load is not excused by that: it is judged like any other.
	if ok, _ := ix.hostAllowed(r); ok && r.SlurmJob == "" || daemon(r) {
		h.skip = true
		return h
	}
	if j, why := who.processJob(r); why == "" {
		h.job = j
	}
	return h
}

// loadOwner is who held the GPU of r in that round.
func loadOwner(who *attribution, r *TRec, procs []loadHolder, unread bool) loadRound {
	out := loadRound{t: r.Time}
	if len(r.GPUMinors) != 1 {
		out.why = "the GPU records give no device number for this GPU"
		return out
	}
	if why := who.noSacct(r.Node); why != "" {
		out.why = why
		return out
	}
	if unread {
		out.why = "the agent could not read every process"
	}
	for _, p := range procs {
		if !p.skip && slices.Contains(p.unsure, r.GPUMinors[0]) {
			out.why = cmp.Or(out.why, "a process names this GPU, and the agent could not tie the name to a device number")
			continue
		}
		if p.skip || !slices.Contains(p.minors, r.GPUMinors[0]) {
			continue
		}
		switch {
		case p.mig:
			out.why = cmp.Or(out.why, "a process that held the GPU also held a MIG instance")
		case p.job == nil:
			out.why = cmp.Or(out.why, "a process that held the GPU is in no job that can be told")
		case !slices.Contains(out.jobs, p.job):
			out.jobs = append(out.jobs, p.job)
		}
	}
	if len(out.jobs) == 0 {
		out.why = cmp.Or(out.why, "no process of a Slurm job was seen holding the GPU")
	}
	return out
}

// daemons tells the records of NVIDIA's daemons that were there from the start.
// The recording is read for that only when one of them shows.
func (ix *index) daemons() func(*TRec) bool {
	return func(r *TRec) bool {
		if _, ok := daemonOf(r); !ok {
			return false
		}
		if ix.daemonHost == nil {
			ix.daemonHost = newHostGPU(ix) // only asked, never written to
		}
		host := ix.daemonHost
		// Its path alone is not enough for one that --host-allow names: that one
		// counts as allowed.
		if allowed, _ := ix.hostAllowed(r); !allowed && host.byPath(r) {
			return true
		}
		return host.from(r)
	}
}

func jobsOf(rounds []loadRound) []*Job {
	var out []*Job
	seen := map[*Job]bool{}
	for _, r := range rounds {
		for _, j := range r.jobs {
			if !seen[j] {
				seen[j] = true
				out = append(out, j)
			}
		}
	}
	slices.SortFunc(out, func(a, b *Job) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// ownerOf names the job, with its tenant, or only the tenant, that the rounds
// of a stretch put it on.
func ownerOf(rounds []loadRound) (*Job, string) {
	jobs := jobsOf(rounds)
	if len(jobs) == 0 || jobs[0].Tenant == "" || len(tenantsOf(jobs)) != 1 {
		return nil, ""
	}
	clean := 0
	for _, r := range rounds {
		if r.why == "" && (len(jobs) > 1 || len(r.jobs) == 1) {
			clean++
		}
	}
	if clean*100 < len(rounds)*certainPercent {
		return nil, ""
	}
	if len(jobs) == 1 {
		return jobs[0], jobs[0].Tenant
	}
	return nil, jobs[0].Tenant
}

// ownerNotes says what the name of a load finding rests on, or why it has none.
func ownerNotes(rounds []loadRound, job *Job, tenant string) []string {
	var out []string
	if job != nil {
		out = append(out, "the job comes from the job cgroup of the processes that held the GPU in the same rounds")
	}
	if jobs := jobsOf(rounds); len(jobs) > 1 {
		var ids []string
		for _, j := range jobs[:min(len(jobs), maxListedJobs)] {
			ids = append(ids, j.ID)
		}
		list := strings.Join(ids, ", ")
		if n := len(jobs) - len(ids); n > 0 {
			list += fmt.Sprintf(" and %d more", n)
		}
		out = append(out, fmt.Sprintf("%d jobs held the GPU during the load (%s), so no single job is named", len(jobs), list))
	}
	bad, whys := 0, []string(nil)
	for _, r := range rounds {
		if r.why == "" {
			continue
		}
		bad++
		if !slices.Contains(whys, r.why) {
			whys = append(whys, r.why)
		}
	}
	if bad > 0 {
		slices.Sort(whys)
		note := fmt.Sprintf("in %d of %d samples who held the GPU could not be told: %s", bad, len(rounds), strings.Join(whys, "; "))
		if job == nil && tenant == "" {
			note += ", so no job or tenant is named"
		}
		out = append(out, note)
	}
	return out
}
