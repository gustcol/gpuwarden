// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A wrong name blames a tenant for another's work. A finding about records of
// a node names a Slurm job and tenant only when nothing leaves room for
// another owner; in every other case it stays, names none and says why.

// attribution is what naming the findings of one rule needs.
type attribution struct {
	ix     *index
	seen   sacctSeen
	gpu    *slurmGPU       // made when a process has to be placed
	podsOn map[string]bool // nodes that run pods
}

func (ix *index) attribution(seen sacctSeen) *attribution {
	a := &attribution{ix: ix, seen: seen, podsOn: map[string]bool{}}
	for name, n := range ix.nodes {
		if n.PodRounds > 0 {
			a.podsOn[name] = true
		}
	}
	for k := range ix.bySrc {
		if k.Pod != "" {
			a.podsOn[k.Node] = true
		}
	}
	return a
}

// name puts a finding about records of a node on the job they belong to. Only
// the records that carry the name are judged: processes, which say by their job
// cgroup which job they are in, and listed flows, which say only their node and
// time and so need a node without pods and a sacct output that is known to list
// every job of that time. A time daemon or a monitoring agent of the node makes
// the same regular flows as a miner, so those carry no name and take none away.
// What a named finding shows next to the name comes from the records that carry
// it.
func (a *attribution) name(f *Finding, node string) {
	jobs, unattributed, why := a.owner(f, node)
	onFlows := f.flows && unattributed == ""
	// Without a process in its cgroup, only the sacct row says the job is there.
	if why == "" && len(f.procs) == 0 {
		if note := restsOnRunning("the name rests on", jobs...); note != "" {
			f.Notes = append(f.Notes, note)
		}
		a.restsOnExport(f, jobs...)
	}
	if why != "" {
		f.Notes = append(f.Notes, why+", so no job or tenant is named")
		return
	}
	f.Entities.Tenant = jobs[0].Tenant
	if len(jobs) == 1 {
		f.Entities.Job = jobs[0].ID
	} else {
		what := "processes"
		if onFlows {
			what = "records"
		}
		f.Notes = append(f.Notes, fmt.Sprintf("the matching %s are in different jobs of one tenant (%s), so no job is named", what, jobIDs(jobs)))
	}
	// A peer of other flows may be another job's, or a daemon's.
	f.Entities.Peer = ""
	if onFlows {
		f.Entities.Peer = f.listedPeer
	}
	if f.regular || unattributed != "" {
		f.Notes = append(f.Notes, a.restsOnNote(f, onFlows, unattributed))
		f.besideRegular = f.regular
	}
}

// restsOnNote says which records of a finding its name rests on and what time
// they span, which the window of the finding can exceed by days.
func (a *attribution) restsOnNote(f *Finding, onFlows bool, unattributed string) string {
	var on []string
	var from, to time.Time
	add := func(start, end time.Time) {
		if from.IsZero() || start.Before(from) {
			from = start
		}
		to = maxTime(to, end)
	}
	if onFlows {
		on = append(on, "listed records")
		for _, i := range f.recs {
			add(a.ix.flows[i].Time, flowEnd(a.ix.flows[i]))
		}
	}
	if len(f.procs) > 0 {
		on = append(on, "matching process records")
		for _, r := range f.procs {
			add(r.Time, r.Time)
		}
	}
	note := fmt.Sprintf("the name rests on the %s, from %s to %s", strings.Join(on, " and the "), stamp(from), stamp(to))
	if unattributed != "" {
		note += "; the listed flows are not attributed (" + unattributed + ")"
	}
	if f.regular {
		note += "; the regular flows in this finding may come from the node itself or from another job"
	}
	return note
}

// owner returns the job that the records carrying the name of a finding belong
// to, or several jobs when they are all of one tenant, or why neither can be
// told. unattributed says why the listed flows are not among those records,
// when processes name the finding without them.
func (a *attribution) owner(f *Finding, node string) (owners []*Job, unattributed, why string) {
	if why := a.noSacct(node); why != "" {
		return nil, "", why
	}
	var jobs []*Job
	for _, r := range f.procs {
		j, why := a.processJob(r)
		if why != "" {
			return nil, "", why
		}
		if !slices.Contains(jobs, j) {
			jobs = append(jobs, j)
		}
	}
	if len(jobs) > 1 && (len(tenantsOf(jobs)) != 1 || jobs[0].Tenant == "") {
		return nil, "", fmt.Sprintf("the matching processes are in different jobs (%s)", jobIDs(jobs))
	}
	if !f.flows {
		switch {
		case jobs != nil:
			return jobs, "", ""
		case f.regular:
			return nil, "", a.regularOnly(f, node)
		}
		return nil, "", "no record says which job this is"
	}
	listed, why := a.listedOwner(f, node)
	switch {
	case why != "" && jobs == nil:
		return nil, "", why
	case why != "":
		// The cgroup proves the processes on its own. Flows that nothing can
		// place do not contradict it; a flow that is not their jobs' does.
		if other := a.elsewhere(f, node, jobs); other != "" {
			return nil, "", fmt.Sprintf("the matching process records are in %s and a listed record %s", jobList(jobs), other)
		}
		return jobs, why, ""
	case jobs == nil:
		return listed, "", ""
	}
	// Both carry a name, so they have to agree on it.
	all, common := slices.Clone(listed), false
	for _, j := range jobs {
		if slices.Contains(listed, j) {
			common = true
		} else {
			all = append(all, j)
		}
	}
	if !common || len(all) > 1 && (len(tenantsOf(all)) != 1 || all[0].Tenant == "") {
		return nil, "", fmt.Sprintf("the matching process records are in %s and the listed records in %s", jobList(jobs), jobList(listed))
	}
	return all, "", ""
}

// elsewhere says where a listed flow record of a finding was that cannot be of
// jobs, or returns "". The sacct output has to speak for the whole record, and
// none of jobs may be among those that held the node then, whether one job did,
// several or none. slurmAt allows for the clock skew at both ends.
func (a *attribution) elsewhere(f *Finding, node string, jobs []*Job) string {
	for _, i := range f.recs {
		r := a.ix.flows[i]
		if a.sacctAlone(node, r.Time, flowEnd(r), "matching records") != "" {
			continue
		}
		holders := a.ix.slurmAt(node, r.Time, flowEnd(r))
		switch {
		case slices.ContainsFunc(holders, func(j *Job) bool { return slices.Contains(jobs, j) }):
		case len(holders) == 0:
			return fmt.Sprintf("of %s in no job of the sacct file", stamp(r.Time))
		default:
			return "in " + jobList(holders)
		}
	}
	return ""
}

func jobList(jobs []*Job) string {
	if len(jobs) > 1 {
		return "jobs " + jobIDs(jobs)
	}
	return "job " + jobIDs(jobs)
}

// regularOnly says why a finding with regular flows and nothing else that
// matched names nobody, with the job that held the node when that can be told.
func (a *attribution) regularOnly(f *Finding, node string) string {
	const what = "matching records"
	if why := a.sacctAlone(node, f.Window.Start, f.Window.End, what); why != "" {
		return why
	}
	js := a.ix.slurmAt(node, f.Window.Start, f.Window.End)
	if len(js) == 0 {
		return fmt.Sprintf("no Slurm job in the sacct file holds %s during the %s", node, what)
	}
	return fmt.Sprintf("%s held %s in that period, but a daemon of the node makes the same regular flows", jobList(js), node)
}

// listedOwner is the job that holds every listed flow record of a finding to
// its end, or the jobs of one tenant that followed one another and hold them,
// or why neither can be told.
func (a *attribution) listedOwner(f *Finding, node string) ([]*Job, string) {
	var from, to time.Time
	for n, i := range f.recs {
		r := a.ix.flows[i]
		if n == 0 || r.Time.Before(from) {
			from = r.Time
		}
		to = maxTime(to, flowEnd(r))
	}
	j, why := a.flowJob(node, from, to, "matching records")
	if why == "" {
		return []*Job{j}, ""
	}
	if js := a.oneTenant(node, f, from, to); js != nil {
		return js, ""
	}
	return nil, why
}

// oneTenant returns the jobs of a finding whose listed flow records lie in jobs
// of one tenant that followed one another, each record inside one of them, or
// nil. No job of another tenant may hold the node at any time between the first
// of those records and the last.
func (a *attribution) oneTenant(node string, f *Finding, from, to time.Time) []*Job {
	ix := a.ix
	if a.sacctAlone(node, from, to, "records") != "" {
		return nil
	}
	js := ix.slurmAt(node, from, to)
	if len(js) < 2 || len(tenantsOf(js)) != 1 || js[0].Tenant == "" || slices.ContainsFunc(js, func(j *Job) bool { return j.Conflict }) {
		return nil
	}
	slices.SortFunc(js, func(x, y *Job) int { return x.Start.Compare(y.Start) })
	for i := 1; i < len(js); i++ {
		if js[i].Start.Before(a.seen.until(js[i-1]).Add(-ix.cfg.Skew)) {
			return nil // side by side, not one after the other
		}
	}
	for _, i := range f.recs {
		r := ix.flows[i]
		if !slices.ContainsFunc(js, func(j *Job) bool {
			return !r.Time.Before(j.Start.Add(-ix.cfg.Skew)) && !flowEnd(r).After(a.seen.until(j).Add(ix.cfg.Skew))
		}) {
			return nil
		}
	}
	return js
}

// noSacct says why the sacct output as a whole cannot name the job of a node.
func (a *attribution) noSacct(node string) string {
	switch {
	case a.ix.ds.refused != nil:
		return "no job of the sacct output says who held " + node + " (" + a.ix.ds.refused.Error() + ")"
	case !a.ix.hasSacct:
		return "there is no sacct output to say which job held " + node
	case a.ix.ds.sacctSkipped > 0:
		return "rows of the sacct output could not be read, so another job may have held " + node
	}
	return ""
}

// nameFlows is name for a finding that rests on flow records only, which span
// from to to. what says which records they are.
func (a *attribution) nameFlows(f *Finding, node string, from, to time.Time, what string) {
	why := a.noSacct(node)
	var j *Job
	if why == "" {
		j, why = a.flowJob(node, from, to, what)
	}
	if why != "" {
		f.Notes = append(f.Notes, why+", so no job or tenant is named")
		return
	}
	f.Entities.Job, f.Entities.Tenant = j.ID, j.Tenant
	if note := restsOnRunning("the name rests on", j); note != "" {
		f.Notes = append(f.Notes, note)
	}
	a.restsOnExport(f, j)
}

// restsOnExport says, next to a name that sacct alone gave, when the exports
// were saved that it was read from.
func (a *attribution) restsOnExport(f *Finding, jobs ...*Job) {
	for _, j := range jobs {
		e, ok := a.ix.ds.exported[j.Ref.Src]
		if ok && !slices.Contains(f.Notes, e.savedNote()) {
			f.Notes = append(f.Notes, e.savedNote())
		}
	}
}

func (a *attribution) processJob(r *TRec) (*Job, string) {
	if r.Cgroup == telemetry.CgroupKubepods || r.PodUID != "" {
		return nil, "a matching process runs in a pod cgroup that the pod inventory does not resolve"
	}
	if r.Cgroup == telemetry.CgroupUnjudged {
		return nil, "a matching process has a cgroup that names a pod where no kubelet puts pods, so it is not known whose it is"
	}
	if a.gpu == nil {
		a.gpu = newSlurmGPU(a.ix, nil)
	}
	// The counts jobOf keeps in this instance are not reported.
	j, weak, ok, _ := a.gpu.jobOf(0, r)
	if !ok || weak {
		return nil, "the job cgroup of a matching process does not put it in one job of the sacct file"
	}
	return j, ""
}

// flowJob is the job that sent or received what the flow records of a node
// show between from and to, or why that cannot be told.
func (a *attribution) flowJob(node string, from, to time.Time, what string) (*Job, string) {
	ix := a.ix
	if why := a.sacctAlone(node, from, to, what); why != "" {
		return nil, why
	}
	js := ix.slurmAt(node, from, to)
	switch {
	case len(js) == 0:
		return nil, fmt.Sprintf("no Slurm job in the sacct file holds %s during the %s", node, what)
	case len(js) > 1 || js[0].Conflict || from.Before(js[0].Start.Add(-ix.cfg.Skew)) || to.After(a.seen.until(js[0]).Add(ix.cfg.Skew)):
		return nil, fmt.Sprintf("the %s do not all fall inside one job on %s (%s): they begin at %s and a record runs on until %s", what, node, jobIDs(js), stamp(from), stamp(to))
	}
	return js[0], ""
}

// restsOnRunning says that something rests on jobs sacct shows as running, or
// returns "". A job that is gone and was never closed looks the same.
func restsOnRunning(what string, jobs ...*Job) string {
	for _, j := range jobs {
		if j.End.IsZero() {
			return fmt.Sprintf("%s job %s, shown as running since %s; if that job is gone, sacctmgr show runawayjobs lists it", what, j.ID, stamp(j.Start))
		}
	}
	return ""
}

// sacctAlone says why the sacct output, with no record that names a job,
// cannot say whose a flow record of a node is.
func (a *attribution) sacctAlone(node string, from, to time.Time, what string) string {
	switch {
	case a.podsOn[node]:
		return node + " also runs pods, and a flow record without a pod may be one of theirs (host network)"
	case len(a.seen.stated) == 0:
		return "the sacct output does not say which period it lists (give it with --sacct-span), so a job may be missing from it"
	case a.seen.hidden:
		return unproven
	case !a.seen.covers(from, to, a.ix.cfg.Skew):
		return fmt.Sprintf("the stated period of the sacct output does not cover the %s", what)
	}
	return ""
}

// flowEndOwner says why one end of a cluster flow, a node without a pod, may
// not belong to the jobs that hold it when the record starts, all of one
// tenant or not. It is empty when it does.
func (a *attribution) flowEndOwner(node string, atStart []*Job, from, to time.Time) string {
	const records = "flow records"
	if a.ix.ds.sacctSkipped > 0 {
		return a.noSacct(node)
	}
	if why := a.sacctAlone(node, from, to, records); why != "" {
		return why
	}
	outside := len(a.ix.slurmAt(node, from, to)) != len(atStart)
	for _, j := range atStart {
		outside = outside || to.After(a.seen.until(j).Add(a.ix.cfg.Skew))
	}
	if outside {
		return fmt.Sprintf("the %s of %s do not all fall inside what held it when they start", records, node)
	}
	return ""
}
