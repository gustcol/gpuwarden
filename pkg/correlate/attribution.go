// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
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

// name puts a finding about records of a node on the job they all belong to. A
// process must say so itself, by its job cgroup. A flow record says only its
// node and time, so it needs a node without pods and a sacct output that is
// known to list every job of that time.
func (a *attribution) name(f *Finding, node string) {
	jobs, why := a.owner(f, node)
	// A time daemon or a monitoring agent of the node makes the same regular
	// flows, and a flow record holds only a node and a time. A listed flow or
	// a process of the job has to carry the name.
	if why == "" && f.regular && !f.flows && len(f.procs) == 0 {
		what := "job "
		if len(jobs) > 1 {
			what = "jobs "
		}
		why = fmt.Sprintf("%s%s held %s in that period, but a daemon of the node makes the same regular flows", what, jobIDs(jobs), node)
	}
	// Without a process in its cgroup, only the sacct row says the job is there.
	if why == "" && len(f.procs) == 0 {
		if note := restsOnRunning("the name rests on", jobs...); note != "" {
			f.Notes = append(f.Notes, note)
		}
		a.restsOnExport(f, jobs...)
	}
	switch {
	case why != "":
		f.Notes = append(f.Notes, why+", so no job or tenant is named")
	case len(jobs) == 1:
		f.Entities.Job, f.Entities.Tenant = jobs[0].ID, jobs[0].Tenant
	default:
		f.Entities.Tenant = jobs[0].Tenant
		what := "processes"
		if f.flows || f.regular {
			what = "records"
		}
		f.Notes = append(f.Notes, fmt.Sprintf("the matching %s are in different jobs of one tenant (%s), so no job is named", what, jobIDs(jobs)))
	}
}

// owner returns the job that the records of a finding belong to, or several
// jobs when they are all of one tenant, or why neither can be told.
func (a *attribution) owner(f *Finding, node string) ([]*Job, string) {
	if why := a.noSacct(node); why != "" {
		return nil, why
	}
	var jobs []*Job
	for _, r := range f.procs {
		j, why := a.processJob(r)
		if why != "" {
			return nil, why
		}
		if !slices.Contains(jobs, j) {
			jobs = append(jobs, j)
		}
	}
	if len(jobs) > 1 && (len(tenantsOf(jobs)) != 1 || jobs[0].Tenant == "") {
		return nil, fmt.Sprintf("the matching processes are in different jobs (%s)", jobIDs(jobs))
	}
	if !f.flows && !f.regular {
		if jobs == nil {
			return nil, "no record says which job this is"
		}
		return jobs, ""
	}
	// The one job that holds all the flow records also held the node when the
	// processes ran, so it is the job of the processes too.
	to := maxTime(f.Window.End, f.heldTo)
	j, why := a.flowJob(node, f.Window.Start, to, "matching records")
	if why == "" {
		return []*Job{j}, ""
	}
	if js := a.oneTenant(node, f, to); js != nil && (jobs == nil || jobs[0].Tenant == js[0].Tenant) {
		return js, ""
	}
	if len(jobs) > 1 {
		why = fmt.Sprintf("the matching processes are in different jobs (%s)", jobIDs(jobs))
	}
	return nil, why
}

// oneTenant returns the jobs of a finding whose flow records lie in jobs of
// one tenant that followed one another, each record inside one of them, or
// nil. No job of another tenant may hold the node at any time of the finding.
func (a *attribution) oneTenant(node string, f *Finding, to time.Time) []*Job {
	ix := a.ix
	// GPU records between two jobs say nothing about whose they are.
	if f.Entities.GPU != "" || a.sacctAlone(node, f.Window.Start, to, "records") != "" {
		return nil
	}
	js := ix.slurmAt(node, f.Window.Start, to)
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
	if a.gpu == nil {
		a.gpu = newSlurmGPU(a.ix)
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
