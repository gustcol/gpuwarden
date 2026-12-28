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
	// Flows that carry the name on their own have to prove it. Next to
	// processes they only have to agree with them.
	listed, edge, why := a.listedOwner(f, node, jobs == nil)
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
		if edge != "" {
			f.Notes = append(f.Notes, edge)
		}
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
	if edge != "" {
		f.Notes = append(f.Notes, edge)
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
// or why neither can be told. With prove, the records also have to show that a
// job made them: every peer needs a record that begins inside it. Where another
// job could have made one of them, that record has to begin more than the
// margin inside (besideOthers). Such a job is one of the file that the record
// fits, or one the file does not list, beyond an end of a stated period. edge
// says what a named finding cannot rule out.
func (a *attribution) listedOwner(f *Finding, node string, prove bool) (owners []*Job, edge, why string) {
	var from, to time.Time
	for n, i := range f.recs {
		r := a.ix.flows[i]
		if n == 0 || r.Time.Before(from) {
			from = r.Time
		}
		to = maxTime(to, flowEnd(r))
	}
	j, why := a.flowJob(node, from, to, "matching records")
	// What can't be seen: a job beyond an end of a stated period, or one that
	// only the fraction of a second sacct cuts off keeps from fitting.
	open := prove && slices.ContainsFunc(f.recs, func(i int) bool { return a.seen.depth(a.ix.flows[i].Time) <= a.margin() })
	cut := prove && len(a.ix.slurmAt(node, from.Add(-time.Second), to.Add(time.Second))) > 1
	if why == "" && (open || cut) {
		if owner, edge := a.besideOthers(node, f, from, to); owner != nil {
			return []*Job{owner}, edge, ""
		}
		return nil, "", fmt.Sprintf("another job may have made some of the matching records, and not every peer has one that begins more than %s inside job %s and the stated period", a.margin(), j.ID)
	}
	if why == "" {
		// No other job fits a record, so none can have made it. What is left is
		// that no job did.
		switch skew := a.ix.cfg.Skew; {
		case !prove || a.proves(f, a.margin(), j):
			return []*Job{j}, "", ""
		case a.proves(f, 0, j):
			return []*Job{j}, fmt.Sprintf("a peer was contacted only within %s of the start or end of job %s; a clock difference could put that outside any job", skew, j.ID), ""
		}
		why = fmt.Sprintf("the matching records may be of the time before or after job %s: not every peer has one that begins inside it", j.ID)
	}
	if j, edge := a.besideOthers(node, f, from, to); j != nil {
		return []*Job{j}, edge, ""
	}
	js := a.oneTenant(node, f, from, to)
	if js != nil && prove && len(tenantsOf(a.ix.slurmAt(node, from.Add(-time.Second), to.Add(time.Second)))) > 1 {
		js = nil
	}
	if js != nil {
		switch skew := a.ix.cfg.Skew; {
		case !prove:
			return js, "", ""
		case a.proves(f, a.margin(), js...):
			return js, a.beyond(f, js), ""
		case !open && a.proves(f, 0, js...):
			return js, fmt.Sprintf("a peer was contacted only within %s of the start or end of a job (%s); a clock difference could put that outside any job", skew, jobList(js)), ""
		}
	}
	return nil, "", why
}

// margin is how far inside a job and a stated period a record has to begin so
// that no clock error within the skew gives it to another: the skew, and the
// second that sacct cuts off its times.
func (a *attribution) margin() time.Duration { return a.ix.cfg.Skew + time.Second }

// depth is how far t lies inside the stated period that holds it. It is
// negative outside every period.
func (s sacctSeen) depth(t time.Time) time.Duration {
	for _, w := range s.stated {
		if !t.Before(w.Start) && !t.After(w.End) {
			return min(t.Sub(w.Start), w.End.Sub(t))
		}
	}
	return -1
}

// proves reports whether every peer of the listed flow records of a finding has
// a record that begins inside one of jobs, more than margin from its start and
// end and, with a margin, from the ends of the stated period.
func (a *attribution) proves(f *Finding, margin time.Duration, jobs ...*Job) bool {
	type peer struct {
		name string
		port int
	}
	proven := map[peer]bool{}
	for _, i := range f.recs {
		r := a.ix.flows[i]
		p := peer{r.Peer, r.PeerPort}
		proven[p] = proven[p] || slices.ContainsFunc(jobs, func(j *Job) bool { return a.within(r, margin, j) })
	}
	for _, ok := range proven {
		if !ok {
			return false
		}
	}
	return true
}

// within reports whether r begins inside j, more than margin from its ends.
func (a *attribution) within(r Flow, margin time.Duration, j *Job) bool {
	depth := min(r.Time.Sub(j.Start), a.seen.until(j).Sub(r.Time))
	if margin == 0 {
		return depth >= 0
	}
	return min(depth, a.seen.depth(r.Time)) > margin
}

// fits reports whether r lies inside j, allowing for the clock skew.
func (a *attribution) fits(r Flow, j *Job) bool {
	return !r.Time.Before(j.Start.Add(-a.ix.cfg.Skew)) && !flowEnd(r).After(a.seen.until(j).Add(a.ix.cfg.Skew))
}

// besideOthers returns the job of the listed flow records of a finding when
// another job may have made some of them: the other jobs of that time ended
// before it started or started after it ended, every record fits the job, and
// every peer needs one that begins more than the margin inside it.
func (a *attribution) besideOthers(node string, f *Finding, from, to time.Time) (*Job, string) {
	ix := a.ix
	if a.sacctAlone(node, from, to, "records") != "" {
		return nil, ""
	}
	// The same second as below: a job that only it brings in can have run
	// beside the others.
	js := ix.slurmAt(node, from.Add(-time.Second), to.Add(time.Second))
	for _, owner := range js {
		if owner.Conflict || !a.proves(f, a.margin(), owner) ||
			slices.ContainsFunc(f.recs, func(i int) bool { return !a.fits(ix.flows[i], owner) }) ||
			slices.ContainsFunc(js, func(j *Job) bool {
				return j != owner && (j.Conflict || j.Start.Before(a.seen.until(owner)) && a.seen.until(j).After(owner.Start))
			}) {
			continue
		}
		// The records that prove the name are not among the doubtful ones.
		near, ends, others := 0, false, []string(nil)
		for _, i := range f.recs {
			r := ix.flows[i]
			if a.within(r, a.margin(), owner) {
				continue
			}
			doubt := a.seen.depth(r.Time) <= a.margin()
			ends = ends || doubt
			for _, j := range ix.slurmAt(node, r.Time.Add(-time.Second), flowEnd(r).Add(time.Second)) {
				if j == owner {
					continue
				}
				doubt = true
				name := "job " + j.ID
				if j.ID == owner.ID {
					name = "another run of " + name
				}
				if !slices.Contains(others, name) {
					others = append(others, name)
				}
			}
			if doubt {
				near++
			}
		}
		if near == 0 {
			return owner, ""
		}
		if ends {
			others = append(others, "a job the sacct output does not list, beyond the stated period")
		}
		return owner, fmt.Sprintf("%d of the %d matching records may be of %s; the name rests on the others", near, len(f.recs), strings.Join(others, " or "))
	}
	return nil, ""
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
		if !slices.ContainsFunc(js, func(j *Job) bool { return a.fits(r, j) }) {
			return nil
		}
	}
	return js
}

// beyond says how many records of a finding named after a tenant may be of a
// job that the sacct output does not list, past an end of a stated period, or
// returns "".
func (a *attribution) beyond(f *Finding, jobs []*Job) string {
	near := 0
	for _, i := range f.recs {
		r := a.ix.flows[i]
		if a.seen.depth(r.Time) <= a.margin() && !slices.ContainsFunc(jobs, func(j *Job) bool { return a.within(r, a.margin(), j) }) {
			near++
		}
	}
	if near == 0 {
		return ""
	}
	return fmt.Sprintf("%d of the %d matching records may be of a job the sacct output does not list, beyond the stated period; the name rests on the others", near, len(f.recs))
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
