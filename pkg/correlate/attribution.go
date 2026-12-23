// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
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
	j, why := a.owner(f, node)
	if why != "" {
		f.Notes = append(f.Notes, why+", so no job or tenant is named")
		return
	}
	f.Entities.Job, f.Entities.Tenant = j.ID, j.Tenant
}

func (a *attribution) owner(f *Finding, node string) (*Job, string) {
	ix := a.ix
	switch {
	case !ix.hasSacct:
		return nil, "there is no sacct output to say which job held " + node
	case ix.ds.sacctSkipped > 0:
		return nil, "rows of the sacct output could not be read, so another job may have held " + node
	}
	var job *Job
	for _, r := range f.procs {
		j, why := a.processJob(r)
		if why != "" {
			return nil, why
		}
		if job != nil && job != j {
			return nil, fmt.Sprintf("the matching processes are in different jobs (%s)", jobIDs([]*Job{job, j}))
		}
		job = j
	}
	if !f.flows {
		if job == nil {
			return nil, "no record says which job this is"
		}
		return job, ""
	}
	j, why := a.flowJob(node, f.Window.Start, f.Window.End, "matching records")
	switch {
	case why != "":
		return nil, why
	case job != nil && job != j:
		return nil, fmt.Sprintf("the matching processes and flows point to different jobs (%s)", jobIDs([]*Job{job, j}))
	}
	return j, ""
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
	if a.podsOn[node] {
		return nil, node + " also runs pods, and a flow record without a pod may be one of theirs (host network)"
	}
	if len(a.seen.stated) == 0 {
		return nil, "the sacct output does not say which period it lists (give it with --sacct-span), so a job may be missing from it"
	}
	if !a.seen.covers(from, to, ix.cfg.Skew) {
		return nil, fmt.Sprintf("the stated period of the sacct output does not cover the %s", what)
	}
	js := ix.slurmAt(node, from, to)
	switch {
	case len(js) == 0:
		return nil, fmt.Sprintf("no Slurm job in the sacct file holds %s during the %s", node, what)
	case len(js) > 1 || js[0].Conflict || from.Before(js[0].Start.Add(-ix.cfg.Skew)) || to.After(a.seen.until(js[0]).Add(ix.cfg.Skew)):
		return nil, fmt.Sprintf("the %s do not all fall inside one job on %s (%s)", what, node, jobIDs(js))
	}
	return js[0], ""
}
