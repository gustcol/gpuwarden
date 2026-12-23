// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// XLR-006 compares the GPUs allocated to a tenant, averaged over the window
// of the operator's share list, with the number agreed. It counts what the
// scheduler layer says was allocated, not what was computed on: a pod's GPU
// request for as long as the inventory lists it, and the GPUs of a Slurm job
// from its start to its end.
//
// Missing records can only make the sum smaller. So a tenant over its share
// in what was read is over it, and a tenant within it is judged only when the
// records cover the whole window.

var shareRule = ruleDef{
	id: IDOverShare, scenario: "waste", title: "GPU allocation over the agreed share",
	uses: []Layer{Scheduler},
	avail: func(has func(Layer) bool) (string, string) {
		if !has(Scheduler) {
			return StatusNotEvaluated, "needs the scheduler layer to know what was allocated"
		}
		return StatusEvaluated, ""
	},
	run: ruleOverShare,
}

// tenantUse is what one tenant was allocated within the window.
type tenantUse struct {
	gpuSeconds  float64
	refs        []Ref
	first, last time.Time // of the allocation counted
	pods, jobs  bool
	unknown     []string // why the sum may be too small
}

func (u *tenantUse) add(gpus int, from, to time.Time, ref Ref) {
	if gpus <= 0 || !to.After(from) {
		return
	}
	u.gpuSeconds += float64(gpus) * to.Sub(from).Seconds()
	u.refs = append(u.refs, ref)
	if u.first.IsZero() || from.Before(u.first) {
		u.first = from
	}
	u.last = maxTime(u.last, to)
}

func (u *tenantUse) doubt(why string) {
	if !contains(u.unknown, why) {
		u.unknown = append(u.unknown, why)
	}
}

type podReq struct {
	gpus int
	uid  string
	ref  Ref
}

// podRounds returns the rounds of a node that carry the pod inventory, and how
// long each one stands for: until the next one when that is no further than a
// gap XLR-005 would report, else one interval.
func (ix *index) podRounds(n *nodeIdx) (rs []*round, steps []time.Duration, gap time.Duration) {
	for _, rd := range n.Rounds {
		if len(rd.Pods) > 0 {
			rs = append(rs, rd)
		}
	}
	gap = max(time.Duration(ix.cfg.GapFactor*float64(n.Interval)), ix.cfg.GapMin)
	for i, rd := range rs {
		step := n.Interval
		if i+1 < len(rs) {
			if d := rs[i+1].T.Sub(rd.T); d <= gap {
				step = d
			} else {
				step = min(step, d)
			}
		}
		steps = append(steps, step)
	}
	return rs, steps, gap
}

func within(from, to, t0, t1 time.Time) (time.Time, time.Time) {
	return maxTime(from, t0), minTime(to, t1)
}

func ruleOverShare(ix *index) ruleOut {
	var out ruleOut
	window := ix.cfg.Lists.Window

	// The last moment the scheduler records show. A running job is known to
	// run only up to the last time in the sacct output itself.
	var t1, horizon, earliest time.Time
	var jobs []*Job
	if ix.hasSacct {
		jobs = ix.ds.merged()
		for _, j := range jobs {
			if earliest.IsZero() || j.Start.Before(earliest) {
				earliest = j.Start
			}
			horizon = maxTime(maxTime(horizon, j.Start), j.End)
		}
		t1 = horizon
	}
	for _, name := range ix.names {
		if rs, steps, _ := ix.podRounds(ix.nodes[name]); len(rs) > 0 {
			t1 = maxTime(t1, rs[len(rs)-1].T.Add(steps[len(steps)-1]))
		}
	}
	if t1.IsZero() {
		out.unjudged = append(out.unjudged, "no pod inventory and no sacct job was read, so no share is judged")
		return out
	}
	t0 := t1.Add(-window)
	slack := window / 100

	use := map[string]*tenantUse{}
	get := func(t string) *tenantUse {
		if use[t] == nil {
			use[t] = &tenantUse{}
		}
		return use[t]
	}

	// What does not cover the window, for every tenant.
	var gaps []string

	// Pods. One name counts once per node and round, however often the input
	// repeats it; where records disagree the smaller request is taken.
	type at struct {
		node string
		unix int64
		wkey
	}
	reqs := map[at]podReq{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypePod || r.Namespace == "" || r.Pod == "" {
			continue
		}
		k := at{r.Node, r.Time.Unix(), wkey{r.Node, r.Namespace, r.Pod}}
		q := podReq{-1, r.PodUID, r.Ref}
		if r.GPURequest != nil {
			q.gpus = max(*r.GPURequest, 0)
		}
		if r.UnresolvedClaims > 0 {
			get(r.Namespace).doubt("it has pods with DRA claims that could not be resolved (see ANM-007)")
		}
		if old, ok := reqs[k]; !ok || q.gpus < old.gpus {
			reqs[k] = q
		}
	}
	var short []string
	for _, name := range ix.names {
		n := ix.nodes[name]
		rs, steps, gap := ix.podRounds(n)
		if len(rs) == 0 {
			// Without an inventory the node is covered only as a Slurm node.
			if len(n.Rounds) > 0 && !(ix.hasSacct && (len(n.slurm) > 0 || contains(ix.cfg.SlurmNodes, name))) {
				short = append(short, name+" has no pod inventory")
			}
			continue
		}
		var covered time.Duration
		for i, rd := range rs {
			if from, to := within(rd.T, rd.T.Add(steps[i]), t0, t1); to.After(from) {
				covered += to.Sub(from)
			}
			keys := make([]wkey, 0, len(rd.Pods))
			for k := range rd.Pods {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
			for _, k := range keys {
				q := reqs[at{name, rd.T.Unix(), k}]
				u := get(k.Namespace)
				if q.gpus < 0 {
					u.doubt("a pod record has no GPU request")
					continue
				}
				// A pod that the next round no longer lists may have ended
				// just after this one.
				step := steps[i]
				if i+1 >= len(rs) || reqs[at{name, rs[i+1].T.Unix(), k}].uid != q.uid || rs[i+1].Pods[k] == (Ref{}) {
					step = min(step, n.Interval)
				}
				if q.gpus > 0 {
					u.pods = true
				}
				from, to := within(rd.T, rd.T.Add(step), t0, t1)
				u.add(q.gpus, from, to, q.ref)
			}
		}
		if covered < window-max(slack, gap) {
			short = append(short, fmt.Sprintf("%s has a pod inventory for %s of it", name, dur(covered)))
		}
	}
	if len(short) > 0 {
		gaps = append(gaps, fmt.Sprintf("%d node(s) do not cover the window (%s)", len(short), some(short)))
	}

	// Slurm jobs.
	if ix.hasSacct {
		for _, j := range jobs {
			if j.Tenant == "" {
				continue
			}
			end := j.End
			if end.IsZero() {
				end = horizon
			}
			from, to := within(j.Start, end, t0, t1)
			if end.Before(t0) {
				continue
			}
			u := get(j.Tenant)
			switch {
			case j.Conflict:
				u.doubt("sacct rows of its jobs contradict each other")
			case j.GPUs < 0 || !ix.sacctHasGPU:
				u.doubt("sacct did not give the GPU count of its jobs")
			case j.GPUs > 0:
				u.jobs = true
				u.add(j.GPUs, from, to, j.Ref)
			}
		}
		if earliest.IsZero() || earliest.After(t0.Add(slack)) || horizon.Before(t1.Add(-slack)) {
			span := "no job"
			if !earliest.IsZero() {
				span = stamp(earliest) + " to " + stamp(horizon)
			}
			gaps = append(gaps, fmt.Sprintf("the sacct output shows %s, which does not span the window from %s to %s", span, stamp(t0), stamp(t1)))
		}
	}

	agreed := map[string]bool{}
	var unjudged, absent []string
	var doubts []string
	for _, s := range ix.cfg.Lists.Shares() {
		agreed[s.Tenant] = true
		u := use[s.Tenant]
		if u == nil {
			absent = append(absent, s.Tenant)
			u = &tenantUse{}
		}
		why := append(append([]string{}, gaps...), u.unknown...)
		avg := u.gpuSeconds / window.Seconds()
		if u.gpuSeconds <= s.GPUs*window.Seconds()*(1+1e-9) {
			if len(why) > 0 {
				unjudged = append(unjudged, s.Tenant)
				for _, w := range u.unknown {
					if d := s.Tenant + ": " + w; len(doubts) < 3 {
						doubts = append(doubts, d)
					}
				}
			}
			continue
		}
		f := Finding{
			Entities:     Entities{Tenant: s.Tenant},
			Window:       Window{u.first, u.last},
			DetectableAt: u.last,
			Evidence: []Evidence{ix.evidence(Scheduler, fmt.Sprintf("tenant %s was allocated %.1f GPU-hours between %s and %s, an average of %.2f GPUs over %s; the agreed share is %g",
				s.Tenant, u.gpuSeconds/3600, stamp(t0), stamp(t1), avg, dur(window), s.GPUs), u.refs)},
			Notes: []string{"this is use above what was agreed, which is not a sign of an attack"},
		}
		if u.pods && !u.jobs {
			f.Entities.Namespace = s.Tenant
		}
		if len(why) > 0 {
			f.Notes = append(f.Notes, "the average is a lower bound: "+strings.Join(why, "; "))
		}
		out.findings = append(out.findings, f)
	}
	if len(unjudged) > 0 {
		why := append(append([]string{}, gaps...), doubts...)
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d tenant(s) within their share in what was read are not judged (%s), because the records do not show all of the %s window: %s",
			len(unjudged), some(unjudged), dur(window), strings.Join(why, "; ")))
	}
	if len(absent) > 0 {
		out.notes = append(out.notes, fmt.Sprintf("no job or pod of %d tenant(s) with an agreed share (%s) is in the window; check the spelling", len(absent), some(absent)))
	}
	var none []string
	for t, u := range use {
		if !agreed[t] && u.gpuSeconds > 0 {
			none = append(none, t)
		}
	}
	if len(none) > 0 {
		sort.Strings(none)
		out.notes = append(out.notes, fmt.Sprintf("%d tenant(s) were allocated GPUs and have no agreed share (%s)", len(none), some(none)))
	}
	return out
}
