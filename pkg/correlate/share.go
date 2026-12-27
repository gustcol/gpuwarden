// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"cmp"
	"fmt"
	"math"
	"slices"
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

// maxUnshared is how many tenants a note on the shares names.
const maxUnshared = 50

// named joins up to maxUnshared entries and counts the rest.
func named(all []string) string {
	s := strings.Join(all[:min(len(all), maxUnshared)], ", ")
	if len(all) > maxUnshared {
		s += fmt.Sprintf(" and %d more", len(all)-maxUnshared)
	}
	return s
}

// overPlainShare names a tenant that is above its share without the margin in
// one of the windows, with its average, or returns "". A gap in the records
// can only make the average smaller, so it is then a lower bound.
func overPlainShare(tenant string, gpus float64, window time.Duration, ends []*allocation) string {
	used, gap := 0.0, false
	for _, e := range ends {
		if u := e.use[tenant]; u != nil && u.gpuSeconds > used {
			used, gap = u.gpuSeconds, len(e.gaps)+len(u.unknown) > 0
		}
	}
	if used <= gpus*window.Seconds()*(1+1e-9) {
		return ""
	}
	least := ""
	if gap {
		least = "at least "
	}
	return fmt.Sprintf("%s: %s%.2f against a share of %g", tenant, least, used/window.Seconds(), gpus)
}

// tenantUse is what one tenant was allocated within the window.
type tenantUse struct {
	gpuSeconds  float64
	refs        []Ref
	first, last time.Time // of the allocation counted
	pods, jobs  bool
	unknown     []string // why the sum may be too small
	disputed    bool     // contradicting GPU requests were noted

	// What rests on jobs sacct shows as running, part of gpuSeconds.
	runSeconds float64
	runJobs    int
	runSince   time.Time // the earliest of their starts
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
	gpus  int
	other int // a different request of the same round, -1 for none
	uid   string
	ref   Ref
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
	gap = min(max(time.Duration(ix.cfg.GapFactor*float64(n.Interval)), ix.cfg.GapMin), maxBridge)
	for i, rd := range rs {
		step := min(n.Interval, maxBridge)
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

// allocation is what every tenant was allocated in the window that ends at t1,
// and what of that window the records do not show.
type allocation struct {
	t0, t1 time.Time
	use    map[string]*tenantUse
	gaps   []string // what does not cover the window, for every tenant
}

func (a *allocation) get(t string) *tenantUse {
	if a.use[t] == nil {
		a.use[t] = &tenantUse{}
	}
	return a.use[t]
}

type roundPod struct {
	node string
	unix int64
	wkey
}

// podRequests reads the request of every pod in every round. One name counts
// once per node and round, however often the input repeats it; where records
// disagree the smaller request is taken and the difference is kept.
func (ix *index) podRequests() (reqs map[roundPod]podReq, claims []string) {
	reqs = map[roundPod]podReq{}
	claiming := map[string]bool{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypePod || r.Namespace == "" || r.Pod == "" {
			continue
		}
		k := roundPod{r.Node, r.Time.Unix(), wkey{r.Node, r.Namespace, r.Pod}}
		q := podReq{gpus: -1, other: -1, uid: r.PodUID, ref: r.Ref}
		if r.GPURequest != nil {
			q.gpus = max(*r.GPURequest, 0)
		}
		if r.UnresolvedClaims > 0 && !claiming[r.Namespace] {
			claiming[r.Namespace] = true
			claims = append(claims, r.Namespace)
		}
		old, ok := reqs[k]
		if !ok {
			reqs[k] = q
			continue
		}
		low, high := q, old
		if old.gpus < q.gpus {
			low, high = old, q
		}
		low.other = max(low.other, high.other)
		if low.gpus >= 0 && high.gpus > low.gpus {
			low.other = max(low.other, high.gpus)
		}
		reqs[k] = low
	}
	return reqs, claims
}

func (ix *index) allocated(t1 time.Time, seen sacctSeen, reqs map[roundPod]podReq, claims []string) *allocation {
	window := ix.cfg.Lists.Window
	a := &allocation{t0: t1.Add(-window), t1: t1, use: map[string]*tenantUse{}}
	for _, t := range claims {
		a.get(t).doubt("it has pods with DRA claims that could not be resolved (see ANM-007)")
	}
	ix.addPods(a, reqs)
	ix.addFlowPods(a)
	if ix.hasSacct {
		ix.addJobs(a, seen)
	}
	return a
}

func (ix *index) addPods(a *allocation, reqs map[roundPod]podReq) {
	window := ix.cfg.Lists.Window
	var short, undeclared []string
	slurm := map[string]bool{}
	for _, name := range ix.cfg.SlurmNodes {
		slurm[name] = true
	}
	for _, name := range ix.names {
		n := ix.nodes[name]
		rs, steps, gap := ix.podRounds(n)
		if len(rs) == 0 {
			// Without an inventory a node is covered only when the operator
			// declares it a Slurm node. That a job ran there does not show
			// that no pod did.
			seenInTelemetry := len(n.Rounds) > 0 || (len(ix.ds.Telemetry) > 0 && len(n.slurm) > 0)
			switch {
			case !seenInTelemetry:
			case !slurm[name]:
				undeclared = append(undeclared, name)
			case !ix.hasSacct:
				short = append(short, name+" is a Slurm node and there is no sacct output")
			}
			continue
		}
		var covered time.Duration
		for i, rd := range rs {
			// A cut list counts what it has and covers no time.
			if from, to := within(rd.T, rd.T.Add(steps[i]), a.t0, a.t1); to.After(from) && !rd.Cut {
				covered += to.Sub(from)
			}
			keys := make([]wkey, 0, len(rd.Pods))
			for k := range rd.Pods {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
			for _, k := range keys {
				q := reqs[roundPod{name, rd.T.Unix(), k}]
				u := a.get(k.Namespace)
				if q.gpus < 0 {
					u.doubt("a pod record has no GPU request")
					continue
				}
				// A pod that the next round no longer lists may have ended
				// just after this one.
				step := steps[i]
				if i+1 >= len(rs) || rs[i+1].Pods[k] == (Ref{}) || reqs[roundPod{name, rs[i+1].T.Unix(), k}].uid != q.uid {
					step = min(step, n.Interval)
				}
				if q.gpus > 0 {
					u.pods = true
				}
				from, to := within(rd.T, rd.T.Add(step), a.t0, a.t1)
				if q.other >= 0 && to.After(from) && !u.disputed {
					u.disputed = true
					u.doubt(fmt.Sprintf("records of pod %s/%s give %d and %d GPUs in one round; %d is counted", k.Namespace, k.Pod, q.other, q.gpus, q.gpus))
				}
				u.add(q.gpus, from, to, q.ref)
			}
		}
		// The tolerance never grows past a small part of the window.
		tolerance := min(max(window/100, gap), window/20)
		if covered == 0 || covered < window-tolerance {
			short = append(short, fmt.Sprintf("%s has a pod inventory for %s of it", name, dur(covered)))
		}
	}
	if len(short) > 0 {
		a.gaps = append(a.gaps, fmt.Sprintf("%d node(s) do not cover the window (%s)", len(short), some(short)))
	}
	if len(undeclared) > 0 {
		a.gaps = append(a.gaps, fmt.Sprintf("%d node(s) have no pod inventory and are not declared as Slurm nodes (%s); if no pod with a GPU can run there, declare them with --slurm-nodes", len(undeclared), some(undeclared)))
	}
}

// addFlowPods notes the nodes that only flow records show pods on. What
// those pods were given is nowhere to be read.
func (ix *index) addFlowPods(a *allocation) {
	platform := map[string]bool{}
	for _, t := range ix.cfg.PlatformTenants {
		platform[t] = true
	}
	var nodes, unknown uniq
	declared := map[string]bool{}
	for _, name := range ix.cfg.SlurmNodes {
		declared[name] = true
	}
	see := func(node, ns, pod string) {
		if n := ix.nodes[node]; pod != "" && !platform[ns] && (n == nil || n.PodRounds == 0) {
			nodes.add(node)
		}
		if n := ix.nodes[node]; pod == "" && node != "" && !declared[node] &&
			(n == nil || len(n.Rounds) == 0 && n.PodRounds == 0 && len(n.slurm) == 0) {
			unknown.add(node)
		}
	}
	for _, f := range ix.flows {
		if flowEnd(f).Before(a.t0) || f.Time.After(a.t1) {
			continue
		}
		see(f.Node, f.Namespace, f.Pod)
		see(f.PeerNode, f.PeerNamespace, f.PeerPod)
	}
	if nodes.n > 0 {
		a.gaps = append(a.gaps, fmt.Sprintf("flow records show pods on %d node(s) without a pod inventory (%s)", nodes.n, nodes.list(", ")))
	}
	if unknown.n > 0 {
		a.gaps = append(a.gaps, fmt.Sprintf("flow records come from %d node(s) that no other record names (%s); declare them with --slurm-nodes if only Slurm jobs run there", unknown.n, unknown.list(", ")))
	}
}

func (ix *index) addJobs(a *allocation, seen sacctSeen) {
	slack := ix.cfg.Lists.Window / 100
	noTenant := 0
	for _, j := range ix.ds.merged() {
		end := seen.until(j)
		if stated, ok := ix.ds.statedEnd(); ok {
			end = minTime(end, stated)
		}
		if end.Before(a.t0) && !j.End.IsZero() {
			continue
		}
		from, to := within(j.Start, end, a.t0, a.t1)
		if j.Tenant == "" {
			if j.GPUs != 0 && to.After(from) {
				noTenant++
			}
			continue
		}
		u := a.get(j.Tenant)
		if j.End.IsZero() && end.Before(a.t1.Add(-slack)) {
			u.doubt("a job shown as running is known to run only up to " + stamp(end))
		}
		switch {
		case j.Conflict:
			u.doubt("sacct rows of its jobs contradict each other")
		case j.GPUs < 0 || !ix.sacctHasGPU:
			u.doubt("sacct did not give the GPU count of its jobs")
		case j.GPUs > 0:
			u.jobs = true
			u.add(j.GPUs, from, to, j.Ref)
			if j.End.IsZero() && to.After(from) {
				u.runSeconds += float64(j.GPUs) * to.Sub(from).Seconds()
				u.runJobs++
				if u.runSince.IsZero() || j.Start.Before(u.runSince) {
					u.runSince = j.Start
				}
			}
		}
	}
	if noTenant > 0 {
		a.gaps = append(a.gaps, fmt.Sprintf("%d job(s) with GPUs have no account and no user, so their tenant is unknown", noTenant))
	}
	if ix.exportGap != "" {
		a.gaps = append(a.gaps, ix.exportGap)
	}
	switch {
	case len(seen.stated) == 0:
		a.gaps = append(a.gaps, "the sacct output does not say which period it lists, so jobs may be missing from it; give the values of sacct -S and -E as --sacct-span <start>/<end>")
	case seen.hidden:
		a.gaps = append(a.gaps, unproven)
	case !seen.covers(a.t0, a.t1, slack):
		var parts []string
		for _, w := range seen.stated {
			parts = append(parts, stamp(w.Start)+" to "+stamp(w.End))
		}
		a.gaps = append(a.gaps, fmt.Sprintf("the sacct output was asked for %s, which does not cover the window from %s to %s", some(parts), stamp(a.t0), stamp(a.t1)))
	}
}

func ruleOverShare(ix *index) ruleOut {
	var out ruleOut
	window := ix.cfg.Lists.Window
	end := ix.recordEnd()
	if end.at.IsZero() {
		out.unjudged = append(out.unjudged, "no pod inventory and no sacct job was read, so no share is judged")
		return out
	}
	seen := ix.sacctSeen()
	reqs, claims := ix.podRequests()
	ends := []*allocation{ix.allocated(end.at, seen, reqs, claims)}
	a := ends[0]
	stray := ""
	if end.ignored > 0 {
		stray = fmt.Sprintf("%d record time(s) far from the rest were not used to place the window", end.ignored)
		a.gaps = append(a.gaps, stray)
		// What was left out may be real. A tenant over its share in the
		// window that includes it is reported too.
		if end.raw.After(end.at) {
			ends = append(ends, ix.allocated(end.raw, seen, reqs, claims))
		}
	}

	// The window is in the report, so that a mistyped time shows.
	for _, e := range ends {
		out.notes = append(out.notes, fmt.Sprintf("judged the window from %s to %s", stamp(e.t0), stamp(e.t1)))
	}
	for _, w := range ix.ds.spans {
		if note := ix.ds.hidden[w.src]; note != "" {
			out.notes = append(out.notes, note)
		}
	}

	agreed := map[string]bool{}
	var unjudged, absent, doubts, within []string
	margins := false
	for _, s := range ix.cfg.Lists.Shares() {
		agreed[s.Tenant] = true
		margins = margins || s.HasMargin
		// Without a margin MarginPercent is 0. The last factor keeps a sum of
		// floats that is exactly at the limit from counting as over it.
		accepted := s.GPUs * (1 + s.MarginPercent/100)
		limit := accepted * window.Seconds() * (1 + 1e-9)
		over := slices.IndexFunc(ends, func(a *allocation) bool {
			u := a.use[s.Tenant]
			return u != nil && u.gpuSeconds > limit
		})
		if over < 0 {
			if u := a.use[s.Tenant]; u != nil && u.pods && u.jobs {
				out.notes = append(out.notes, fmt.Sprintf("the pods of namespace %s and Slurm account %s were added together, because they have one name", s.Tenant, s.Tenant))
			}
			u := a.use[s.Tenant]
			if u == nil {
				absent = append(absent, s.Tenant)
				u = &tenantUse{}
			}
			if note := overPlainShare(s.Tenant, s.GPUs, window, ends); note != "" {
				within = append(within, note)
			}
			if len(a.gaps)+len(u.unknown) > 0 {
				unjudged = append(unjudged, s.Tenant)
				for _, w := range u.unknown {
					if len(doubts) < 3 {
						doubts = append(doubts, s.Tenant+": "+w)
					}
				}
			}
			continue
		}
		in := ends[over]
		u := in.use[s.Tenant]
		f := Finding{
			Entities:     Entities{Tenant: s.Tenant},
			Window:       Window{u.first, u.last},
			DetectableAt: u.last,
			Evidence: []Evidence{ix.evidence(Scheduler, fmt.Sprintf("tenant %s was allocated %.1f GPU-hours between %s and %s, an average of %.2f GPUs over %s; the agreed share is %g",
				s.Tenant, u.gpuSeconds/3600, stamp(in.t0), stamp(in.t1), u.gpuSeconds/window.Seconds(), dur(window), s.GPUs), u.refs)},
			Notes: []string{"this is use above what was agreed, which is not a sign of an attack"},
		}
		if s.HasMargin {
			f.Evidence[0].Reason += fmt.Sprintf("; the accepted margin is %g%%, so an average up to %g GPUs is not reported",
				s.MarginPercent, math.Round(accepted*1e6)/1e6)
		}
		if u.runJobs > 0 {
			f.Evidence[0].Reason += fmt.Sprintf("; %.1f GPU-hours of this rest on %d job(s) shown as running since %s (check with sacctmgr show runawayjobs that they are)",
				u.runSeconds/3600, u.runJobs, stamp(u.runSince))
		}
		if u.pods && !u.jobs {
			f.Entities.Namespace = s.Tenant
		}
		if u.pods && u.jobs {
			f.Notes = append(f.Notes, fmt.Sprintf("this adds the pods of namespace %s and Slurm account %s together, because they have one name", s.Tenant, s.Tenant))
		}
		why := append(append([]string{}, in.gaps...), u.unknown...)
		if over > 0 {
			why = append(why, "the window ends at a time far from the other records")
		}
		if len(why) > 0 {
			f.Notes = append(f.Notes, "the average is a lower bound: "+strings.Join(why, "; "))
		}
		out.findings = append(out.findings, f)
	}
	if len(unjudged) > 0 {
		why := append(append([]string{}, a.gaps...), doubts...)
		limit := "share"
		if margins {
			limit = "share or margin"
		}
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d tenant(s) within their %s in what was read are not judged (%s), because the records do not show all of the %s window: %s",
			len(unjudged), limit, some(unjudged), dur(window), strings.Join(why, "; ")))
	} else if stray != "" {
		out.notes = append(out.notes, stray)
	}
	if len(within) > 0 {
		// Only a stated margin lets a tenant be over its share unreported.
		out.notes = append(out.notes, fmt.Sprintf("%d tenant(s) are over their share and within the accepted margin, so they are not reported (%s)", len(within), named(within)))
	}
	if len(absent) > 0 {
		out.notes = append(out.notes, fmt.Sprintf("no job or pod of %d tenant(s) with an agreed share (%s) is in the window; check the spelling", len(absent), some(absent)))
	}
	var none []string
	for t, u := range a.use {
		if !agreed[t] && u.gpuSeconds > 0 {
			none = append(none, t)
		}
	}
	if len(none) > 0 {
		slices.SortFunc(none, func(x, y string) int {
			return cmp.Or(cmp.Compare(a.use[y].gpuSeconds, a.use[x].gpuSeconds), cmp.Compare(x, y))
		})
		out.notes = append(out.notes, fmt.Sprintf("%d tenant(s) were allocated GPUs and have no agreed share (%s)", len(none), named(none)))
	}
	return out
}
