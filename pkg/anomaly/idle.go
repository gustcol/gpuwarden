// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// IDIdle is a pod that holds GPUs and leaves them idle. It is waste, not a
// security finding.
const IDIdle = "ANM-008"

// IdleMaxStep is the longest time between two rounds that counts as sampled.
const IdleMaxStep = 5 * time.Minute

const (
	// maxStep is IdleMaxStep, also the longest a GPU's last holders count.
	maxStep = IdleMaxStep
	// idleTolerance is the part of the sampled time that may be busy, so that
	// a short burst now and then does not hide an idle GPU.
	idleTolerance = 0.05
)

type idleState int

const (
	idleUnjudged idleState = iota // samples are missing
	idleNo
	idleYes
)

type idleKey struct{ node, ns, pod, uid string }

type idleStep struct {
	at        time.Time
	dur, busy time.Duration
}

// idlePod is what is known about one pod with a GPU request.
type idlePod struct {
	first, last time.Time // in the inventory
	prev        time.Time // the last round with a judged sample
	steps       []idleStep
	total, busy time.Duration // over steps
	covered     bool          // total reached IdleAfter once
	stretch     idleStretch   // the idle time that goes on
	missing     gap           // rounds without a judged sample
	far         int           // steps longer than maxStep
}

// idleStretch starts when the last IdleAfter are idle and goes on while each
// later IdleAfter is. on is false when there is none.
type idleStretch struct {
	on          bool
	from        time.Time
	total, busy time.Duration // sampled
}

type idleName struct{ node, ns, pod string }

// idleSpan is how long pods of one name were held on a node, and how much of
// that time was not judged. A pod created again under its name adds to it.
type idleSpan struct {
	at                 time.Time // the last round that held the name
	judged             bool      // in that round
	held, missing, far time.Duration
}

// hold adds the time since the node's round before, if it held the name too.
func (sp *idleSpan) hold(t, before time.Time, judged bool) {
	if !sp.at.IsZero() && sp.at.Equal(before) {
		d := t.Sub(before)
		sp.held += d
		switch {
		case d > maxStep:
			sp.far += d
		case !judged || !sp.judged:
			sp.missing += d
		}
	}
	sp.at, sp.judged = t, judged
}

// idleSample is one pod in one round.
type idleSample struct {
	key   idleKey
	gpus  int
	state idleState
	p     *idlePod
}

type idleTracker struct {
	cfg    Config
	ignore map[string]bool
	pods   map[idleKey]*idlePod
	names  map[idleName]*idleSpan
	rounds map[string]time.Time // node -> its last round
}

func newIdleTracker(cfg Config) *idleTracker {
	it := &idleTracker{cfg: cfg, ignore: map[string]bool{}, pods: map[idleKey]*idlePod{}, names: map[idleName]*idleSpan{}, rounds: map[string]time.Time{}}
	for _, ns := range cfg.IgnoreNamespaces {
		it.ignore[ns] = true
	}
	return it
}

// round takes the records of one node at one time and returns a sample for
// each pod of the inventory that requests a GPU.
//
// A pod is busy when any of its rows reaches IdleUtil. It is idle only when
// every row has a value below it and the rows cover as many GPUs as it
// requests. Anything else is not judged.
func (it *idleTracker) round(t time.Time, node string, recs []telemetry.Record) []idleSample {
	type use struct {
		gpus          map[string]bool
		busy, missing bool
	}
	usage := map[podKey]*use{}
	for _, r := range recs {
		if r.Type != telemetry.TypeGPUUsage {
			continue
		}
		k := podKey{r.Namespace, r.Pod}
		u := usage[k]
		if u == nil {
			u = &use{gpus: map[string]bool{}}
			usage[k] = u
		}
		u.gpus[r.GPU] = true
		switch {
		case r.GPUUtilPercent == nil || *r.GPUUtilPercent < 0:
			u.missing = true
		case *r.GPUUtilPercent >= it.cfg.IdleUtil:
			u.busy = true
		}
	}
	// A round of the node without this pod, or without a sample for it,
	// breaks the chain: the time across it is not counted.
	before := it.rounds[node]
	it.rounds[node] = t
	// A round with no pod record at all has lost the inventory, or the node
	// is empty. Usage of a known pod says that it is still there.
	if !slices.ContainsFunc(recs, func(r telemetry.Record) bool { return r.Type == telemetry.TypePod }) {
		for k := range usage {
			if sp := it.names[idleName{node, k.ns, k.pod}]; sp != nil {
				sp.hold(t, before, false)
			}
		}
	}
	var out []idleSample
	seen := map[idleKey]bool{}
	for _, r := range recs {
		if r.Type != telemetry.TypePod || r.GPURequest == nil || *r.GPURequest <= 0 || it.ignore[r.Namespace] {
			continue
		}
		k := idleKey{node, r.Namespace, r.Pod, r.PodUID}
		if seen[k] {
			continue
		}
		seen[k] = true
		p := it.pods[k]
		if p == nil {
			p = &idlePod{first: t}
			it.pods[k] = p
		}
		p.last = t
		s := idleSample{key: k, gpus: *r.GPURequest, p: p}
		switch u := usage[podKey{r.Namespace, r.Pod}]; {
		case u == nil:
		case u.busy:
			s.state = idleNo
		case !u.missing && len(u.gpus) >= s.gpus:
			s.state = idleYes
		}
		p.missing.round(true, s.state == idleUnjudged)
		n := idleName{node, r.Namespace, r.Pod}
		if it.names[n] == nil {
			it.names[n] = &idleSpan{}
		}
		it.names[n].hold(t, before, s.state != idleUnjudged)
		if s.state != idleUnjudged {
			d := t.Sub(p.prev)
			if !p.prev.IsZero() && p.prev.Equal(before) && d > maxStep {
				p.far++
			}
			if p.prev.Equal(before) && d > 0 && d <= maxStep {
				step := idleStep{at: t, dur: d}
				if s.state == idleNo {
					step.busy = d
				}
				it.push(p, step)
			}
			p.prev = t
		}
		out = append(out, s)
	}
	return out
}

// push adds a step and drops the oldest ones that IdleAfter no longer needs.
func (it *idleTracker) push(p *idlePod, s idleStep) {
	p.steps = append(p.steps, s)
	p.total += s.dur
	p.busy += s.busy
	for len(p.steps) > 1 && p.total-p.steps[0].dur >= it.cfg.IdleAfter {
		p.total -= p.steps[0].dur
		p.busy -= p.steps[0].busy
		p.steps = p.steps[1:]
	}
	p.covered = p.covered || p.total >= it.cfg.IdleAfter
	switch {
	case p.total < it.cfg.IdleAfter || float64(p.busy) > idleTolerance*float64(p.total):
		p.stretch = idleStretch{}
	case !p.stretch.on:
		p.stretch = idleStretch{true, p.steps[0].at.Add(-p.steps[0].dur), p.total, p.busy}
	default:
		p.stretch.total += s.dur
		p.stretch.busy += s.busy
	}
}

// idle reports whether the sample completes an idle IdleAfter.
func (it *idleTracker) idle(s idleSample) bool {
	return s.state == idleYes && s.p.stretch.on
}

func (e *engine) idleRound(t time.Time, node string, recs []telemetry.Record) {
	for _, s := range e.idle.round(t, node, recs) {
		if !e.idle.idle(s) {
			continue
		}
		x := s.p.stretch
		f := Finding{
			ID: IDIdle, Severity: Low, Score: 20,
			Reason: fmt.Sprintf("Pod %s/%s holds %d GPU(s) on node %s and leaves them idle: GPU utilization was below %g%% for %s of %s sampled between %s and %s. "+
				"This is waste: capacity that is reserved and not used.",
				s.key.ns, s.key.pod, s.gpus, node, e.cfg.IdleUtil, (x.total - x.busy).Round(time.Second), x.total.Round(time.Second),
				x.from.UTC().Format(time.RFC3339), t.UTC().Format(time.RFC3339)),
			Node: node, Namespace: s.key.ns, Pod: s.key.pod, Metric: "gpu_util_percent",
		}
		cur := e.add(f, t)
		// One finding per pod name, and it tells of the longest stretch.
		if d := x.total - x.busy; d > e.longestIdle[cur] {
			e.longestIdle[cur], cur.Reason = d, f.Reason
		}
	}
}

type idleCoverage struct {
	state coverState
	// namespace/pod that held GPUs for IdleAfter or longer and were not
	// judged: samples missing, or rounds too far apart.
	notJudged, sparse []string
	// namespace/pod created again each time before IdleAfter, and idle over
	// all of them together.
	recreated []string
}

func assessIdle(recs []telemetry.Record, cfg Config) idleCoverage {
	it := newIdleTracker(cfg)
	for _, r := range byRound(recs) {
		it.round(r.t, r.node, r.recs)
	}
	// The pods of one name that never held their GPUs for IdleAfter.
	type named struct {
		pods        int
		total, busy time.Duration
	}
	byName := map[string]*named{}
	covered := false
	notJudged, sparse, recreated := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for k, p := range it.pods {
		name := k.ns + "/" + k.pod
		covered = covered || p.covered
		n := byName[name]
		if n == nil {
			n = &named{}
			byName[name] = n
		}
		if !p.covered {
			n.pods++
			n.total += p.total
			n.busy += p.busy
		}
		if p.last.Sub(p.first) < cfg.IdleAfter {
			continue
		}
		if !p.covered && p.far > 0 {
			sparse[name] = true
		}
		if p.missing.lost() || (!p.covered && (p.missing.missing > 0 || p.far == 0)) {
			notJudged[name] = true
		}
	}
	for name, n := range byName {
		if n.pods > 1 && n.total >= cfg.IdleAfter && float64(n.busy) <= idleTolerance*float64(n.total) {
			recreated[name] = true
		}
	}
	// Also a pod that was judged once, and a name whose pods each lived for
	// less than IdleAfter: what was not judged since is said.
	spans := map[string]idleSpan{}
	for k, sp := range it.names {
		name := k.ns + "/" + k.pod
		sum := spans[name]
		sum.held += sp.held
		sum.missing += sp.missing
		sum.far += sp.far
		spans[name] = sum
	}
	for name, sp := range spans {
		if sp.held < cfg.IdleAfter {
			continue
		}
		over := func(d time.Duration) bool { return d > maxStep && float64(d) > idleTolerance*float64(sp.held) }
		if over(sp.far) {
			sparse[name] = true
		}
		if over(sp.missing) {
			notJudged[name] = true
		}
	}
	c := idleCoverage{
		notJudged: slices.Sorted(maps.Keys(notJudged)),
		sparse:    slices.Sorted(maps.Keys(sparse)),
		recreated: slices.Sorted(maps.Keys(recreated)),
	}
	whole := len(notJudged)+len(sparse)+len(recreated) == 0
	switch {
	case !covered:
		c.state = covNone
	case !whole:
		c.state = covPartial
	default:
		c.state = covFull
	}
	return c
}
