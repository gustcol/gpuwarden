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

const (
	// maxStep is the longest time between two rounds that counts as sampled,
	// and the longest a GPU's last holders are remembered.
	maxStep = 5 * time.Minute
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
	missing     gap           // rounds without a judged sample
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
	rounds map[string]time.Time // node -> its last round
}

func newIdleTracker(cfg Config) *idleTracker {
	it := &idleTracker{cfg: cfg, ignore: map[string]bool{}, pods: map[idleKey]*idlePod{}, rounds: map[string]time.Time{}}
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
		case r.GPUUtilPercent == nil:
			u.missing = true
		case *r.GPUUtilPercent >= it.cfg.IdleUtil:
			u.busy = true
		}
	}
	// A round of the node without this pod, or without a sample for it,
	// breaks the chain: the time across it is not counted.
	before := it.rounds[node]
	it.rounds[node] = t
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
		if s.state != idleUnjudged {
			if d := t.Sub(p.prev); p.prev.Equal(before) && d > 0 && d <= maxStep {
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
}

// idle reports whether the sample completes an idle IdleAfter.
func (it *idleTracker) idle(s idleSample) bool {
	p := s.p
	return s.state == idleYes && p.total >= it.cfg.IdleAfter && float64(p.busy) <= idleTolerance*float64(p.total)
}

func (e *engine) idleRound(t time.Time, node string, recs []telemetry.Record) {
	for _, s := range e.idle.round(t, node, recs) {
		if !e.idle.idle(s) {
			continue
		}
		from := s.p.steps[0].at.Add(-s.p.steps[0].dur)
		e.add(Finding{
			ID: IDIdle, Severity: Low, Score: 20,
			Reason: fmt.Sprintf("Pod %s/%s holds %d GPU(s) on node %s and leaves them idle: GPU utilization was below %g%% for %s of %s sampled between %s and %s. "+
				"This is waste: capacity that is reserved and not used.",
				s.key.ns, s.key.pod, s.gpus, node, e.cfg.IdleUtil, (s.p.total - s.p.busy).Round(time.Second), s.p.total.Round(time.Second),
				from.UTC().Format(time.RFC3339), t.UTC().Format(time.RFC3339)),
			Node: node, Namespace: s.key.ns, Pod: s.key.pod, Metric: "gpu_util_percent",
		}, t)
	}
}

// assessIdle says how much of the idle rule the records allowed. notJudged are
// the namespace/pod that held GPUs for IdleAfter or longer and lacked samples.
func assessIdle(recs []telemetry.Record, cfg Config) (state coverState, notJudged []string) {
	it := newIdleTracker(cfg)
	for _, r := range byRound(recs) {
		it.round(r.t, r.node, r.recs)
	}
	covered := false
	names := map[string]bool{}
	for k, p := range it.pods {
		covered = covered || p.covered
		if p.last.Sub(p.first) >= cfg.IdleAfter && (!p.covered || p.missing.lost()) {
			names[k.ns+"/"+k.pod] = true
		}
	}
	notJudged = slices.Sorted(maps.Keys(names))
	switch {
	case !covered:
		return covNone, notJudged
	case len(notJudged) > 0:
		return covPartial, notJudged
	}
	return covFull, nil
}
