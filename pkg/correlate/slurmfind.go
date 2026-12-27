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

// The XLR-001 findings of the per GPU check. There is one per node and run of
// a job (or pair of jobs, or use outside every job), and only what lasted
// counts: rounds far apart do not add up.

// Rounds of one condition may be this far apart: a few collection intervals,
// within these bounds, and never less than one interval and a half.
const (
	minRoundGap = 3 * time.Minute
	maxRoundGap = time.Hour
	// rounds a node needs before its collection interval is taken from them
	minIntervalRounds = 10
)

// slurmHit is one record that a verdict reports.
type slurmHit struct {
	v slurmVerdict
	r *TRec
	i int // index of the record
}

// stretches cuts hits, in time order, where the gap is longer than within.
func stretches(hits []slurmHit, within time.Duration) (out [][]slurmHit) {
	from := 0
	for to := 1; to <= len(hits); to++ {
		if to == len(hits) || hits[to].r.Time.Sub(hits[to-1].r.Time) > within {
			out = append(out, hits[from:to])
			from = to
		}
	}
	return out
}

// lasting splits hits into the stretches of at least MinRounds rounds and the
// rest. first is the round at which the first stretch became long enough, and
// bursts the number of stretches that did not.
func (s *slurmGPU) lasting(hits []slurmHit, within time.Duration) (kept, brief []slurmHit, first time.Time, bursts int) {
	slices.SortStableFunc(hits, func(a, b slurmHit) int { return a.r.Time.Compare(b.r.Time) })
	for _, part := range stretches(hits, within) {
		rounds := 0
		var reached time.Time
		for k, h := range part {
			if k == 0 || h.r.Time.After(part[k-1].r.Time) {
				if rounds++; rounds == max(s.ix.cfg.MinRounds, 1) {
					reached = h.r.Time
				}
			}
		}
		if reached.IsZero() {
			brief, bursts = append(brief, part...), bursts+1
			continue
		}
		if first.IsZero() {
			first = reached
		}
		kept = append(kept, part...)
	}
	return kept, brief, first, bursts
}

// roundGap is how far apart two rounds of one condition on the node may be.
// known is false when the recording does not show how often the node is
// collected: an agent without pods writes only when something holds a GPU, so
// a few rounds, or irregular ones, say nothing about the interval.
func (ix *index) roundGap(node string) (gap time.Duration, known bool) {
	n := ix.nodes[node]
	if n == nil || len(n.Rounds) < minIntervalRounds || n.Interval <= 0 {
		return minRoundGap, false
	}
	regular := 0
	for i := 1; i < len(n.Rounds); i++ {
		if (n.Rounds[i].T.Sub(n.Rounds[i-1].T) - n.Interval).Abs() <= n.Interval/10 {
			regular++
		}
	}
	if 2*regular < len(n.Rounds)-1 {
		return minRoundGap, false
	}
	gap = max(minRoundGap, time.Duration(ix.cfg.GapFactor*float64(n.Interval)))
	return max(min(gap, maxRoundGap), n.Interval*3/2), true
}

func (s *slurmGPU) findings() []Finding {
	type key struct{ node, job, run string }
	hits := map[key][]slurmHit{}
	var order []key
	for i := range s.ix.ds.Telemetry {
		v, ok := s.verdicts[i]
		if !ok || v.covered {
			continue
		}
		r := &s.ix.ds.Telemetry[i]
		k := key{r.Node, v.job, v.run}
		if hits[k] == nil {
			order = append(order, k)
		}
		hits[k] = append(hits[k], slurmHit{v, r, i})
	}
	var out []Finding
	add := func(node, job string, h []slurmHit) {
		within, known := s.ix.roundGap(node)
		kept, brief, first, bursts := s.lasting(h, within)
		switch {
		case len(kept) > 0:
			out = append(out, s.finding(node, kept, first))
		case known && job != "" && bursts >= max(s.ix.cfg.MinRounds, 2):
			// One run doing it again and again is no accident of timing,
			// and stopping every few minutes must not make it free. Low: no
			// stretch shows that it lasts.
			f := s.finding(node, brief, brief[len(brief)-1].r.Time)
			f.thin = true
			f.Notes = append(f.Notes, fmt.Sprintf("seen in %d short bursts, none of which lasted --min-rounds rounds", bursts))
			out = append(out, f)
			return
		}
		for _, x := range brief {
			if !known {
				s.skip(unknownInterval, x.i, job)
				continue
			}
			name := node
			if job != "" {
				name = "job " + job + " on " + node
			}
			s.brief = append(s.brief, name)
		}
	}
	for _, k := range order {
		within, _ := s.ix.roundGap(k.node)
		// The GPU layer agrees with the processes only where it shows a GPU
		// that they hold at that time. Other use is a finding of its own.
		var held, main, rest []slurmHit
		for _, h := range hits[k] {
			if h.r.Type == telemetry.TypeGPUProcess {
				held = append(held, h)
			}
		}
		var shown []slurmHit // the load of the GPUs they hold
		for _, h := range hits[k] {
			if h.r.Type != telemetry.TypeGPUUsage {
				continue
			}
			gpu, err := strconv.Atoi(h.r.GPU)
			if len(h.r.GPUMinors) == 1 {
				gpu, err = h.r.GPUMinors[0], nil
			}
			same := err == nil && slices.ContainsFunc(held, func(p slurmHit) bool {
				return p.r.Time.Sub(h.r.Time).Abs() <= within && slices.Contains(p.v.gpus, gpu)
			})
			if same {
				shown = append(shown, h)
			} else {
				rest = append(rest, h)
			}
		}
		main = append(slices.Clone(held), s.heldLoad(shown)...)
		slices.SortStableFunc(main, func(a, b slurmHit) int { return a.i - b.i })
		add(k.node, k.job, main)
		add(k.node, k.job, s.realLoad(rest))
	}
	return out
}

// heldLoad drops the samples of a held GPU that heldUse does not count.
func (s *slurmGPU) heldLoad(hits []slurmHit) []slurmHit {
	var recs []*TRec
	for _, h := range hits {
		recs = append(recs, h.r)
	}
	real := map[*TRec]bool{}
	use := s.ix.heldUse(recs)
	s.quiet.add(s.ix, recs, use)
	for _, r := range use {
		real[r] = true
	}
	return slices.DeleteFunc(slices.Clone(hits), func(h slurmHit) bool { return !real[h.r] })
}

// realLoad drops the samples of GPU use that no process explains and that are
// too little, or too short, to be use.
func (s *slurmGPU) realLoad(hits []slurmHit) []slurmHit {
	var alone []*TRec
	for _, h := range hits {
		if h.r.Type == telemetry.TypeGPUUsage && h.r.NoPod {
			alone = append(alone, h.r)
		}
	}
	use, _ := s.ix.realUse(alone)
	s.quiet.add(s.ix, alone, use)
	real := map[*TRec]bool{}
	for _, r := range use {
		real[r] = true
	}
	return slices.DeleteFunc(slices.Clone(hits), func(h slurmHit) bool {
		return h.r.Type == telemetry.TypeGPUUsage && h.r.NoPod && !real[h.r]
	})
}

// finding builds one finding from hits in time order.
func (s *slurmGPU) finding(node string, hits []slurmHit, first time.Time) Finding {
	ix := s.ix
	v := hits[0].v
	times := map[int64]time.Time{}
	all := map[int]bool{}
	sentences := map[string]map[int]bool{} // each reason with its own GPUs
	var texts []string                     // the reasons, in order of first use
	counted := map[string][]Ref{}          // refs of those that some round in a stated period has
	var schedRefs, gpuRefs, hostRefs []Ref
	var names []string
	var pid *int
	weak, mig := false, false
	var twice, daemons []string
	blind := blindGPUs{}
	for _, h := range hits {
		if h.v.twice != "" && !contains(twice, h.v.twice) {
			twice = append(twice, h.v.twice)
		}
		blind.add(h.v.path, h.v.blind)
		if h.v.mayBeDaemon != "" && !contains(daemons, h.v.mayBeDaemon) {
			daemons = append(daemons, h.v.mayBeDaemon)
		}
		times[h.r.Time.Unix()] = h.r.Time
		text := h.v.reason("{gpus}")
		if sentences[text] == nil {
			sentences[text] = map[int]bool{}
			texts = append(texts, text)
		}
		// One round inside a stated period is enough for a reason to count,
		// whenever the use began.
		if _, ok := counted[text]; !ok && !h.v.unlisted {
			counted[text] = h.v.refs
		}
		for _, g := range h.v.gpus {
			sentences[text][g], all[g] = true, true
		}
		weak, mig = weak || h.v.weak, mig || h.v.mig
		if h.r.Type == telemetry.TypeGPUUsage {
			gpuRefs = append(gpuRefs, h.r.Ref)
			continue
		}
		hostRefs = append(hostRefs, h.r.Ref)
		if name := procName(h.r); !contains(names, name) {
			names = append(names, name)
		}
		pid = h.r.PID
	}
	ts := sortedTimes(times)
	f := Finding{
		Entities:     Entities{Node: node, Job: v.job, Tenant: v.tenant, GPU: intList(sortedKeys(all))},
		Window:       Window{ts[0], ts[len(ts)-1]},
		DetectableAt: first,
	}
	var said, unsaid []string
	for _, text := range texts {
		sentence := strings.ReplaceAll(text, "{gpus}", intList(sortedKeys(sentences[text])))
		if refs, ok := counted[text]; ok {
			said, schedRefs = append(said, sentence), append(schedRefs, refs...)
		} else {
			unsaid = append(unsaid, sentence)
		}
	}
	if len(said) > 0 {
		f.Evidence = append(f.Evidence, ix.evidence(Scheduler, strings.Join(said, "; "), schedRefs))
	}
	for _, sentence := range unsaid {
		f.Notes = append(f.Notes, sentence+"; "+unlisted)
	}
	if weak {
		f.ambiguous = true
		f.Notes = append(f.Notes, "the job of a process comes from scontrol listpids alone, which says nothing about when the PID was listed")
	}
	if mig {
		f.ambiguous = true
		f.Notes = append(f.Notes, "a process also holds a MIG capability, although scontrol gives whole GPUs: check whether the node is cut into MIG instances")
	}
	f.Notes = append(f.Notes, blind.notes()...)
	for _, path := range daemons {
		f.Notes = append(f.Notes, path+" may be NVIDIA's own daemon: check it on the node, then name it with --host-allow; a path alone is no proof")
	}
	for _, path := range twice {
		f.Notes = append(f.Notes, "more than one process ran under "+path+" at once, so none of them was taken for the daemon")
	}
	if len(gpuRefs) > 0 {
		f.Evidence = append(f.Evidence, ix.evidence(GPU, fmt.Sprintf("the GPU was utilized in %d samples", len(gpuRefs)), gpuRefs))
	}
	if len(hostRefs) > 0 {
		if len(names) == 1 {
			f.Entities.Process, f.Entities.PID = names[0], pid
		}
		what := "process " + names[0]
		if len(names) > 1 {
			what = fmt.Sprintf("processes under %d names (%s)", len(names), some(names))
		}
		rounds := map[int64]bool{}
		for _, h := range hits {
			if h.r.Type == telemetry.TypeGPUProcess {
				rounds[h.r.Time.Unix()] = true
			}
		}
		f.Evidence = append(f.Evidence, ix.evidence(Host, fmt.Sprintf("%s held an NVIDIA device in %d rounds", what, len(rounds)), hostRefs))
	}
	return f
}
