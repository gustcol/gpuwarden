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
// within these bounds. The upper one is needed because on a node that writes
// records only when something holds a GPU, the interval cannot be read from
// the recording.
const (
	minRoundGap = 3 * time.Minute
	maxRoundGap = time.Hour
)

// slurmHit is one record that a verdict reports.
type slurmHit struct {
	v slurmVerdict
	r *TRec
}

// lasting keeps the hits of every stretch of at least MinRounds rounds without
// a longer gap, in time order. first is the round at which the first stretch
// became long enough.
func (s *slurmGPU) lasting(hits []slurmHit, within time.Duration) (out []slurmHit, first time.Time) {
	slices.SortStableFunc(hits, func(a, b slurmHit) int { return a.r.Time.Compare(b.r.Time) })
	for from := 0; from < len(hits); {
		to, rounds := from+1, 1
		var reached time.Time
		if s.ix.cfg.MinRounds <= 1 {
			reached = hits[from].r.Time
		}
		for ; to < len(hits); to++ {
			gap := hits[to].r.Time.Sub(hits[to-1].r.Time)
			if gap > within {
				break
			}
			if gap > 0 {
				if rounds++; rounds == s.ix.cfg.MinRounds {
					reached = hits[to].r.Time
				}
			}
		}
		if rounds >= s.ix.cfg.MinRounds {
			if first.IsZero() {
				first = reached
			}
			out = append(out, hits[from:to]...)
		}
		from = to
	}
	return out, first
}

func (s *slurmGPU) roundGap(node string) time.Duration {
	gap := minRoundGap
	if n := s.ix.nodes[node]; n != nil {
		gap = max(gap, time.Duration(s.ix.cfg.GapFactor*float64(n.Interval)))
	}
	return min(gap, maxRoundGap)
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
		hits[k] = append(hits[k], slurmHit{v, r})
	}
	var out []Finding
	add := func(node string, h []slurmHit) {
		kept, first := s.lasting(h, s.roundGap(node))
		if len(kept) > 0 {
			out = append(out, s.finding(node, kept, first))
		}
	}
	for _, k := range order {
		within := s.roundGap(k.node)
		// The GPU layer agrees with the processes only where it shows a GPU
		// that they hold at that time. Other use is a finding of its own.
		var held, main, rest []slurmHit
		for _, h := range hits[k] {
			if h.r.Type == telemetry.TypeGPUProcess {
				held = append(held, h)
			}
		}
		main = held
		for _, h := range hits[k] {
			if h.r.Type != telemetry.TypeGPUUsage {
				continue
			}
			gpu, err := strconv.Atoi(h.r.GPU)
			same := err == nil && slices.ContainsFunc(held, func(p slurmHit) bool {
				return p.r.Time.Sub(h.r.Time).Abs() <= within && slices.Contains(p.v.gpus, gpu)
			})
			if same {
				main = append(main, h)
			} else {
				rest = append(rest, h)
			}
		}
		add(k.node, main)
		add(k.node, rest)
	}
	return out
}

// finding builds one finding from hits in time order.
func (s *slurmGPU) finding(node string, hits []slurmHit, first time.Time) Finding {
	ix := s.ix
	v := hits[0].v
	times := map[int64]time.Time{}
	all := map[int]bool{}
	sentences := map[string]map[int]bool{} // each reason with its own GPUs
	var said []string
	var schedRefs, gpuRefs, hostRefs []Ref
	var names []string
	var pid *int
	weak, mig := false, false
	for _, h := range hits {
		times[h.r.Time.Unix()] = h.r.Time
		text := h.v.reason("{gpus}")
		if sentences[text] == nil {
			sentences[text] = map[int]bool{}
			said = append(said, text)
			schedRefs = append(schedRefs, h.v.refs...)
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
	for i, text := range said {
		said[i] = strings.ReplaceAll(text, "{gpus}", intList(sortedKeys(sentences[text])))
	}
	f.Evidence = append(f.Evidence, ix.evidence(Scheduler, strings.Join(said, "; "), schedRefs))
	if weak {
		f.ambiguous = true
		f.Notes = append(f.Notes, "the job of a process comes from scontrol listpids alone, which says nothing about when the PID was listed")
	}
	if mig {
		f.ambiguous = true
		f.Notes = append(f.Notes, "a process also holds a MIG capability, although scontrol gives whole GPUs: check whether the node is cut into MIG instances")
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
