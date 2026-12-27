// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"slices"
	"time"
)

// Whoever uses a GPU outside a job decides how long each piece of use lasts.
// Pieces that are too short to count alone are added up over burstWindow.
const burstWindow = time.Hour

// addUp marks the samples of rs, the busy samples of one GPU in time order, of
// stretches of --min-rounds rounds or more which are together worth atLeast and
// start within burstWindow. A stretch ends at a sample that shows no use and at
// a round of breaks; a record that is missing or has no value ends nothing. It
// returns when the first time atLeast was reached.
func (ix *index) addUp(g *gpuSeries, rs []*TRec, atLeast time.Duration, breaks []time.Time, keep map[*TRec]bool) (reached time.Time) {
	between := func(times []time.Time, a, b time.Time) bool {
		i, _ := slices.BinarySearchFunc(times, a.Add(1), time.Time.Compare)
		return i < len(times) && times[i].Before(b)
	}
	type stretch struct {
		from, to int // in rs
		worth    time.Duration
	}
	var stretches []stretch
	for from := 0; from < len(rs); {
		to, rounds, worth := from, 0, time.Duration(0)
		for ; to < len(rs) && (to == from || !between(g.idle, rs[to-1].Time, rs[to].Time) && !between(breaks, rs[to-1].Time, rs[to].Time) &&
			rs[to].Time.Sub(rs[to-1].Time) <= burstWindow); to++ {
			if to == from || rs[to].Time.Unix() != rs[to-1].Time.Unix() {
				rounds, worth = rounds+1, worth+g.worth(g.sampleIndex(rs[to].Time))
			}
		}
		if rounds >= max(ix.cfg.MinRounds, 1) {
			stretches = append(stretches, stretch{from, to, worth})
		}
		from = to
	}
	for a := range stretches {
		var sum time.Duration
		b := a
		for ; b < len(stretches) && rs[stretches[b].from].Time.Sub(rs[stretches[a].from].Time) < burstWindow && sum < atLeast; b++ {
			sum += stretches[b].worth
		}
		if sum < atLeast {
			continue
		}
		if at := rs[stretches[b-1].to-1].Time; reached.IsZero() || at.Before(reached) {
			reached = at
		}
		for _, s := range stretches[a:b] {
			if !slices.ContainsFunc(rs[s.from:s.to], func(r *TRec) bool { return keep[r] }) {
				ix.added[rs[s.from]] = true
			}
			for _, r := range rs[s.from:s.to] {
				keep[r] = true
			}
		}
	}
	return reached
}

// addedUp counts the stretches among use that count only together.
func (ix *index) addedUp(use []*TRec) (n int) {
	for _, r := range use {
		if ix.added[r] {
			n++
		}
	}
	return n
}
