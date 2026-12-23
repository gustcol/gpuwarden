// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"slices"
	"time"
)

// maxBridge is the longest time one pod record stands for, and the longest
// pause in the inventory of a node that is read as the pod staying. A longer
// collection interval leaves the window of XLR-006 uncovered.
const maxBridge = 10 * time.Minute

// recordEnd is how far the scheduler records reach.
type recordEnd struct {
	// at is the end used for the window: the last round or sacct time that
	// belongs with the others.
	at time.Time
	// raw is the latest of all of them, strays included.
	raw     time.Time
	ignored int // times far from the rest that did not move at
}

// recordEnd guards the end of the window like newIndex guards the end of the
// recording, so that one odd time cannot move the window away from the use in
// it. A lone round after a pause on its node is left out. So is a group of
// times more than a day after the others that holds fewer of them.
func (ix *index) recordEnd() recordEnd {
	e := recordEnd{ignored: ix.stray}
	var times, lone []time.Time
	for _, name := range ix.names {
		n := ix.nodes[name]
		rs, steps, _ := ix.podRounds(n)
		last := len(rs)
		for last >= 2 && rs[last-1].T.Sub(rs[last-2].T) > maxBridge {
			last--
			e.ignored++
			e.raw = maxTime(e.raw, rs[last].T.Add(steps[last]))
		}
		if last == 1 && len(rs) == 1 {
			lone = append(lone, rs[0].T.Add(steps[0]))
			continue
		}
		for i := range last {
			times = append(times, rs[i].T.Add(steps[i]))
		}
	}
	if ix.hasSacct {
		// The scheduler records reach the stated end of the sacct output,
		// whether or not a job started or ended near it, and no further.
		end, stated := ix.ds.statedEnd()
		if stated {
			times = append(times, end)
		}
		for _, j := range ix.ds.Jobs {
			for _, t := range []time.Time{j.Start, j.End} {
				if t.IsZero() {
					continue
				}
				if stated {
					t = minTime(t, end)
				}
				times = append(times, t)
			}
		}
	}
	if len(times) == 0 {
		times = lone
	}
	if len(times) == 0 {
		return e
	}
	slices.SortFunc(times, func(a, b time.Time) int { return a.Compare(b) })
	e.raw = maxTime(e.raw, times[len(times)-1])
	n := len(times)
	for i := n - 1; i > 0; i-- {
		if times[i].Sub(times[i-1]) > 24*time.Hour && n-i < i {
			e.ignored += n - i
			n = i
		}
	}
	e.at = times[n-1]
	// The end of a stated period is what sacct was asked for, not an odd
	// record time: quiet days before it must not make it one.
	if ix.hasSacct {
		for _, w := range ix.ds.spans {
			for _, t := range times[n:] {
				if t.After(e.at) && !t.After(w.End) {
					e.ignored-- // it was not odd after all
				}
			}
			e.at = maxTime(e.at, w.End)
		}
	}
	for _, t := range lone {
		e.raw = maxTime(e.raw, t)
		if t.After(e.at.Add(maxBridge)) {
			e.ignored++
		}
	}
	return e
}
