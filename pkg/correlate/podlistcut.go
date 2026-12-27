// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A round whose pod list was cut short, or not read, proves nothing about a pod
// that is not in it.

// markCut marks the rounds that the source_state records say have such a list.
func (ix *index) markCut() {
	for i := range ix.ds.States {
		r := &ix.ds.States[i]
		if r.Source != telemetry.SourceKube || !r.PodListCut {
			continue
		}
		if n := ix.nodes[r.Node]; n != nil {
			if rd := n.byTime[r.Time.Unix()]; rd != nil {
				rd.Cut = true
			}
		}
	}
}

// wholeRound is the nearest round of n with a complete pod list from index i on,
// in the direction step, nil when there is none.
func wholeRound(n *nodeIdx, i, step int) *round {
	for ; i >= 0 && i < len(n.Rounds); i += step {
		if !n.Rounds[i].Cut {
			return n.Rounds[i]
		}
	}
	return nil
}

// wholeFor is rd, or when its pod list is cut the nearest whole round from it in
// the direction step, nil when rd is nil or there is none.
func wholeFor(n *nodeIdx, rd *round, step int) *round {
	if rd == nil || !rd.Cut {
		return rd
	}
	for i, x := range n.Rounds {
		if x == rd {
			return wholeRound(n, i, step)
		}
	}
	return nil
}

// nearPod is the pod that held the name according to the complete rounds next
// to a cut one at t, nil when t is not in a cut round or neither lists it.
func (ix *index) nearPod(k wkey, t time.Time) *Job {
	n := ix.nodes[k.Node]
	if n == nil {
		return nil
	}
	rd := n.byTime[t.Unix()]
	if rd == nil || !rd.Cut {
		return nil
	}
	for i, x := range n.Rounds {
		if x != rd {
			continue
		}
		for _, near := range []*round{wholeRound(n, i-1, -1), wholeRound(n, i+1, 1)} {
			if near == nil {
				continue
			}
			if _, ok := near.Pods[k]; !ok {
				continue
			}
			for _, j := range ix.pods[k] {
				if j.UID == near.PodUID[k] {
					return j
				}
			}
		}
	}
	return nil
}

// cutNotes says for each node with cut rounds that what is not on such a list
// was not judged.
func (ix *index) cutNotes() []string {
	var out []string
	more := 0
	for _, name := range ix.names {
		var first, last time.Time
		count := 0
		for _, rd := range ix.nodes[name].Rounds {
			if rd.Cut {
				if count++; count == 1 {
					first = rd.T
				}
				last = rd.T
			}
		}
		switch {
		case count == 0:
		case len(out) == 10:
			more++
		default:
			out = append(out, fmt.Sprintf("the pod list of %s was cut short or could not be read in %d round(s) from %s to %s, so pods that were not on it were not judged there",
				SafeText(name), count, stamp(first), stamp(last)))
		}
	}
	if more > 0 {
		out = append(out, fmt.Sprintf("the pod lists of %d more node(s) were cut short or could not be read", more))
	}
	return out
}

// namelessProcs is the set of rounds, by node and time, with a process of a pod
// that no pod list names. It is empty when no round is cut.
func (ix *index) namelessProcs() map[string]map[int64]bool {
	out := map[string]map[int64]bool{}
	if !ix.anyCut() {
		return out
	}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type == telemetry.TypeGPUProcess && ix.keys[i].Pod == "" && ofPod(r) {
			if out[r.Node] == nil {
				out[r.Node] = map[int64]bool{}
			}
			out[r.Node][r.Time.Unix()] = true
		}
	}
	return out
}

// ofPod reports whether a process record is that of a pod.
func ofPod(r *TRec) bool {
	return r.PodUID != "" || r.ContainerID != "" || r.Cgroup == telemetry.CgroupKubepods
}

func (ix *index) anyCut() bool {
	for _, n := range ix.nodes {
		if slices.ContainsFunc(n.Rounds, func(rd *round) bool { return rd.Cut }) {
			return true
		}
	}
	return false
}

// cutAround reports whether the round of t, or else the last one before it or
// the first one after it, has a cut pod list. Whole rounds further out do not
// show that a pod was not there in between.
func cutAround(n *nodeIdx, t time.Time) bool {
	i := sort.Search(len(n.Rounds), func(i int) bool { return !n.Rounds[i].T.Before(t) })
	switch {
	case i < len(n.Rounds) && n.Rounds[i].T.Equal(t):
		return n.Rounds[i].Cut
	case i < len(n.Rounds) && n.Rounds[i].Cut:
		return true
	}
	return i > 0 && n.Rounds[i-1].Cut
}
