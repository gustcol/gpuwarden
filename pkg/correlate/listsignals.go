// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/lists"
)

// shownPeers is how many listed endpoints of a workload get their own evidence.
const shownPeers = 10

// addListSignals adds what matches the operator's pool and process lists to
// the findings of XLR-002.
//
// It runs after the findings without lists are made and only adds: a signal
// that overlaps a finding of the same workload adds its evidence to it, and
// the others make findings of their own. Names of processes and peers come
// from the tenant's side, so nothing here may take a finding or a signal away.
func (ix *index) addListSignals(out *ruleOut) {
	l := ix.cfg.Lists
	pools, procs, _ := l.Counts()
	sigs := map[wkey][]signal{}
	if pools > 0 {
		ix.poolSignals(l, sigs, out)
	}
	if procs > 0 {
		ix.processSignals(l, sigs, out)
	}

	keys := make([]wkey, 0, len(sigs))
	for k := range sigs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	found := map[wkey][]int{}
	before := make([]Window, len(out.findings))
	for i, f := range out.findings {
		k := wkey{f.Entities.Node, f.Entities.Namespace, f.Entities.Pod}
		found[k] = append(found[k], i)
		before[i] = f.Window
	}
	for _, k := range keys {
		ss := sigs[k]
		sort.SliceStable(ss, func(i, j int) bool {
			a, b := ss[i], ss[j]
			switch {
			case !a.start.Equal(b.start):
				return a.start.Before(b.start)
			case a.layer != b.layer:
				return layerOrder(a.layer) < layerOrder(b.layer)
			}
			return a.peer < b.peer
		})
		var rest []signal
		for _, s := range ss {
			attached := false
			for _, i := range found[k] {
				// Against the window the finding had without lists, so one
				// list signal cannot pull the next one in.
				w := before[i]
				if s.start.After(w.End.Add(ix.cfg.Skew)) || s.end.Before(w.Start.Add(-ix.cfg.Skew)) {
					continue
				}
				f := &out.findings[i]
				if f.Entities.Process != "" {
					s.proc = ""
				}
				f.add(s)
				attached = true
			}
			if !attached {
				rest = append(rest, s)
			}
		}
		for _, f := range ix.groupSignals(k, rest) {
			f.listed = true
			out.findings = append(out.findings, f)
		}
	}
}

// stretches splits times in order into runs without a pause longer than the
// steady window, and returns the end index of each run.
func (ix *index) stretches(n int, start, end func(int) time.Time) []int {
	var out []int
	var last time.Time
	for i := range n {
		if i > 0 && start(i).Sub(last) > ix.cfg.SteadyWindow {
			out = append(out, i)
		}
		last = maxTime(last, end(i))
	}
	if n > 0 {
		out = append(out, n)
	}
	return out
}

func (ix *index) poolSignals(l *lists.Lists, sigs map[wkey][]signal, out *ruleOut) {
	if !ix.has[Network] {
		out.notes = append(out.notes, "the operator's pool list was not used: there is no network layer")
		return
	}
	type key struct {
		wkey
		Peer string
		Port int
	}
	hits := map[key][]int{}
	var order []key
	entries := map[key]lists.Entry{}
	for i, f := range ix.flows {
		// The address, or else the name the source gave for it. A match shows
		// the operator's entry, never the name as the input wrote it.
		e, ok := l.Peer(f.Peer, f.PeerPort)
		if !ok {
			e, ok = l.Peer(f.PeerName, f.PeerPort)
		}
		if !ok {
			continue
		}
		k := key{wkey{f.Node, f.Namespace, f.Pod}, f.Peer, f.PeerPort}
		if hits[k] == nil {
			order = append(order, k)
			entries[k] = e
		}
		hits[k] = append(hits[k], i)
	}
	// A tenant chooses how many listed endpoints it talks to. The first few of
	// a workload are reported one by one, the rest together.
	kept, shown := order[:0], map[wkey]int{}
	rest := map[wkey][]int{}
	for _, k := range order {
		if shown[k.wkey] < shownPeers {
			shown[k.wkey]++
			kept = append(kept, k)
			continue
		}
		r := key{wkey: k.wkey}
		if rest[k.wkey] == nil {
			kept = append(kept, r)
		}
		rest[k.wkey] = append(rest[k.wkey], hits[k]...)
	}
	for w, idx := range rest {
		slices.Sort(idx) // flows are in time order
		hits[key{wkey: w}] = idx
	}
	for _, k := range kept {
		idx, e := hits[k], entries[k]
		peer := k.Peer
		if k.Port != 0 {
			peer = fmt.Sprintf("%s:%d", k.Peer, k.Port)
		}
		from := 0
		for _, to := range ix.stretches(len(idx),
			func(i int) time.Time { return ix.flows[idx[i]].Time },
			func(i int) time.Time { return flowEnd(ix.flows[idx[i]]) }) {
			s := signal{layer: Network, peer: peer, flows: true, start: ix.flows[idx[from]].Time, detect: ix.flows[idx[from]].Time}
			var refs []Ref
			for _, i := range idx[from:to] {
				refs = append(refs, ix.flows[i].Ref)
				s.recs = append(s.recs, i)
				s.end = maxTime(s.end, flowEnd(ix.flows[i]))
			}
			reason := fmt.Sprintf("%d flow record(s) to %s, which is on the operator's pool list (entry %s, %s)", len(refs), peer, e.Text, e.Where)
			if k.Peer == "" {
				var others uniq
				for _, i := range idx[from:to] {
					others.add(fmt.Sprintf("%s:%d", ix.flows[i].Peer, ix.flows[i].PeerPort))
				}
				reason = fmt.Sprintf("%d flow record(s) to %d further endpoint(s) on the operator's pool list", len(refs), others.n)
				s.peer = ""
			}
			s.ev = ix.evidence(Network, reason, refs)
			sigs[k.wkey] = append(sigs[k.wkey], s)
			from = to
		}
	}
	if n := l.NameEntries(); n > 0 && !ix.namedPeers {
		out.notes = append(out.notes, fmt.Sprintf("%d entry(s) of the pool list are host names and no flow record carries a name as its peer, so they matched nothing; names are not resolved", n))
	}
}

func (ix *index) processSignals(l *lists.Lists, sigs map[wkey][]signal, out *ruleOut) {
	if !ix.has[Host] {
		out.notes = append(out.notes, "the operator's process list was not used: there is no host layer")
		return
	}
	keys := make([]wkey, 0, len(ix.procs))
	for k := range ix.procs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	short := 0
	for _, k := range keys {
		var hits []procPt
		var found []lists.Entry
		times := map[int64]bool{}
		for _, p := range ix.procs[k] {
			if e, ok := l.Process(p.Rec.Comm, p.Rec.Exe); ok {
				hits, found = append(hits, p), append(found, e)
				times[p.T.Unix()] = true
			}
		}
		// The rounds of all listed names and of all stretches count together,
		// so changing the name or pausing does not stay under the limit.
		if len(times) < ix.cfg.MinRounds {
			if len(times) > 0 {
				short++
			}
			continue
		}
		at := func(i int) time.Time { return hits[i].T }
		// Nothing is known before the round that reaches the limit.
		detect := time.Time{}
		seen := map[int64]bool{}
		for _, p := range hits {
			if seen[p.T.Unix()] = true; len(seen) >= ix.cfg.MinRounds {
				detect = p.T
				break
			}
		}
		from := 0
		for _, to := range ix.stretches(len(hits), at, at) {
			var refs []Ref
			var names, entries uniq
			var recs []*TRec
			rounds := map[int64]bool{}
			cut, onlyInterpreters := false, true
			for i := from; i < to; i++ {
				refs = append(refs, hits[i].Rec.Ref)
				rounds[hits[i].T.Unix()] = true
				recs = append(recs, hits[i].Rec)
				cut = cut || found[i].CommCut
				onlyInterpreters = onlyInterpreters && found[i].Interpreter
			}
			// Only a few names are shown. Interpreters come last, so that
			// they cannot push a telling name out of the text.
			for _, interpreters := range []bool{false, true} {
				for i := from; i < to; i++ {
					if found[i].Interpreter == interpreters {
						names.add(procName(hits[i].Rec))
						entries.add(found[i].Text + ", " + found[i].Where)
					}
				}
			}
			what := "process " + names.first[0]
			s := signal{layer: Host, start: hits[from].T, end: hits[to-1].T, proc: names.first[0], procs: recs, uncounted: onlyInterpreters}
			if names.n > 1 {
				what, s.proc = fmt.Sprintf("processes under %d names (%s)", names.n, names.list(", ")), ""
			}
			s.detect = maxTime(detect, s.start)
			reason := fmt.Sprintf("%s held a GPU device in %d rounds and is on the operator's process list (entry %s)", what, len(rounds), strings.Join(entries.first, "; "))
			if cut {
				reason += "; the kernel keeps 15 bytes of a process name, so only the start of the entry was compared"
			}
			s.ev = ix.evidence(Host, reason, refs)
			sigs[k] = append(sigs[k], s)
			from = to
		}
	}
	if short > 0 {
		out.notes = append(out.notes, fmt.Sprintf("listed process names were seen in fewer than %d rounds in %d workload(s) and are not reported", ix.cfg.MinRounds, short))
	}
}
