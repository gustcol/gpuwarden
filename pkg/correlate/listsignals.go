// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"cmp"
	"fmt"
	"maps"
	"math"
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
	busy, unknown := ix.busySignals(sigs, out.findings)
	if unknown > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d pod(s) talk to a listed pool and their GPU load can't be judged: no utilization value, or values that stop", unknown))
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
		// Signals go one by one. For a pod whose busy GPU goes with its pool
		// contacts, those that overlap go together, or the load and the
		// contact could land in different findings.
		for _, together := range ix.together(ss, busy[k]) {
			start, end := together[0].start, together[0].end
			for _, s := range together {
				end = maxTime(end, s.end)
			}
			attached := false
			for _, i := range found[k] {
				// Against the window the finding had without lists, so one
				// list signal cannot pull the next one in.
				w := before[i]
				if start.After(w.End.Add(ix.cfg.Skew)) || end.Before(w.Start.Add(-ix.cfg.Skew)) {
					continue
				}
				f := &out.findings[i]
				for _, s := range together {
					if f.Entities.Process != "" {
						s.proc = ""
					}
					if f.Entities.GPU != "" {
						s.gpu = ""
					}
					f.add(s)
				}
				attached = true
			}
			if !attached {
				rest = append(rest, together...)
			}
		}
		for _, f := range ix.groupSignals(k, rest) {
			f.listed = true
			out.findings = append(out.findings, f)
		}
	}
}

// together splits signals, sorted by start, into what is attached in one step:
// each alone, or, if overlap is set, all that overlap.
func (ix *index) together(ss []signal, overlap bool) [][]signal {
	var out [][]signal
	var end time.Time
	for _, s := range ss {
		if overlap && len(out) > 0 && !s.start.After(end.Add(ix.cfg.Skew)) {
			out[len(out)-1] = append(out[len(out)-1], s)
		} else {
			out = append(out, []signal{s})
			end = s.end
		}
		end = maxTime(end, s.end)
	}
	return out
}

func samePod(f Finding, k wkey) bool {
	return f.Entities.Node == k.Node && f.Entities.Namespace == k.Namespace && f.Entities.Pod == k.Pod
}

// keptFlows is how many records to listed pools, at any address and port, make
// a lasting contact.
const keptFlows = 3

// busySignals adds the GPU load of a pod that kept talking to listed pools
// while its GPU was busy, whether the load was flat or not: a miner that adds
// dips is still busy. One or two contacts beside ordinary training are not
// enough. Pods that are too short for that on their own are counted together,
// by node, namespace and kind of controller, unless a pod has GPU or host
// evidence of its own. It returns the keys it added load to.
func (ix *index) busySignals(sigs map[wkey][]signal, found []Finding) (map[wkey]bool, int) {
	busy := map[wkey]bool{}
	unknown := 0
	var times map[wkey]podSeen
	withGPU := map[wkey]bool{}
	type owner struct{ node, namespace, kind string }
	short := map[owner][]wkey{}
	var owners []owner // in the order their first pod was seen
	for _, k := range slices.SortedFunc(maps.Keys(sigs), func(a, b wkey) int { return strings.Compare(a.String(), b.String()) }) {
		if k.Pod == "" || !slices.ContainsFunc(sigs[k], func(s signal) bool { return s.flows }) {
			continue
		}
		if load := ix.busyWhile([]wkey{k}, sigs[k], "the pod talked to a listed pool"); len(load) > 0 {
			sigs[k] = append(sigs[k], load...)
			busy[k] = true
			continue
		}
		// A pod is judged by itself only where its own GPU or host evidence
		// is from the time it talked to the pool. A low finding without
		// either, such as a beacon, does not keep it out.
		meets := func(from, to time.Time) bool {
			return slices.ContainsFunc(sigs[k], func(s signal) bool {
				return s.flows && !from.After(s.end.Add(ix.cfg.Skew)) && !to.Before(s.start.Add(-ix.cfg.Skew))
			})
		}
		if slices.ContainsFunc(sigs[k], func(s signal) bool { return s.layer == Host && !s.uncounted && meets(s.start, s.end) }) ||
			slices.ContainsFunc(found, func(f Finding) bool {
				return samePod(f, k) && meets(f.Window.Start, f.Window.End) && slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Layer == GPU || e.Layer == Host })
			}) {
			continue
		}
		o := owner{node: k.Node, namespace: k.Namespace}
		if js := ix.pods[k]; len(js) > 0 {
			o.kind = js[0].OwnerKind
		}
		if short[o] == nil {
			owners = append(owners, o)
		}
		short[o] = append(short[o], k)
	}
	// Two owners can add to the signals of one node and namespace.
	for _, o := range owners {
		pods := short[o]
		var flows []signal
		var names []string
		for _, k := range pods {
			names = append(names, k.Pod)
			for _, s := range sigs[k] {
				if s.flows {
					flows = append(flows, s)
				}
			}
		}
		if times == nil {
			times = ix.podTimes()
			for _, g := range ix.gpuPods() {
				withGPU[g] = true
			}
		}
		var records []time.Time
		for _, k := range pods {
			records = append(records, times[k].at...)
		}
		with := "the pod talked to a listed pool"
		if len(pods) > 1 {
			with = fmt.Sprintf("%d pods of the namespace talked to a listed pool (%s)", len(pods), namesAndMore(names))
		}
		load := ix.groupBusy(o.node, pods, records, flows, with)
		if len(load) == 0 {
			// Pods that talked to a pool that often, with a load nobody
			// knows, are not clean ones.
			if ix.has[GPU] && ix.often(flows) {
				for _, k := range pods {
					if withGPU[k] && ix.lacksLoad(k, times[k]) {
						unknown++
					}
				}
			}
			continue
		}
		if len(pods) == 1 {
			sigs[pods[0]] = append(sigs[pods[0]], load...)
			busy[pods[0]] = true
			continue
		}
		g := wkey{Node: o.node, Namespace: o.namespace}
		sigs[g] = append(append(sigs[g], flows...), load...)
		busy[g] = true
		// The pool flows leave a pod that would have nothing else. Where the
		// pod has a finding or a signal of its own, they stay there too.
		for _, k := range pods {
			if !slices.ContainsFunc(found, func(f Finding) bool { return samePod(f, k) }) &&
				!slices.ContainsFunc(sigs[k], func(s signal) bool { return !s.flows }) {
				delete(sigs, k)
			}
		}
	}
	return busy, unknown
}

// busyWhile returns the stretches of busy GPU of the pods that hold some of the
// listed flows, if the flows in busy time make a lasting contact: keptFlows of
// them, anywhere in the recording, or one that lasts a window.
func (ix *index) busyWhile(pods []wkey, flows []signal, with string) []signal {
	load := map[string][]usagePt{}
	for _, k := range pods {
		for gpu, pts := range ix.usage[k] {
			load[gpu] = append(load[gpu], pts...)
		}
	}
	out, _ := ix.heldLoads(load, nil, flows, with)
	return out
}

// heldLoads finds the busy stretches of each series that hold listed records,
// and says how many records they hold. real maps the times of a series whose
// pauses were cut out back to the times of the recording, or is nil.
func (ix *index) heldLoads(load map[string][]usagePt, real map[time.Time]time.Time, flows []signal, with string) ([]signal, int) {
	var out []signal
	in := map[int]bool{} // listed records in busy time
	lasting := false
	for _, gpu := range slices.Sorted(maps.Keys(load)) {
		pts := load[gpu]
		slices.SortStableFunc(pts, func(a, b usagePt) int { return a.T.Compare(b.T) })
		for _, s := range ix.loads(pts, math.Inf(1)) {
			if real != nil {
				s.start, s.end, s.detect = real[s.start], real[s.end], real[s.detect]
			}
			held := false
			for _, p := range flows {
				for _, i := range p.recs {
					f := ix.flows[i]
					if f.Time.After(s.end.Add(ix.cfg.Skew)) || flowEnd(f).Before(s.start.Add(-ix.cfg.Skew)) {
						continue
					}
					held, in[i] = true, true
					lasting = lasting || flowEnd(f).Sub(f.Time) >= ix.cfg.SteadyWindow
				}
			}
			if held {
				s.gpu = gpu
				s.ev.Reason += " while " + with
				out = append(out, s)
			}
		}
	}
	if len(in) < keptFlows && !lasting {
		return nil, 0
	}
	return out, len(in)
}

// groupBusy judges pods of one node that are counted together as one workload,
// on whichever GPU each of them got: what counts in each round is the busiest
// of them. It reads that series three ways and takes the one that holds the
// most listed records, so that pauses don't hide a load that comes back:
//   - the rounds in which a pod of the group had a value;
//   - with 0% for the rounds the node reported and no pod did, where the pause
//     is too short to end a run;
//   - the running time alone, over all runs, with the pauses cut out.
func (ix *index) groupBusy(node string, pods []wkey, records []time.Time, flows []signal, with string) []signal {
	var all []usagePt
	gpus := map[string]bool{}
	for _, k := range pods {
		for gpu, pts := range ix.usage[k] {
			gpus[gpu] = true
			all = append(all, pts...)
		}
	}
	if len(all) == 0 {
		return nil
	}
	name := ""
	if len(gpus) == 1 {
		for gpu := range gpus {
			name = gpu
		}
	}
	// The order of pods and GPUs must not decide between equal samples.
	slices.SortFunc(all, func(a, b usagePt) int {
		return cmp.Or(a.T.Compare(b.T), cmp.Compare(b.Util, a.Util), cmp.Compare(b.FB, a.FB), cmp.Compare(ix.ds.RefString(a.Ref), ix.ds.RefString(b.Ref)))
	})
	seen := busiestPerRound(all)

	best, most := ix.heldLoads(map[string][]usagePt{name: seen}, nil, flows, with)
	try := func(pts []usagePt, real map[time.Time]time.Time, with string) {
		if out, n := ix.heldLoads(map[string][]usagePt{name: pts}, real, flows, with); n > most {
			best, most = out, n
		}
	}

	pause, step := runPause, time.Minute
	var rounds []*round
	if n := ix.nodes[node]; n != nil {
		rounds, step = n.Rounds, max(n.Interval, time.Second)
		pause = max(pause, 2*n.Interval)
	}
	slices.SortFunc(records, time.Time.Compare)
	paused := func(from, to time.Time) bool {
		last := from
		for _, t := range timesIn(records, [2]time.Time{from, to}) {
			if t.Sub(last) > pause {
				return true
			}
			last = t
		}
		return to.Sub(last) > pause
	}
	filled := []usagePt{seen[0]}
	next := 0
	for _, p := range seen[1:] {
		q := filled[len(filled)-1]
		if !paused(q.T, p.T) {
			for next < len(rounds) && !rounds[next].T.After(q.T.Add(roundSpread)) {
				next++
			}
			for ; next < len(rounds) && rounds[next].T.Before(p.T.Add(-roundSpread)); next++ {
				filled = append(filled, usagePt{T: rounds[next].T, Has: [2]bool{true, true}, Ref: q.Ref})
			}
		}
		filled = append(filled, p)
	}
	try(filled, nil, with)

	running := slices.Clone(seen)
	real := map[time.Time]time.Time{running[0].T: seen[0].T}
	cut := false
	for i := 1; i < len(running); i++ {
		gap := seen[i].T.Sub(seen[i-1].T)
		if paused(seen[i-1].T, seen[i].T) {
			gap, cut = step, true
		}
		running[i].T = running[i-1].T.Add(gap)
		real[running[i].T] = seen[i].T
	}
	if cut {
		try(running, real, with+", counting the time they ran without the pauses between")
	}
	return best
}

// roundSpread is how far apart the samples of one collection round may be.
const roundSpread = 2 * time.Second

// busiestPerRound keeps, of the samples of each collection round, the one with
// the highest utilization, with the most GPU memory any of them used.
func busiestPerRound(pts []usagePt) []usagePt {
	slices.SortStableFunc(pts, func(a, b usagePt) int { return a.T.Compare(b.T) })
	var out []usagePt
	for _, p := range pts {
		if len(out) == 0 || p.T.Sub(out[len(out)-1].T) > roundSpread {
			out = append(out, p)
			continue
		}
		q := &out[len(out)-1]
		fb, hasFB := max(q.FB, p.FB), q.Has[1] && p.Has[1]
		if p.Has[0] && (!q.Has[0] || p.Util > q.Util) {
			at := q.T
			*q = p
			q.T = at
		}
		q.FB, q.Has[1] = fb, hasFB
	}
	return out
}

// namedPods is how many pods the finding of a group names.
const namedPods = 10

func namesAndMore(names []string) string {
	more := len(names) - namedPods
	if more > 0 {
		names = names[:namedPods]
	}
	out := SafeText(strings.Join(names, ", "))
	if more > 0 {
		out += fmt.Sprintf(" and %d more", more)
	}
	return out
}

// often reports that records to listed pools make a lasting contact.
func (ix *index) often(flows []signal) bool {
	seen := map[int]bool{}
	for _, s := range flows {
		for _, i := range s.recs {
			seen[i] = true
			if f := ix.flows[i]; flowEnd(f).Sub(f.Time) >= ix.cfg.SteadyWindow {
				return true
			}
		}
	}
	return len(seen) >= keptFlows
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
	var both uniq
	for _, k := range kept {
		idx, e := hits[k], entries[k]
		// The operator's two lists disagree. The pool list wins.
		if i := slices.IndexFunc(idx, func(i int) bool { return ix.knownPeer(ix.flows[i]) }); i >= 0 {
			f := ix.flows[idx[i]]
			both.add(fmt.Sprintf("%s:%d", f.Peer, f.PeerPort))
		}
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
	if both.n > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d endpoint(s) are on your pool list and also in --known-peers (%s); the pool list counts, so check which of the two is right", both.n, SafeText(both.list(", "))))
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
