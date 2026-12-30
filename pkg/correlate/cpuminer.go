// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"container/heap"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"
)

// XLR-030: CPU pinned at its limit for a long time by a pod or Slurm job that
// holds no GPU, with a connection to a listed pool or a long, quiet
// connection to outside. A busy CPU alone is ordinary and is never reported.
const (
	cpuPinnedShare = 0.9              // of the limit
	cpuPinnedFor   = 2 * time.Hour    // of pinned time
	cpuWithin      = 6 * time.Hour    // inside a stretch of this length
	quietFor       = time.Hour        // how long a connection must last
	quietGap       = 10 * time.Minute // records further apart are two connections
	// quietBytesPerHour is what a connection may move, both ways together,
	// and still be called quiet. A miner's pool protocol needs far less.
	quietBytesPerHour = 20 << 20
)

var cpuRule = ruleDef{
	id: IDCPUMiner, scenario: "S2", title: "CPU pinned by a workload without a GPU, with a suspicious connection",
	uses: []Layer{Scheduler, Network},
	avail: func(has func(Layer) bool) (string, string) {
		if m := missing(has, Scheduler, Network); len(m) > 0 {
			return StatusNotEvaluated, "needs the " + strings.Join(m, " and the ") + " layer"
		}
		return StatusEvaluated, ""
	},
	run: ruleCPUMiner,
}

// cpuSubject is one pod on a node, or one Slurm job on a node.
type cpuSubject struct {
	wkey
	Job string
}

func (s cpuSubject) String() string {
	if s.Job != "" {
		return "job " + s.Job + " on " + s.Node
	}
	return s.wkey.String()
}

type span struct {
	start, end time.Time
	cores      float64
	limit      float64
	ref        Ref
}

func ruleCPUMiner(ix *index) ruleOut {
	var out ruleOut
	pinned, unlimited := map[cpuSubject][]span{}, map[cpuSubject][]span{}
	unnamed := 0
	for _, u := range ix.ds.Usage {
		s := cpuSubject{wkey: wkey{Node: u.Node, Namespace: u.Namespace, Pod: u.Pod}}
		if job, ok := strings.CutPrefix(u.JobID, "slurm:"); ok {
			s = cpuSubject{wkey{Node: u.Node}, job}
		} else if s.Pod == "" && u.PodUID == "" {
			continue // a static pod, see staticNote
		} else if s.Pod == "" {
			n := ix.nodes[u.Node]
			if n == nil || n.byUID[u.PodUID] == nil {
				unnamed++
				continue
			}
			s.Namespace, s.Pod = n.byUID[u.PodUID].Namespace, n.byUID[u.PodUID].Pod
		}
		x := u.Usage
		p := span{start: u.Time.Add(-time.Duration(x.WindowSeconds) * time.Second), end: u.Time, cores: x.CPUCores, ref: u.Ref}
		switch {
		case x.CPULimitCores == nil:
			if x.CPUCores >= 1 {
				unlimited[s] = append(unlimited[s], p)
			}
		case x.CPUCores >= cpuPinnedShare**x.CPULimitCores:
			p.limit = *x.CPULimitCores
			pinned[s] = append(pinned[s], p)
		}
	}
	out.unjudged = addCount(out.unjudged, unnamed, "CPU use record(s) name a pod only by a UID that no pod record has")
	keys := make([]cpuSubject, 0, len(pinned))
	for s := range pinned {
		keys = append(keys, s)
	}
	for s := range unlimited {
		if pinned[s] == nil {
			keys = append(keys, s)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	// The flows of each pod, and of each Slurm job that a record names.
	jobFlows := map[cpuSubject][]int{}
	for i, f := range ix.flows {
		if f.JobID != "" {
			s := cpuSubject{wkey{Node: f.Node}, f.JobID}
			jobFlows[s] = append(jobFlows[s], i)
		}
	}
	unknownGPU, noFlows, noSize, doubled := 0, 0, 0, 0
	alone, unseen := 0, 0 // busy without a limit: no suspicious connection, no connection at all
	for _, s := range keys {
		first := len(out.findings)
		for _, c := range cpuStretches(pinned[s], unlimited[s]) {
			st, noLimit := c.spans, c.noLimit
			from, to := st[0].start, st[len(st)-1].end
			flows := jobFlows[s]
			if s.Job == "" {
				flows = ix.bySrc[s.wkey]
			}
			var overlap []int
			for _, i := range flows {
				f := ix.flows[i]
				if !flowEnd(f).Before(from.Add(-ix.cfg.Skew)) && !f.Time.After(to.Add(ix.cfg.Skew)) {
					overlap = append(overlap, i)
				}
			}
			pool := ix.poolFlows(overlap)
			quiet, unsized, twice := ix.quietFlows(overlap)
			suspicious := len(pool.recs) > 0 || len(quiet.recs) > 0
			if noLimit && !suspicious && unsized == 0 {
				if len(flows) == 0 {
					unseen++
				} else {
					alone++
				}
				continue
			}
			tenant, holds, known := ix.gpuHeld(s, from, to)
			switch {
			case !known:
				unknownGPU++
				continue
			case holds:
				continue
			case len(flows) == 0:
				noFlows++
				continue
			}
			noSize += unsized
			doubled += twice
			if !suspicious {
				continue
			}
			f := Finding{
				Entities: Entities{Node: s.Node, Namespace: s.Namespace, Pod: s.Pod, Job: s.Job, Tenant: tenant},
				Window:   Window{from, to},
				thin:     len(pool.recs) == 0,
			}
			var refs []Ref
			var total time.Duration
			low, high := st[0].cores, st[0].limit
			for _, p := range st {
				refs = append(refs, p.ref)
				total += p.end.Sub(p.start)
				low, high = min(low, p.cores), max(high, p.limit)
			}
			// Enough pinned time had passed at this record.
			var seen time.Duration
			for _, p := range st {
				f.DetectableAt = p.end
				if seen += p.end.Sub(p.start); seen >= cpuPinnedFor {
					break
				}
			}
			reason := fmt.Sprintf("CPU at %d%% of its limit or more for %s (at least %.2f cores, limit %.2f) while it held no GPU", int(cpuPinnedShare*100), dur(total), low, high)
			if noLimit {
				known := "no CPU limit was known"
				if high > 0 {
					known += " for part of that time"
				}
				reason = fmt.Sprintf("at least %.2f cores for %s while it held no GPU; %s, so whether it was pinned cannot be told", low, dur(total), known)
				f.Notes = append(f.Notes, known)
			}
			f.Evidence = []Evidence{ix.evidence(Host, reason, refs)}
			for _, sig := range []netSignal{pool, quiet} {
				if len(sig.recs) == 0 {
					continue
				}
				var frefs []Ref
				for _, i := range sig.recs {
					frefs = append(frefs, ix.flows[i].Ref)
				}
				f.Evidence = append(f.Evidence, ix.evidence(Network, sig.reason, frefs))
				if f.Entities.Peer == "" {
					f.Entities.Peer = sig.peer
				}
				f.DetectableAt = maxTime(f.DetectableAt, sig.detect)
			}
			if f.thin {
				f.Notes = append(f.Notes, "a long quiet connection is also what many ordinary programs keep open; no pool on your list was contacted")
			}
			// Two sources of one pod, one of them with gaps, can make a run
			// of each kind over the same time. The pinned one says it.
			if noLimit && ix.saidBy(out.findings[first:], f) {
				continue
			}
			out.findings = append(out.findings, f)
		}
	}
	out.unjudged = addCount(out.unjudged, unknownGPU, "busy workload(s) could not be checked for a GPU (no pod record, or no usable sacct row)")
	out.unjudged = addCount(out.unjudged, noFlows, "pinned workload(s) without a GPU have no connection record that names them")
	out.unjudged = addCount(out.unjudged, noSize, "connection(s) of busy workloads have records with no byte counts, so whether they were quiet cannot be told in full")
	out.unjudged = addCount(out.unjudged, doubled, "connection(s) of busy workloads are quiet only if input files or sockets that overlap in time saw the same traffic, which cannot be told (join the files of one export into one)")
	out.notes = addCount(out.notes, alone, "workload(s) used a core or more for a long time without a CPU limit, with no connection to a listed pool and no long quiet one")
	out.notes = addCount(out.notes, unseen, "workload(s) used a core or more for a long time without a CPU limit and have no connection record that names them")
	if ix.cfg.Lists == nil {
		out.notes = append(out.notes, "no pool list was given (--lists), so only long quiet connections were looked for")
	}
	return out
}

type stretch struct {
	spans   []span
	noLimit bool // no limit was known for all or part of it
}

// cpuStretches returns the long runs of one workload: first those pinned at a
// limit, then those of the time that is left, where it used a core or more.
// Without a limit a workload cannot be called pinned, so the second kind is
// judged only where its connections are suspicious by themselves. Both kinds
// are judged: a workload comes back under the same name, and an earlier
// pinned run must not hide a later one.
func cpuStretches(pinned, unlimited []span) []stretch {
	var out []stretch
	var judged []span
	for _, st := range longStretches(pinned) {
		out = append(out, stretch{spans: st})
		judged = append(judged, st...)
	}
	if len(unlimited) == 0 {
		return out
	}
	// Pinned time that was too short by itself adds to the time without a
	// limit.
	loose := slices.Clone(unlimited)
	for _, p := range pinned {
		if p.cores >= 1 {
			loose = append(loose, p)
		}
	}
	for _, st := range longStretches(outside(loose, judged)) {
		out = append(out, stretch{spans: st, noLimit: true})
	}
	return out
}

// outside returns the time of ps that taken does not cover, each moment once.
// The spans of taken are in time order and do not overlap. A tenant chooses
// how many records there are, so both are walked once.
func outside(ps, taken []span) []span {
	slices.SortStableFunc(ps, func(a, b span) int { return a.start.Compare(b.start) })
	var out []span
	var done time.Time
	i := 0 // the first span of taken that ends after done
	for _, p := range ps {
		if p.start.Before(done) {
			p.start = done
		}
		for p.end.After(p.start) {
			for i < len(taken) && !taken[i].end.After(p.start) {
				i++
			}
			if i == len(taken) || !taken[i].start.Before(p.end) {
				out, done = append(out, p), p.end
				break
			}
			if t := taken[i]; t.start.After(p.start) {
				before := p
				before.end = t.start
				out = append(out, before)
			}
			p.start, done = taken[i].end, taken[i].end
		}
	}
	return out
}

// saidBy says whether one of the findings of the same workload already covers
// the time of f, with the same peer and no weaker a connection.
func (ix *index) saidBy(found []Finding, f Finding) bool {
	return slices.ContainsFunc(found, func(o Finding) bool {
		return o.Entities.Peer == f.Entities.Peer && (!o.thin || f.thin) &&
			!f.Window.Start.Before(o.Window.Start.Add(-ix.cfg.Skew)) && !f.Window.End.After(o.Window.End.Add(ix.cfg.Skew))
	})
}

// longStretches returns the runs of spans that hold cpuPinnedFor of time
// inside cpuWithin. Overlapping records, such as two sources for one pod,
// count their time once.
func longStretches(ps []span) [][]span {
	sort.SliceStable(ps, func(i, j int) bool { return ps[i].end.Before(ps[j].end) })
	var once []span
	for _, p := range ps {
		if len(once) > 0 && p.start.Before(once[len(once)-1].end) {
			p.start = once[len(once)-1].end
		}
		if p.end.After(p.start) {
			once = append(once, p)
		}
	}
	var out [][]span
	i, last := 0, -1 // last is the newest span already in a run
	var sum time.Duration
	for j, p := range once {
		sum += p.end.Sub(p.start)
		for i < j && p.end.Sub(once[i].start) > cpuWithin {
			sum -= once[i].end.Sub(once[i].start)
			i++
		}
		// A single record longer than cpuWithin is an average over all of
		// it, so it counts as it is.
		if sum < cpuPinnedFor {
			continue
		}
		if len(out) > 0 && i <= last {
			out[len(out)-1] = append(out[len(out)-1], once[last+1:j+1]...)
		} else {
			out = append(out, slices.Clone(once[i:j+1]))
		}
		last = j
	}
	return out
}

// gpuHeld says whether the workload held a GPU between from and to, and
// whether that can be told at all.
func (ix *index) gpuHeld(s cpuSubject, from, to time.Time) (tenant string, holds, known bool) {
	n := ix.nodes[s.Node]
	if n == nil {
		return "", false, false
	}
	if s.Job != "" {
		for _, p := range ix.procs[wkey{Node: s.Node}] {
			if p.Rec.SlurmJob == s.Job && !p.T.Before(from) && !p.T.After(to) && holdsGPUDevice(p.Rec.Devices) {
				return "", true, true
			}
		}
		for _, j := range ix.slurmAt(s.Node, from, to) {
			if j.ID != s.Job {
				continue
			}
			if j.Conflict || j.GPUs < 0 || j.GPUs == 0 && !ix.sacctHasGPU {
				return "", false, false
			}
			tenant, holds, known = j.Tenant, holds || j.GPUs > 0, true
		}
		return tenant, holds, known
	}
	for _, p := range ix.procs[s.wkey] {
		if !p.T.Before(from) && !p.T.After(to) && holdsGPUDevice(p.Rec.Devices) {
			return s.Namespace, true, true
		}
	}
	for _, j := range ix.pods[s.wkey] {
		if !ix.overlaps(j, from, to) {
			continue
		}
		if j.GPUs == 0 && j.UnresolvedClaims > 0 {
			return "", false, false
		}
		holds, known = holds || j.GPUs > 0, true
	}
	return s.Namespace, holds, known
}

type netSignal struct {
	recs   []int
	reason string
	peer   string
	detect time.Time
}

// poolFlows returns the flows to endpoints on the operator's pool list.
func (ix *index) poolFlows(idx []int) netSignal {
	var s netSignal
	l := ix.cfg.Lists
	if l == nil {
		return s
	}
	var entries uniq
	for _, i := range idx {
		f := ix.flows[i]
		e, ok := l.Peer(f.Peer, f.PeerPort)
		if !ok {
			e, ok = l.Peer(f.PeerName, f.PeerPort)
		}
		if !ok {
			continue
		}
		if s.recs = append(s.recs, i); s.peer == "" {
			s.peer, s.detect = peerText(f), flowEnd(f)
		}
		entries.add(e.Text + ", " + e.Where)
	}
	s.reason = fmt.Sprintf("%d flow record(s) to the operator's pool list (entry %s)", len(s.recs), strings.Join(entries.first, "; "))
	return s
}

// quietFlows returns the first outside connection that lasted quietFor or
// longer and moved little, and how many long ones could not be judged in full
// because records lack a byte count. The records with both counts are judged by
// themselves, so one with neither, such as a contact of a second source, takes
// nothing from what they show. One with a single count adds its bytes.
//
// Records name no connection, so records of two sources that overlap in time may
// be one transfer seen twice or two transfers. A connection that is over the
// limit with all of them added and under it with them counted once is returned
// too, and counted in twice.
func (ix *index) quietFlows(idx []int) (best netSignal, unsized, twice int) {
	type key struct {
		peer string
		port int
	}
	by := map[key][]int{}
	var order []key
	for _, i := range idx { // in time order
		f := ix.flows[i]
		if f.PeerScope != ScopeExternal || f.Peer == "" || ix.knownPeer(f) {
			continue
		}
		k := key{f.Peer, f.PeerPort}
		if by[k] == nil {
			order = append(order, k)
		}
		by[k] = append(by[k], i)
	}
	sureBest := false // best is quiet with every record added
	for _, k := range order {
		ids := by[k]
		for from := 0; from < len(ids); {
			to, start, end, _ := ix.connection(ids, from)
			var counted []int
			for _, i := range ids[from:to] {
				if f := ix.flows[i]; !f.NoOut && !f.NoIn {
					counted = append(counted, i)
				}
			}
			missing := to - from - len(counted)
			found, spoiled := false, false
			for a := 0; a < len(counted); {
				b, first, last, bytes := ix.connection(counted, a)
				moved := slices.Clone(counted[a:b])
				// A record with one count still says what it moved.
				for _, i := range ids[from:to] {
					if f := ix.flows[i]; (f.NoOut || f.NoIn) && !f.Time.Before(first) && !f.Time.After(last) {
						bytes = addBytes(bytes, addBytes(f.BytesOut, f.BytesIn))
						moved = append(moved, i)
					}
				}
				sure := quiet(first, last, bytes)
				once := bytes
				if !sure {
					once = ix.countedOnce(moved)
				}
				if sure || quiet(first, last, once) {
					found = true
					if !sure {
						twice++
					}
					if len(best.recs) == 0 || sure && !sureBest {
						sureBest = sure
						peer := peerText(ix.flows[counted[a]])
						best = netSignal{recs: slices.Clone(counted[a:b]), peer: peer, detect: first.Add(quietFor),
							reason: fmt.Sprintf("a connection to %s outside the cluster for %s that moved %d bytes", peer, dur(last.Sub(first)), once)}
						if !sure {
							best.reason += fmt.Sprintf(" if input files or sockets that overlap in time saw the same traffic, and %d if they did not", bytes)
						}
						if missing > 0 {
							best.reason += fmt.Sprintf(", with %d record(s) of it lacking a byte count", missing)
						}
					}
				} else if quiet(first, last, ix.countedOnce(counted[a:b])) {
					// Without the records with one count it would be a
					// finding, and they may count the same bytes a second time.
					spoiled = true
				}
				a = b
			}
			if missing > 0 {
				// Counted once, as copies of records that lack a count must
				// not push a connection over the limit without a word.
				if found || spoiled || quiet(start, end, ix.countedOnce(ids[from:to])) {
					unsized++
				}
			}
			from = to
		}
	}
	return best, unsized, twice
}

// countedOnce returns the bytes of the records with copies counted once. Only
// records of different sources can be copies: at each instant the rates of one
// source are added, and the highest source counts. A source is an input file,
// and socket polling is one of its own. A record with no duration is given one
// second. With a single source the result is the plain sum.
func (ix *index) countedOnce(ids []int) int64 {
	type source struct {
		file   int
		polled bool
	}
	type edge struct {
		at     time.Time
		source int
		rate   float64 // negative where a record ends
	}
	number := map[source]int{}
	edges := make([]edge, 0, 2*len(ids))
	var total int64
	for _, i := range ids {
		f := ix.flows[i]
		k := source{f.Ref.Src, f.Polled}
		n, ok := number[k]
		if !ok {
			n = len(number)
			number[k] = n
		}
		bytes := addBytes(f.BytesOut, f.BytesIn)
		total = addBytes(total, bytes)
		end := maxTime(flowEnd(f), f.Time.Add(time.Second))
		rate := float64(bytes) / end.Sub(f.Time).Seconds()
		edges = append(edges, edge{f.Time, n, rate}, edge{end, n, -rate})
	}
	if len(number) < 2 {
		return total
	}
	slices.SortFunc(edges, func(a, b edge) int { return a.at.Compare(b.at) })
	rates := make([]float64, len(number))
	running := make([]int, len(number))
	var highest rateHeap // entries that no longer match rates are dropped late
	var sum float64
	var t time.Time
	for next := 0; next < len(edges); {
		for len(highest) > 0 && highest[0].rate != rates[highest[0].source] {
			heap.Pop(&highest)
		}
		if len(highest) > 0 {
			sum += highest[0].rate * edges[next].at.Sub(t).Seconds()
		}
		for t = edges[next].at; next < len(edges) && edges[next].at.Equal(t); next++ {
			e := edges[next]
			if e.rate < 0 {
				running[e.source]--
			} else {
				running[e.source]++
			}
			rates[e.source] += e.rate
			if running[e.source] == 0 {
				rates[e.source] = 0 // no rounding error is carried on
			}
			heap.Push(&highest, sourceRate{e.source, rates[e.source]})
		}
	}
	if sum >= float64(total) {
		return total
	}
	return int64(math.Ceil(sum - 0.01)) // the rates are not exact
}

type sourceRate struct {
	source int
	rate   float64
}

type rateHeap []sourceRate

func (h rateHeap) Len() int           { return len(h) }
func (h rateHeap) Less(i, j int) bool { return h[i].rate > h[j].rate }
func (h rateHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *rateHeap) Push(x any)        { *h = append(*h, x.(sourceRate)) }
func (h *rateHeap) Pop() any {
	s := (*h)[len(*h)-1]
	*h = (*h)[:len(*h)-1]
	return s
}

// connection takes the records of one peer from ids[from] on that follow each
// other within quietGap, and returns where they end, when, and their bytes.
func (ix *index) connection(ids []int, from int) (to int, start, end time.Time, bytes int64) {
	start, end = ix.flows[ids[from]].Time, flowEnd(ix.flows[ids[from]])
	for to = from; to < len(ids) && !ix.flows[ids[to]].Time.After(end.Add(quietGap)); to++ {
		f := ix.flows[ids[to]]
		end = maxTime(end, flowEnd(f))
		bytes = addBytes(bytes, addBytes(f.BytesOut, f.BytesIn))
	}
	return to, start, end, bytes
}

func quiet(start, end time.Time, bytes int64) bool {
	length := end.Sub(start)
	return length >= quietFor && float64(bytes) <= quietBytesPerHour*length.Hours()
}

func peerText(f Flow) string {
	if f.PeerPort == 0 {
		return f.Peer
	}
	return fmt.Sprintf("%s:%d", f.Peer, f.PeerPort)
}
