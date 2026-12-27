// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Limits of heartbeat records.
const (
	maxBeatField    = 128 // longest text in a heartbeat
	maxBeatSources  = 16
	maxBeatFindings = 20 // per node and kind, the rest is counted
	// maxBeatInterval is the longest interval, in seconds, a heartbeat may
	// declare. A longer one would hide any pause.
	maxBeatInterval = 86400
	// maxRebootPause is the longest pause a reboot explains. A GPU server
	// can take 15 to 20 minutes to come back, so this leaves some room.
	maxRebootPause = 30 * time.Minute
)

// beatTooLong reports a heartbeat that no agent writes.
func beatTooLong(h *events.Heartbeat) bool {
	if h == nil {
		return false
	}
	if len(h.Sources) > maxBeatSources {
		return true
	}
	for k, v := range h.Sources {
		if len(k) > maxBeatField || len(v) > maxBeatField {
			return true
		}
	}
	return max(len(h.RunID), len(h.BootID), len(h.AgentVersion), len(h.ConfigHash)) > maxBeatField
}

// beatReadable reports whether a heartbeat holds what XLR-040 needs.
func beatReadable(h *events.Heartbeat) bool {
	return h != nil && h.RunID != "" && h.Seq != 0 && h.IntervalSeconds > 0 && h.IntervalSeconds <= maxBeatInterval
}

// heartbeatRule is XLR-040. It reads the heartbeat records, which are no
// layer of their own, so whether it can run depends on the dataset. A
// recording without any heartbeat was made by an older agent, and that alone
// does not make a report incomplete.
func heartbeatRule(ds *Dataset) ruleDef {
	return ruleDef{
		id: IDHeartbeat, scenario: "S7", title: "The agent heartbeat shows a gap or a change",
		avail: func(func(Layer) bool) (string, string) {
			if len(ds.Beats) == 0 {
				if ds.badBeats > 0 {
					return StatusNotEvaluated, fmt.Sprintf("%d heartbeat record(s) have no run id, sequence number or interval, so none could be read", ds.badBeats)
				}
				if ds.problems[Scheduler] != "" {
					return StatusNotEvaluated, "a telemetry file could not be read, so it is not known whether it holds heartbeats"
				}
				return StatusNotEvaluated, "needs heartbeat records, and the input holds none: an agent before 0.5.0, from before heartbeats existed, writes none"
			}
			return StatusEvaluated, ""
		},
		run: ruleHeartbeat,
		// A record that is there and can't be read is not "no heartbeat".
		optional: ds.badBeats == 0,
	}
}

// runSeq names one heartbeat of a node.
type runSeq struct {
	run string
	seq uint64
}

type nodeSource struct{ node, source string }

type sourceCount struct {
	n     int
	first time.Time
}

// beatCheck collects what XLR-040 finds on all nodes.
type beatCheck struct {
	ix  *index
	out ruleOut
	per map[string]int // findings by node and kind

	restarts, reboots, repeated, missing, over, single, odd int

	// The heartbeats that say a source failed or was read in part.
	failed map[nodeSource]*sourceCount
	// Run ids that stand on more than one node. Their heartbeats are no sign
	// that any node was watched.
	sharedRuns map[string]bool
	// The first flow of each node from the start of the recording on.
	firstFlow map[string]time.Time
	told      map[string]bool // findings made so far

	// Sentences about single nodes: the first of each list make the rule
	// degraded, or are notes.
	gaps, failures, longReboots []string
	shortReboots, added, slow   []string
	unwatched                   []string // nodes with single rounds only
}

// atMost appends the first sentences of a list, and how many are left.
func atMost(to, from []string) []string {
	to = append(to, from[:min(len(from), maxBeatFindings)]...)
	if n := len(from) - maxBeatFindings; n > 0 {
		to = append(to, fmt.Sprintf("%d more of the same kind", n))
	}
	return to
}

func (b *beatCheck) finding(kind string, from, to *TRec, end, detect time.Time, reason string, notes ...string) {
	k := from.Node + "\x00" + kind
	if b.told[k+"\x00"+reason] {
		return
	}
	b.told[k+"\x00"+reason] = true
	if b.per[k]++; b.per[k] > maxBeatFindings {
		b.over++
		return
	}
	refs := []Ref{from.Ref}
	if to != nil {
		refs = append(refs, to.Ref)
	}
	start := from.Time
	if end.Before(start) {
		start, end = end, start
	}
	b.out.findings = append(b.out.findings, Finding{
		Entities: Entities{Node: from.Node}, Window: Window{start, end}, DetectableAt: detect,
		Evidence: []Evidence{b.ix.evidence(Host, reason, refs)},
		Notes:    notes,
	})
}

func ruleHeartbeat(ix *index) ruleOut {
	b := &beatCheck{ix: ix, per: map[string]int{}, told: map[string]bool{}, failed: map[nodeSource]*sourceCount{}}
	nodes := map[string][]*TRec{}
	var times []time.Time
	for i := range ix.ds.Beats {
		r := &ix.ds.Beats[i]
		nodes[r.Node] = append(nodes[r.Node], r)
		if !r.Heartbeat.Once {
			times = append(times, r.Time)
		}
	}
	// The recording ends with the last heartbeat or telemetry round. A time
	// more than a day after the one before it does not move the end, as in
	// newIndex. Flow records do not count: they may well cover a longer time.
	slices.SortFunc(times, time.Time.Compare)
	for len(times) >= 2 && times[len(times)-1].Sub(times[len(times)-2]) > 24*time.Hour {
		times = times[:len(times)-1]
	}
	end := ix.telEnd
	if len(times) > 0 {
		end = maxTime(end, times[len(times)-1])
	}
	names := make([]string, 0, len(nodes))
	for name := range nodes {
		names = append(names, name)
	}
	slices.Sort(names)
	b.shared(names, nodes)
	// The recording starts with the first telemetry round or heartbeat, with
	// the same guard as at the end.
	first := 0
	for len(times)-first >= 2 && times[first+1].Sub(times[first]) > 24*time.Hour {
		first++
	}
	start := ix.start
	if len(times) > 0 && (start.IsZero() || times[first].Before(start)) {
		start = times[first]
	}
	// ix.flows is sorted by time.
	b.firstFlow = map[string]time.Time{}
	for i := range ix.flows {
		fl := &ix.flows[i]
		if fl.Time.Before(start) {
			continue
		}
		for _, name := range [2]string{fl.Node, fl.PeerNode} {
			if _, ok := b.firstFlow[name]; !ok {
				b.firstFlow[name] = fl.Time
			}
		}
	}
	for _, name := range names {
		b.node(nodes[name], start, end)
	}

	o := &b.out
	o.notes = append(o.notes, b.earlier(start)...)
	b.slowAgents(names, nodes)
	if b.restarts > 0 {
		o.notes = append(o.notes, fmt.Sprintf("the agent was restarted %d time(s) while its node stayed up", b.restarts))
	}
	if b.reboots > 0 {
		o.notes = append(o.notes, fmt.Sprintf("%d time(s) a node came back with a new boot id, so the pause before it is no finding", b.reboots))
	}
	if b.single > 0 {
		o.notes = append(o.notes, fmt.Sprintf("%d heartbeat(s) are of single rounds (--once), which are not judged for pauses, restarts, changed settings or failed sources", b.single))
	}
	if len(b.unwatched) > 0 {
		o.notes = append(o.notes, fmt.Sprintf("%d node(s) are not watched, as their heartbeats say they ran single rounds only (%s)", len(b.unwatched), some(b.unwatched)))
	}
	o.notes = atMost(o.notes, b.partial(names))
	o.notes = atMost(o.notes, b.oneMachine(names, nodes))
	if list := b.noAgent(nodes, start, end); len(list) > 0 {
		o.notes = append(o.notes, fmt.Sprintf("%d node(s) have flows or Slurm jobs and neither telemetry nor a heartbeat, so it is not known whether an agent ran there (%s)",
			len(list), some(list)))
	}
	o.notes = atMost(o.notes, b.shortReboots)
	o.notes = atMost(o.notes, b.slow)
	o.notes = atMost(o.notes, b.added)

	o.unjudged = atMost(o.unjudged, b.gaps)
	o.unjudged = atMost(o.unjudged, b.failures)
	o.unjudged = atMost(o.unjudged, b.longReboots)
	unjudged := func(n int, format string) {
		if n > 0 {
			o.unjudged = append(o.unjudged, fmt.Sprintf(format, n))
		}
	}
	unjudged(b.missing, "%d heartbeat(s) are missing from the sequence in pauses too short to report, so the recording is not complete")
	unjudged(b.repeated, "%d heartbeat record(s) appear more than once (a file given twice, or records copied)")
	unjudged(b.over, fmt.Sprintf("%%d more gap(s) or change(s) were left out after %d of a kind on one node", maxBeatFindings))
	unjudged(ix.ds.badBeats, "%d heartbeat record(s) have no run id, sequence number or interval and were not read")
	unjudged(b.odd, "%d heartbeat(s) hold what this version does not know or no agent writes: a source or state that is not known, a missing source, or a source or boot id that changes within a run")
	var silent []string
	for _, name := range ix.names {
		if len(ix.nodes[name].Rounds) > 0 && nodes[name] == nil {
			silent = append(silent, name)
		}
	}
	if len(silent) > 0 {
		list := strings.Join(silent[:min(len(silent), maxBeatFindings)], ", ")
		if len(silent) > maxBeatFindings {
			list += ", ..."
		}
		o.unjudged = append(o.unjudged, fmt.Sprintf("%d node(s) with telemetry have no heartbeat while others do (%s)", len(silent), list))
	}
	if ix.ds.problems[Scheduler] != "" {
		o.unjudged = append(o.unjudged, "a telemetry file could not be read in full")
	}
	return b.out
}

// earlier notes flows and Slurm jobs that begin well before the recording,
// which starts with the first telemetry round or heartbeat. That is ordinary
// for a longer flow file, and also what is left when a start was removed on
// every node.
func (b *beatCheck) earlier(start time.Time) []string {
	// The limit of a pause, by the first heartbeat of the recording.
	var first *TRec
	for i := range b.ix.ds.Beats {
		r := &b.ix.ds.Beats[i]
		if !r.Heartbeat.Once && !r.Time.Before(start) && (first == nil || r.Time.Before(first.Time)) {
			first = r
		}
	}
	if first == nil {
		return nil
	}
	limit := max(time.Duration(b.ix.cfg.GapFactor*first.Heartbeat.IntervalSeconds*float64(time.Second)), b.ix.cfg.GapMin)
	var notes []string
	note := func(what string, t time.Time) {
		if !t.IsZero() && start.Sub(t) > limit {
			notes = append(notes, fmt.Sprintf("%s begin at %s, before the first telemetry round or heartbeat at %s, so the time between was not watched",
				what, stamp(t), stamp(start)))
		}
	}
	// ix.flows and the jobs of a node are sorted by time.
	if len(b.ix.flows) > 0 {
		note("flow records", b.ix.flows[0].Time)
	}
	var job time.Time
	for _, n := range b.ix.nodes {
		for _, j := range n.slurm {
			if !j.Start.IsZero() {
				if job.IsZero() || j.Start.Before(job) {
					job = j.Start
				}
				break
			}
		}
	}
	note("Slurm jobs", job)
	return notes
}

// slowAgents notes nodes whose agent declares a much longer interval than the
// others. Such an agent is judged by what it declares.
func (b *beatCheck) slowAgents(names []string, nodes map[string][]*TRec) {
	longest := map[string]float64{}
	var all []float64
	for _, name := range names {
		for _, r := range nodes[name] {
			if !r.Heartbeat.Once {
				longest[name] = max(longest[name], r.Heartbeat.IntervalSeconds)
			}
		}
		if v, ok := longest[name]; ok {
			all = append(all, v)
		}
	}
	if len(all) < 2 {
		return
	}
	slices.Sort(all)
	usual := all[(len(all)-1)/2]
	for _, name := range names {
		if v := longest[name]; v > b.ix.cfg.GapFactor*usual {
			b.slow = append(b.slow, fmt.Sprintf("the agent on %s is set to report every %s, while the others usually report every %s",
				name, dur(time.Duration(v*float64(time.Second))), dur(time.Duration(usual*float64(time.Second)))))
		}
	}
}

// shared reports a run id that stands on more than one node. It is random and
// belongs to one agent process, so records were copied from one node to
// another, or made up.
func (b *beatCheck) shared(names []string, nodes map[string][]*TRec) {
	on := map[string][]*TRec{} // the first record of each run on each node
	var runs []string
	for _, name := range names {
		seen := map[string]bool{}
		for _, r := range nodes[name] {
			v := r.Heartbeat.RunID
			if seen[v] {
				continue
			}
			seen[v] = true
			if on[v] == nil {
				runs = append(runs, v)
			}
			on[v] = append(on[v], r)
		}
	}
	slices.Sort(runs)
	b.sharedRuns = map[string]bool{}
	for _, v := range runs {
		at := on[v]
		if len(at) < 2 {
			continue
		}
		b.sharedRuns[v] = true
		for i, r := range at {
			other := at[(i+1)%len(at)]
			b.finding("shared", r, other, other.Time, maxTime(r.Time, other.Time),
				fmt.Sprintf("one run of the agent reports for %s and for %s (%d node(s) in all), so records of one node were copied to another or made up; they are no sign that either node was watched",
					r.Node, other.Node, len(at)))
		}
	}
}

// oneMachine notes nodes that report one boot id with runs of their own. They
// run on one machine, as the nodes of kind or k3d do. A boot id is as easy to
// make up as to leave alone, so this is no finding.
func (b *beatCheck) oneMachine(names []string, nodes map[string][]*TRec) []string {
	on := map[string][]string{}
	var boots []string
	for _, name := range names {
		seen := map[string]bool{}
		for _, r := range nodes[name] {
			v := r.Heartbeat.BootID
			if v == "" || seen[v] || b.sharedRuns[r.Heartbeat.RunID] {
				continue
			}
			seen[v] = true
			if on[v] == nil {
				boots = append(boots, v)
			}
			on[v] = append(on[v], name)
		}
	}
	var notes []string
	told := map[string]bool{}
	for _, v := range boots {
		if len(on[v]) < 2 {
			continue
		}
		if list := some(on[v]); !told[list] {
			told[list] = true
			notes = append(notes, fmt.Sprintf("these nodes run on one machine, as they report one boot id (container nodes, or a node that was renamed): %s", list))
		}
	}
	return notes
}

// noAgent lists the nodes that are known from flows or Slurm jobs of the
// recording and have neither telemetry nor a heartbeat.
func (b *beatCheck) noAgent(nodes map[string][]*TRec, start, end time.Time) []string {
	found := map[string]bool{}
	add := func(name string) {
		if n := b.ix.nodes[name]; name != "" && nodes[name] == nil && (n == nil || len(n.Rounds) == 0) {
			found[name] = true
		}
	}
	for name, n := range b.ix.nodes {
		for _, j := range n.slurm {
			if !j.Start.IsZero() && !j.Start.After(end) && (j.End.IsZero() || j.End.After(start)) {
				add(name)
			}
		}
	}
	for i := range b.ix.flows {
		if fl := &b.ix.flows[i]; !fl.Time.Before(start) && !fl.Time.After(end) {
			add(fl.Node)
		}
	}
	list := make([]string, 0, len(found))
	for name := range found {
		list = append(list, SafeText(name))
	}
	slices.Sort(list)
	return list
}

// partial says for each node and source how often it was not read in full,
// and what its records lack.
func (b *beatCheck) partial(names []string) []string {
	if len(b.failed) == 0 {
		return nil
	}
	lacks := b.lacks()
	var notes []string
	for _, name := range names {
		for _, source := range []string{telemetry.SourceKube, telemetry.SourceDCGM, telemetry.SourceProc} {
			k := nodeSource{name, source}
			c := b.failed[k]
			if c == nil {
				continue
			}
			what := "the records do not say what is missing"
			if l := lacks[k]; len(l) > 0 {
				what = strings.Join(l[:min(len(l), 8)], "; ")
				if len(l) > 8 {
					what += "; ..."
				}
			}
			notes = append(notes, fmt.Sprintf("%d heartbeat(s) say that the %s source on %s failed or was read in part, the first at %s: %s",
				c.n, source, name, stamp(c.first), what))
		}
	}
	return notes
}

// lacks reads from the telemetry records what a source did not deliver.
func (b *beatCheck) lacks() map[nodeSource][]string {
	found := map[nodeSource]map[string]bool{}
	add := func(node, source, what string) {
		k := nodeSource{node, source}
		if b.failed[k] == nil {
			return
		}
		if found[k] == nil {
			found[k] = map[string]bool{}
		}
		found[k][what] = true
	}
	unreadable := map[string]int{}
	// The unreadable processes are in the source_state records.
	for i := range b.ix.ds.States {
		r := &b.ix.ds.States[i]
		unreadable[r.Node] = max(unreadable[r.Node], r.UnreadableProcesses)
	}
	for i := range b.ix.ds.Telemetry {
		r := &b.ix.ds.Telemetry[i]
		switch r.Type {
		case telemetry.TypeGPUUsage:
			if r.GPUUtilPercent == nil {
				add(r.Node, telemetry.SourceDCGM, "GPU "+clip(r.GPU)+" has records without utilization")
			}
			if r.FBUsedMiB == nil {
				add(r.Node, telemetry.SourceDCGM, "GPU "+clip(r.GPU)+" has records without memory")
			}
		case telemetry.TypePod:
			if r.UnresolvedClaims > 0 {
				add(r.Node, telemetry.SourceKube, "pod "+clip(r.Namespace)+"/"+clip(r.Pod)+" has claims that were not resolved")
			}
		}
	}
	for node, n := range unreadable {
		if n > 0 {
			add(node, telemetry.SourceProc, fmt.Sprintf("up to %d process(es) could not be read", n))
		}
	}
	out := map[nodeSource][]string{}
	for k, m := range found {
		for what := range m {
			out[k] = append(out[k], what)
		}
		slices.Sort(out[k])
	}
	return out
}

// countFailed counts the sources a heartbeat says were not read in full.
func (b *beatCheck) countFailed(r *TRec) {
	for source, state := range r.Heartbeat.Sources {
		if state != telemetry.StateError && state != telemetry.StatePartial {
			continue
		}
		k := nodeSource{r.Node, source}
		c := b.failed[k]
		if c == nil {
			c = &sourceCount{first: r.Time}
			b.failed[k] = c
		}
		c.n++
		if r.Time.Before(c.first) {
			c.first = r.Time
		}
	}
}

// node judges the heartbeats of one node.
func (b *beatCheck) node(recs []*TRec, start, end time.Time) {
	cfg := b.ix.cfg
	slices.SortStableFunc(recs, func(x, y *TRec) int {
		return cmp.Or(x.Time.Compare(y.Time), cmp.Compare(x.Heartbeat.RunID, y.Heartbeat.RunID), cmp.Compare(x.Heartbeat.Seq, y.Heartbeat.Seq))
	})

	// One sequence number of one run is one round. The same record again is
	// a copy; a different record under the same number was made up or edited.
	seen := map[runSeq]*TRec{}
	var beats []*TRec
	for _, r := range recs {
		h := r.Heartbeat
		k := runSeq{h.RunID, h.Seq}
		old := seen[k]
		if old == nil {
			seen[k] = r
			beats = append(beats, r)
			if !knownSources(h.Sources) {
				b.odd++
			}
			continue
		}
		if o := old.Heartbeat; old.Time.Equal(r.Time) && o.ConfigHash == h.ConfigHash && o.BootID == h.BootID && o.Once == h.Once && o.IntervalSeconds == h.IntervalSeconds {
			b.repeated++
			continue
		}
		b.finding("copy", old, r, r.Time, r.Time, fmt.Sprintf("%s has two different heartbeats with number %d of one run, at %s and %s, so a record was copied or made up",
			r.Node, h.Seq, stamp(old.Time), stamp(r.Time)))
	}

	name := recs[0].Node
	var rounds []*round
	if n := b.ix.nodes[name]; n != nil {
		rounds = n.Rounds
	}

	// A single round (--once) says nothing about the time before or after
	// it, so it neither makes nor closes a pause of the running agent.
	var once int
	beats = slices.DeleteFunc(beats, func(r *TRec) bool {
		b.countFailed(r)
		if r.Heartbeat.Once {
			once++
			return true
		}
		return false
	})
	b.single += once
	if len(beats) == 0 {
		b.unwatched = append(b.unwatched, name)
		return
	}
	// The node is judged with its records as they are. A record that another
	// node has too is no sign that this one was watched, so what follows
	// from the others alone is judged as well. A copy can so add findings,
	// and never takes one away.
	own := slices.DeleteFunc(slices.Clone(beats), func(r *TRec) bool { return b.sharedRuns[r.Heartbeat.RunID] })

	// A pause is measured against the interval the agent declared.
	interval := func(r *TRec) time.Duration {
		return time.Duration(r.Heartbeat.IntervalSeconds * float64(time.Second))
	}
	limit := func(r *TRec) time.Duration {
		return max(time.Duration(cfg.GapFactor*float64(interval(r))), cfg.GapMin)
	}

	b.walk(beats, end, limit, true)
	if len(own) == 0 {
		if len(rounds) > 0 {
			b.gaps = append(b.gaps, fmt.Sprintf("%s has telemetry from %s to %s and no heartbeat that counts",
				name, stamp(rounds[0].T), stamp(rounds[len(rounds)-1].T)))
		}
		return
	}
	if len(own) < len(beats) {
		b.walk(own, end, limit, false)
	}

	// The start. Telemetry or a job from well before the first heartbeat
	// means that time went unwatched. A node that shows up late with number
	// 1 and neither was added, which is ordinary. Its pods may well have had
	// traffic before the agent started there, so older flows only add to the
	// note.
	f, l := own[0], own[len(own)-1]
	what, since := b.oldest(name, rounds, start, f.Time)
	switch {
	case what != "" && f.Time.Sub(since) > limit(f):
		b.gaps = append(b.gaps, fmt.Sprintf("%s has %s from %s, and its first heartbeat that counts is at %s, so the time between was not judged",
			name, what, stamp(since), stamp(f.Time)))
	case f.Time.Sub(start) <= limit(f):
		// It is there from the start, perhaps in the middle of a run.
	case f.Heartbeat.Seq > 1:
		b.gaps = append(b.gaps, fmt.Sprintf("the first heartbeat of %s that counts is at %s with number %d, well after the recording starts, so the earlier ones are missing",
			name, stamp(f.Time), f.Heartbeat.Seq))
	default:
		note := fmt.Sprintf("%s first seen at %s, after the recording starts at %s", name, stamp(f.Time), stamp(start))
		if t, ok := b.firstFlow[name]; ok && f.Time.Sub(t) > limit(f) {
			note += fmt.Sprintf("; it has flow records from %s, before its first heartbeat", stamp(t))
		}
		b.added = append(b.added, note)
	}
	if len(rounds) > 0 && rounds[len(rounds)-1].T.Sub(l.Time) > limit(l) {
		b.gaps = append(b.gaps, fmt.Sprintf("%s has telemetry until %s, and its last heartbeat that counts is at %s, so the time between was not judged",
			name, stamp(rounds[len(rounds)-1].T), stamp(l.Time)))
	}
	b.sources(own, limit)
}

// walk finds the pauses, restarts and changes in the heartbeats of one node,
// in order of time. Findings are made once. The rest is counted only if count
// is set.
func (b *beatCheck) walk(beats []*TRec, end time.Time, limit func(*TRec) time.Duration, count bool) {
	cfg := b.ix.cfg
	interval := func(r *TRec) time.Duration {
		return time.Duration(r.Heartbeat.IntervalSeconds * float64(time.Second))
	}
	every := func(r *TRec) string { return "it is set to report every " + dur(interval(r)) }
	var restarts, reboots, missing, odd int
	var long, short []string
	defer func() {
		if count {
			b.restarts += restarts
			b.reboots += reboots
			b.missing += missing
			b.odd += odd
			b.longReboots = append(b.longReboots, long...)
			b.shortReboots = append(b.shortReboots, short...)
		}
	}()

	last := map[string]*TRec{} // the latest heartbeat of each run so far
	for i, r := range beats {
		h := r.Heartbeat
		prev := last[h.RunID]
		// A clock that steps back by less than the skew is left alone.
		if prev != nil && h.Seq < prev.Heartbeat.Seq && r.Time.Sub(prev.Time) > cfg.Skew {
			b.finding("order", prev, r, r.Time, r.Time, fmt.Sprintf("heartbeat %d of %s is dated %s, after number %d of the same run: the clock went back, or records were copied",
				h.Seq, r.Node, stamp(r.Time), prev.Heartbeat.Seq))
		}
		last[h.RunID] = r
		if i == 0 {
			continue
		}
		a := beats[i-1]
		ah := a.Heartbeat
		d := r.Time.Sub(a.Time)
		thr := limit(a)
		if h.ConfigHash != ah.ConfigHash || h.AgentVersion != ah.AgentVersion {
			what := fmt.Sprintf("the settings of the agent on %s changed at %s (hash %s, before %s)", r.Node, stamp(r.Time), clip(h.ConfigHash), clip(ah.ConfigHash))
			if h.AgentVersion != ah.AgentVersion {
				what += fmt.Sprintf("; the version went from %s to %s", clip(ah.AgentVersion), clip(h.AgentVersion))
			}
			b.finding("change", a, r, r.Time, r.Time, what)
		}
		rebooted := h.RunID != ah.RunID && h.BootID != "" && ah.BootID != "" && h.BootID != ah.BootID
		var missed uint64
		switch {
		case h.RunID == ah.RunID:
			if h.BootID != ah.BootID || !sameOff(h.Sources, ah.Sources) && h.ConfigHash == ah.ConfigHash {
				odd++
			}
			if h.Seq > ah.Seq {
				missed = h.Seq - ah.Seq - 1
			}
		case prev != nil:
			// Back to a run that was left: two agents at once.
			b.finding("two", a, r, r.Time, r.Time, fmt.Sprintf("two runs of the agent reported for %s at the same time, around %s", r.Node, stamp(r.Time)))
		case rebooted:
			reboots++
			missing += int(min(h.Seq-1, maxRecords))
			// How much of the pause the reboot took is not known, so its
			// length is told whether or not it is all reboot. A very long
			// one is more than a reboot.
			if d > thr {
				what := fmt.Sprintf("%s sent no heartbeat for %s, from %s to %s, and came back with a new boot id; the recording does not tell how much of that the reboot took",
					r.Node, dur(d), stamp(a.Time), stamp(r.Time))
				if d > maxRebootPause {
					long = append(long, what+", and it is over "+dur(maxRebootPause))
				} else {
					short = append(short, what)
				}
			}
			continue
		default:
			restarts++
			missed = h.Seq - 1
		}
		if d <= thr {
			missing += int(min(missed, maxRecords))
			continue
		}
		what := fmt.Sprintf("no heartbeat from %s for %s, from %s to %s; %s", r.Node, dur(d), stamp(a.Time), stamp(r.Time), every(a))
		var notes []string
		switch {
		case h.RunID != ah.RunID:
			what += "; the agent came back as a new run"
			if h.BootID == "" || ah.BootID == "" {
				notes = append(notes, "the boot id is not known, so a restarted agent cannot be told from a rebooted node")
			}
		case missed > 0:
			what += fmt.Sprintf("; %d heartbeat(s) of the sequence are missing from the recording", missed)
		default:
			what += "; no number is missing, so the agent ran no round in that time (it was paused, or the node was stuck)"
		}
		b.finding("gap", a, r, r.Time, a.Time.Add(thr), what, notes...)
	}

	a := beats[len(beats)-1]
	thr := limit(a)
	if d := end.Sub(a.Time); d > thr {
		b.finding("gap", a, nil, end, a.Time.Add(thr), fmt.Sprintf("no heartbeat from %s after %s, while the recording goes on until %s; %s",
			a.Node, stamp(a.Time), stamp(end), every(a)),
			"a node that was shut down or removed looks the same")
	}
}

// oldest is the oldest telemetry round of a node, or the start of the oldest
// job that ran there, from the start of the recording on. It says what it is,
// or "" for none before the given time.
func (b *beatCheck) oldest(name string, rounds []*round, start, before time.Time) (string, time.Time) {
	what, seen := "", before
	note := func(kind string, t time.Time) {
		if t.Before(seen) {
			what, seen = kind, t
		}
	}
	if len(rounds) > 0 {
		note("telemetry", rounds[0].T)
	}
	if n := b.ix.nodes[name]; n != nil {
		// A job from before the recording is outside what the heartbeats
		// could cover.
		for _, j := range n.slurm {
			if t := maxTime(j.Start, start); !j.Start.IsZero() && (j.End.IsZero() || j.End.After(t)) {
				note("a job", t)
			}
		}
	}
	return what, seen
}

// sources finds a source that was not read in full for longer than the limit.
// A shorter failure is only counted. A source that was never read in full with
// these settings, such as an exporter without utilization, loses nothing by
// being in part, so that is only counted too. A restart changes nothing about
// this. Errors of such a source stay one failure while they come back before
// the source has been in part for longer than the limit.
func (b *beatCheck) sources(beats []*TRec, limit func(*TRec) time.Duration) {
	unread := map[string]map[int64]bool{} // rounds with an incomplete inventory
	for i := range b.ix.ds.States {
		if r := &b.ix.ds.States[i]; r.Source == telemetry.SourceKube && r.State == telemetry.StatePartial {
			if unread[r.Node] == nil {
				unread[r.Node] = map[int64]bool{}
			}
			unread[r.Node][r.Time.UnixNano()] = true
		}
	}
	for _, source := range []string{telemetry.SourceKube, telemetry.SourceDCGM, telemetry.SourceProc} {
		whole := map[string]bool{} // settings that once read the source in full
		var since, until *TRec
		closeStreak := func() {
			if since != nil && until.Time.Sub(since.Time) > limit(since) {
				b.failures = append(b.failures, fmt.Sprintf("the %s source on %s was not read in full from %s to %s",
					source, since.Node, stamp(since.Time), stamp(until.Time)))
			}
			since = nil
		}
		for _, r := range beats {
			switch state := r.Heartbeat.Sources[source]; state {
			case telemetry.StateOK:
				whole[r.Heartbeat.ConfigHash] = true
				closeStreak()
			case telemetry.StateError, telemetry.StatePartial:
				// The agent writes a source_state record when it could not
				// read the inventory, which is a failure from the first round
				// on.
				if state == telemetry.StatePartial && !whole[r.Heartbeat.ConfigHash] && !(source == telemetry.SourceKube && unread[r.Node][r.Time.UnixNano()]) {
					if since != nil && r.Time.Sub(until.Time) > limit(until) {
						closeStreak()
					}
					continue
				}
				if since == nil {
					since = r
				}
				until = r
			default:
				closeStreak()
			}
		}
		closeStreak()
	}
}

// knownSources reports whether a heartbeat names the sources of an agent, each
// with a state an agent writes.
func knownSources(s map[string]string) bool {
	for _, name := range []string{telemetry.SourceKube, telemetry.SourceDCGM, telemetry.SourceProc} {
		if v := s[name]; v != telemetry.StateOK && v != telemetry.StatePartial && v != telemetry.StateError && v != telemetry.StateOff {
			return false
		}
	}
	return len(s) == 3
}

// sameOff reports whether two heartbeats have the same sources turned off.
func sameOff(x, y map[string]string) bool {
	for _, name := range []string{telemetry.SourceKube, telemetry.SourceDCGM, telemetry.SourceProc} {
		if (x[name] == telemetry.StateOff) != (y[name] == telemetry.StateOff) {
			return false
		}
	}
	return true
}

// clip shortens a value from a record for a sentence.
func clip(s string) string {
	s = SafeText(strings.ToValidUTF8(s[:min(len(s), 40)], ""))
	if s == "" {
		return "none"
	}
	return s
}
