// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

// The RDMA rules (S6). They read the event records of gpuwarden events --from rdma
// (docs/events-schema.md) and join resource owners with the scheduler layer.

import (
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/rdma"
)

type rdmaRec struct {
	e   events.Event
	ref Ref
}

type rdmaData struct {
	counters, resources, beats []rdmaRec
	problem                    string // an input that could not be read
	noNode                     int    // records without a node name
}

func (r rdmaData) without(l Layer) rdmaData {
	switch l {
	case Network:
		r.counters = nil
	case Host:
		r.resources = nil
		r.beats = nil
	}
	return r
}

// LoadRDMA reads a file of event records. A file that cannot be read returns
// the error and leaves the RDMA rules degraded or not evaluated.
func (d *Dataset) LoadRDMA(path string) error {
	f, err := openLimited(path)
	if err == nil {
		defer f.Close()
		err = d.addRDMAFrom(path, f)
	}
	if err != nil {
		d.given["rdma"] = true
		d.rdma.problem = SafeText(filepath.Base(path)) + ": " + SafeText(err.Error())
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	return nil
}

func (d *Dataset) addRDMAFrom(label string, r io.Reader) error {
	evs, lines, err := events.ReadLines(r)
	if err != nil {
		return err
	}
	d.addRDMA(label, evs, lines)
	return nil
}

// AddRDMA adds records that are already in memory.
func (d *Dataset) AddRDMA(label string, evs []events.Event) {
	lines := make([]int, len(evs))
	for i := range lines {
		lines[i] = i + 1
	}
	d.addRDMA(label, evs, lines)
}

func (d *Dataset) addRDMA(label string, evs []events.Event, lines []int) {
	d.given["rdma"] = true
	src := d.source(label)
	for i, e := range evs {
		rec := rdmaRec{e, Ref{Src: src, Line: lines[i]}}
		switch {
		case e.Node == "":
			d.rdma.noNode++
		case e.RDMACounter != nil:
			d.rdma.counters = append(d.rdma.counters, rec)
		case e.RDMAResource != nil:
			d.rdma.resources = append(d.rdma.resources, rec)
		case e.Heartbeat != nil:
			d.rdma.beats = append(d.rdma.beats, rec)
		}
	}
}

func (r *rdmaData) listed() bool {
	return len(r.resources) > 0 || slices.ContainsFunc(r.beats, func(b rdmaRec) bool {
		return b.e.Heartbeat.Sources[rdma.SourceQP] == rdma.StateOK
	})
}

func needCounters(r *rdmaData) string {
	if len(r.counters) == 0 {
		return joinReasons("needs RDMA port counters", r.problem)
	}
	return ""
}

func joinReasons(a, b string) string {
	if b == "" {
		return a
	}
	return a + "; " + b
}

var rdmaRules = []ruleDef{
	{
		id: IDRDMAOrphan, scenario: "S6", title: "RDMA resource tied to no job or pod",
		uses: []Layer{Scheduler},
		avail: func(has func(Layer) bool) (string, string) {
			if !has(Scheduler) {
				return StatusNotEvaluated, "needs the scheduler layer to know which jobs and pods there are"
			}
			return StatusEvaluated, ""
		},
		rdma: func(r *rdmaData) string {
			if !r.listed() {
				return joinReasons("needs a list of RDMA resources (rdma resource show qp)", r.problem)
			}
			return ""
		},
		run: ruleRDMAOrphan,
	},
	{
		id: IDRDMAErrors, scenario: "S6", title: "RDMA partition or memory access errors",
		avail: func(func(Layer) bool) (string, string) { return StatusEvaluated, "" },
		rdma:  needCounters,
		run: func(ix *index) ruleOut {
			return ruleRDMACounters(ix, rdma.AccessCounters,
				"This is what a peer or process outside its partition or memory rights causes; a wrong configuration or a program error does too.")
		},
	},
	{
		id: IDRDMALink, scenario: "fault", title: "RDMA link errors",
		avail: func(func(Layer) bool) (string, string) { return StatusEvaluated, "" },
		rdma:  needCounters,
		run: func(ix *index) ruleOut {
			return ruleRDMACounters(ix, rdma.LinkCounters,
				"These counters point at the link (cable, transceiver, port), not at a tenant.")
		},
	},
}

// ---- XLR-020: RDMA resource tied to no job or pod (S6) ----

// Snapshots a resource owner must show up in before it rates above low, and
// how far apart two must be to count as two: the files of one collection are
// saved moments apart.
const (
	rdmaSnapshots = 2
	rdmaApart     = time.Minute
)

type orphan struct {
	node, what  string
	names       map[string]bool // of the programs
	pids        map[int]bool
	job, podUID string
	unchecked   bool // named in --host-allow, but the file is not known to be that one
	outside     bool // seen outside every pod and job, not only where that isn't known
	refs, sched []Ref
	times       map[int64]time.Time
	ids         map[string]bool
	schedReason string
	note        string
}

func ruleRDMAOrphan(ix *index) ruleOut {
	var out ruleOut
	groups := map[string]*orphan{}
	var order []string
	var hidden, noSched, noInventory, slurmHeld, unclear, conflict, unplaced int
	seen := ix.sacctSeen()
	hiddenOn, unplacedOn := map[string]bool{}, map[string]bool{}
	rows := map[string]bool{} // job ids that sacct lists as they are
	for _, j := range ix.ds.merged() {
		rows[j.ID] = true
	}
	for _, rec := range ix.ds.rdma.resources {
		e, res := rec.e, rec.e.RDMAResource
		if res.Kernel {
			continue // NFS over RDMA, IPoIB and storage clients own these
		}
		if res.PID == nil || res.Cgroup == "" {
			hidden, hiddenOn[e.Node] = hidden+1, true
			continue
		}
		process := res.Exe
		if process == "" {
			process = res.Comm
		}
		if process == "" {
			process = fmt.Sprintf("pid %d", *res.PID)
		}
		var what, reason, note string
		var sched []Ref
		job, podUID, unchecked, unknown := "", "", false, false
		n := ix.nodes[e.Node]
		switch res.Cgroup {
		case rdma.CgroupPod:
			switch {
			case e.PodUID == "":
				hidden, hiddenOn[e.Node] = hidden+1, true
				continue
			case ix.podHeld(n, e.PodUID, e.Time):
				continue
			case !ix.inventory(e.Node) || len(n.byUID) == 0:
				noSched++
				continue
			case cutAround(n, e.Time) || !ix.listedAround(n, e.Time):
				noInventory++ // the pod may be newer or older than what was listed
				continue
			}
			what, podUID = "pod "+e.PodUID, e.PodUID
			reason = fmt.Sprintf("its cgroup names pod UID %s, which the pod inventory of %s does not list at that time", SafeText(e.PodUID), e.Node)
			sched = []Ref{n.FirstPod}
			if j := n.byUID[e.PodUID]; j != nil {
				sched = []Ref{j.Ref}
			}
		case rdma.CgroupUnjudged:
			// Still a finding, so that taking such a name does not turn one
			// into a note. It joins the host processes: the same program or
			// PID is one finding with the same fingerprint.
			unplaced, unplacedOn[e.Node] = unplaced+1, true
			what, unknown = "host", true
		case rdma.CgroupSlurm:
			id, ok := strings.CutPrefix(e.JobID, "slurm:")
			if !ok || id == "" {
				hidden, hiddenOn[e.Node] = hidden+1, true
				continue
			}
			jobs := ix.slurmAt(e.Node, e.Time, e.Time)
			if i := slices.IndexFunc(jobs, func(j *Job) bool { return j.ID == id }); i >= 0 {
				if jobs[i].Conflict {
					conflict++
				}
				continue
			}
			// The cgroup has the number slurmctld gave the job. sacct writes
			// array tasks and parts of heterogeneous jobs another way, and no
			// SLUID, so with such a job on the node the two can't be compared,
			// unless sacct lists the number itself somewhere else.
			if len(jobs) > 0 && !rows[id] && (!digits(id) || slices.ContainsFunc(jobs, func(j *Job) bool { return !digits(j.ID) })) {
				unclear++
				continue
			}
			if !ix.hasSacct {
				noSched++
				continue
			}
			what, job = "job "+e.JobID, e.JobID
			said := fmt.Sprintf("Slurm job %s does not hold %s at that time by the sacct file", SafeText(id), e.Node)
			if seen.covers(e.Time, e.Time, ix.cfg.Skew) {
				reason = "its cgroup names a job, and " + said
				sched = ix.nearestJobs(e.Node, e.Time)
			} else {
				note = said + "; " + unlisted
			}
		case rdma.CgroupHost:
			// The list trusts a path only when the file there is the one that
			// runs: a process in its own mount namespace can show any path.
			r := &TRec{}
			r.Exe = res.Exe
			if ok, _ := ix.hostAllowed(r); ok && res.Exe != "" {
				if res.ExeVerified {
					continue
				}
				unchecked = true
			}
			if len(ix.slurmAt(e.Node, e.Time, e.Time)) > 0 {
				slurmHeld++
				continue
			}
			what = "host"
			switch {
			case ix.hasSacct && seen.covers(e.Time, e.Time, ix.cfg.Skew):
				reason = fmt.Sprintf("the process runs outside every pod and job, and no Slurm job in the sacct file holds %s at that time", e.Node)
				sched = ix.nearestJobs(e.Node, e.Time)
			case ix.inventory(e.Node):
				reason = fmt.Sprintf("the process runs outside every pod on %s", e.Node)
				sched = []Ref{n.FirstPod}
			case ix.hasSacct:
				note = fmt.Sprintf("no Slurm job in the sacct file holds %s at that time; %s", e.Node, unlisted)
			default:
				noSched++
				continue
			}
		default:
			hidden, hiddenOn[e.Node] = hidden+1, true
			continue
		}
		// A pod or a job is one owner, whatever its programs are called: a
		// running program can be renamed between two snapshots. A host process
		// is told by its name, and joined below with those of the same PID.
		key := e.Node + "\x00" + what
		if what == "host" {
			key += "\x00" + process
		}
		g := groups[key]
		if g == nil {
			g = &orphan{node: e.Node, job: job, podUID: podUID, what: what, names: map[string]bool{}, pids: map[int]bool{}, times: map[int64]time.Time{}, ids: map[string]bool{}}
			groups[key] = g
			order = append(order, key)
		}
		g.names[process], g.pids[*res.PID] = true, true
		g.unchecked = g.unchecked || unchecked
		g.outside = g.outside || !unknown
		g.refs = append(g.refs, rec.ref)
		g.times[e.Time.Unix()] = e.Time
		g.ids[res.Device+"/"+res.Type+"/"+res.ID] = true
		if reason != "" {
			g.schedReason, g.sched = reason, sched
		}
		if note != "" {
			g.note = note
		}
	}
	order = joinByPID(groups, order)
	for _, key := range order {
		g := groups[key]
		ts := sortedTimes(g.times)
		seenAt := apart(ts)
		snapshots := len(seenAt)
		detect := seenAt[min(snapshots, rdmaSnapshots)-1]
		f := Finding{
			Entities: Entities{Node: g.node, Job: g.job, PodUID: g.podUID, Process: programs(g.names)},
			Window:   Window{ts[0], ts[len(ts)-1]}, DetectableAt: detect,
			thin: snapshots < rdmaSnapshots,
		}
		if len(g.pids) == 1 {
			for pid := range g.pids {
				f.Entities.PID = &pid
			}
		}
		if snapshots < rdmaSnapshots {
			f.Notes = append(f.Notes, "seen in one snapshot only")
		}
		if g.note != "" && g.schedReason == "" {
			f.Notes = append(f.Notes, g.note)
		}
		if g.what == "host" && g.outside {
			f.Notes = append(f.Notes, "host daemons may use RDMA; name the ones you run with --host-allow")
		}
		if g.unchecked {
			f.Notes = append(f.Notes, "its path is in --host-allow, but the file at that path was not checked to be the program that runs")
		}
		if g.podUID == "" && ix.ds.sacctSkipped > 0 {
			f.ambiguous = true
			f.Notes = append(f.Notes, fmt.Sprintf("%d row(s) of the sacct output could not be read; the job that explains this may be among them", ix.ds.sacctSkipped))
		}
		if g.schedReason != "" {
			f.Evidence = append(f.Evidence, ix.absence(Scheduler, g.schedReason, g.sched...))
		}
		said := fmt.Sprintf("%s owns %d RDMA queue pair(s) or connection ID(s), seen in %d snapshot(s)", programs(g.names), len(g.ids), snapshots)
		if !g.outside {
			said = fmt.Sprintf("%d RDMA queue pair(s) or connection ID(s) are held by a process of which it is not known whether it belongs to a pod or to the host, seen in %d snapshot(s)", len(g.ids), snapshots)
		}
		f.Evidence = append(f.Evidence, ix.evidence(Host, said, g.refs))
		out.findings = append(out.findings, f)
	}

	// What the input does not cover. Only a list of queue pairs says that a
	// node was looked at: connection IDs are those of some programs only.
	listed, failed := map[string][]time.Time{}, map[string]bool{}
	for _, rec := range ix.ds.rdma.resources {
		if rec.e.RDMAResource.Type == "qp" {
			listed[rec.e.Node] = append(listed[rec.e.Node], rec.e.Time)
		}
	}
	for _, rec := range ix.ds.rdma.beats {
		s := rec.e.Heartbeat.Sources
		switch s[rdma.SourceQP] {
		case rdma.StateOK:
			listed[rec.e.Node] = append(listed[rec.e.Node], rec.e.Time)
		case rdma.StateError:
			failed[rec.e.Node] = true
		}
		if s[rdma.SourceCMID] == rdma.StateError {
			failed[rec.e.Node] = true
		}
	}
	nodes := map[string]bool{}
	for _, name := range ix.names {
		nodes[name] = true
	}
	for _, recs := range [][]rdmaRec{ix.ds.rdma.resources, ix.ds.rdma.beats} {
		for _, rec := range recs {
			nodes[rec.e.Node] = true
		}
	}
	var without []string
	for _, name := range slices.Sorted(maps.Keys(nodes)) {
		if len(listed[name]) == 0 {
			without = append(without, name)
		}
	}
	if len(without) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d node(s) have no list of RDMA queue pairs (%s)", len(without), some(without)))
	}
	out.unjudged = append(out.unjudged, ix.rdmaGaps("queue pair list", listed, true)...)
	if len(failed) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("a resource list could not be collected on %d node(s) (%s)", len(failed), some(slices.Sorted(maps.Keys(failed)))))
	}
	if ix.ds.rdma.problem != "" {
		out.unjudged = append(out.unjudged, "an RDMA input was not read: "+ix.ds.rdma.problem)
	}
	for _, c := range []struct {
		n    int
		what string
	}{
		{hidden, "resource record(s) of processes whose owner is not known (hidden by a PID namespace, gone, or an unrecognized cgroup) were not judged, on " + some(slices.Sorted(maps.Keys(hiddenOn)))},
		{noSched, "resource record(s) on nodes without the scheduler data they need were not judged"},
		{noInventory, "resource record(s) of unlisted pods outside the time the pod inventory covers were not judged"},
		{slurmHeld, "resource record(s) of host processes on nodes that a Slurm job holds were not judged, since they may belong to it"},
		{unclear, "resource record(s) of job cgroups were not judged: sacct writes the id of a job on the node in a form that can't be compared (array, heterogeneous job or SLUID)"},
		{unplaced, "resource record(s) whose cgroup names a pod where no kubelet puts pods: it is not known whether they belong to a pod or to the host, on " + some(slices.Sorted(maps.Keys(unplacedOn)))},
		{conflict, "resource record(s) of jobs whose sacct rows contradict each other were not judged"},
		{ix.ds.rdma.noNode, "RDMA record(s) without a node name were not judged"},
	} {
		if c.n > 0 {
			out.unjudged = append(out.unjudged, fmt.Sprintf("%d %s", c.n, c.what))
		}
	}
	return out
}

// joinByPID merges the groups of host processes that share a PID on a node,
// so that a program that renames its file stays one owner.
func joinByPID(groups map[string]*orphan, order []string) []string {
	byPID := map[string]*orphan{}
	into := map[*orphan]*orphan{}
	root := func(g *orphan) *orphan {
		for into[g] != nil {
			g = into[g]
		}
		return g
	}
	for _, key := range order {
		g := groups[key]
		if g.what != "host" {
			continue
		}
		for _, pid := range slices.Sorted(maps.Keys(g.pids)) {
			k := fmt.Sprintf("%s\x00%d", g.node, pid)
			first := byPID[k]
			if first == nil {
				byPID[k] = g
				continue
			}
			a, b := root(first), root(g)
			if a == b {
				continue
			}
			into[b] = a
			maps.Copy(a.names, b.names)
			maps.Copy(a.pids, b.pids)
			maps.Copy(a.times, b.times)
			maps.Copy(a.ids, b.ids)
			a.refs = append(a.refs, b.refs...)
			a.unchecked = a.unchecked || b.unchecked
			a.outside = a.outside || b.outside
			if a.schedReason == "" {
				a.schedReason, a.sched = b.schedReason, b.sched
			}
			if a.note == "" {
				a.note = b.note
			}
		}
	}
	return slices.DeleteFunc(order, func(key string) bool { return into[groups[key]] != nil })
}

// programs names the programs of one owner. A further name changes the text,
// and with it the fingerprint of an accepted finding.
func programs(names map[string]bool) string {
	all := slices.Sorted(maps.Keys(names))
	if len(all) > 8 {
		return fmt.Sprintf("%s and %d more", strings.Join(all[:8], ", "), len(all)-8)
	}
	return strings.Join(all, ", ")
}

// podHeld reports whether the inventory of the node lists the pod at t. It
// may be listed first up to one interval after it started.
func (ix *index) podHeld(n *nodeIdx, uid string, t time.Time) bool {
	if n == nil {
		return false
	}
	j := n.byUID[uid]
	return j != nil && !t.Before(j.Start.Add(-max(n.Interval, ix.cfg.Skew))) && !t.After(j.End.Add(ix.cfg.Skew))
}

// apart keeps the times of a sorted list that are at least rdmaApart after the
// one kept before.
func apart(ts []time.Time) []time.Time {
	out := []time.Time{ts[0]}
	for _, t := range ts[1:] {
		if t.Sub(out[len(out)-1]) >= rdmaApart {
			out = append(out, t)
		}
	}
	return out
}

func digits(s string) bool { return s != "" && strings.Trim(s, "0123456789") == "" }

// rdmaGaps names, node by node, the parts of the recording without RDMA
// records. at holds the collection times by node, or by node and port. Counters
// add up, so only the time before the first and after the last sample is lost
// for them. A resource list shows one moment: between is set for it, and then
// lists far apart leave a gap too.
func (ix *index) rdmaGaps(what string, at map[string][]time.Time, between bool) []string {
	// The telemetry says what the recording covers. A flow lasts past its
	// start, so flows count only without telemetry.
	from, to := ix.start, ix.telEnd
	if from.IsZero() {
		from, to = ix.flowStart, ix.end
	}
	if from.IsZero() {
		// No telemetry and no flows: the RDMA records of all nodes.
		for _, recs := range [][]rdmaRec{ix.ds.rdma.counters, ix.ds.rdma.resources, ix.ds.rdma.beats} {
			for _, rec := range recs {
				if from.IsZero() || rec.e.Time.Before(from) {
					from = rec.e.Time
				}
				to = maxTime(to, rec.e.Time)
			}
		}
	}
	missing := map[string]string{} // the first gap of each node
	for _, key := range slices.Sorted(maps.Keys(at)) {
		node, _, _ := strings.Cut(key, "\x00")
		ts := slices.Clone(at[key])
		slices.SortFunc(ts, time.Time.Compare)
		last := ts[len(ts)-1]
		ts = apart(ts)
		var gaps []time.Duration
		for i := 1; i < len(ts); i++ {
			gaps = append(gaps, ts[i].Sub(ts[i-1]))
		}
		slices.Sort(gaps)
		var usual time.Duration
		if len(gaps) > 0 {
			usual = gaps[len(gaps)/2]
		}
		// Runs by cron are never exactly apart, so the limits come from the
		// usual distance on this node and add a quarter. Lists more than two
		// and a half hours apart always leave a gap.
		margin := min(usual, 2*time.Hour) * 5 / 4
		edge := max(5*time.Minute, margin) + ix.cfg.Skew
		widest := max(15*time.Minute, min(4*usual, time.Hour), margin)
		gap := func(a, b time.Time, limit time.Duration) {
			if b.Sub(a) > limit && missing[node] == "" {
				missing[node] = fmt.Sprintf("%s from %s to %s", node, stamp(a), stamp(b))
			}
		}
		gap(from, ts[0], edge)
		for i := 1; between && i < len(ts); i++ {
			gap(ts[i-1], ts[i], widest)
		}
		gap(last, to, edge)
	}
	if len(missing) == 0 {
		return nil
	}
	var named []string
	for _, node := range slices.Sorted(maps.Keys(missing)) {
		named = append(named, missing[node])
	}
	if len(named) > 10 {
		named = append(named[:10], "...")
	}
	return []string{fmt.Sprintf("no %s for part of the time on %d node(s): %s", what, len(missing), strings.Join(named, ", "))}
}

// listedAround reports whether the node's inventory was read shortly before
// and shortly after t, so a pod that ran at t would be in it.
func (ix *index) listedAround(n *nodeIdx, t time.Time) bool {
	w := max(3*n.Interval, ix.cfg.GapMin)
	before, after := false, false
	for _, rd := range n.Rounds {
		if len(rd.Pods) == 0 || rd.Cut {
			continue
		}
		before = before || (!rd.T.After(t) && t.Sub(rd.T) <= w)
		after = after || (!rd.T.Before(t) && rd.T.Sub(t) <= w)
	}
	return before && after
}

// ---- XLR-021 and XLR-022: RDMA port error counters ----

type counterKey struct {
	node, device string
	port         int
	name, group  string
}

type sample struct {
	v   uint64
	ref Ref
	t   time.Time
}

// ruleRDMACounters reports each of the named counters that grew between two
// samples of a port. A counter is cumulative: it restarts at 0 when the node
// reboots or someone clears it, and most stop at their largest value.
func ruleRDMACounters(ix *index, names []string, note string) ruleOut {
	var out ruleOut
	series := map[counterKey][]sample{}
	ports := map[string]map[string]bool{} // counters seen, by node and port
	var contradictory int
	for _, rec := range ix.ds.rdma.counters {
		c := rec.e.RDMACounter
		port := fmt.Sprintf("%s %s/%d", rec.e.Node, c.Device, c.Port)
		if ports[port] == nil {
			ports[port] = map[string]bool{}
		}
		ports[port][c.Name] = true
		if slices.Contains(names, c.Name) {
			k := counterKey{rec.e.Node, c.Device, c.Port, c.Name, c.Group}
			series[k] = append(series[k], sample{c.Value, rec.ref, rec.e.Time})
		}
	}
	keys := slices.SortedFunc(maps.Keys(series), func(a, b counterKey) int {
		return strings.Compare(fmt.Sprint(a), fmt.Sprint(b))
	})
	var single, saturated int
	resets := map[string]bool{} // nodes where a counter went back
	for _, k := range keys {
		s := series[k]
		slices.SortStableFunc(s, func(a, b sample) int { return a.t.Compare(b.t) })
		// One value for each time; the larger one when records disagree.
		uniq := s[:1]
		for _, x := range s[1:] {
			last := &uniq[len(uniq)-1]
			if !x.t.Equal(last.t) {
				uniq = append(uniq, x)
				continue
			}
			if x.v != last.v {
				contradictory++
				if x.v > last.v {
					*last = x
				}
			}
		}
		limit := rdma.Saturation(k.group, k.name)
		if len(uniq) < 2 {
			single++
		}
		var total uint64
		var refs []Ref
		var from, to, detect time.Time
		full := uniq[len(uniq)-1].v >= limit
		for i := 1; i < len(uniq); i++ {
			prev, cur := uniq[i-1], uniq[i]
			var d uint64
			switch {
			case cur.v > prev.v:
				d = cur.v - prev.v
			case cur.v < prev.v:
				d = cur.v // cleared or rebooted: at least what it counts now
				resets[k.node] = true
			case prev.v >= limit:
				full = true
			}
			if d == 0 {
				continue
			}
			if total+d < total {
				total = ^uint64(0)
			} else {
				total += d
			}
			if len(refs) == 0 {
				from, detect = prev.t, cur.t
				refs = append(refs, prev.ref)
			}
			refs, to = append(refs, cur.ref), cur.t
		}
		if full {
			saturated++
		}
		if total == 0 {
			continue
		}
		f := Finding{
			Entities: Entities{Node: k.node, Device: fmt.Sprintf("%s/%d", k.device, k.port), Counter: k.name},
			Window:   Window{from, to}, DetectableAt: detect,
			Evidence: []Evidence{ix.evidence(Network, fmt.Sprintf("%s grew by at least %d", k.name, total), refs)},
			Notes:    []string{note},
		}
		out.findings = append(out.findings, f)
	}

	missing := map[string]int{}
	for _, have := range ports {
		for _, n := range names {
			if !have[n] {
				missing[n]++
			}
		}
	}
	for _, n := range names {
		if missing[n] > 0 {
			out.unjudged = append(out.unjudged, fmt.Sprintf("%d port(s) have no counter %s, so it is unknown there", missing[n], n))
		}
	}
	for _, c := range []struct {
		n    int
		what string
	}{
		{single, "counter(s) have one sample only, so their growth is unknown"},
		{saturated, "counter(s) are at their largest value and cannot show more errors"},
		{contradictory, "pair(s) of records give one counter two values at the same time"},
	} {
		if c.n > 0 {
			out.unjudged = append(out.unjudged, fmt.Sprintf("%d %s", c.n, c.what))
		}
	}
	if len(resets) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("counters went back on %d node(s) (%s), by a reboot or a clear: what they counted between the last sample and the reset is lost", len(resets), some(slices.Sorted(maps.Keys(resets)))))
	}
	sampled := map[string][]time.Time{}
	for _, rec := range ix.ds.rdma.counters {
		if c := rec.e.RDMACounter; slices.Contains(names, c.Name) {
			key := fmt.Sprintf("%s\x00%s/%d", rec.e.Node, c.Device, c.Port)
			sampled[key] = append(sampled[key], rec.e.Time)
		}
	}
	out.unjudged = append(out.unjudged, ix.rdmaGaps("RDMA counter", sampled, false)...)
	if ix.ds.rdma.noNode > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d RDMA record(s) without a node name were not judged", ix.ds.rdma.noNode))
	}
	collected, failed := map[string]bool{}, map[string]bool{}
	for _, rec := range ix.ds.rdma.counters {
		collected[rec.e.Node] = true
	}
	for _, rec := range ix.ds.rdma.beats {
		if rec.e.Heartbeat.Sources[rdma.SourceCounters] == rdma.StateError {
			failed[rec.e.Node] = true
		}
	}
	var without []string
	for _, name := range ix.names {
		if !collected[name] {
			without = append(without, name)
		}
	}
	if len(without) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d node(s) of the other input have no RDMA counter (%s)", len(without), some(without)))
	}
	if len(failed) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("counters could not be read in full on %d node(s) (%s)", len(failed), some(slices.Sorted(maps.Keys(failed)))))
	}
	if ix.ds.rdma.problem != "" {
		out.unjudged = append(out.unjudged, "an RDMA input was not read: "+ix.ds.rdma.problem)
	}
	return out
}
