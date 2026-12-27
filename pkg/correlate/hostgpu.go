// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Without scontrol nothing says which GPUs a job was given. A process in no
// job cgroup on a node that GPU jobs hold is still outside every one of them.

// nvidiaDaemons are where NVIDIA's packages and images put the programs that
// hold GPUs on an ordinary node. Only the whole executable path counts: a
// process sets its own comm.
var nvidiaDaemons = []string{
	"/usr/bin/dcgm-exporter",
	"/usr/bin/nv-fabricmanager",
	"/usr/bin/nv-hostengine",
	"/usr/bin/nvidia-persistenced",
}

// sameRound is how far apart two times may be and still belong to one round.
const sameRound = time.Second

// startWindow is how long after the first round, and after the start of an
// agent run, a daemon may still turn up: a node boots them in no fixed order.
const startWindow = 5 * time.Minute

// maxStartRounds bounds how long the start of a recording lasts while the
// processes cannot all be read.
const maxStartRounds = 5

type daemonProc struct {
	node string
	pid  int
	exe  string
}

type pathNode struct{ node, exe string }

// leftOut is what was not reported of one daemon path on one node.
type leftOut struct {
	records int
	pids    map[int]bool
}

type hostGPU struct {
	aware   map[string]bool // nodes on which the agent recognized a job cgroup
	present map[daemonProc]bool
	allowed map[pathNode]*leftOut
	twice   map[pathNode]bool // more than one process at once, for --min-rounds rounds
}

func newHostGPU(ix *index) *hostGPU {
	h := &hostGPU{aware: map[string]bool{}, present: map[daemonProc]bool{}, allowed: map[pathNode]*leftOut{}, twice: map[pathNode]bool{}}
	// Every round counts, also one in which there was nothing to report:
	// whoever comes first on an idle node was not there at the start.
	times, starts, partial := map[string][]time.Time{}, map[string][]time.Time{}, map[string][]time.Time{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		times[r.Node] = append(times[r.Node], r.Time)
		if r.Type == telemetry.TypeGPUProcess && r.SlurmJob != "" {
			h.aware[r.Node] = true
		}
	}
	for i := range ix.ds.States {
		r := &ix.ds.States[i]
		times[r.Node] = append(times[r.Node], r.Time)
		if r.Source == telemetry.SourceProc && r.State != telemetry.StateOK {
			partial[r.Node] = append(partial[r.Node], r.Time)
		}
	}
	for i := range ix.ds.Beats {
		r := &ix.ds.Beats[i]
		times[r.Node] = append(times[r.Node], r.Time)
		if r.Heartbeat.Seq == 1 {
			starts[r.Node] = append(starts[r.Node], r.Time)
		}
	}
	until := map[string][][2]time.Time{}
	for node, ts := range times {
		until[node] = startSpans(ts, starts[node], partial[node])
	}
	// Two processes under one path at once: it cannot be told which is the
	// daemon, so neither is taken for it. A round or two of that is a fork.
	type pathRound struct {
		pathNode
		at int64
	}
	seen, together := map[pathRound]int{}, map[pathNode]map[int64]bool{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		k, ok := daemonOf(r)
		if !ok {
			continue
		}
		at := pathRound{pathNode{k.node, k.exe}, r.Time.Unix()}
		if pid, ok := seen[at]; ok && pid != k.pid {
			if together[at.pathNode] == nil {
				together[at.pathNode] = map[int64]bool{}
			}
			together[at.pathNode][at.at] = true
		}
		seen[at] = k.pid
		if slices.ContainsFunc(until[k.node], func(s [2]time.Time) bool { return !r.Time.Before(s[0]) && !r.Time.After(s[1]) }) {
			h.present[k] = true
		}
	}
	for p, rounds := range together {
		h.twice[p] = len(rounds) >= ix.cfg.MinRounds
	}
	for k := range h.present {
		if h.twice[pathNode{k.node, k.exe}] {
			delete(h.present, k)
		}
	}
	return h
}

// startSpans returns the times in which a daemon is taken to have been there
// from the start: startWindow from the first round of the recording of a node
// and of every agent run, and at least two rounds, so that a recording that was
// cut inside its first round does not make a finding. While the
// processes could not all be read, the span goes on to the first round in
// which they could, but not past maxStartRounds: who can make a scan fail must
// not be able to come at any time.
func startSpans(times, agentStarts, partial []time.Time) [][2]time.Time {
	slices.SortFunc(times, time.Time.Compare)
	rounds := times[:0]
	for _, t := range times {
		if len(rounds) == 0 || t.Sub(rounds[len(rounds)-1]) > sameRound {
			rounds = append(rounds, t)
		}
	}
	if len(rounds) == 0 {
		return nil
	}
	bad := map[int]bool{}
	round := func(t time.Time) int {
		i, _ := slices.BinarySearchFunc(rounds, t.Add(-sameRound), time.Time.Compare)
		return min(i, len(rounds)-1)
	}
	for _, t := range partial {
		bad[round(t)] = true
	}
	froms := []int{0}
	for _, t := range agentStarts {
		froms = append(froms, round(t))
	}
	var out [][2]time.Time
	for _, i := range froms {
		whole := i
		for bad[whole] && whole < i+maxStartRounds-1 {
			whole++
		}
		j := min(max(i+1, whole), len(rounds)-1)
		end := maxTime(rounds[j].Add(sameRound), rounds[i].Add(startWindow))
		out = append(out, [2]time.Time{rounds[i], end})
	}
	return out
}

// daemonOf is the process of a record that could be one of nvidiaDaemons: in
// no job cgroup and no pod.
func daemonOf(r *TRec) (daemonProc, bool) {
	if r.Type != telemetry.TypeGPUProcess || r.PID == nil || r.SlurmJob != "" || r.PodUID != "" || r.Pod != "" ||
		r.Cgroup == telemetry.CgroupUnjudged || !slices.Contains(nvidiaDaemons, r.Exe) {
		return daemonProc{}, false
	}
	return daemonProc{r.Node, *r.PID, r.Exe}, true
}

// daemon reports whether r is of a daemon that was there from the start, and
// counts it if so.
func (h *hostGPU) daemon(r *TRec) bool {
	k, ok := daemonOf(r)
	if !ok || !h.present[k] {
		return false
	}
	at := pathNode{r.Node, r.Exe}
	o := h.allowed[at]
	if o == nil {
		o = &leftOut{pids: map[int]bool{}}
		h.allowed[at] = o
	}
	o.records++
	o.pids[k.pid] = true
	return true
}

// more reports whether r is of a daemon path that is not trusted on its node
// because more than one process ran under it.
func (h *hostGPU) more(r *TRec) bool {
	_, ok := daemonOf(r)
	return ok && h.twice[pathNode{r.Node, r.Exe}]
}

// notes names what daemon left out, and where it could not tell.
func (h *hostGPU) notes() []string {
	var out []string
	for _, path := range nvidiaDaemons {
		var nodes, twice []string
		total, procs := 0, 0
		for at, o := range h.allowed {
			if at.exe != path {
				continue
			}
			nodes = append(nodes, fmt.Sprintf("%s: %d from %d process(es)", SafeText(at.node), o.records, len(o.pids)))
			total += o.records
			procs += len(o.pids)
		}
		for at, is := range h.twice {
			if is && at.exe == path {
				twice = append(twice, SafeText(at.node))
			}
		}
		if len(twice) > 0 {
			slices.Sort(twice)
			out = append(out, fmt.Sprintf("more than one process ran under %s at once on %s, so none of them was taken for the daemon", path, some(twice)))
		}
		if total == 0 {
			continue
		}
		slices.Sort(nodes)
		more := ""
		if len(nodes) > 3 {
			more = fmt.Sprintf(" and %d more node(s)", len(nodes)-3)
			nodes = nodes[:3]
		}
		out = append(out, fmt.Sprintf("%d record(s) of %d process(es) under %s, in no job cgroup on nodes held by GPU jobs, were taken for NVIDIA's daemon and are not reported (%s%s); --host-allow %s drops this note",
			total, procs, path, strings.Join(nodes, ", "), more, path))
	}
	return out
}
