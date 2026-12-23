// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Gaps is where the host view of a recording is incomplete, from its
// source_state records.
type Gaps struct {
	Rounds        int      // collection rounds, over all nodes
	Nodes         []string // sorted
	MaxUnreadable int      // most unreadable processes of a node in one round
	// Pods are the namespace/pod that could not be inspected, those outside
	// platform namespaces first.
	Pods []string
}

// ProcGaps reads the /proc states of recs. A state other than "ok" counts,
// also one this version does not know.
func ProcGaps(recs []Record) Gaps {
	type round struct {
		node string
		t    int64
	}
	rounds := map[round]bool{}
	nodes, pods := map[string]bool{}, map[string]bool{}
	var g Gaps
	for _, r := range recs {
		if r.Type != TypeSourceState || r.Source != SourceProc || r.State == StateOK {
			continue
		}
		rounds[round{r.Node, r.Time.UnixNano()}] = true
		nodes[r.Node] = true
		g.MaxUnreadable = max(g.MaxUnreadable, r.UnreadableProcesses)
		if r.Pod != "" {
			pods[r.Namespace+"/"+r.Pod] = true
		}
	}
	g.Rounds = len(rounds)
	g.Nodes, g.Pods = slices.Sorted(maps.Keys(nodes)), slices.Sorted(maps.Keys(pods))
	slices.SortStableFunc(g.Pods, func(a, b string) int { return platformRank(a) - platformRank(b) })
	return g
}

// String is one sentence for a report, empty when there is no gap. The names
// come from the recording, so escape it before a terminal shows it.
func (g Gaps) String() string {
	if g.Rounds == 0 {
		return ""
	}
	s := fmt.Sprintf("the agent could not read every process in %d round(s) on %s", g.Rounds, some(g.Nodes))
	if g.MaxUnreadable > 0 {
		s += fmt.Sprintf(" (up to %d processes in a round)", g.MaxUnreadable)
	}
	if len(g.Pods) > 0 {
		s += fmt.Sprintf(", among them processes of %d pod(s) (%s)", len(g.Pods), some(g.Pods))
	}
	return s
}

// platformRank puts the pods of platform namespaces last. It only orders
// names: nothing is left out or judged by it.
func platformRank(pod string) int {
	ns, _, _ := strings.Cut(pod, "/")
	if model.IsSystemNamespace(ns) || model.IsOpenShiftNamespace(ns) || ns == "gpu-operator" || ns == "nvidia-gpu-operator" {
		return 1
	}
	return 0
}

// NodesWithoutState are the nodes with process records and no /proc state at
// all: recordings of an agent before 0.2.0, sorted.
func NodesWithoutState(recs []Record) []string {
	procs, stated := map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		switch {
		case r.Type == TypeGPUProcess:
			procs[r.Node] = true
		case r.Type == TypeSourceState && r.Source == SourceProc:
			stated[r.Node] = true
		}
	}
	maps.DeleteFunc(procs, func(node string, _ bool) bool { return stated[node] })
	return slices.Sorted(maps.Keys(procs))
}

// NoStateNote is one sentence about NodesWithoutState, empty when there is
// none.
func NoStateNote(recs []Record) string {
	nodes := NodesWithoutState(recs)
	if len(nodes) == 0 {
		return ""
	}
	return fmt.Sprintf("%d node(s) have process records and no source_state record (%s), as from an agent before 0.2.0, so it is not known whether every process was read", len(nodes), some(nodes))
}

// some joins up to three names.
func some(names []string) string {
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + ", ..."
	}
	return strings.Join(names, ", ")
}
