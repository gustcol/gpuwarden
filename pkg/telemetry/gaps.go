// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Gaps is where the host view of a recording is incomplete, from its
// source_state records.
type Gaps struct {
	Rounds        int      // collection rounds, over all nodes
	Nodes         []string // sorted
	MaxUnreadable int      // most unreadable processes of a node in one round
	Pods          []string // namespace/pod that could not be inspected, sorted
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
		s += ", among them processes of " + some(g.Pods)
	}
	return s
}

// some joins up to three names.
func some(names []string) string {
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + ", ..."
	}
	return strings.Join(names, ", ")
}
