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
	var v ProcView
	for i := range recs {
		v.Add(&recs[i])
	}
	return v.Gaps()
}

// ProcView takes records one at a time and says what ProcGaps and NoStateNote
// say, for a caller that would else have to copy its records.
type ProcView struct {
	rounds        map[procRound]bool
	nodes, pods   map[string]bool
	procs, stated map[string]bool // nodes with process records, and with a state
	most          int
}

type procRound struct {
	node string
	t    int64
}

// Add takes one record of any type.
func (v *ProcView) Add(r *Record) {
	if v.rounds == nil {
		v.rounds, v.nodes, v.pods = map[procRound]bool{}, map[string]bool{}, map[string]bool{}
		v.procs, v.stated = map[string]bool{}, map[string]bool{}
	}
	switch {
	case r.Type == TypeGPUProcess:
		v.procs[r.Node] = true
		return
	case r.Type != TypeSourceState || r.Source != SourceProc:
		return
	}
	v.stated[r.Node] = true
	if r.State == StateOK {
		return
	}
	v.rounds[procRound{r.Node, r.Time.UnixNano()}] = true
	v.nodes[r.Node] = true
	v.most = max(v.most, r.UnreadableProcesses)
	if r.Pod != "" {
		v.pods[r.Namespace+"/"+r.Pod] = true
	}
}

// Gaps is what ProcGaps says of the records added.
func (v *ProcView) Gaps() Gaps {
	g := Gaps{Rounds: len(v.rounds), MaxUnreadable: v.most}
	g.Nodes, g.Pods = slices.Sorted(maps.Keys(v.nodes)), slices.Sorted(maps.Keys(v.pods))
	slices.SortStableFunc(g.Pods, func(a, b string) int { return platformRank(a) - platformRank(b) })
	return g
}

// NoStateNote is what NoStateNote says of the records added.
func (v *ProcView) NoStateNote() string {
	return noStateNote(v.withoutState())
}

func (v *ProcView) withoutState() []string {
	var out []string
	for node := range v.procs {
		if !v.stated[node] {
			out = append(out, node)
		}
	}
	slices.Sort(out)
	return out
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

// KubeGapNote is one sentence about the rounds in which the agent did not get
// the whole inventory from the API server, from its source_state records,
// empty when there are none: a cut pod list, "partial" for DRA claims or pods
// that were not read,
// anything else but "ok" for the pod list. The node names come from the
// recording.
func KubeGapNote(recs []Record) string {
	claims, pods, cut := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		switch {
		case r.Type != TypeSourceState || r.Source != SourceKube || r.State == StateOK:
		case r.State != StatePartial:
			pods[r.Node] = true
		case r.PodListCut:
			cut[r.Node] = true
		default:
			claims[r.Node] = true
		}
	}
	var out []string
	if len(pods) > 0 {
		out = append(out, fmt.Sprintf("the agent could not list the pods in some rounds on %s, so GPU use there was not judged against them.", some(slices.Sorted(maps.Keys(pods)))))
	}
	if len(cut) > 0 {
		out = append(out, fmt.Sprintf("the pod list was cut short in some rounds on %s, so a pod that is not on it was not judged there unless a complete round next to it lists it.", some(slices.Sorted(maps.Keys(cut)))))
	}
	if len(claims) > 0 {
		out = append(out, fmt.Sprintf("the agent could not read all pods or DRA claims in some rounds on %s, so pods with claims there were not judged in full.", some(slices.Sorted(maps.Keys(claims)))))
	}
	return strings.Join(out, " ")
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
	var v ProcView
	for i := range recs {
		v.Add(&recs[i])
	}
	return v.withoutState()
}

// NoStateNote is one sentence about NodesWithoutState, empty when there is
// none.
func NoStateNote(recs []Record) string {
	return noStateNote(NodesWithoutState(recs))
}

func noStateNote(nodes []string) string {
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

// maxNotes is the most objects LargeNotes names.
const maxNotes = 20

// LargeNotes has one sentence for each pod and claim that was left out for its
// size, as an ordinary workload has no use for one that large. The names come
// from the recording.
func LargeNotes(recs []Record) []string {
	found := map[string]bool{}
	for _, r := range recs {
		if r.Type != TypePod {
			continue
		}
		if r.PodNotRead == notReadLarge {
			found["pod "+r.Namespace+"/"+r.Pod+" on "+r.Node] = true
		}
		for _, c := range r.LargeClaims {
			found["DRA claim or template "+c+" on "+r.Node] = true
		}
	}
	names := slices.Sorted(maps.Keys(found))
	var out []string
	for _, n := range names[:min(len(names), maxNotes)] {
		out = append(out, "not read because it is too large: "+n+". Check it by hand.")
	}
	if more := len(names) - maxNotes; more > 0 {
		out = append(out, fmt.Sprintf("%d more object(s) were not read because they are too large", more))
	}
	return out
}
