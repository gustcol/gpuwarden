// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// unmeasured lists the pods with usage records whose values the agent left out,
// because the exporter gave 0 where it had not measured the pod (see
// telemetry.Record.ZeroUnknown). Their load is unknown to every rule.
func (ix *index) unmeasured() []wkey {
	seen := map[wkey]bool{}
	var pods []wkey
	for i := range ix.ds.Telemetry {
		r, k := &ix.ds.Telemetry[i], ix.keys[i]
		if r.Type == telemetry.TypeGPUUsage && r.ZeroUnknown && k.Pod != "" && !seen[k] {
			seen[k] = true
			pods = append(pods, k)
		}
	}
	return pods
}

// reportUnmeasured says which pods have unknown values. That alone is a note:
// it is how an ordinary exporter setting looks on a shared GPU. A pod that
// talks to a listed pool leaves the rule degraded, if its load is unknown
// enough to hide something, see loadUnknown.
func (ix *index) reportUnmeasured(out *ruleOut, pods []wkey) {
	var quiet, listed []wkey
	for _, k := range pods {
		if ix.talksToListed(k) && ix.loadUnknown(k) {
			listed = append(listed, k)
		} else {
			quiet = append(quiet, k)
		}
	}
	const why = "the exporter gave 0 for them and wrote the GPU's load on a line without a pod"
	if len(listed) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d pod(s) with unknown GPU usage talk to a listed pool, so what they did was not judged (%s): %s", len(listed), why, someShared(listed)))
	}
	if len(quiet) > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d pod(s) have GPU usage values that are unknown for some or all of their time, so that was not judged (%s): %s", len(quiet), why, someShared(quiet)))
	}
	if nodes := ix.blindNodes(pods); len(nodes) > 0 {
		out.notes = append(out.notes, fmt.Sprintf("every GPU usage value of %d node(s) is unknown, so GPU use there was not checked at all and this is not a full check of them: %s", len(nodes), some(nodes)))
	}
}

// loadUnknown reports whether the utilization of pod k was never measured, or
// was left out for a whole window in total on one GPU. It is a total, not a
// stretch: the exporter's zeros are only left out while the GPU is busy, so
// each pause of a job gives one measured 0. A few marked rounds, or memory
// alone, leave the pod judged.
func (ix *index) loadUnknown(k wkey) bool {
	// The longest step one round stands for, as for the runs of a pod.
	step := runPause
	if n := ix.nodes[k.Node]; n != nil {
		step = max(step, 2*n.Interval)
	}
	measured, marked := false, false
	for _, pts := range ix.usage[k] {
		byTime := slices.SortedFunc(slices.Values(pts), func(a, b usagePt) int { return a.T.Compare(b.T) })
		var total time.Duration
		for i, p := range byTime {
			measured = measured || p.Has[0]
			if !p.Unmeasured {
				continue
			}
			marked = true
			if i+1 < len(byTime) {
				total += min(byTime[i+1].T.Sub(p.T), step)
			}
		}
		if total >= ix.cfg.SteadyWindow {
			return true
		}
	}
	return marked && !measured
}

// blindNodes are the nodes of those pods whose usage records hold no value.
func (ix *index) blindNodes(pods []wkey) []string {
	blind := map[string]bool{}
	for _, k := range pods {
		blind[k.Node] = true
	}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type == telemetry.TypeGPUUsage && (r.GPUUtilPercent != nil || r.FBUsedMiB != nil) {
			delete(blind, r.Node)
		}
	}
	return slices.Sorted(maps.Keys(blind))
}

// noteSharedLoad says on the GPU evidence of a finding that the load may belong
// to another pod of a shared GPU (see telemetry.Sharers). It is one step after
// the rules, so that no rule has to do it.
func (ix *index) noteSharedLoad(findings []Finding) {
	var sharers *telemetry.Sharers
	for i := range findings {
		f := &findings[i]
		x := f.Entities
		e := slices.IndexFunc(f.Evidence, func(e Evidence) bool { return e.Layer == GPU })
		if x.Pod == "" || e < 0 {
			continue
		}
		if sharers == nil {
			sharers = telemetry.NewSharers()
			for j := range ix.ds.Telemetry {
				r := ix.ds.Telemetry[j].Record
				r.Namespace, r.Pod = ix.keys[j].Namespace, ix.keys[j].Pod
				sharers.Add(&r)
			}
		}
		if note := sharers.Note(x.Node, x.Namespace, x.Pod, f.Window.Start, f.Window.End); note != "" {
			f.Evidence[e].Reason += ". " + note
		}
	}
}
