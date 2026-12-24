// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// IDXid is a driver fault (Xid) reported for a GPU.
const IDXid = "ANM-009"

// gpuKey is a GPU, a MIG instance of it, or a compute instance of that.
type gpuKey struct{ node, gpu, instance, compute string }

type holders struct {
	at   time.Time
	pods map[podKey]bool
}

type gpuCode struct {
	k    gpuKey
	code int
}

// xidNode is what is known about the GPUs of one node.
type xidNode struct {
	last map[gpuKey]map[int]bool // the codes other than 0 last seen
	at   map[gpuKey]time.Time    // when they were seen
	gone map[gpuKey]bool         // DCGM was read since and showed none
	held map[gpuKey]holders      // in the last round that showed the GPU
	// The findings of a code, and whether they say that it was still there
	// after a gap.
	found map[gpuCode][]*Finding
	said  map[gpuCode]bool
	round time.Time // the last round
	// proof is the last round that says which codes there were: DCGM was read
	// by an agent that records them.
	proof time.Time
}

type xidTracker struct{ nodes map[string]*xidNode }

func (x *xidTracker) node(name string) *xidNode {
	if x.nodes == nil {
		x.nodes = map[string]*xidNode{}
	}
	n := x.nodes[name]
	if n == nil {
		n = &xidNode{
			last: map[gpuKey]map[int]bool{}, at: map[gpuKey]time.Time{}, gone: map[gpuKey]bool{}, held: map[gpuKey]holders{},
			found: map[gpuCode][]*Finding{}, said: map[gpuCode]bool{},
		}
		x.nodes[name] = n
	}
	return n
}

func gpuID(r telemetry.Record) string {
	if r.GPUUUID != "" {
		return r.GPUUUID
	}
	return r.GPU
}

// xidRound finds the GPUs that show a new code other than 0.
func (e *engine) xidRound(t time.Time, node string, recs []telemetry.Record) {
	now := map[gpuKey]map[podKey]bool{}
	codes := map[gpuKey]map[int]bool{}
	index := map[gpuKey]string{}
	hold := func(k gpuKey, r telemetry.Record) {
		if now[k] == nil {
			now[k] = map[podKey]bool{}
		}
		if r.Pod != "" {
			now[k][podKey{r.Namespace, r.Pod}] = true
		}
	}
	read, proves := false, false
	for _, r := range recs {
		whole := gpuKey{node: node, gpu: gpuID(r)}
		switch r.Type {
		case telemetry.TypeSourceState:
			if r.Source == telemetry.SourceDCGM && r.State == telemetry.StateOK {
				read, proves = true, true
			}
		case telemetry.TypeGPUUsage:
			read = true
			hold(whole, r)
		case telemetry.TypeGPUXid:
			read, proves = true, true
			// The pods of an instance also hold its GPU.
			hold(whole, r)
			k := whole
			if r.GPUInstance != "" {
				k.instance = r.GPUInstance
				hold(k, r)
				k.compute = r.GPUComputeInstance
				if k.compute != "" {
					hold(k, r)
				}
			}
			if r.Xid == nil {
				continue
			}
			// Rows of one GPU can differ, and each code counts.
			if codes[k] == nil {
				codes[k], index[k] = map[int]bool{}, r.GPU
			}
			if *r.Xid != 0 {
				codes[k][*r.Xid] = true
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(codes), func(a, b gpuKey) int {
		return cmp.Or(cmp.Compare(a.gpu, b.gpu), cmp.Compare(a.instance, b.instance), cmp.Compare(a.compute, b.compute))
	})

	n := e.xid.node(node)
	before := n.round
	recent := !before.IsZero() && t.Sub(before) <= maxStep
	// The age of a new code is known only when the round before, not long ago,
	// says that it was not there.
	dated := recent && n.proof.Equal(before)
	// The holders of the node's round before this one.
	prev := func(k gpuKey) map[podKey]bool {
		if h, ok := n.held[k]; ok && recent && h.at.Equal(before) {
			return h.pods
		}
		return nil
	}
	for _, k := range keys {
		last, had := n.last[k]
		gone, seen := n.gone[k], n.at[k]
		n.last[k], n.at[k] = codes[k], t
		delete(n.gone, k)
		for _, code := range slices.Sorted(maps.Keys(codes[k])) {
			c := gpuCode{k, code}
			if had && last[code] && !gone {
				if d := t.Sub(seen); d > maxStep && !n.said[c] {
					n.said[c] = true
					for _, f := range n.found[c] {
						f.Reason += fmt.Sprintf(" The same code was still there after %s without Xid values. A second fault with it in that time would look the same.", d)
					}
				}
				continue
			}
			x := xidFault{k: k, index: index[k], code: code, returned: had && last[code], dated: dated, pods: map[podKey]bool{}}
			maps.Copy(x.pods, now[k])
			if dated {
				maps.Copy(x.pods, prev(k))
			} else {
				whole := gpuKey{node: node, gpu: k.gpu}
				h, ok := n.held[k]
				if !ok {
					h = n.held[whole]
				}
				x.earlier = h.pods
				if !n.proof.IsZero() {
					x.gap = t.Sub(n.proof)
				}
				_, x.shown = n.held[whole]
			}
			if k.instance != "" {
				x.unknownInstance = n.unknownInstance(k, now, prev, x.pods)
				// No pod is known on the instance: those of the GPU may be.
				if whole := (gpuKey{node: node, gpu: k.gpu}); len(x.pods) == 0 {
					maps.Copy(x.pods, now[whole])
					maps.Copy(x.pods, prev(whole))
					x.unknownInstance = len(x.pods) > 0
				}
			}
			n.found[c] = e.xidFindings(t, x)
			delete(n.said, c)
		}
	}
	// DCGM was read and gave no code for a GPU that had one.
	for k := range n.last {
		if _, ok := codes[k]; !ok && read {
			n.gone[k] = true
		}
	}
	n.round = t
	if proves {
		n.proof = t
	}
	for k, pods := range now {
		n.held[k] = holders{t, pods}
	}
}

// unknownInstance handles a pod that held the GPU in the round before, is gone
// now and was on no known instance: gpu_usage records name none. It may have
// been on k, so every pod that held any part of the GPU is added to pods.
func (n *xidNode) unknownInstance(k gpuKey, now map[gpuKey]map[podKey]bool, prev func(gpuKey) map[podKey]bool, pods map[podKey]bool) bool {
	whole := gpuKey{node: k.node, gpu: k.gpu}
	known := map[podKey]bool{}
	for key := range n.held {
		if key.gpu == k.gpu && key.instance != "" {
			maps.Copy(known, prev(key))
		}
	}
	for p := range prev(whole) {
		if !known[p] && !now[whole][p] {
			maps.Copy(pods, prev(whole))
			maps.Copy(pods, now[whole])
			return true
		}
	}
	return false
}

// xidFault is one new code.
type xidFault struct {
	k     gpuKey
	index string
	code  int
	// dated is true when the code is known to be new. returned is true when
	// the same code was gone and is back.
	dated, returned, unknownInstance bool
	// pods held the GPU when the code showed. When the fault is not dated,
	// earlier are the last holders known before, gap is how long no codes were
	// read (0 if they never were), and shown says that the GPU was seen before.
	pods, earlier map[podKey]bool
	gap           time.Duration
	shown         bool
}

func sortedPods(pods map[podKey]bool) []podKey {
	return slices.SortedFunc(maps.Keys(pods), func(a, b podKey) int {
		return strings.Compare(a.ns+"/"+a.pod, b.ns+"/"+b.pod)
	})
}

func podNames(pods []podKey) string {
	names := make([]string, len(pods))
	for i, p := range pods {
		names[i] = p.ns + "/" + p.pod
	}
	return strings.Join(names, ", ")
}

// xidFindings reports one finding for each pod that held the GPU, or one
// without a pod.
func (e *engine) xidFindings(t time.Time, x xidFault) []*Finding {
	k, what, subject := x.k, "GPU "+x.index, "gpu:"+x.k.gpu
	if k.instance != "" {
		what += " (MIG instance " + k.instance
		subject += "/" + k.instance
		if k.compute != "" {
			what += ", compute instance " + k.compute
			subject += "/" + k.compute
		}
		what += ")"
	}
	f := Finding{
		ID: IDXid, Severity: Medium, Score: 50, Node: k.node,
		Subject: fmt.Sprintf("%s:xid:%d", subject, x.code),
		Reason:  fmt.Sprintf("The GPU driver reported Xid %d for %s on node %s. ", x.code, what, k.node),
	}
	if x.returned {
		f.Severity, f.Score = Low, 30
		f.Reason += "The value had gone from the exporter and came back with the same code. It may be the old fault or a new one, so the pods named may have had nothing to do with it. "
	}
	if !x.dated {
		f.Severity, f.Score = Low, 30
		switch {
		case x.gap > 0:
			f.Reason += fmt.Sprintf("No Xid values were read on this node for a gap of %s before this round, so the fault may be from any time in it or before, and the pods of then may be others. ", x.gap)
		case x.shown:
			f.Reason += "The records before this round do not say whether the code was there already, so the fault may be older and the pods of then may be others. "
		default:
			f.Reason += "It was already the last code when the recording first showed this GPU, so the fault may be older than the recording and the pods of then may be others. "
		}
	}
	if x.unknownInstance {
		f.Reason += "The MIG instance is unknown for a pod that held this GPU, so every pod that held any part of the GPU is named. "
	}
	all := map[podKey]bool{}
	maps.Copy(all, x.pods)
	maps.Copy(all, x.earlier)
	if len(all) == 0 {
		f.Reason += "The records name no pod that held the GPU at that time."
		return []*Finding{e.add(f, t)}
	}
	if len(x.pods) > 0 {
		when := "in the round that first showed the code or the one before"
		if !x.dated {
			when = "in the round that first showed the code"
		}
		f.Reason += fmt.Sprintf("Pods that held the GPU %s: %s. ", when, podNames(sortedPods(x.pods)))
	}
	// A pod that is named already is not named as an earlier holder too.
	earlier := maps.Clone(x.earlier)
	maps.DeleteFunc(earlier, func(p podKey, _ bool) bool { return x.pods[p] })
	if len(earlier) > 0 {
		when := "before this round"
		if x.gap > 0 {
			when = "before the gap"
		}
		f.Reason += fmt.Sprintf("Last known holders %s: %s. ", when, podNames(sortedPods(earlier)))
	}
	f.Reason += "The record does not say which of them caused the fault, if any did: an Xid can also come from the driver or the hardware. " +
		"If the GPU is shared, the exporter may name only one of its pods."
	var out []*Finding
	for _, p := range sortedPods(all) {
		if e.ignore[p.ns] {
			continue
		}
		g := f
		g.Namespace, g.Pod = p.ns, p.pod
		out = append(out, e.add(g, t))
	}
	return out
}
