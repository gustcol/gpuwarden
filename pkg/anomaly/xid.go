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

type xidTracker struct {
	last   map[gpuKey]int       // the last code seen
	gone   map[gpuKey]bool      // DCGM was read since and showed none
	held   map[gpuKey]holders   // in the last round that showed the GPU
	rounds map[string]time.Time // node -> its last round
	read   map[string]time.Time // node -> its last round with DCGM read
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
	codes := map[gpuKey]telemetry.Record{}
	hold := func(k gpuKey, r telemetry.Record) {
		if now[k] == nil {
			now[k] = map[podKey]bool{}
		}
		if r.Pod != "" {
			now[k][podKey{r.Namespace, r.Pod}] = true
		}
	}
	read := false
	for _, r := range recs {
		whole := gpuKey{node: node, gpu: gpuID(r)}
		switch r.Type {
		case telemetry.TypeSourceState:
			read = read || (r.Source == telemetry.SourceDCGM && r.State == telemetry.StateOK)
		case telemetry.TypeGPUUsage:
			read = true
			hold(whole, r)
		case telemetry.TypeGPUXid:
			read = true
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
			if r.Xid != nil {
				codes[k] = r
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(codes), func(a, b gpuKey) int {
		return cmp.Or(cmp.Compare(a.gpu, b.gpu), cmp.Compare(a.instance, b.instance), cmp.Compare(a.compute, b.compute))
	})

	before, any := e.xid.rounds[node]
	e.xid.rounds[node] = t
	recent := any && t.Sub(before) <= maxStep
	// The holders of the node's round before this one.
	prev := func(k gpuKey) map[podKey]bool {
		if h, ok := e.xid.held[k]; ok && recent && h.at.Equal(before) {
			return h.pods
		}
		return nil
	}
	readAt, wasRead := e.xid.read[node]
	for _, k := range keys {
		r := codes[k]
		code := *r.Xid
		last, had := e.xid.last[k]
		gone := e.xid.gone[k]
		e.xid.last[k] = code
		delete(e.xid.gone, k)
		if code == 0 || (had && last == code && !gone) {
			continue
		}
		f := xidFault{k: k, index: r.GPU, code: code, returned: had && last == code}
		// The age is known when the GPU was seen before, or DCGM was read in
		// the round before and did not show it: it had no code then.
		_, shown := e.xid.held[gpuKey{node: node, gpu: k.gpu}]
		f.dated = had || shown || (recent && wasRead && readAt.Equal(before))
		f.pods = map[podKey]bool{}
		maps.Copy(f.pods, now[k])
		maps.Copy(f.pods, prev(k))
		if k.instance != "" {
			f.unknownInstance = e.unknownInstance(k, now, prev, f.pods)
		}
		e.xidFindings(t, f)
	}
	// DCGM was read and gave no code for a GPU that had one.
	for k := range e.xid.last {
		if _, ok := codes[k]; !ok && read && k.node == node {
			e.xid.gone[k] = true
		}
	}
	if read {
		e.xid.read[node] = t
	}
	for k, pods := range now {
		e.xid.held[k] = holders{t, pods}
	}
}

// unknownInstance handles a pod that held the GPU in the round before, is gone
// now and was on no known instance: gpu_usage records name none. It may have
// been on k, so every pod that held any part of the GPU is added to pods.
func (e *engine) unknownInstance(k gpuKey, now map[gpuKey]map[podKey]bool, prev func(gpuKey) map[podKey]bool, pods map[podKey]bool) bool {
	whole := gpuKey{node: k.node, gpu: k.gpu}
	known := map[podKey]bool{}
	for key := range e.xid.held {
		if key.node == k.node && key.gpu == k.gpu && key.instance != "" {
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
	// dated is false when the code was already there the first time the
	// recording showed the GPU. returned is true when the same code was gone
	// and is back.
	dated, returned, unknownInstance bool
	pods                             map[podKey]bool
}

// xidFindings reports one finding for each pod that held the GPU, or one
// without a pod.
func (e *engine) xidFindings(t time.Time, x xidFault) {
	list := slices.SortedFunc(maps.Keys(x.pods), func(a, b podKey) int {
		return strings.Compare(a.ns+"/"+a.pod, b.ns+"/"+b.pod)
	})
	names := make([]string, len(list))
	for i, p := range list {
		names[i] = p.ns + "/" + p.pod
	}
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
	switch {
	case x.returned:
		f.Severity, f.Score = Low, 30
		f.Reason += "The value had gone from the exporter and came back with the same code. It may be the old fault or a new one, so the pods named may have had nothing to do with it. "
	case !x.dated:
		f.Severity, f.Score = Low, 30
		f.Reason += "It was already the last code when the recording first showed this GPU, so the fault may be older than the recording and the pods of then may be others. "
	}
	if x.unknownInstance {
		f.Reason += "The MIG instance is unknown for a pod that held this GPU before, so every pod that held any part of the GPU is named. "
	}
	if len(list) == 0 {
		f.Reason += "The records name no pod that held the GPU at that time."
		e.add(f, t)
		return
	}
	f.Reason += fmt.Sprintf("Pods that held the GPU in the round that first showed the code or the one before: %s. "+
		"The record does not say which of them caused the fault, if any did: an Xid can also come from the driver or the hardware. "+
		"If the GPU is shared, the exporter may name only one of its pods.", strings.Join(names, ", "))
	for _, p := range list {
		if e.ignore[p.ns] {
			continue
		}
		g := f
		g.Namespace, g.Pod = p.ns, p.pod
		e.add(g, t)
	}
}
