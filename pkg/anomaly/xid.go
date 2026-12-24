// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// IDXid is a driver fault (Xid) reported for a GPU.
const IDXid = "ANM-009"

type gpuKey struct{ node, gpu, instance string } // instance is "" for a whole GPU

type holders struct {
	at   time.Time
	pods map[podKey]bool
}

type xidTracker struct {
	last   map[gpuKey]int       // the code held, gone when the GPU shows none
	held   map[gpuKey]holders   // in the last round that showed the GPU
	rounds map[string]time.Time // node -> its last round
}

func gpuID(r telemetry.Record) string {
	if r.GPUUUID != "" {
		return r.GPUUUID
	}
	return r.GPU
}

// xidRound finds the GPUs whose code changed to something other than 0.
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
	for _, r := range recs {
		switch r.Type {
		case telemetry.TypeGPUUsage:
			hold(gpuKey{node, gpuID(r), ""}, r)
		case telemetry.TypeGPUXid:
			// The pods of a MIG instance also hold its GPU.
			hold(gpuKey{node, gpuID(r), ""}, r)
			k := gpuKey{node, gpuID(r), r.GPUInstance}
			hold(k, r)
			if r.Xid != nil {
				codes[k] = r
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(codes), func(a, b gpuKey) int {
		return strings.Compare(a.gpu+"/"+a.instance, b.gpu+"/"+b.instance)
	})
	before, any := e.xid.rounds[node]
	e.xid.rounds[node] = t
	for _, k := range keys {
		r := codes[k]
		code := *r.Xid
		last, had := e.xid.last[k]
		e.xid.last[k] = code
		if code == 0 || (had && last == code) {
			continue
		}
		pods := maps.Clone(now[k])
		if h, ok := e.xid.held[k]; ok && any && h.at.Equal(before) && t.Sub(h.at) <= maxStep {
			for p := range h.pods {
				pods[p] = true
			}
		}
		// The age is known when the GPU was seen before, with another code or
		// with none.
		_, shown := e.xid.held[gpuKey{node, k.gpu, ""}]
		e.xidFindings(t, k, r.GPU, code, had || shown, pods)
	}
	// A GPU that is there and holds no code: the next one is new.
	for k := range e.xid.last {
		if _, ok := codes[k]; !ok && k.node == node && now[gpuKey{node, k.gpu, ""}] != nil {
			delete(e.xid.last, k)
		}
	}
	for k, pods := range now {
		e.xid.held[k] = holders{t, pods}
	}
}

// xidFindings reports one finding for each pod that held the GPU, or one
// without a pod. dated is false when the code was already there the first time
// the recording showed the GPU.
func (e *engine) xidFindings(t time.Time, k gpuKey, index string, code int, dated bool, pods map[podKey]bool) {
	list := slices.SortedFunc(maps.Keys(pods), func(a, b podKey) int {
		return strings.Compare(a.ns+"/"+a.pod, b.ns+"/"+b.pod)
	})
	names := make([]string, len(list))
	for i, p := range list {
		names[i] = p.ns + "/" + p.pod
	}
	what := "GPU " + index
	subject := "gpu:" + k.gpu
	if k.instance != "" {
		what += " (MIG instance " + k.instance + ")"
		subject += "/" + k.instance
	}
	f := Finding{
		ID: IDXid, Severity: Medium, Score: 50, Node: k.node,
		Subject: fmt.Sprintf("%s:xid:%d", subject, code),
		Reason:  fmt.Sprintf("The GPU driver reported Xid %d for %s on node %s. ", code, what, k.node),
	}
	if !dated {
		f.Severity, f.Score = Low, 30
		f.Reason += "It was already the last code when the recording first showed this GPU, so the fault may be older than the recording and the pods of then may be others. "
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
