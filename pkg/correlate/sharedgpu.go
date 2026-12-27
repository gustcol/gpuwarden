// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// On a shared GPU (time slicing or MPS) the processes of several pods hold one
// device, but by default dcgm-exporter writes its samples for only one of
// them. KUBERNETES_VIRTUAL_GPUS names them all, and their values are only right
// with more settings (docs/TELEMETRY.md, values per pod on a shared GPU):
// https://github.com/NVIDIA/dcgm-exporter/blob/4.9.0/internal/pkg/transformation/kubernetes_enrichment.go
// XLR-005 must not read that as the two layers contradicting each other.
//
// Two things must hold. The pods of the node ask for more GPUs than it has, or
// nothing is shared there. That alone says nothing about one GPU: the count can
// be higher for other reasons. So the GPU in question must show the sharing
// itself: another pod with a request is named for it, or holds it. The
// exporter's GPU index is taken to be the device number; where they differ the
// finding stays. Where two pods are named for one GPU in a round, the exporter
// names every pod, so a missing one is judged.

// sharedNode is what the records of one node say about its GPUs.
type sharedNode struct {
	gpus    int                       // physical GPUs seen in usage and process records, a lower bound
	mig     bool                      // MIG instances are in use: a slice is not a shared GPU
	holders map[int64]map[wkey][]int  // per round: the GPUs each pod holds
	first   map[int64]map[string]wkey // per round: the pod named for a GPU
	all     map[int64]bool            // rounds in which a GPU has two pods
	// nameless has, per round, the GPUs held by a pod that no list names.
	nameless map[int64][]int
}

type shareVerdict int

const (
	shareNone    shareVerdict = iota // judge as usual
	shareExcused                     // the disagreement is how the exporter names a shared GPU
	shareUnknown                     // a pod there has an unknown request: not judged
)

const maxSharedNamed = 10

// sharingCause is on every contradiction finding, because the exception above
// cannot see every shared GPU.
const sharingCause = "a shared GPU (time slicing or MPS) can cause this honestly: dcgm-exporter names one pod per shared GPU, not always the one that computes. A platform pod that holds the GPU without a request must be in a namespace given with --platform-namespaces, or this finding stays"

func (ix *index) sharedNodes() map[string]*sharedNode {
	nodes := map[string]*sharedNode{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		if r.Type != telemetry.TypeGPUUsage && r.Type != telemetry.TypeGPUProcess {
			continue
		}
		n := nodes[r.Node]
		if n == nil {
			n = &sharedNode{holders: map[int64]map[wkey][]int{}, first: map[int64]map[string]wkey{}, all: map[int64]bool{}, nameless: map[int64][]int{}}
			nodes[r.Node] = n
		}
		if r.Type == telemetry.TypeGPUUsage {
			n.mig = n.mig || r.GPUInstance != ""
			if g, err := strconv.Atoi(r.GPU); err == nil && g >= 0 && g < maxGPUs {
				n.gpus = max(n.gpus, g+1)
			}
			if k, unix := ix.keys[i], r.Time.Unix(); k.Pod != "" {
				if n.first[unix] == nil {
					n.first[unix] = map[string]wkey{}
				}
				if other, ok := n.first[unix][r.GPU]; ok && other != k {
					n.all[unix] = true
				}
				n.first[unix][r.GPU] = k
			}
			continue
		}
		gpus, mig := deviceGPUs(r)
		n.mig = n.mig || mig
		if len(gpus) == 0 {
			continue
		}
		n.gpus = max(n.gpus, gpus[len(gpus)-1]+1)
		unix := r.Time.Unix()
		if ix.keys[i].Pod == "" {
			if ofPod(r) {
				n.nameless[unix] = append(n.nameless[unix], gpus...)
			}
			continue // a host process is XLR-001's business
		}
		if n.holders[unix] == nil {
			n.holders[unix] = map[wkey][]int{}
		}
		n.holders[unix][ix.keys[i]] = append(n.holders[unix][ix.keys[i]], gpus...)
	}
	return nodes
}

// shared says whether pod k may disagree with the other layer in round rd only
// because the GPU is shared. named is set for a pod that usage is written for
// and that has no process; otherwise k holds a device and has no usage.
func (ix *index) shared(n *sharedNode, rd *round, k wkey, named bool) shareVerdict {
	if n == nil || n.mig || n.gpus == 0 || n.all[rd.T.Unix()] {
		return shareNone
	}
	// A cut list does not give the sum of the requests, so whoever else is on
	// a GPU of k may share it.
	if rd.Cut {
		if n.besides(rd.T.Unix(), k, named) {
			return shareUnknown
		}
		return shareNone
	}
	if j := ix.podAt(k, rd.T); j == nil || j.GPUs <= 0 {
		return shareNone
	}
	asked := 0
	for p := range rd.Pods {
		if j := ix.podAt(p, rd.T); j != nil && j.GPUs > 0 {
			asked += min(j.GPUs, maxGPUs)
		}
	}
	if asked <= n.gpus {
		return shareNone
	}
	// Every GPU in question must have another pod with a request on it.
	holders, names := n.holders[rd.T.Unix()], n.first[rd.T.Unix()]
	other := func(p wkey) bool {
		j := ix.podAt(p, rd.T)
		return p != k && j != nil && j.GPUs > 0
	}
	judged := 0 // GPUs of k that were looked at; none means no excuse
	if named {
		// k is named and has no process: another pod holds each of its GPUs.
		for gpu, p := range names {
			if p != k {
				continue
			}
			num, err := strconv.Atoi(gpu)
			held := false
			for q, gpus := range holders {
				held = held || (err == nil && other(q) && slices.Contains(gpus, num))
			}
			if !held {
				return shareNone
			}
			judged++
		}
	} else {
		// k holds GPUs and has no usage: another pod is named for each.
		for _, g := range holders[k] {
			if p, ok := names[strconv.Itoa(g)]; !ok || !other(p) {
				return shareNone
			}
			judged++
		}
	}
	if judged == 0 {
		return shareNone
	}
	// Every pod on the same device must have asked for a GPU. One that did not
	// would otherwise switch the rule off for the pod it reaches into. A named
	// pod holds nothing, so there every holder of the node counts.
	mine := map[int]bool{}
	for _, g := range holders[k] {
		mine[g] = true
	}
	verdict := shareExcused
	for p, gpus := range holders {
		onMine := named
		for _, g := range gpus {
			onMine = onMine || mine[g]
		}
		if !onMine {
			continue
		}
		j := ix.podAt(p, rd.T)
		switch {
		case j != nil && j.GPUs > 0:
		case j != nil && (ix.exempt(j) || anomaly.DeclaredPlatformPod(ix.cfg.PlatformNamespaces, p.Namespace, j.platformOwner())):
		case j == nil || j.UnresolvedClaims > 0:
			verdict = shareUnknown
		default:
			return shareNone
		}
	}
	return verdict
}

// besides reports whether another pod is named for a GPU of k in the round, or
// holds one. The GPUs of k are those it is named for, or those it holds.
func (n *sharedNode) besides(unix int64, k wkey, named bool) bool {
	mine := map[int]bool{}
	for _, g := range n.holders[unix][k] {
		mine[g] = true
	}
	if named {
		for gpu, p := range n.first[unix] {
			if num, err := strconv.Atoi(gpu); err == nil && p == k {
				mine[num] = true
			}
		}
	}
	on := func(g int) bool { return mine[g] }
	for gpu, p := range n.first[unix] {
		if num, err := strconv.Atoi(gpu); err == nil && p != k && mine[num] {
			return true
		}
	}
	for p, gpus := range n.holders[unix] {
		if p != k && slices.ContainsFunc(gpus, on) {
			return true
		}
	}
	return slices.ContainsFunc(n.nameless[unix], on)
}

// someShared names up to maxSharedNamed pods and counts the rest.
func someShared(pods []wkey) string {
	sort.Slice(pods, func(i, j int) bool { return pods[i].String() < pods[j].String() })
	var names []string
	for _, p := range pods[:min(len(pods), maxSharedNamed)] {
		names = append(names, p.Namespace+"/"+p.Pod)
	}
	text := strings.Join(names, ", ")
	if rest := len(pods) - len(names); rest > 0 {
		text += fmt.Sprintf(" and %d more", rest)
	}
	return text
}
