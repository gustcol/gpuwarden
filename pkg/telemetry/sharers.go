// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Sharers says which pods held the same GPU as another. On a shared GPU
// dcgm-exporter can write the load under the wrong pod: on one A100 with time
// slicing, dcgm-exporter 4.9.0 (image 4.7.0-4.9.0) named the idle pod of two by
// default. So evidence from GPU usage there names the others, without
// suggesting that one of them did it.
//
// It needs process records (the hostPID agent) and, for the others, a GPU
// request in the pod inventory: a GPU exporter holds every GPU and is not
// named for one. The exporter's GPU index is taken to be the device number.
type Sharers struct {
	requests map[[3]string]bool // node, namespace, pod
	usage    map[[3]string]map[int][]time.Time
	holders  map[string]map[int]map[[2]string][]time.Time // node, GPU, namespace and pod
}

// NewSharers returns an empty index. Add every record to it.
func NewSharers() *Sharers {
	return &Sharers{map[[3]string]bool{}, map[[3]string]map[int][]time.Time{}, map[string]map[int]map[[2]string][]time.Time{}}
}

// maxSharedGPU bounds a GPU number of the input.
const maxSharedGPU = 1024

// Add takes one record into the index.
func (s *Sharers) Add(r *Record) {
	if r.Pod == "" {
		return
	}
	k := [3]string{r.Node, r.Namespace, r.Pod}
	switch r.Type {
	case TypePod:
		s.requests[k] = s.requests[k] || r.GPURequest != nil && *r.GPURequest > 0
	case TypeGPUUsage:
		g, err := strconv.Atoi(r.GPU)
		if err != nil || g < 0 || g >= maxSharedGPU || r.GPUInstance != "" {
			return // a MIG instance is not a shared GPU
		}
		if s.usage[k] == nil {
			s.usage[k] = map[int][]time.Time{}
		}
		s.usage[k][g] = append(s.usage[k][g], r.Time)
	case TypeGPUProcess:
		for _, d := range r.Devices {
			rest, ok := strings.CutPrefix(d, "/dev/nvidia")
			g, err := strconv.Atoi(rest)
			if !ok || err != nil || g < 0 || g >= maxSharedGPU {
				continue
			}
			if s.holders[r.Node] == nil {
				s.holders[r.Node] = map[int]map[[2]string][]time.Time{}
			}
			if s.holders[r.Node][g] == nil {
				s.holders[r.Node][g] = map[[2]string][]time.Time{}
			}
			p := [2]string{r.Namespace, r.Pod}
			s.holders[r.Node][g][p] = append(s.holders[r.Node][g][p], r.Time)
		}
	}
}

// maxNamedSharers is how many other pods Note names.
const maxNamedSharers = 10

// Note is the sentence for evidence from the GPU usage of a pod in a time, or
// "" when no other pod is known to have held one of its GPUs then.
func (s *Sharers) Note(node, namespace, pod string, from, to time.Time) string {
	within := func(times []time.Time) bool {
		return slices.ContainsFunc(times, func(t time.Time) bool { return !t.Before(from) && !t.After(to) })
	}
	seen := map[[2]string]bool{}
	var others []string
	for gpu, times := range s.usage[[3]string{node, namespace, pod}] {
		if !within(times) {
			continue
		}
		for p, held := range s.holders[node][gpu] {
			if p != [2]string{namespace, pod} && !seen[p] && s.requests[[3]string{node, p[0], p[1]}] && within(held) {
				seen[p] = true
				others = append(others, p[0]+"/"+p[1])
			}
		}
	}
	if len(others) == 0 {
		return ""
	}
	slices.Sort(others)
	more := ""
	if n := len(others) - maxNamedSharers; n > 0 {
		others, more = others[:maxNamedSharers], fmt.Sprintf(" and %d more", n)
	}
	return fmt.Sprintf("Other pods with a GPU request held the same GPU in that time: %s%s. dcgm-exporter can write a shared GPU's load under a pod that did not cause it, so this value alone does not show which pod computed. Being named here is no sign against a pod", strings.Join(others, ", "), more)
}
