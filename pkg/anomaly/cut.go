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

// A round whose pod list was cut short, or not read, proves nothing about a pod
// that is not in it. Such a pod is judged with what the nearest complete round
// of the node says about it, before or after. When neither has it, it is not
// judged, and Unjudged says so.

type nodeAt struct {
	node string
	t    int64
}

// cutRounds is the set of rounds with an incomplete pod list.
func cutRounds(recs []telemetry.Record) map[nodeAt]bool {
	out := map[nodeAt]bool{}
	for _, r := range recs {
		if r.Type == telemetry.TypeSourceState && r.Source == telemetry.SourceKube && r.PodListCut {
			out[nodeAt{r.Node, r.Time.UnixNano()}] = true
		}
	}
	return out
}

type unlisted struct {
	node, pod   string
	first, last time.Time
}

// fillCut gives each cut round the pod records of its neighbours for the pods
// that its GPU records name and it does not have, and returns the pods that
// stay unknown.
func fillCut(rounds []round, cut map[nodeAt]bool) []unlisted {
	if len(cut) == 0 {
		return nil
	}
	whole := map[string][]int{} // node -> its complete rounds, in time order
	for i, r := range rounds {
		if !cut[nodeAt{r.node, r.t.UnixNano()}] {
			whole[r.node] = append(whole[r.node], i)
		}
	}
	unknown := map[[2]string]*unlisted{}
	for i := range rounds {
		r := &rounds[i]
		if !cut[nodeAt{r.node, r.t.UnixNano()}] {
			continue
		}
		have, haveUID := map[podKey]bool{}, map[string]podKey{}
		for _, x := range r.recs {
			if x.Type == telemetry.TypePod {
				have[podKey{x.Namespace, x.Pod}] = true
				haveUID[x.PodUID] = podKey{x.Namespace, x.Pod}
			}
		}
		at, _ := slices.BinarySearch(whole[r.node], i)
		var near []int
		if at > 0 {
			near = append(near, whole[r.node][at-1])
		}
		if at < len(whole[r.node]) {
			near = append(near, whole[r.node][at])
		}
		// find takes the record that asks for the most, of those of the
		// neighbours that match.
		find := func(match func(telemetry.Record) bool) (best telemetry.Record, ok bool) {
			for _, j := range near {
				for _, x := range rounds[j].recs {
					if x.Type != telemetry.TypePod || !match(x) {
						continue
					}
					if !ok || val2(x.GPURequest) > val2(best.GPURequest) || x.UnresolvedClaims > best.UnresolvedClaims {
						best, ok = x, true
					}
				}
			}
			return best, ok
		}
		note := func(name string) {
			k := [2]string{r.node, name}
			u := unknown[k]
			if u == nil {
				u = &unlisted{node: r.node, pod: name, first: r.t}
				unknown[k] = u
			}
			u.last = r.t
		}
		recs := slices.Clone(r.recs)
		for n, x := range r.recs {
			var pod telemetry.Record
			var ok bool
			switch {
			case x.Type == telemetry.TypeGPUUsage && x.Pod != "" || x.Type == telemetry.TypeGPUProcess && x.Pod != "":
				k := podKey{x.Namespace, x.Pod}
				if have[k] {
					continue
				}
				if pod, ok = find(func(p telemetry.Record) bool { return p.Namespace == k.ns && p.Pod == k.pod }); !ok {
					note(k.ns + "/" + k.pod)
					continue
				}
			case x.Type == telemetry.TypeGPUProcess && (x.PodUID != "" || x.ContainerID != "" || x.Cgroup == telemetry.CgroupKubepods):
				if k, listed := haveUID[x.PodUID]; listed && x.PodUID != "" {
					recs[n].Namespace, recs[n].Pod = k.ns, k.pod
					continue
				}
				if x.PodUID != "" {
					pod, ok = find(func(p telemetry.Record) bool { return p.PodUID == x.PodUID })
				}
				if !ok {
					name := "with an unknown UID"
					if x.PodUID != "" {
						name = "with UID " + x.PodUID
					}
					note(name)
					continue
				}
				recs[n].Namespace, recs[n].Pod = pod.Namespace, pod.Pod
			default:
				continue
			}
			k := podKey{pod.Namespace, pod.Pod}
			if !have[k] {
				have[k] = true
				pod.Time = r.t
				recs = append(recs, pod)
			}
		}
		r.recs = recs
	}
	out := make([]unlisted, 0, len(unknown))
	for _, k := range slices.SortedFunc(maps.Keys(unknown), func(a, b [2]string) int { return slices.Compare(a[:], b[:]) }) {
		out = append(out, *unknown[k])
	}
	return out
}

func val2(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

// Unjudged has one sentence for each node with GPU records of pods that a cut
// pod list does not have and no complete round next to it either. The names
// come from the recording.
func Unjudged(recs []telemetry.Record) []string {
	cut := cutRounds(recs)
	by := map[string][]unlisted{}
	for _, u := range fillCut(byRound(recs), cut) {
		by[u.node] = append(by[u.node], u)
	}
	var out []string
	for _, node := range slices.Sorted(maps.Keys(by)) {
		var names []string
		first, last := by[node][0].first, by[node][0].last
		for _, u := range by[node] {
			names = append(names, u.pod)
			if u.first.Before(first) {
				first = u.first
			}
			if u.last.After(last) {
				last = u.last
			}
		}
		list := strings.Join(names[:min(len(names), 10)], ", ")
		if len(names) > 10 {
			list += ", ..."
		}
		out = append(out, fmt.Sprintf("not judged on %s from %s to %s, because the pod list was cut short or could not be read and these %d pod(s) were not on it: %s. ANM-005 and ANM-006 ran over part of the data.",
			node, first.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339), len(names), list))
	}
	return out
}
