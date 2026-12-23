// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// GapRounds is how many collection rounds in a row a source may be missing on
// a node before Assess counts it as lost. It covers a pod that is starting or
// stopping and a single failed scrape. At the agent's default interval of 15s
// it is one minute.
const GapRounds = 4

// busyFBMiB is the GPU memory from which a process must be holding the GPU. An
// allocated but idle GPU can show a little memory with no process.
const busyFBMiB = 100

// Coverage says which rules the records allowed Analyze to judge.
type Coverage struct {
	Evaluated    []string // every record the rule needs was there
	Partial      []string // the rule ran over part of the data
	NotEvaluated []string // an input of the rule is missing altogether
}

type coverState int

const (
	covNone coverState = iota
	covPartial
	covFull
)

// Assess looks at which kinds of records each node has in each collection
// round (records with the same node and time). It cannot tell a source that
// failed from one that had nothing to say, so it takes the cautious reading.
// It follows what Analyze needs for each rule. A source is lost on a node when
// it is missing for more than GapRounds rounds in a row, or when the node's
// records end while other nodes go on.
func Assess(recs []telemetry.Record, cfg Config) Coverage {
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = DefaultConfig().MinSamples
	}
	ignored := map[string]bool{}
	for _, ns := range cfg.IgnoreNamespaces {
		ignored[ns] = true
	}
	type tick struct {
		t    int64
		node string
	}
	inv, usage, proc := map[tick]bool{}, map[tick]bool{}, map[tick]bool{}
	gpuPod, busy, podProc := map[tick]bool{}, map[tick]bool{}, map[tick]bool{}
	// Nodes with a pod inventory or DCGM records report every round. A node
	// with process records alone (Slurm) writes only while a GPU is held.
	heartbeat := map[string]bool{}
	rounds := map[string]map[int64]bool{} // node -> times it reported
	busyNodes, procNodes := map[string]bool{}, map[string]bool{}
	samples := map[[2]string]map[int64]bool{} // (node, namespace) -> times with usage
	var newest int64
	now := time.Now().Add(5 * time.Minute)
	for _, r := range recs {
		k := tick{r.Time.UnixNano(), r.Node}
		if rounds[r.Node] == nil {
			rounds[r.Node] = map[int64]bool{}
		}
		rounds[r.Node][k.t] = true
		if k.t > newest && r.Time.Before(now) {
			newest = k.t
		}
		switch r.Type {
		case telemetry.TypePod:
			heartbeat[r.Node] = true
			if r.GPURequest != nil {
				inv[k] = true
				if *r.GPURequest > 0 {
					gpuPod[k] = true
				}
			}
		case telemetry.TypeGPUUsage:
			heartbeat[r.Node] = true
			usage[k] = true
			if val(r.FBUsedMiB) >= busyFBMiB || val(r.GPUUtilPercent) >= cfg.MinUtil {
				busy[k] = true
				busyNodes[r.Node] = true
			}
			if !ignored[r.Namespace] {
				s := [2]string{r.Node, r.Namespace}
				if samples[s] == nil {
					samples[s] = map[int64]bool{}
				}
				samples[s][k.t] = true
			}
		case telemetry.TypeGPUProcess:
			proc[k] = true
			procNodes[r.Node] = true
			// A host process is judged without an inventory (ANM-006).
			if r.Pod != "" || r.PodUID != "" || r.ContainerID != "" || r.Cgroup == telemetry.CgroupKubepods {
				podProc[k] = true
			}
		}
	}

	// Look at each node round by round.
	silentUsage, silentProc, stopped := false, false, false
	for node, set := range rounds {
		times := make([]int64, 0, len(set))
		for t := range set {
			times = append(times, t)
		}
		slices.Sort(times)
		usageRun, procRun, usageGaps := 0, 0, 0
		var steps []int64
		for i, t := range times {
			k := tick{t, node}
			if i > 0 {
				steps = append(steps, t-times[i-1])
			}
			// GPU pods and no usage: DCGM gave nothing.
			if gpuPod[k] && !usage[k] {
				usageRun++
				usageGaps++
			} else {
				usageRun = 0
			}
			// A GPU in use and no process holding it: the /proc scan gave nothing.
			if busy[k] && !proc[k] {
				procRun++
			} else {
				procRun = 0
			}
			silentUsage = silentUsage || usageRun > GapRounds
			silentProc = silentProc || procRun > GapRounds
		}
		silentUsage = silentUsage || usageGaps == len(times)
		silentProc = silentProc || (busyNodes[node] && !procNodes[node])
		// The node stopped reporting while others went on.
		step := int64(time.Minute)
		if len(steps) > 0 {
			slices.Sort(steps)
			step = steps[len(steps)/2]
		}
		stopped = stopped || (heartbeat[node] && newest-times[len(times)-1] > (GapRounds+1)*step)
	}
	withInventory := func(ticks map[tick]bool, silent bool) coverState {
		n := 0
		for k := range ticks {
			if inv[k] {
				n++
			}
		}
		switch {
		case n == 0:
			return covNone
		case n < len(ticks) || silent:
			return covPartial
		}
		return covFull
	}
	usageInv := withInventory(usage, silentUsage)
	// ANM-002 judges processes in pods: only their rounds need an inventory.
	procInv := covNone
	if len(proc) > 0 && len(inv) > 0 {
		procInv = covFull
		for k := range podProc {
			if !inv[k] {
				procInv = covPartial
			}
		}
		if silentProc {
			procInv = covPartial
		}
	}

	baseline := covNone
	long := 0
	for _, s := range samples {
		if len(s) > cfg.MinSamples {
			long++
		}
	}
	switch {
	case long == 0:
	case long < len(samples) || silentUsage:
		baseline = covPartial
	default:
		baseline = covFull
	}
	holder := covNone
	switch {
	case len(proc) == 0:
	case silentProc:
		holder = covPartial
	default:
		holder = covFull
	}
	claims := max(usageInv, procInv)
	if claims == covFull && min(usageInv, procInv) != covFull {
		claims = covPartial
	}

	var c Coverage
	for _, r := range []struct {
		id    string
		state coverState
	}{
		{IDUsageNoRequest, usageInv}, {IDProcessNoRequest, procInv}, {IDSpike, baseline}, {IDRise, baseline},
		{IDOtherNode, usageInv}, {IDUnknownHolder, holder}, {IDUnresolvedClaims, claims},
	} {
		if stopped && r.state == covFull {
			r.state = covPartial
		}
		switch r.state {
		case covFull:
			c.Evaluated = append(c.Evaluated, r.id)
		case covPartial:
			c.Partial = append(c.Partial, r.id)
		default:
			c.NotEvaluated = append(c.NotEvaluated, r.id)
		}
	}
	return c
}
