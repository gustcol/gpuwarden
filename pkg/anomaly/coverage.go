// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Tolerances of Assess. A round is one collection by the agent on one node,
// every 15s by default.
const (
	// GapRounds is how many rounds in a row a source may be missing: a failed
	// scrape, or a pod that is stopping.
	GapRounds = 4
	// gapPercent is the share of rounds a source may miss on a node. It catches
	// a source that comes and goes without ever missing GapRounds in a row. It
	// only counts past GapRounds missing rounds.
	gapPercent = 10
	// StartRounds is how long a node that had no GPU pod may show no usage
	// after one appears.
	StartRounds = 8
	// nodeSilence is the least time without records before a node counts as
	// stopped. It covers clocks that differ and logs fetched one after another.
	nodeSilence = 5 * time.Minute
)

// gap counts the rounds in which something expected was missing.
type gap struct{ run, longest, missing, expected int }

func (g *gap) round(expected, missing bool) {
	if expected {
		g.expected++
	}
	if !expected || !missing {
		g.run = 0
		return
	}
	g.run++
	g.missing++
	g.longest = max(g.longest, g.run)
}

// lost says whether the node lacks the source for more than the tolerances.
func (g gap) lost() bool {
	return g.longest > GapRounds || (g.missing > GapRounds && g.missing*100 > g.expected*gapPercent)
}

// BusyFBMiB is the GPU memory from which a process must be holding the GPU. An
// allocated but idle GPU can show a little memory with no process.
const BusyFBMiB = 100

// noXid is why a GPU may show no Xid value. The records cannot tell the two
// apart.
const noXid = "Either no GPU there had a fault, as DCGM holds no value before the first one, or the Xid field is not enabled in the exporter. " +
	"These cannot be told apart, and it does not mean that there was no fault."

// Coverage says which rules the records allowed Analyze to judge.
type Coverage struct {
	Evaluated    []string // every record the rule needs was there
	Partial      []string // the rule ran over part of the data
	NotEvaluated []string // an input of the rule is missing altogether
	// IdleNotJudged are the namespace/pod that held GPUs for IdleAfter or
	// longer and lacked utilization samples, so ANM-008 did not judge them,
	// or only in part.
	IdleNotJudged []string
	// IdleSparse are such pods whose rounds are too far apart for their time
	// to be counted.
	IdleSparse []string
	// IdleRecreated are namespace/pod that were idle but were created again
	// each time before one of them had been there for IdleAfter.
	IdleRecreated []string
	// UsageUnknown are the namespace/pod with usage values that the agent
	// left out because the exporter had not measured them, so the rules that
	// read usage did not judge them.
	UsageUnknown []string
	// UsageBlind are the nodes where no usage record holds a value.
	UsageBlind []string
	// XidReason says why ANM-009 did not judge everything, empty when it did.
	XidReason string
}

type coverState int

const (
	covNone coverState = iota
	covPartial
	covFull
)

// withPods leaves out the GPU use that names no pod, which an agent on a Slurm
// node writes. The rules here judge pods, and such a record is not a sign that
// the node reports every round. gpuwarden correlate reads it.
func withPods(recs []telemetry.Record) []telemetry.Record {
	noPod := func(r telemetry.Record) bool { return r.Type == telemetry.TypeGPUUsage && r.NoPod }
	if !slices.ContainsFunc(recs, noPod) {
		return recs
	}
	return slices.DeleteFunc(slices.Clone(recs), noPod)
}

// Assess looks at which kinds of records each node has in each collection
// round (records with the same node and time). It cannot tell a source that
// failed from one that had nothing to say, so it takes the cautious reading.
// It follows what Analyze needs for each rule. A source is lost on a node when
// it is missing for more than the tolerances above, or when the node's records
// end while other nodes go on.
func Assess(recs []telemetry.Record, cfg Config) Coverage {
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = DefaultConfig().MinSamples
	}
	cfg = cfg.withIdleDefaults()
	served := len(recs)
	recs = withPods(recs)
	served -= len(recs) // usage that names no pod was read from DCGM all the same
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
	faults := map[tick]bool{} // rounds with gpu_xid records
	read := map[tick]bool{}   // rounds with DCGM data
	readNodes := map[string]bool{}
	// Nodes with a pod inventory or DCGM records report every round. A node
	// with process records alone (Slurm) writes only while a GPU is held.
	heartbeat := map[string]bool{}
	rounds := map[string]map[int64]bool{} // node -> times it reported
	busyNodes, procNodes := map[string]bool{}, map[string]bool{}
	samples := map[[2]string]map[int64]bool{} // (node, namespace) -> times with usage
	var newest int64
	now := time.Now().Add(5 * time.Minute)
	for _, r := range recs {
		if r.Type == telemetry.TypeHeartbeat {
			continue
		}
		// A state says something about a round, it is not the node
		// reporting.
		if r.Type == telemetry.TypeSourceState {
			if r.Source == telemetry.SourceDCGM && r.State == telemetry.StateOK {
				read[tick{r.Time.UnixNano(), r.Node}], readNodes[r.Node] = true, true
			}
			continue
		}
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
			usage[k], read[k], readNodes[r.Node] = true, true, true
			if val(r.FBUsedMiB) >= BusyFBMiB || val(r.GPUUtilPercent) >= cfg.MinUtil {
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
		case telemetry.TypeGPUXid:
			heartbeat[r.Node] = true
			faults[k], read[k], readNodes[r.Node] = true, true, true
		case telemetry.TypeGPUProcess:
			proc[k] = true
			procNodes[r.Node] = true
			// A host process is judged without an inventory (ANM-006), and so
			// is an unjudged one without pod fields: its finding does not
			// depend on whether a pod of that name exists.
			if r.Pod != "" || r.PodUID != "" || r.ContainerID != "" || r.Cgroup == telemetry.CgroupKubepods {
				podProc[k] = true
			}
		}
	}

	cut := cutRounds(recs)
	// Look at each node round by round.
	silentUsage, silentProc, stopped := false, false, false
	lostUsageInv, lostProcInv := false, false
	lostFaults, lostRead := false, false
	for node, set := range rounds {
		times := make([]int64, 0, len(set))
		for t := range set {
			times = append(times, t)
		}
		slices.Sort(times)
		var noUsage, noProc, noUsageInv, noProcInv, noFaults, noRead gap
		starting, hadGPUPod, everInv, everUsage, everPodProc := 0, false, false, false, false
		everFault := false
		gaps := 0 // rounds with GPU pods and no usage, the start included
		var steps []int64
		for i, t := range times {
			k := tick{t, node}
			if i > 0 {
				steps = append(steps, t-times[i-1])
			}
			everInv = everInv || inv[k]
			everUsage = everUsage || usage[k]
			everPodProc = everPodProc || podProc[k]
			// GPU pods and no usage: DCGM gave nothing. A pod that has just
			// arrived on a node without one gets time to start.
			if gpuPod[k] && !hadGPUPod {
				starting = StartRounds
			}
			hadGPUPod = gpuPod[k] || (hadGPUPod && (!inv[k] || cut[nodeAt{node, t}]))
			missing := gpuPod[k] && !usage[k]
			if missing {
				gaps++
			}
			noUsage.round(gpuPod[k] && !(missing && starting > 0), missing && starting == 0)
			starting = max(starting-1, 0)
			if usage[k] {
				starting = 0
			}
			noFaults.round(usage[k], !faults[k])
			everFault = everFault || faults[k]
			// A GPU node without DCGM data: a fault would not be seen.
			noRead.round(readNodes[node] || gpuPod[k] || proc[k], !read[k])
			// A GPU in use and no process holding it: the /proc scan gave nothing.
			noProc.round(busy[k], !proc[k])
			// Records that need the inventory to be judged, and none.
			noUsageInv.round(usage[k], !inv[k])
			noProcInv.round(podProc[k], !inv[k])
		}
		silentUsage = silentUsage || noUsage.lost() || gaps == len(times)
		lostFaults = lostFaults || noFaults.lost() || (everUsage && !everFault)
		lostRead = lostRead || noRead.lost()
		silentProc = silentProc || noProc.lost() || (busyNodes[node] && !procNodes[node])
		lostUsageInv = lostUsageInv || noUsageInv.lost() || (everUsage && !everInv)
		lostProcInv = lostProcInv || noProcInv.lost() || (everPodProc && !everInv)
		// The node stopped reporting while others went on.
		step := int64(time.Minute)
		if len(steps) > 0 {
			slices.Sort(steps)
			step = steps[len(steps)/2]
		}
		silence := max((GapRounds+1)*step, int64(nodeSilence))
		stopped = stopped || (heartbeat[node] && newest-times[len(times)-1] > silence)
	}
	withInventory := func(ticks map[tick]bool, lost bool) coverState {
		known := false
		for k := range ticks {
			known = known || inv[k]
		}
		switch {
		case !known:
			return covNone
		case lost:
			return covPartial
		}
		return covFull
	}
	usageInv := withInventory(usage, silentUsage || lostUsageInv)
	// ANM-002 judges processes in pods: only their rounds need an inventory.
	procInv := covNone
	if len(proc) > 0 && len(inv) > 0 {
		procInv = covFull
		if silentProc || lostProcInv {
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

	fault, why := covNone, ""
	switch {
	case len(faults) > 0 && lostRead:
		fault, why = covPartial, "DCGM data is missing for some nodes or rounds, so a fault there was not seen, and a second fault with the same code across such a gap looks like the first."
	case len(faults) > 0 && !lostFaults:
		fault = covFull
	case len(faults) > 0:
		fault, why = covPartial, "some nodes or rounds have no Xid value. "+noXid
	case len(usage) > 0 || served > 0:
		why = "the exporter served other DCGM fields and no Xid value. " + noXid
	default:
		why = "no DCGM records were read, so no Xid value either."
	}
	idle := assessIdle(recs, cfg)

	// Processes the agent could not read: the host view has holes, however
	// many processes it did list.
	if telemetry.ProcGaps(recs).Rounds > 0 {
		procInv, holder = min(procInv, covPartial), min(holder, covPartial)
		claims = min(claims, covPartial)
	}

	// DRA claims the agent could not read: a pod may have been judged without
	// them, as unresolved where it should have been a finding.
	if slices.ContainsFunc(recs, func(r telemetry.Record) bool {
		return r.Type == telemetry.TypeSourceState && r.Source == telemetry.SourceKube && r.State != telemetry.StateOK
	}) {
		usageInv, procInv, claims = min(usageInv, covPartial), min(procInv, covPartial), min(claims, covPartial)
	}
	// A pod that a cut list does not have is not judged.
	if len(cut) > 0 {
		holder = min(holder, covPartial)
	}

	var unknown []string
	blind, seen := map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		if r.Type == telemetry.TypeGPUUsage {
			blind[r.Node] = blind[r.Node] || r.ZeroUnknown
			seen[r.Node] = seen[r.Node] || r.FBUsedMiB != nil || r.GPUUtilPercent != nil
		}
		if r.Type == telemetry.TypeGPUUsage && r.ZeroUnknown && !ignored[r.Namespace] {
			unknown = append(unknown, r.Namespace+"/"+r.Pod)
		}
	}
	slices.Sort(unknown)
	unknown = slices.Compact(unknown)
	var blindNodes []string
	for node, zeros := range blind {
		if zeros && !seen[node] {
			blindNodes = append(blindNodes, node)
		}
	}
	slices.Sort(blindNodes)
	if len(unknown) > 0 {
		usageInv, baseline = min(usageInv, covPartial), min(baseline, covPartial)
		claims = min(claims, covPartial)
	}

	c := Coverage{IdleNotJudged: idle.notJudged, IdleSparse: idle.sparse, IdleRecreated: idle.recreated, XidReason: why, UsageUnknown: unknown, UsageBlind: blindNodes}
	for _, r := range []struct {
		id    string
		state coverState
	}{
		{IDUsageNoRequest, usageInv}, {IDProcessNoRequest, procInv}, {IDSpike, baseline}, {IDRise, baseline},
		{IDOtherNode, usageInv}, {IDUnknownHolder, holder}, {IDUnresolvedClaims, claims},
		{IDIdle, idle.state}, {IDXid, fault},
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
