// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// NVIDIA's daemons hold GPUs outside every pod and job, on Kubernetes nodes and
// on Slurm nodes. On a Slurm node without scontrol, any other process in no job
// cgroup is outside every job, although nothing says which GPUs a job was given.

// nvidiaDaemons are where NVIDIA's packages and images put the programs that
// hold GPUs on an ordinary node. Only the whole executable path counts: a
// process sets its own comm.
var nvidiaDaemons = []string{
	"/usr/bin/dcgm-exporter",
	"/usr/bin/nv-fabricmanager",
	"/usr/bin/nv-hostengine",
	"/usr/bin/nvidia-persistenced",
}

// sameRound is how far apart two times may be and still belong to one round.
const sameRound = time.Second

// startWindow is how long after the first round, and after the start of an
// agent run, a daemon may still turn up: a node boots them in no fixed order.
const startWindow = 5 * time.Minute

// maxStartRounds bounds how long the start of a recording lasts while the
// processes cannot all be read.
const maxStartRounds = 5

type daemonProc struct {
	node string
	pid  int
	exe  string
}

type pathNode struct{ node, exe string }

// leftOut is what was not reported of one daemon path on one node.
type leftOut struct {
	records int
	pids    map[int]bool
	on      map[string]bool // the GPUs of busy nodes it held, and whose they are
	// Load excused because a job or pod had just ended.
	after        map[int]bool // on GPUs that one had
	afterUnknown bool         // also where its GPUs cannot be told
	afterRounds  map[int64]bool
	unchecked    map[int]bool // GPUs beside a job of whose usage nothing was recorded
	unnamed      map[int]bool // GPUs with load the exporter could not put down to a pod
	untied       map[int]bool // GPUs it held under load that may have no allocation
	held         map[int]bool // the device numbers it held
}

// holder is a Slurm job or a pod on a node, by the ID the records give it.
type holder struct{ node, kind, id string }

// excuse is what load of a record was put down to a job or pod that ended.
type excuse struct {
	gpus    []int
	unknown bool
}

type nodeGPU struct {
	node string
	gpu  int
}

type gpuAt struct {
	node string
	gpu  int
	at   int64
}

type hostGPU struct {
	ix *index
	// scontrol knows of shares that sacct may not list; nil without it.
	scontrol *slurmGPU
	aware    map[string]bool // nodes on which the agent recognized a job cgroup
	present  map[daemonProc]bool
	allowed  map[pathNode]*leftOut
	twice    map[pathNode]bool // more than one process at once, for --min-rounds rounds
	loaded   map[gpuAt]bool    // rounds in which gpu_usage shows use of a GPU
	loose    map[gpuAt]bool    // of those, use whose record names no pod
	unknown  map[gpuAt]bool    // load the exporter could not put down to a pod
	named    map[string]bool   // nodes on which some use names a pod
	asks     map[gpuAt]int     // GPUs the pods of the node ask for in a round; gpu is 0
	claims   map[gpuAt]bool    // rounds with a pod whose claims could not be resolved
	rounds   map[string][]time.Time
	ends     map[string][]ended // jobs and pods that had a GPU, by their end
	held     map[holder]map[int]bool
	excused  map[*TRec]excuse
	usage    map[nodeGPU][]time.Time // the times of gpu_usage records
	beats    map[string]bool         // nodes with heartbeats
	noPod    map[string]bool         // nodes whose usage records say when no pod is named
	noDCGM   map[string][]time.Time  // rounds in which the exporter gave nothing
	asked    map[pathNode]bool       // where the rule was applied
	// The load beside a job that nothing explains, by node and device number.
	unexplained map[string]map[int]time.Duration
	idleLoad    map[nodeGPU]time.Duration // see piecesAddUp
}

func newHostGPU(ix *index) *hostGPU {
	h := &hostGPU{ix: ix, unknown: map[gpuAt]bool{}, usage: map[nodeGPU][]time.Time{}, held: map[holder]map[int]bool{}, excused: map[*TRec]excuse{}, rounds: map[string][]time.Time{}, ends: map[string][]ended{}, aware: map[string]bool{}, present: map[daemonProc]bool{}, allowed: map[pathNode]*leftOut{}, twice: map[pathNode]bool{}, loaded: map[gpuAt]bool{}, loose: map[gpuAt]bool{}, named: map[string]bool{}, asks: map[gpuAt]int{}, claims: map[gpuAt]bool{}, beats: map[string]bool{}, noPod: map[string]bool{}, noDCGM: map[string][]time.Time{}, asked: map[pathNode]bool{}}
	lasting := ix.lastingLoad()
	// Every round counts, also one in which there was nothing to report:
	// whoever comes first on an idle node was not there at the start.
	times, starts, partial := map[string][]time.Time{}, map[string][]time.Time{}, map[string][]time.Time{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		times[r.Node] = append(times[r.Node], r.Time)
		h.holds(r, ix.keys[i])
		// A record without a value says nothing about the load, unless it says
		// that there was load and not whose.
		// One without a pod also shows that the GPU was sampled when it has no
		// value; what that leaves unjudged is said by blankUse.
		if r.Type == telemetry.TypeGPUUsage && (r.GPUUtilPercent != nil || r.FBUsedMiB != nil || r.ZeroUnknown || r.NoPod) {
			if gpu, ok := usageGPU(r); ok {
				k := nodeGPU{r.Node, gpu}
				h.usage[k] = append(h.usage[k], r.Time)
			}
		}
		if r.Type == telemetry.TypeGPUProcess && r.SlurmJob != "" {
			h.aware[r.Node] = true
		}
		h.noPod[r.Node] = h.noPod[r.Node] || r.Type == telemetry.TypeGPUUsage && r.NoPod
		used := r.GPUUtilPercent != nil && *r.GPUUtilPercent >= ix.cfg.MinUtil || r.FBUsedMiB != nil && *r.FBUsedMiB >= max(ix.cfg.MinFBMiB, anomaly.BusyFBMiB)
		// On a Slurm node, use that no pod is named for counts once it lasted.
		if r.NoPod && !ix.inventory(r.Node) {
			used = lasting[r]
		}
		if r.Type == telemetry.TypeGPUUsage && (used || r.ZeroUnknown) {
			if gpu, ok := usageGPU(r); ok {
				h.loaded[gpuAt{r.Node, gpu, r.Time.Unix()}] = true
				if r.ZeroUnknown {
					h.unknown[gpuAt{r.Node, gpu, r.Time.Unix()}] = true
				}
				if used && r.Pod == "" {
					h.loose[gpuAt{r.Node, gpu, r.Time.Unix()}] = true
				}
			}
			h.named[r.Node] = h.named[r.Node] || r.Pod != ""
		}
		if r.Type == telemetry.TypePod {
			at := gpuAt{r.Node, 0, r.Time.Unix()}
			if r.GPURequest != nil {
				h.asks[at] += *r.GPURequest
			}
			// A claim that could not be resolved may be for a GPU.
			h.claims[at] = h.claims[at] || r.UnresolvedClaims > 0
		}
	}
	for i := range ix.ds.States {
		r := &ix.ds.States[i]
		times[r.Node] = append(times[r.Node], r.Time)
		if r.Source == telemetry.SourceProc && r.State != telemetry.StateOK {
			partial[r.Node] = append(partial[r.Node], r.Time)
		}
	}
	for i := range ix.ds.Beats {
		r := &ix.ds.Beats[i]
		times[r.Node] = append(times[r.Node], r.Time)
		h.beats[r.Node] = true
		if r.Heartbeat.Sources[telemetry.SourceDCGM] == telemetry.StateError {
			h.noDCGM[r.Node] = append(h.noDCGM[r.Node], r.Time)
		}
		if r.Heartbeat.Seq == 1 {
			starts[r.Node] = append(starts[r.Node], r.Time)
		}
	}
	until := map[string][][2]time.Time{}
	for node, ts := range times {
		until[node] = startSpans(slices.Clone(ts), starts[node], partial[node])
	}
	h.collectEnds(times)
	for _, down := range h.noDCGM {
		slices.SortFunc(down, time.Time.Compare)
	}
	for _, seen := range h.usage {
		slices.SortFunc(seen, time.Time.Compare)
	}
	// Two processes under one path at once: it cannot be told which is the
	// daemon, so neither is taken for it. A round or two of that is a fork.
	type pathRound struct {
		pathNode
		at int64
	}
	seen, together := map[pathRound]int{}, map[pathNode]map[int64]bool{}
	first := map[daemonProc]time.Time{}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		k, ok := daemonOf(r)
		if !ok {
			continue
		}
		if t, ok := first[k]; !ok || r.Time.Before(t) {
			first[k] = r.Time
		}
		at := pathRound{pathNode{k.node, k.exe}, r.Time.Unix()}
		if pid, ok := seen[at]; ok && pid != k.pid {
			if together[at.pathNode] == nil {
				together[at.pathNode] = map[int64]bool{}
			}
			together[at.pathNode][at.at] = true
		}
		seen[at] = k.pid
	}
	for k, t := range first {
		if slices.ContainsFunc(until[k.node], func(s [2]time.Time) bool { return !t.Before(s[0]) && !t.After(s[1]) }) {
			h.present[k] = true
		}
	}
	for p, rounds := range together {
		h.twice[p] = len(rounds) >= ix.cfg.MinRounds
	}
	for k := range h.present {
		if h.twice[pathNode{k.node, k.exe}] {
			delete(h.present, k)
		}
	}
	return h
}

// holds notes which GPUs the records say a job or pod had.
func (h *hostGPU) holds(r *TRec, k wkey) {
	var gpus []int
	switch r.Type {
	case telemetry.TypeGPUProcess:
		gpus, _ = deviceGPUs(r)
	case telemetry.TypeGPUUsage:
		if g, err := strconv.Atoi(r.GPU); err == nil {
			gpus = []int{g}
		}
	}
	var of []holder
	if r.SlurmJob != "" {
		of = append(of, holder{r.Node, "slurm", r.SlurmJob})
	}
	if k.Pod != "" {
		of = append(of, holder{r.Node, "pod", k.Namespace + "/" + k.Pod})
	}
	for _, x := range of {
		for _, g := range gpus {
			if h.held[x] == nil {
				h.held[x] = map[int]bool{}
			}
			h.held[x][g] = true
		}
	}
}

// lingerRounds is how many rounds after a job or pod ended its GPUs may still
// show its use: dcgm-exporter collects less often than it might be read. With
// short rounds that is lingerTime, as a sample was seen to stay for about 31 s
// after its job ended.
const (
	lingerRounds = 2
	lingerTime   = 45 * time.Second
)

type ended struct {
	at  time.Time
	job *Job
}

// collectEnds keeps the rounds of every node and when the jobs and pods that
// had a GPU ended on it.
func (h *hostGPU) collectEnds(times map[string][]time.Time) {
	for node, ts := range times {
		slices.SortFunc(ts, time.Time.Compare)
		h.rounds[node] = slices.CompactFunc(ts, func(a, b time.Time) bool { return a.Sub(b).Abs() <= sameRound })
	}
	for node, n := range h.ix.nodes {
		for _, j := range n.slurm {
			if j.GPUs != 0 || j.Shared {
				h.ends[node] = append(h.ends[node], ended{jobEnd(j), j})
			}
		}
	}
	// The End of a pod is one round after the last that listed it.
	for _, pods := range h.ix.pods {
		for _, j := range pods {
			if j.GPUs > 0 || j.UnresolvedClaims > 0 {
				for _, node := range j.Nodes {
					h.ends[node] = append(h.ends[node], ended{j.End.Add(-h.ix.nodes[node].Interval), j})
				}
			}
		}
	}
	for _, e := range h.ends {
		slices.SortFunc(e, func(a, b ended) int { return a.at.Compare(b.at) })
	}
}

// justEnded returns the jobs or pods, by kind, that ended on node within the
// lingerRounds rounds up to t.
func (h *hostGPU) justEnded(node, kind string, t time.Time) []*Job {
	rounds, ends := h.rounds[node], h.ends[node]
	i, _ := slices.BinarySearchFunc(rounds, t.Add(sameRound), time.Time.Compare)
	var from time.Time
	if i > lingerRounds {
		from = minTime(rounds[i-1-lingerRounds].Add(-sameRound), t.Add(-lingerTime))
	}
	k, _ := slices.BinarySearchFunc(ends, from, func(e ended, t time.Time) int { return e.at.Compare(t) })
	var out []*Job
	for ; k < len(ends) && ends[k].at.Before(t); k++ {
		if ends[k].job.Kind == kind {
			out = append(out, ends[k].job)
		}
	}
	return out
}

// gpusOf is how many whole GPUs of its nodes a Slurm job was given. ok is
// false where rows contradict each other or sacct did not give a count. A share
// of a GPU accounts for share GPUs.
func (h *hostGPU) gpusOf(j *Job, share int) (int, bool) {
	if j.Conflict || j.GPUs < 0 {
		return 0, false
	}
	if j.Shared {
		return j.GPUs + share, true
	}
	return j.GPUs, true
}

// jobGPUs adds up gpusOf of the Slurm jobs on the node now.
func (h *hostGPU) jobGPUs(now []*Job, share int) (n int, ok bool) {
	if len(now) > 0 && !h.ix.sacctHasGPU {
		return 0, false
	}
	for _, j := range now {
		c, ok := h.gpusOf(j, share)
		if !ok {
			return 0, false
		}
		n += c
	}
	return n, true
}

// excess reports whether loaded, GPUs that r holds under load, are more than
// given and the jobs or pods (by kind) that just ended account for. Each of
// those accounts once for as many GPUs as it had: for the ones it is known to
// have had, and for any where had does not name them all. had returns the GPUs
// it knows of and whether those are all the whole GPUs. now are left out: they
// count in given.
func (h *hostGPU) excess(r *TRec, kind string, now []*Job, given, share int, loaded []int, had func(*Job) (map[int]bool, bool)) bool {
	if len(loaded) <= given {
		return false
	}
	var owners []*owner
	unplaced := 0
	for _, j := range h.justEnded(r.Node, kind, r.Time) {
		if slices.Contains(now, j) {
			continue
		}
		n, ok := j.GPUs, j.UnresolvedClaims == 0
		if j.Kind == "slurm" {
			n, ok = h.gpusOf(j, share)
		}
		if !ok {
			return false // it cannot be said how many it had
		}
		gpus, all := had(j)
		o := &owner{gpus: gpus, max: min(n, len(gpus))}
		if !all {
			unplaced += n - o.max
		}
		owners = append(owners, o)
	}
	var e excuse
	left := 0
	for _, g := range loaded {
		if take(owners, g, make([]bool, len(owners))) {
			e.gpus = append(e.gpus, g)
		} else {
			left++
		}
	}
	if left > given+unplaced {
		return true
	}
	e.unknown = left > given
	if len(e.gpus) > 0 || e.unknown {
		h.excused[r] = e
	}
	return false
}

// owner is a job or pod that ended, and the GPUs it is put down for.
type owner struct {
	gpus map[int]bool // the GPUs it is known to have had
	max  int          // of which it accounts for this many
	took []int
}

// take puts GPU g down to one of the owners, moving others if that makes room,
// so that the order of the owners decides nothing.
func take(owners []*owner, g int, seen []bool) bool {
	for i, o := range owners {
		if seen[i] || !o.gpus[g] || o.max == 0 {
			continue
		}
		seen[i] = true
		if len(o.took) < o.max {
			o.took = append(o.took, g)
			return true
		}
		for k, other := range o.took {
			if take(owners, other, seen) {
				o.took[k] = g
				return true
			}
		}
	}
	return false
}

// recorded says which GPUs the records give a job or pod on the node of r.
func (h *hostGPU) recorded(r *TRec) func(*Job) (map[int]bool, bool) {
	return func(j *Job) (map[int]bool, bool) { return h.held[holder{r.Node, j.Kind, j.ID}], false }
}

// startSpans returns the times in which a daemon is taken to have been there
// from the start: startWindow from the first round of the recording of a node
// and of every agent run, and at least two rounds, so that a recording that was
// cut inside its first round does not make a finding. While the
// processes could not all be read, the span goes on to the first round in
// which they could, but not past maxStartRounds: who can make a scan fail must
// not be able to come at any time.
func startSpans(times, agentStarts, partial []time.Time) [][2]time.Time {
	slices.SortFunc(times, time.Time.Compare)
	rounds := times[:0]
	for _, t := range times {
		if len(rounds) == 0 || t.Sub(rounds[len(rounds)-1]) > sameRound {
			rounds = append(rounds, t)
		}
	}
	if len(rounds) == 0 {
		return nil
	}
	bad := map[int]bool{}
	round := func(t time.Time) int {
		i, _ := slices.BinarySearchFunc(rounds, t.Add(-sameRound), time.Time.Compare)
		return min(i, len(rounds)-1)
	}
	for _, t := range partial {
		bad[round(t)] = true
	}
	froms := []int{0}
	for _, t := range agentStarts {
		froms = append(froms, round(t))
	}
	var out [][2]time.Time
	for _, i := range froms {
		whole := i
		for bad[whole] && whole < i+maxStartRounds-1 {
			whole++
		}
		j := min(max(i+1, whole), len(rounds)-1)
		end := maxTime(rounds[j].Add(sameRound), rounds[i].Add(startWindow))
		out = append(out, [2]time.Time{rounds[i], end})
	}
	return out
}

// daemonOf is the process of a record that could be one of nvidiaDaemons: in
// no job cgroup and no pod. The agent writes a pod cgroup without a UID when it
// cannot name the pod.
func daemonOf(r *TRec) (daemonProc, bool) {
	if r.Type != telemetry.TypeGPUProcess || r.PID == nil || r.SlurmJob != "" || r.PodUID != "" || r.Pod != "" ||
		r.Cgroup == telemetry.CgroupUnjudged || r.Cgroup == telemetry.CgroupKubepods || !slices.Contains(nvidiaDaemons, r.Exe) {
		return daemonProc{}, false
	}
	return daemonProc{r.Node, *r.PID, r.Exe}, true
}

// usageGPU is the number of the GPU of a usage record, as processes name it.
// A record without a pod may give the driver's own number.
func usageGPU(r *TRec) (int, bool) {
	if r.NoPod {
		return gpuNumber(r)
	}
	n, err := strconv.Atoi(r.GPU)
	return n, err == nil
}

// byPath reports whether r is taken for NVIDIA's daemon by its path alone: on a
// Slurm node whose load is recorded, where load is a finding of its own. So a
// daemon that was restarted is one too, unless more than one process ran under
// the path at once.
func (h *hostGPU) byPath(r *TRec) bool {
	k, ok := daemonOf(r)
	if !ok || !confirmedDaemon(r) || h.ix.inventory(r.Node) || !h.noPod[r.Node] {
		return false
	}
	at := pathNode{k.node, k.exe}
	h.asked[at] = true
	return !h.twice[at]
}

// standsBy reports whether the daemon r can be left out: the load of every GPU
// it holds was recorded around its round, or the exporter gave nothing then,
// which XLR-040 reports. unchecked are the GPUs of the latter.
func (h *hostGPU) standsBy(r *TRec) (ok bool, unchecked []int) {
	if !h.byPath(r) {
		return false, nil
	}
	if unchecked = h.unrecorded(r); len(unchecked) == 0 {
		return true, nil
	}
	down := h.noDCGM[r.Node]
	i, _ := slices.BinarySearchFunc(down, r.Time.Add(-sameRound), time.Time.Compare)
	return i < len(down) && !down[i].After(r.Time.Add(sameRound)), unchecked
}

// daemonUnits are the services NVIDIA's own files put each daemon in
// (docs/telemetry-schema.md#systemd-unit). They count only for a system
// account: a service keeps everything it starts, so users can sit in others.
var daemonUnits = map[string][]string{
	"/usr/bin/nvidia-persistenced": {"nvidia-persistenced.service"},
	"/usr/bin/nv-hostengine":       {"nvidia-dcgm.service", "dcgm.service"},
	"/usr/bin/dcgm-exporter":       {"nvidia-dcgm-exporter.service"},
	"/usr/bin/nv-fabricmanager":    {"nvidia-fabricmanager.service"},
}

// confirmedDaemon reports whether the record itself shows that r is NVIDIA's
// daemon: the node's file, outside every job and pod, run by root or by a
// system account in the daemon's own service. What is missing counts against.
func confirmedDaemon(r *TRec) bool {
	if !r.ExeVerified || r.Cgroup != telemetry.CgroupHost || r.SlurmJob != "" || r.PodUID != "" || r.Pod != "" || r.Namespace != "" || r.Container != "" || r.ContainerID != "" || r.UID == nil {
		return false
	}
	uid := *r.UID
	units, daemon := daemonUnits[r.Exe]
	return daemon && (uid == 0 || uid > 0 && uid < telemetry.FirstUserUID && slices.Contains(units, r.SystemdUnit))
}

// piecesAddUp reports whether a GPU that r holds showed, in all the time no
// GPU job held its Slurm node, as much load as counts as use. A daemon that is
// only there from the start is then not left out, however short the pieces.
// A confirmed one is left out before this is asked.
func (h *hostGPU) piecesAddUp(r *TRec) bool {
	if h.ix.inventory(r.Node) {
		return false
	}
	if h.idleLoad == nil {
		h.idleLoad = map[nodeGPU]time.Duration{}
		ix := h.ix
		for i := range ix.ds.Telemetry {
			u := &ix.ds.Telemetry[i]
			if u.Type != telemetry.TypeGPUUsage || !u.NoPod || u.Pod != "" || ix.inventory(u.Node) ||
				u.GPUUtilPercent == nil || *u.GPUUtilPercent < max(unnamedMinUtil, ix.cfg.MinUtil) {
				continue
			}
			g, ok := gpuNumber(u)
			if !ok {
				continue
			}
			near := lingerTime
			if n := ix.nodes[u.Node]; n != nil {
				near = max(near, lingerRounds*n.Interval)
			}
			// Neither a job's own load nor what is left of it counts.
			if slices.ContainsFunc(ix.slurmAt(u.Node, u.Time.Add(-near), u.Time), func(j *Job) bool {
				return ix.mayHoldGPU(j) && !jobEnd(j).Before(u.Time.Add(-near))
			}) {
				continue
			}
			series := ix.series(gpuID{u.Node, u.GPU})
			h.idleLoad[nodeGPU{u.Node, g}] += series.worth(series.sampleIndex(u.Time))
		}
	}
	minors, _ := deviceGPUs(r)
	return slices.ContainsFunc(minors, func(g int) bool {
		return h.idleLoad[nodeGPU{r.Node, g}] >= unnamedMinSpan-unnamedMinSpan/50
	})
}

// from reports whether r is of a daemon that was there from the start. The
// pod records of a Kubernetes node mark its rounds. On a Slurm node only
// heartbeats do, and without them nothing shows who was there from the start.
func (h *hostGPU) from(r *TRec) bool {
	return h.fromStart(r) && len(h.unrecorded(r)) == 0
}

// fromStart is from without the need for a record of the usage of the GPUs. It
// is enough beside a Slurm job without scontrol, where load cannot be tied to
// the job or the daemon anyway.
func (h *hostGPU) fromStart(r *TRec) bool {
	k, ok := daemonOf(r)
	if ok {
		h.asked[pathNode{k.node, k.exe}] = true
	}
	return ok && h.atStart(k)
}

// atStart reports whether the recording shows that k was there from the start.
func (h *hostGPU) atStart(k daemonProc) bool {
	return h.present[k] && (h.beats[k.node] || h.ix.inventory(k.node))
}

// usageRounds is how far from a round of a process a record of the usage of its
// GPU may be: a sample that is missed now and then leaves nothing out.
const usageRounds = 3

// unrecorded returns the GPUs that r holds and of whose usage nothing was
// recorded around its round. Without that record there is no load to check.
func (h *hostGPU) unrecorded(r *TRec) []int {
	rounds := h.rounds[r.Node]
	i, _ := slices.BinarySearchFunc(rounds, r.Time.Add(-sameRound), time.Time.Compare)
	if i >= len(rounds) {
		return nil
	}
	from := rounds[max(0, i-usageRounds)].Add(-sameRound)
	to := rounds[min(len(rounds)-1, i+usageRounds)].Add(sameRound)
	gpus, _ := deviceGPUs(r)
	var out []int
	for _, g := range gpus {
		seen := h.usage[nodeGPU{r.Node, g}]
		k, _ := slices.BinarySearchFunc(seen, from, time.Time.Compare)
		if k == len(seen) || seen[k].After(to) {
			out = append(out, g)
		}
	}
	return out
}

// blind returns the GPUs that alone keep r from being left out as a daemon that
// was there from the start: nothing was recorded of their usage.
func (h *hostGPU) blind(r *TRec) []int {
	if k, ok := daemonOf(r); !ok || !h.atStart(k) {
		return nil
	}
	return h.unrecorded(r)
}

// blindGPUs collects blind by daemon path, for the notes of a finding.
type blindGPUs map[string]map[int]bool

func (b blindGPUs) add(path string, gpus []int) {
	for _, g := range gpus {
		if b[path] == nil {
			b[path] = map[int]bool{}
		}
		b[path][g] = true
	}
}

func (b blindGPUs) notes() []string {
	var out []string
	for _, path := range nvidiaDaemons {
		if len(b[path]) > 0 {
			out = append(out, fmt.Sprintf("no usage was recorded for GPU %s, so %s could not be checked as NVIDIA's daemon: look on the node, then name it with --host-allow", gpuList(sortedGPUs(b[path])), path))
		}
	}
	return out
}

// onShares returns the GPUs of the node of r that scontrol puts the shards or
// MPS of a job on, of the jobs there now and those that just ended. Their load
// is that job's. Only where the indices are declared.
func (h *hostGPU) onShares(r *TRec, now []*Job) map[int]bool {
	out := map[int]bool{}
	if h.scontrol == nil || !h.scontrol.declared[r.Node] {
		return out
	}
	for _, j := range append(h.justEnded(r.Node, "slurm", r.Time), now...) {
		if run := h.scontrol.runs[j]; run != nil {
			for _, g := range run.alloc[r.Node].ShareIdx {
				out[g] = true
			}
		}
	}
	return out
}

// underLoad reports whether a GPU that r holds shows use that nobody was
// given, on a Slurm node without a GPU job or on a Kubernetes node. now are the
// jobs on a Slurm node.
//
// On Kubernetes only use that names no pod counts. Where the exporter names
// pods, nothing that is there now accounts for it; else the requests of the
// pods do. Where the pod list was not read, nothing can be said.
func (h *hostGPU) underLoad(r *TRec, inventory bool, now []*Job) bool {
	if !inventory {
		return h.overGiven(r, now)
	}
	at := gpuAt{r.Node, 0, r.Time.Unix()}
	if !h.ix.inventoryAt(r.Node, r.Time) || h.claims[at] {
		return false
	}
	given := 0
	if !h.named[r.Node] {
		given = h.asks[at]
	}
	unknown := func(g int) bool { return h.unknown[gpuAt{r.Node, g, at.at}] }
	loose := func(g int) bool { return h.loose[gpuAt{r.Node, g, at.at}] }
	alone := slices.DeleteFunc(h.under(r), func(g int) bool { return !loose(g) || unknown(g) })
	if h.excess(r, "pod", nil, given, 0, alone, h.recorded(r)) {
		return true
	}
	// Load the exporter could not put down to a pod may be that of any pod
	// that was given a GPU.
	both := slices.DeleteFunc(h.under(r), func(g int) bool { return !loose(g) && !unknown(g) })
	return slices.ContainsFunc(both, unknown) && h.excess(r, "pod", nil, h.asks[at], 0, both, h.recorded(r))
}

// overGiven reports whether more of the GPUs that r holds show load than the
// Slurm jobs there now and those that just ended were given, so that one of
// them is nobody's, whichever it is.
func (h *hostGPU) overGiven(r *TRec, now []*Job) bool {
	return h.moreThanGiven(r, now, 0)
}

// overGivenBesideJob is overGiven on a node that a GPU job holds, without
// scontrol: a job with a share of a GPU counts as one there.
func (h *hostGPU) overGivenBesideJob(r *TRec, now []*Job) bool {
	return h.moreThanGiven(r, now, 1)
}

func (h *hostGPU) moreThanGiven(r *TRec, now []*Job, share int) bool {
	given, ok := h.jobGPUs(now, share)
	if !ok {
		return false
	}
	shared := h.onShares(r, now)
	loaded := slices.DeleteFunc(h.under(r), func(g int) bool { return shared[g] })
	return h.excess(r, "slurm", now, given, share, loaded, h.recorded(r))
}

// under returns the GPUs that r holds and that show load in its round.
func (h *hostGPU) under(r *TRec) []int {
	gpus, _ := deviceGPUs(r)
	var out []int
	for _, g := range gpus {
		if h.loaded[gpuAt{r.Node, g, r.Time.Unix()}] {
			out = append(out, g)
		}
	}
	return out
}

// besideJob counts a record of a daemon beside a job without scontrol, and
// notes the GPUs whose load could not be checked.
func (h *hostGPU) besideJob(r *TRec, on string) {
	h.leaveOut(r, on)
	o := h.allowed[pathNode{r.Node, r.Exe}]
	for _, g := range h.unrecorded(r) {
		o.unchecked[g] = true
	}
}

// daemon reports whether r is of a daemon that was there from the start, and
// counts it if so. on says which GPUs it holds, on a node that GPU jobs hold.
func (h *hostGPU) daemon(r *TRec, on ...string) bool {
	if !h.from(r) {
		return false
	}
	h.leaveOut(r, on...)
	return true
}

// leaveOut counts a record of a daemon that is not reported.
func (h *hostGPU) leaveOut(r *TRec, on ...string) {
	k, _ := daemonOf(r)
	at := pathNode{r.Node, r.Exe}
	o := h.allowed[at]
	if o == nil {
		o = &leftOut{pids: map[int]bool{}, on: map[string]bool{}, untied: map[int]bool{}, held: map[int]bool{}, after: map[int]bool{}, afterRounds: map[int64]bool{}, unchecked: map[int]bool{}, unnamed: map[int]bool{}}
		h.allowed[at] = o
	}
	o.records++
	if e, ok := h.excused[r]; ok {
		o.afterRounds[r.Time.Unix()] = true
		o.afterUnknown = o.afterUnknown || e.unknown
		for _, g := range e.gpus {
			o.after[g] = true
		}
	}
	o.pids[k.pid] = true
	minors, _ := deviceGPUs(r)
	for _, g := range minors {
		o.held[g] = true
	}
	for _, x := range on {
		o.on[x] = true
	}
	// Load that names a pod has an owner. Load on an idle Slurm node has none,
	// and gets here only where it is a finding of its own.
	for _, g := range h.under(r) {
		at := gpuAt{r.Node, g, r.Time.Unix()}
		switch {
		case h.ix.inventory(r.Node) && h.unknown[at]:
			o.unnamed[g] = true
		case !h.ix.inventory(r.Node) || h.loose[at]:
			o.untied[g] = true
		}
	}
}

// more reports whether r is of a daemon path that is not trusted on its node
// because more than one process ran under it.
func (h *hostGPU) more(r *TRec) bool {
	_, ok := daemonOf(r)
	return ok && h.twice[pathNode{r.Node, r.Exe}]
}

// notes names what daemon left out, and where it could not tell.
func (h *hostGPU) notes() []string {
	var out []string
	for _, path := range nvidiaDaemons {
		var nodes, twice []string
		total, procs := 0, 0
		for at, o := range h.allowed {
			if at.exe != path {
				continue
			}
			line := fmt.Sprintf("%s: %d from %d process(es)", SafeText(at.node), o.records, len(o.pids))
			if len(o.on) > 0 {
				on := make([]string, 0, len(o.on))
				for x := range o.on {
					on = append(on, x)
				}
				line += ", on " + examples(on)
			}
			if len(o.untied) > 0 {
				line += "; load on GPU " + gpuList(sortedGPUs(o.untied)) + " could not be tied to an allocation"
			}
			var loads []string
			for _, g := range sortedGPUs(o.held) {
				if d := h.unexplained[at.node][g]; d > 0 {
					loads = append(loads, fmt.Sprintf("GPU %d for %s in all", g, d.Round(time.Second)))
				}
			}
			if len(loads) > 0 {
				line += "; load that no job or process explains: " + examples(loads)
			}
			if len(o.afterRounds) > 0 {
				var on []string
				if len(o.after) > 0 {
					on = append(on, "GPU "+gpuList(sortedGPUs(o.after)))
				}
				if o.afterUnknown {
					on = append(on, "GPUs that cannot be told")
				}
				line += fmt.Sprintf("; load right after a job or pod ended was excused in %d round(s), on %s", len(o.afterRounds), strings.Join(on, " and "))
			}
			if len(o.unnamed) > 0 {
				line += "; load on GPU " + gpuList(sortedGPUs(o.unnamed)) + " could not be put down to a pod"
			}
			if len(o.unchecked) > 0 {
				line += "; no usage was recorded for GPU " + gpuList(sortedGPUs(o.unchecked)) + ", so load there could not be checked"
			}
			nodes = append(nodes, line)
			total += o.records
			procs += len(o.pids)
		}
		for at, is := range h.twice {
			if is && at.exe == path && h.asked[at] {
				twice = append(twice, SafeText(at.node))
			}
		}
		if len(twice) > 0 {
			slices.Sort(twice)
			out = append(out, fmt.Sprintf("more than one process ran under %s at once on %s, so none of them was taken for the daemon", path, some(twice)))
		}
		if total == 0 {
			continue
		}
		slices.Sort(nodes)
		more := ""
		if len(nodes) > 3 {
			more = fmt.Sprintf(" and %d more node(s)", len(nodes)-3)
			nodes = nodes[:3]
		}
		out = append(out, fmt.Sprintf("%d record(s) of %d process(es) under %s, outside every pod and job, were taken for NVIDIA's daemon and are not reported (%s%s); --host-allow %s drops this note",
			total, procs, path, strings.Join(nodes, ", "), more, path))
	}
	return out
}

func sortedGPUs(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	slices.Sort(out)
	return out
}

// gpuList writes device numbers as "0,1".
func gpuList(gpus []int) string {
	out := make([]string, len(gpus))
	for i, g := range gpus {
		out[i] = strconv.Itoa(g)
	}
	return strings.Join(out, ",")
}
