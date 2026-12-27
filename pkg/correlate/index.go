// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// wkey names a workload: a pod on a node, or the node itself when Namespace
// and Pod are empty.
type wkey struct{ Node, Namespace, Pod string }

func (k wkey) String() string {
	if k.Pod == "" {
		return k.Node
	}
	return k.Namespace + "/" + k.Pod + " on " + k.Node
}

type usagePt struct {
	T    time.Time
	Util float64
	FB   float64
	Has  [2]bool // util, fb present
	// Unmeasured: no utilization, because the exporter had not measured the pod.
	Unmeasured bool
	Ref        Ref
}

type procPt struct {
	T   time.Time
	Rec *TRec
}

// round is what one node reported in one collection round. The maps are
// made when first written; reading a nil map is fine.
type round struct {
	T        time.Time
	First    Ref               // some record of the round
	Pods     map[wkey]Ref      // inventory
	PodUID   map[wkey]string   // UID of each pod in the inventory
	Usage    map[wkey]usagePt  // strongest sample per pod
	ProcPods map[wkey]Ref      // pods with a process that holds a GPU device node
	ProcAny  map[wkey]struct{} // pods with any gpu_process record
	Procs    int
	Usages   int
	Cut      bool // the pod list of the round is not whole
}

type nodeIdx struct {
	Rounds    []*round // sorted by time, without stray rounds
	byTime    map[int64]*round
	PodRounds int           // rounds that carry pod records
	Interval  time.Duration // median gap between rounds
	FirstPod  Ref
	FirstProc Ref
	FirstUse  Ref
	Procs     int
	Used      int             // gpu_usage records that show use
	byUID     map[string]*Job // pods of the inventory by UID
	slurm     []*Job          // sorted by start
	maxEnd    []time.Time     // maxEnd[i] is the latest end of slurm[:i+1]
}

// farFuture stands for the end of a job that is still running.
var farFuture = time.Unix(1<<40, 0)

func jobEnd(j *Job) time.Time {
	if j.End.IsZero() {
		return farFuture
	}
	return j.End
}

// index is the joined view the rules work on.
type index struct {
	ds  *Dataset
	cfg Config

	has         map[Layer]bool
	hasSacct    bool
	sacctHasGPU bool // some job in the sacct file names a GPU, so "no GPU" means none
	// exportGap says that the metrics of slurmctld count jobs that sacct does
	// not list, or is "".
	exportGap string

	nodes     map[string]*nodeIdx
	names     []string // node names, sorted
	pods      map[wkey][]*Job
	podByName map[[2]string][]*Job // namespace and pod, on any node
	keys      []wkey               // workload key of every telemetry record
	usage     map[wkey]map[string][]usagePt
	procs     map[wkey][]procPt // by pod; host processes under wkey{Node}
	flows     []Flow            // sorted by time
	bySrc     map[wkey][]int    // indexes into flows
	flowNodes map[string]bool   // nodes named in a flow, as source or as peer
	flowStart time.Time
	flowEnd   time.Time
	// flow records that are sampled, that do not say, and that come from a
	// partial conversion; maxSampling is the largest sampling interval.
	sampled, unsaid, partial int
	maxSampling              int64
	// polled flows come from socket polling, unresolved ones name a pod that
	// could not be found, and namedPeers says that a flow carried a DNS name.
	polled, unresolved int
	// Records of static pods, which have no UID. They are counted, and those
	// to a listed pool are reported.
	staticBusy, staticOutside int
	staticUnsized             int // of those outside, without a byte count
	staticBytes               int64
	staticPool                []Flow
	unplaced                  int
	namedPeers                bool
	start                     time.Time // span of the telemetry
	end                       time.Time // end of the telemetry, or of the flows if they go on longer
	telEnd                    time.Time
	stray                     int                  // rounds dated far from the rest
	gpuSeries                 map[gpuID]*gpuSeries // filled by series
	gpuTimes                  map[gpuID][]time.Time
	gpuIdle                   map[gpuID][]time.Time // the samples that show no use
	lasting                   map[*TRec]bool        // see lastingLoad
	daemonHost                *hostGPU              // see daemons
	added                     map[*TRec]bool        // the first sample of each stretch that counts only with others
}

func (ix *index) node(name string) *nodeIdx {
	n := ix.nodes[name]
	if n == nil {
		n = &nodeIdx{byTime: map[int64]*round{}, byUID: map[string]*Job{}}
		ix.nodes[name] = n
	}
	return n
}

func newIndex(ds *Dataset, cfg Config, has func(Layer) bool) *index {
	ix := &index{added: map[*TRec]bool{},
		ds: ds, cfg: cfg, has: map[Layer]bool{},
		nodes: map[string]*nodeIdx{}, pods: map[wkey][]*Job{}, podByName: map[[2]string][]*Job{},
		usage: map[wkey]map[string][]usagePt{}, procs: map[wkey][]procPt{}, bySrc: map[wkey][]int{}, flowNodes: map[string]bool{},
	}
	for _, l := range Layers {
		ix.has[l] = has(l)
	}
	ix.hasSacct = ds.sacctRead && ix.has[Scheduler]

	recs := ds.Telemetry
	order := make([]int, len(recs))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return recs[order[a]].Time.Before(recs[order[b]].Time) })

	// Rounds and the pod inventory first. A pod is one UID: a name that is
	// used again with another UID is another pod with its own request.
	type inst struct {
		wkey
		UID string
	}
	insts := map[inst]*Job{}
	// lost holds the smallest number of unresolved claims a pod had in the
	// records that say it lost one.
	lost := map[*Job]int{}
	for _, i := range order {
		r := &recs[i]
		n := ix.node(r.Node)
		rd := n.byTime[r.Time.Unix()]
		if rd == nil {
			rd = &round{T: r.Time, First: r.Ref}
			n.byTime[r.Time.Unix()] = rd
			n.Rounds = append(n.Rounds, rd)
		}
		if r.Type != telemetry.TypePod || r.Namespace == "" || r.Pod == "" {
			continue
		}
		k := wkey{r.Node, r.Namespace, r.Pod}
		if rd.Pods == nil {
			rd.Pods, rd.PodUID = map[wkey]Ref{}, map[wkey]string{}
			n.PodRounds++
		}
		if n.FirstPod == (Ref{}) {
			n.FirstPod = r.Ref
		}
		rd.Pods[k], rd.PodUID[k] = r.Ref, r.PodUID
		j := insts[inst{k, r.PodUID}]
		if j == nil {
			j = &Job{
				Kind: "pod", ID: r.Namespace + "/" + r.Pod, Name: r.Pod, Tenant: r.Namespace, Nodes: []string{r.Node},
				Start: r.Time, Ref: r.Ref, Namespace: r.Namespace, Pod: r.Pod, UID: r.PodUID,
			}
			insts[inst{k, r.PodUID}] = j
			ix.pods[k] = append(ix.pods[k], j)
			ix.podByName[[2]string{r.Namespace, r.Pod}] = append(ix.podByName[[2]string{r.Namespace, r.Pod}], j)
			if r.PodUID != "" {
				n.byUID[r.PodUID] = j
			}
		}
		j.End = r.Time
		if r.GPURequest != nil && *r.GPURequest > j.GPUs {
			j.GPUs = *r.GPURequest
		}
		if r.UnresolvedClaims > j.UnresolvedClaims {
			j.UnresolvedClaims = r.UnresolvedClaims
		}
		if r.LostClaims > 0 {
			if n, ok := lost[j]; !ok || r.UnresolvedClaims < n {
				lost[j] = r.UnresolvedClaims
			}
		}
		if r.OwnerKind != "" {
			j.OwnerKind = r.OwnerKind
		}
		if r.OwnerKind != "DaemonSet" && !j.notDaemonSet {
			j.notDaemonSet, j.otherOwner = true, r.OwnerKind
		}
	}

	// A claim that was unresolved before it was taken away must not keep the
	// pod from being judged.
	for j, n := range lost {
		j.UnresolvedClaims = n
	}

	// A round dated far from the node's other rounds (a broken clock, or a
	// record someone made up) must not define when the recording ends.
	for name, n := range ix.nodes {
		ix.names = append(ix.names, name)
		for len(n.Rounds) >= 2 && n.Rounds[len(n.Rounds)-1].T.Sub(n.Rounds[len(n.Rounds)-2].T) > 24*time.Hour {
			n.Rounds = n.Rounds[:len(n.Rounds)-1]
			ix.stray++
		}
		n.Interval = medianGap(n.Rounds)
		if first, last := n.Rounds[0].T, n.Rounds[len(n.Rounds)-1].T; len(n.Rounds) >= 2 || len(ix.nodes) == 1 {
			if ix.start.IsZero() || first.Before(ix.start) {
				ix.start = first
			}
			if last.After(ix.telEnd) {
				ix.telEnd = last
			}
		}
	}
	sort.Strings(ix.names)
	ix.markCut()
	// A pod holds its node until one interval after its last inventory record.
	for _, js := range ix.pods {
		for _, j := range js {
			j.End = j.End.Add(ix.nodes[j.Nodes[0]].Interval)
		}
	}

	// GPU and host records, joined to their pod by name or, when the name is
	// missing, by the pod UID in the cgroup path.
	ix.keys = make([]wkey, len(recs))
	for _, i := range order {
		r := &recs[i]
		k := wkey{r.Node, r.Namespace, r.Pod}
		n := ix.nodes[r.Node]
		if r.Namespace == "" || r.Pod == "" {
			k = wkey{Node: r.Node}
			if j := n.byUID[r.PodUID]; r.PodUID != "" && j != nil {
				k = wkey{r.Node, j.Namespace, j.Pod}
			}
		}
		ix.keys[i] = k
		rd := n.byTime[r.Time.Unix()]
		switch r.Type {
		case telemetry.TypeGPUUsage:
			rd.Usages++
			if n.FirstUse == (Ref{}) {
				n.FirstUse = r.Ref
			}
			p := usagePt{T: r.Time, Ref: r.Ref}
			if r.GPUUtilPercent != nil {
				p.Util, p.Has[0] = *r.GPUUtilPercent, true
			}
			p.Unmeasured = r.ZeroUnknown && !p.Has[0]
			if r.FBUsedMiB != nil {
				p.FB, p.Has[1] = *r.FBUsedMiB, true
			}
			if p.Util >= cfg.MinUtil || p.FB >= cfg.MinFBMiB {
				n.Used++
			}
			if k.Pod == "" {
				continue
			}
			if rd.Usage == nil {
				rd.Usage = map[wkey]usagePt{}
			}
			if old, ok := rd.Usage[k]; !ok || p.Util > old.Util {
				rd.Usage[k] = p
			}
			m := ix.usage[k]
			if m == nil {
				m = map[string][]usagePt{}
				ix.usage[k] = m
			}
			m[r.GPU] = append(m[r.GPU], p)
		case telemetry.TypeGPUProcess:
			rd.Procs++
			if n.Procs == 0 {
				n.FirstProc = r.Ref
			}
			n.Procs++
			if k.Pod != "" {
				if rd.ProcAny == nil {
					rd.ProcAny, rd.ProcPods = map[wkey]struct{}{}, map[wkey]Ref{}
				}
				rd.ProcAny[k] = struct{}{}
				if holdsGPUDevice(r.Devices) {
					rd.ProcPods[k] = r.Ref
				}
			}
			ix.procs[k] = append(ix.procs[k], procPt{r.Time, r})
		}
	}

	for _, j := range ds.merged() {
		if j.GPUs > 0 {
			ix.sacctHasGPU = true
		}
		for _, node := range j.Nodes {
			n := ix.node(node)
			n.slurm = append(n.slurm, j)
		}
	}
	for _, n := range ix.nodes {
		sort.SliceStable(n.slurm, func(a, b int) bool { return n.slurm[a].Start.Before(n.slurm[b].Start) })
		n.maxEnd = make([]time.Time, len(n.slurm))
		for i, j := range n.slurm {
			n.maxEnd[i] = jobEnd(j)
			if i > 0 && n.maxEnd[i-1].After(n.maxEnd[i]) {
				n.maxEnd[i] = n.maxEnd[i-1]
			}
		}
	}

	ix.flows = ix.joinedFlows()
	sort.SliceStable(ix.flows, func(a, b int) bool { return ix.flows[a].Time.Before(ix.flows[b].Time) })
	// The same guard as for rounds: a last flow more than a day after the
	// one before it does not move the end of the recording.
	last := len(ix.flows) - 1
	for last >= 1 && ix.flows[last].Time.Sub(ix.flows[last-1].Time) > 24*time.Hour {
		last--
	}
	for i, f := range ix.flows {
		k := wkey{f.Node, f.Namespace, f.Pod}
		ix.bySrc[k] = append(ix.bySrc[k], i)
		ix.flowNodes[f.Node] = true
		if s := f.Sampling; s != nil && *s == 0 {
			ix.unsaid++
		} else if s != nil && *s > 1 {
			ix.sampled++
			ix.maxSampling = max(ix.maxSampling, *s)
		}
		if f.Partial {
			ix.partial++
		}
		if f.Polled {
			ix.polled++
		}
		if f.PeerNode != "" {
			ix.flowNodes[f.PeerNode] = true
		}
		if i <= last {
			if end := flowEnd(f); end.After(ix.flowEnd) {
				ix.flowEnd = end
			}
		}
	}
	if len(ix.flows) > 0 {
		ix.flowStart = ix.flows[0].Time
	}
	ix.end = maxTime(ix.telEnd, ix.flowEnd)
	return ix
}

// flowEnd is the end of the interval a flow record covers.
func flowEnd(f Flow) time.Time {
	return f.Time.Add(time.Duration(f.DurationSeconds * float64(time.Second)))
}

// holdsGPUDevice reports whether a device list names a GPU device node
// (/dev/nvidia0), not only the control or UVM device.
func holdsGPUDevice(devs []string) bool {
	for _, d := range devs {
		base := d[strings.LastIndex(d, "/")+1:]
		rest, ok := strings.CutPrefix(base, "nvidia")
		if ok && rest != "" && strings.Trim(rest, "0123456789") == "" {
			return true
		}
	}
	return false
}

func medianGap(rs []*round) time.Duration {
	if len(rs) < 2 {
		return 0
	}
	gaps := make([]time.Duration, 0, len(rs)-1)
	for i := 1; i < len(rs); i++ {
		gaps = append(gaps, rs[i].T.Sub(rs[i-1].T))
	}
	sort.Slice(gaps, func(a, b int) bool { return gaps[a] < gaps[b] })
	return gaps[len(gaps)/2]
}

// covers reports whether a job holds its nodes at t, allowing for clock skew.
func (ix *index) covers(j *Job, t time.Time) bool {
	return ix.overlaps(j, t, t)
}

// overlaps reports whether a job holds its nodes at some time in [a, b].
func (ix *index) overlaps(j *Job, a, b time.Time) bool {
	if b.Before(j.Start.Add(-ix.cfg.Skew)) {
		return false
	}
	return j.End.IsZero() || !a.After(j.End.Add(ix.cfg.Skew))
}

// slurmAt returns the Slurm jobs that hold node at some time in [a, b]. The
// jobs are sorted by start, with the latest end so far kept beside them, so
// the search stops as soon as no earlier job can reach a.
func (ix *index) slurmAt(node string, a, b time.Time) []*Job {
	n := ix.nodes[node]
	if n == nil {
		return nil
	}
	lo, hi := a.Add(-ix.cfg.Skew), b.Add(ix.cfg.Skew)
	var out []*Job
	for i := sort.Search(len(n.slurm), func(i int) bool { return n.slurm[i].Start.After(hi) }) - 1; i >= 0; i-- {
		if n.maxEnd[i].Before(lo) {
			break
		}
		if !jobEnd(n.slurm[i]).Before(lo) {
			out = append(out, n.slurm[i])
		}
	}
	return out
}

// podAt returns the pod that holds the name k at time t, or nil. When the
// clock skew lets two pods of that name claim t, the one whose own interval
// contains t wins, then the one with the larger GPU request: the reading
// that reports less.
func (ix *index) podAt(k wkey, t time.Time) *Job {
	var best *Job
	bestIn := false
	for _, j := range ix.pods[k] {
		if !ix.covers(j, t) {
			continue
		}
		in := !t.Before(j.Start) && !t.After(j.End)
		if best == nil || (in && !bestIn) || (in == bestIn && j.GPUs > best.GPUs) {
			best, bestIn = j, in
		}
	}
	if best == nil {
		return ix.nearPod(k, t)
	}
	return best
}

// inventory reports whether the node has a pod inventory in the telemetry.
func (ix *index) inventory(node string) bool {
	n := ix.nodes[node]
	return n != nil && n.PodRounds > 0
}

// inventoryAt reports whether the node's round at t carries the pod list, whole.
func (ix *index) inventoryAt(node string, t time.Time) bool {
	n := ix.nodes[node]
	if n == nil {
		return false
	}
	rd := n.byTime[t.Unix()]
	return rd != nil && len(rd.Pods) > 0 && !rd.Cut
}

// coverage says where the layers a rule reads do not cover the same nodes
// and time. One flow record does not make the network layer cover a day of
// telemetry, and a node whose agent ran without --host-pid has no host
// layer whatever other nodes report.
func (ix *index) coverage(uses []Layer) []string {
	var out []string
	used := func(l Layer) bool {
		for _, u := range uses {
			if u == l {
				return ix.has[l]
			}
		}
		return false
	}
	if used(Network) {
		if ix.sampled > 0 {
			out = append(out, fmt.Sprintf("%d flow record(s) are sampled (up to 1 in %d), so byte counts are lower bounds and contacts may be missing", ix.sampled, ix.maxSampling))
		}
		if ix.unsaid > 0 {
			out = append(out, fmt.Sprintf("%d flow record(s) do not say whether they were sampled, so byte counts and contacts may be incomplete", ix.unsaid))
		}
		out = addCount(out, ix.polled, "flow record(s) come from polling sockets, which misses connections that opened and closed between two polls")
		out = addCount(out, ix.unresolved, "flow record(s) name a pod only by a UID that no pod record has, so they were left out")
		out = addCount(out, ix.unplaced, "flow record(s) of --events go to an address that is neither known to be inside the cluster nor outside it, so they were left out")
		if ix.partial > 0 {
			out = append(out, fmt.Sprintf("%d flow record(s) come from a conversion in which some input records could not be used, so part of the traffic may be missing", ix.partial))
		}
	}
	telemetry := !ix.start.IsZero() && (used(Scheduler) || used(GPU) || used(Host))
	if used(Network) && telemetry {
		span := ix.telEnd.Sub(ix.start)
		slack := span / 20
		if slack < 5*time.Minute {
			slack = 5 * time.Minute
		}
		if ix.flowStart.After(ix.start.Add(slack)) || ix.flowEnd.Before(ix.telEnd.Add(-slack)) {
			out = append(out, fmt.Sprintf("the flow records cover %s to %s, the telemetry %s to %s, so part of the time has no network layer",
				stamp(ix.flowStart), stamp(ix.flowEnd), stamp(ix.start), stamp(ix.telEnd)))
		}
		var missing []string
		for _, name := range ix.names {
			if n := ix.nodes[name]; len(n.Rounds) > 0 && !ix.flowNodes[name] {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			out = append(out, fmt.Sprintf("%d node(s) with telemetry appear in no flow record (%s), so they have no network layer", len(missing), some(missing)))
		}
	}
	if used(Scheduler) {
		out = append(out, ix.cutNotes()...)
	}
	if used(GPU) && used(Host) {
		var missing []string
		for _, name := range ix.names {
			if n := ix.nodes[name]; n.Used > 0 && n.Procs == 0 {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			out = append(out, fmt.Sprintf("%d node(s) report GPU use but no GPU process (%s), so they have no host layer", len(missing), some(missing)))
		}
	}
	return out
}

// unreadNote qualifies "no process of the pod" when the agent could not read
// every process of the node in that time. It does not drop the evidence or
// lower the finding: a tenant must not get that by being unreadable.
func (ix *index) unreadNote(node string, from, to time.Time) string {
	for _, r := range ix.ds.States {
		if r.Node == node && r.State != telemetry.StateOK && !r.Time.Before(from) && !r.Time.After(to) {
			return ", but it could not read every process there, so one of the pod's may be among those"
		}
	}
	return ""
}

// some joins up to three names.
func some(names []string) string {
	if len(names) > 3 {
		return strings.Join(names[:3], ", ") + ", ..."
	}
	return strings.Join(names, ", ")
}

// refs renders up to five references, spread over the list.
func (ix *index) refs(rs []Ref) []string {
	out := []string{}
	if len(rs) <= 5 {
		for _, r := range rs {
			out = append(out, ix.ds.RefString(r))
		}
		return out
	}
	for i := 0; i < 5; i++ {
		out = append(out, ix.ds.RefString(rs[i*(len(rs)-1)/4]))
	}
	return out
}

func (ix *index) evidence(l Layer, reason string, rs []Ref) Evidence {
	return Evidence{Layer: l, Reason: reason, Records: len(rs), Refs: ix.refs(rs)}
}

// absence is evidence that a layer holds no record where one was expected.
// It counts no records; the references give nearby records for context.
func (ix *index) absence(l Layer, reason string, context ...Ref) Evidence {
	var rs []Ref
	for _, r := range context {
		if r != (Ref{}) {
			rs = append(rs, r)
		}
	}
	return Evidence{Layer: l, Reason: reason, Records: 0, Refs: ix.refs(rs)}
}

func tenantsOf(js []*Job) []string {
	seen := map[string]bool{}
	var out []string
	for _, j := range js {
		if !seen[j.Tenant] {
			seen[j.Tenant] = true
			out = append(out, j.Tenant)
		}
	}
	sort.Strings(out)
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// addBytes adds byte counters and stops at the largest value instead of
// wrapping around.
func addBytes(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}
