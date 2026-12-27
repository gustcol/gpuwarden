// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// activeUtil is the utilization from which XLR-005 says a pod is computing.
const activeUtil = 10

func (ix *index) exempt(j *Job) bool {
	for _, e := range ix.cfg.Exemptions {
		if j.Namespace == e.Namespace && strings.HasPrefix(j.Pod, e.PodPrefix) && (j.OwnerKind == "" || j.OwnerKind == "DaemonSet") {
			return true
		}
	}
	return false
}

// hostAllowed reports whether a host process is on the allowlist. An entry
// that starts with "/" must equal the executable path. A bare name matches
// comm, which the process sets itself, so it is accepted only when the
// record carries no exe; byName is true then.
func (ix *index) hostAllowed(r *TRec) (ok, byName bool) {
	if r.Cgroup == telemetry.CgroupUnjudged {
		return false, false // it may not be a host process at all
	}
	for _, a := range ix.cfg.HostAllow {
		switch {
		case a == "":
		case strings.HasPrefix(a, "/"):
			if a == r.Exe {
				return true, false
			}
		case r.Exe == "" && a == r.Comm:
			return true, true
		}
	}
	return false, false
}

func procName(r *TRec) string {
	switch {
	case r.Comm != "":
		return r.Comm
	case r.Exe != "":
		return r.Exe
	case r.PID != nil:
		return fmt.Sprintf("pid %d", *r.PID)
	}
	return "unknown process"
}

func gib(b int64) string { return fmt.Sprintf("%.1f GiB", float64(b)/(1<<30)) }

func dur(d time.Duration) string { return d.Round(time.Second).String() }

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ---- XLR-001: GPU use without a matching allocation (S3) ----

const unjudgedCgroup = "a process cgroup names a pod where no kubelet puts pods; it was not judged whether it is a pod's"

type outsideSubject struct {
	wkey
	Host bool // GPU use on the node outside every pod
}

type outsideAcc struct {
	times       map[int64]time.Time
	gpuRefs     []Ref
	hostRefs    []Ref
	schedReason string
	schedRefs   []Ref
	schedFound  bool // the scheduler evidence is a record, not a missing one
	names       []string
	hint        string // what a platform pod looks like, or why a declared one is reported
	pid         *int
	gpu         string
	missing     string   // a statement that a job missing from sacct would undo
	weak        bool     // the reason is what is left without that statement
	whose       bool     // a GPU job holds the node, and which GPU is not known
	beside      bool     // use beside the jobs that hold the node
	twice       []string // daemon paths under which more than one process ran
	blind       blindGPUs
}

func ruleOutsideJob(ix *index) ruleOut {
	accs := map[outsideSubject]*outsideAcc{}
	var order []outsideSubject
	var noSched, noInventory, claims, noCount, conflict, byName, shared, unlistedJob, brief, unproven int
	var unlistedNames []string
	// By job and node: the rounds in which a job that sacct gives no GPU held
	// one.
	unprovenRounds := map[string]map[int64]bool{}
	// By node: records of processes that cannot be placed, and their rounds.
	unplacedRecs, unplacedRounds := map[string]int{}, map[string]map[int64]bool{}
	var byNameRefs []Ref
	var declared []anomaly.PlatformPod
	get := func(s outsideSubject) *outsideAcc {
		a := accs[s]
		if a == nil {
			a = &outsideAcc{times: map[int64]time.Time{}}
			accs[s] = a
			order = append(order, s)
		}
		return a
	}
	// judgePod says why the pod that holds the name at t has no allocation,
	// or ok=false when it has one or the scheduler layer cannot tell.
	judgePod := func(k wkey, t time.Time) (reason string, refs []Ref, found, ok bool) {
		if j := ix.podAt(k, t); j != nil {
			switch {
			case j.UnresolvedClaims > 0:
				claims++ // the request is unknown: ANM-007 reports these pods
				return "", nil, false, false
			case j.GPUs > 0 || ix.exempt(j):
				return "", nil, false, false
			}
			return fmt.Sprintf("the pod inventory lists %s with no GPU request", k), []Ref{j.Ref}, true, true
		}
		switch {
		case !ix.inventory(k.Node):
			noSched++
			return "", nil, false, false
		case !ix.inventoryAt(k.Node, t):
			noInventory++ // the inventory was not read in that round
			return "", nil, false, false
		}
		return fmt.Sprintf("the pod inventory of %s has no pod %s/%s at that time", k.Node, k.Namespace, k.Pod), []Ref{ix.nodes[k.Node].FirstPod}, false, true
	}

	// Pods without an allocation whose usage values are unknown.
	unknownSeen := map[wkey]bool{}
	var unknownUse []wkey

	// The periods for which the sacct output is stated to list every job.
	seen := ix.sacctSeen()

	// With scontrol input, some records are judged per GPU.
	var slurm *slurmGPU
	// Without scontrol a job covers its whole node, but only for processes that
	// are in a job. With it, what could not be judged per GPU is already said.
	host, bySacct := newHostGPU(ix), !ix.ds.scontrol.given
	if ix.ds.scontrol.given && ix.hasSacct {
		slurm = newSlurmGPU(ix, host)
	}
	for i := range ix.ds.Telemetry {
		r := &ix.ds.Telemetry[i]
		k := ix.keys[i]
		inPod := k.Pod != ""
		if slurm != nil {
			if _, judged := slurm.verdicts[i]; judged {
				continue // part of an allocation, or of slurm.findings
			}
		}
		switch r.Type {
		case telemetry.TypeGPUUsage:
			used := (r.GPUUtilPercent != nil && *r.GPUUtilPercent >= ix.cfg.MinUtil) || (r.FBUsedMiB != nil && *r.FBUsedMiB >= ix.cfg.MinFBMiB)
			if inPod && !used && r.ZeroUnknown && !unknownSeen[k] {
				if _, _, _, ok := judgePod(k, r.Time); ok {
					unknownSeen[k] = true
					unknownUse = append(unknownUse, k)
				}
			}
			if !inPod || !used {
				continue
			}
			reason, refs, found, ok := judgePod(k, r.Time)
			if !ok {
				continue
			}
			a := get(outsideSubject{wkey: k})
			a.schedReason, a.schedRefs, a.schedFound = reason, refs, found
			a.gpuRefs = append(a.gpuRefs, r.Ref)
			a.times[r.Time.Unix()] = r.Time
			a.gpu = r.GPU
		case telemetry.TypeGPUProcess:
			var reason string
			var refs []Ref
			found := false
			// What a missing job would undo, and whether the reason is only
			// what is left without it.
			missing, weak, hint, whose, beside, twice := "", false, "", false, false, ""
			var blind []int
			s := outsideSubject{wkey: k}
			switch {
			case inPod:
				var ok bool
				if reason, refs, found, ok = judgePod(k, r.Time); !ok {
					continue
				}
				if j := ix.podAt(k, r.Time); j != nil {
					if anomaly.DeclaredPlatformPod(ix.cfg.PlatformNamespaces, k.Namespace, j.platformOwner()) {
						declared = append(declared, anomaly.PlatformPod{Node: k.Node, Namespace: k.Namespace, Pod: k.Pod})
						continue
					}
					hint = anomaly.PlatformHint(ix.cfg.PlatformNamespaces, k.Namespace, k.Pod, j.platformOwner())
				}
			case r.PodUID != "":
				switch {
				case !ix.inventory(r.Node):
					noSched++
					continue
				case !ix.inventoryAt(r.Node, r.Time):
					noInventory++
					continue
				}
				s = outsideSubject{wkey{Node: r.Node}, true}
				reason = fmt.Sprintf("a process cgroup names a pod UID that the pod inventory of %s never lists", r.Node)
				refs = []Ref{ix.nodes[r.Node].FirstPod}
			default:
				if ok, name := ix.hostAllowed(r); ok {
					if name {
						byName++
						byNameRefs = append(byNameRefs, r.Ref)
					}
					continue
				}
				// A job covers GPU use on its node only if it was given a GPU.
				jobs := ix.slurmAt(r.Node, r.Time, r.Time)
				covered, unknown, disputed := false, false, false
				for _, j := range jobs {
					switch {
					case j.Conflict:
						disputed = true
					case j.GPUs > 0:
						covered = true
					case j.GPUs < 0 || !ix.sacctHasGPU:
						unknown = true
					}
				}
				if covered {
					gpus, _ := deviceGPUs(r)
					if !bySacct || len(gpus) == 0 {
						continue
					}
					withGPU := slices.DeleteFunc(slices.Clone(jobs), func(j *Job) bool { return j.GPUs <= 0 })
					if r.SlurmJob != "" {
						if !oneAfterAnother(withGPU) {
							shared++
						}
						own, listed, shares := false, false, false
						for _, j := range jobs {
							if j.ID == r.SlurmJob {
								listed, shares = true, shares || j.Shared && !j.Conflict
								own = own || j.GPUs > 0 && !j.Conflict
							}
						}
						switch {
						case !listed:
							unlistedJob++
							unlistedNames = append(unlistedNames, "job "+SafeText(r.SlurmJob)+" on "+SafeText(r.Node))
						case !own && !shares:
							// sacct lists only what the accounting records, so it
							// cannot show that the job had no shard or MPS share.
							unproven++
							at := "job " + SafeText(r.SlurmJob) + " on " + SafeText(r.Node)
							if unprovenRounds[at] == nil {
								unprovenRounds[at] = map[int64]bool{}
							}
							unprovenRounds[at][r.Time.Unix()] = true
						}
						continue
					} else {
						switch {
						case host.fromStart(r) && !host.overGivenBesideJob(r, jobs):
							host.besideJob(r, fmt.Sprintf("GPU %s while job(s) %s hold the node", gpuList(gpus), jobIDs(withGPU)))
							continue
						case len(r.GPUMinors) == 0 && r.Match != telemetry.MatchPath || !host.aware[r.Node]:
							unplacedRecs[r.Node]++
							if unplacedRounds[r.Node] == nil {
								unplacedRounds[r.Node] = map[int64]bool{}
							}
							unplacedRounds[r.Node][r.Time.Unix()] = true
							continue
						}
						reason = fmt.Sprintf("a process in no Slurm job cgroup holds a GPU of %s while the job(s) on the node (%s) hold GPUs", r.Node, jobIDs(withGPU))
						refs, whose = []Ref{withGPU[0].Ref}, true
						if host.more(r) {
							twice = r.Exe
						}
					}
					s = outsideSubject{wkey{Node: r.Node}, true}
					// Weak: a reason from a time with no GPU job says more.
					found, weak, beside = true, true, true
					if r.Cgroup == telemetry.CgroupUnjudged {
						hint = unjudgedCgroup
					}
					break
				}
				// A share of a GPU is an allocation for the processes of the
				// job that has it. It covers nothing outside that job. Rows
				// that contradict each other say nothing about it.
				shares := func(j *Job) bool { return !j.Conflict && (j.Shared || slurm.sharedOn(j, r.Node)) }
				if r.SlurmJob != "" && slices.ContainsFunc(jobs, func(j *Job) bool { return shares(j) && slurm.named(j, r.SlurmJob) }) {
					continue
				}
				held := slices.ContainsFunc(jobs, shares)
				if disputed {
					conflict++
					continue
				}
				if unknown {
					noCount++
					continue
				}
				// NVIDIA's daemons run outside every pod, on a node no job holds
				// too. Without scheduler data there is nothing to leave out.
				if ix.inventory(r.Node) || ix.hasSacct {
					if !host.underLoad(r, ix.inventory(r.Node), jobs) && host.daemon(r) {
						continue
					}
					if host.more(r) {
						twice = r.Exe
					}
					blind = host.blind(r)
				}
				s = outsideSubject{wkey{Node: r.Node}, true}
				if r.Cgroup == telemetry.CgroupUnjudged {
					hint = unjudgedCgroup
				}
				listed := seen.covers(r.Time, r.Time, ix.cfg.Skew)
				switch {
				case len(jobs) > 0:
					reason = fmt.Sprintf("the Slurm job(s) that hold %s at that time (%s) were allocated no GPU", r.Node, jobIDs(jobs))
					if !ix.ds.scontrol.given && !held {
						reason += " by sacct; a shard or MPS job looks the same when AccountingStorageTRES does not list gres/shard and gres/mps: add them there, or give --scontrol-jobs"
					}
					refs, found = []Ref{jobs[0].Ref}, true
					// A job with a GPU may be missing, unless the cgroup of
					// the process names one of these.
					if !listed && !slices.ContainsFunc(jobs, func(j *Job) bool { return j.ID == r.SlurmJob }) {
						missing, reason, refs, found = reason, "", nil, false
					}
				case ix.hasSacct && ix.inventory(r.Node):
					reason = fmt.Sprintf("the process runs outside every pod, and no Slurm job in the sacct file holds %s at that time", r.Node)
					refs = []Ref{ix.nodes[r.Node].FirstPod}
					if !listed {
						missing, weak = fmt.Sprintf("no Slurm job in the sacct file holds %s at that time", r.Node), true
						reason = fmt.Sprintf("the process runs outside every pod on %s", r.Node)
					}
				case ix.hasSacct:
					reason = fmt.Sprintf("no Slurm job in the sacct file holds %s at that time", r.Node)
					refs = ix.nearestJobs(r.Node, r.Time)
					if !listed {
						missing, reason, refs = reason, "", nil
					}
				case ix.inventory(r.Node):
					reason = fmt.Sprintf("the process runs outside every pod on %s", r.Node)
					refs = []Ref{ix.nodes[r.Node].FirstPod}
				default:
					noSched++
					continue
				}
			}
			a := get(s)
			if reason != "" && (a.schedReason == "" || (a.weak && !weak)) {
				a.schedReason, a.schedRefs, a.schedFound, a.weak = reason, refs, found, weak
			}
			if hint != "" {
				a.hint = hint
			}
			if a.missing == "" {
				a.missing = missing
			}
			a.whose, a.beside = a.whose || whose, a.beside || beside
			if len(blind) > 0 {
				if a.blind == nil {
					a.blind = blindGPUs{}
				}
				a.blind.add(r.Exe, blind)
			}
			if twice != "" && !contains(a.twice, twice) {
				a.twice = append(a.twice, twice)
			}
			a.hostRefs = append(a.hostRefs, r.Ref)
			a.times[r.Time.Unix()] = r.Time
			if name := procName(r); !contains(a.names, name) {
				a.names = append(a.names, name)
			}
			a.pid = r.PID
		}
	}

	var out ruleOut
	for _, s := range order {
		a := accs[s]
		if len(a.times) < ix.cfg.MinRounds {
			if a.beside {
				brief += len(a.hostRefs)
			}
			continue
		}
		ts := sortedTimes(a.times)
		f := Finding{
			Entities:     Entities{Node: s.Node, Namespace: s.Namespace, Pod: s.Pod, Tenant: s.Namespace, GPU: a.gpu},
			Window:       Window{ts[0], ts[len(ts)-1]},
			DetectableAt: ts[ix.cfg.MinRounds-1],
		}
		if a.hint != "" {
			f.Notes = append(f.Notes, a.hint)
		}
		if a.whose {
			f.Notes = append(f.Notes, "without --scontrol-jobs it is not known which GPU each job was given, so not known whose GPU the process held")
		}
		f.Notes = append(f.Notes, a.blind.notes()...)
		for _, path := range a.twice {
			f.Notes = append(f.Notes, "more than one process ran under "+path+" at once, so none of them was taken for the daemon")
		}
		if len(a.names) == 1 {
			f.Entities.Process, f.Entities.PID = a.names[0], a.pid
		}
		if a.missing != "" && (a.schedReason == "" || a.weak) {
			f.Notes = append(f.Notes, a.missing+"; "+unlisted)
		}
		if a.schedFound {
			f.Evidence = append(f.Evidence, ix.evidence(Scheduler, a.schedReason, a.schedRefs))
		} else {
			if a.schedReason != "" {
				f.Evidence = append(f.Evidence, ix.absence(Scheduler, a.schedReason, a.schedRefs...))
			}
			if s.Host && ix.ds.sacctSkipped > 0 {
				// The missing job may be one of the rows that were left out.
				f.ambiguous = true
				f.Notes = append(f.Notes, fmt.Sprintf("%d row(s) of the sacct output could not be read; the job that explains this use may be among them", ix.ds.sacctSkipped))
			}
		}
		if len(a.gpuRefs) > 0 {
			f.Evidence = append(f.Evidence, ix.evidence(GPU, fmt.Sprintf("GPU memory or utilization was attributed to the pod in %d samples", len(a.gpuRefs)), a.gpuRefs))
		}
		if len(a.hostRefs) > 0 {
			what := "process " + a.names[0]
			if len(a.names) > 1 {
				// Counted per node: a process that changes its name every round is still one use.
				what = fmt.Sprintf("processes under %d names (%s)", len(a.names), some(a.names))
			}
			f.Evidence = append(f.Evidence, ix.evidence(Host, fmt.Sprintf("%s held an NVIDIA device in %d rounds", what, len(ts)), a.hostRefs))
		}
		out.findings = append(out.findings, f)
	}
	if slurm != nil {
		out.findings = append(out.findings, slurm.findings()...)
		notes, unjudged := slurm.report()
		out.notes, out.unjudged = append(out.notes, notes...), append(out.unjudged, unjudged...)
	} else if ix.ds.scontrol.given {
		out.unjudged = append(out.unjudged, "the scontrol input was not used: it needs the sacct output to say which job held which node")
	}
	out.platformPods = anomaly.SortPlatformPods(declared)
	if note := anomaly.PlatformNote(declared); note != "" {
		out.notes = append(out.notes, note)
	}
	if byName > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of host processes were allowed by name only, because they carry no exe; a process can set its own name (for example %s)",
			byName, strings.Join(ix.refs(byNameRefs), ", ")))
	}
	out.notes = append(out.notes, host.notes()...)
	if shared > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of job processes on nodes that two or more GPU jobs shared were not checked for whose GPU they held, which takes --scontrol input", shared))
	}
	if unlistedJob > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of processes that hold a GPU beside a GPU job name a job number that no job of the node has in sacct (a job the file does not list, or an array task), so what it was given is not known (%s)", unlistedJob, examples(unlistedNames)))
	}
	if unproven > 0 {
		var names []string
		for at, rounds := range unprovenRounds {
			names = append(names, fmt.Sprintf("%s in %d round(s)", at, len(rounds)))
		}
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of job processes hold a GPU beside a GPU job, and sacct does not show that their job was given one: either use outside the allocation, or a shard or MPS job that the accounting does not record; --scontrol-jobs with --gpu-constrained-nodes can tell them apart (%s)", unproven, examples(names)))
	}
	// Fewer rounds than a finding needs could not have been one.
	unplaced, briefUnplaced := 0, 0
	for node, n := range unplacedRecs {
		if len(unplacedRounds[node]) >= ix.cfg.MinRounds {
			unplaced += n
		} else {
			briefUnplaced += n
		}
	}
	if brief > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of GPU use beside the jobs that hold a node did not last --min-rounds (%d) rounds, so they are not a finding", brief, ix.cfg.MinRounds))
	}
	if briefUnplaced > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d record(s) of host processes on nodes held by GPU jobs cannot be told to be outside every job, in fewer rounds than --min-rounds (%d)", briefUnplaced, ix.cfg.MinRounds))
	}
	if unplaced > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d record(s) of host processes on nodes held by GPU jobs cannot be told to be outside every job (no GPU device number in the record, or no job cgroup was recognized on the node): record again with the current agent; without job cgroups on the node this cannot be judged", unplaced))
	}
	if noSched > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d record(s) on nodes without scheduler data (no pod inventory and no sacct file) were not judged", noSched))
	}
	if noInventory > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d record(s) from rounds in which the pod inventory was not read were not judged", noInventory))
	}
	if claims > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d record(s) of pods with DRA claims that could not be resolved were not judged, because their GPU request is unknown (see ANM-007)", claims))
	}
	if conflict > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d record(s) of host processes were not judged, because the sacct rows of the job that holds their node contradict each other", conflict))
	}
	if noCount > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d record(s) of host processes on nodes held by a Slurm job whose GPU count sacct did not give were not judged", noCount))
	}
	ix.reportUnmeasured(&out, unknownUse)
	out.withheld()
	return out
}

// nearestJobs returns the last Slurm job that started on node before t and
// the first one after, for context.
func (ix *index) nearestJobs(node string, t time.Time) []Ref {
	n := ix.nodes[node]
	if n == nil {
		return nil
	}
	i := sort.Search(len(n.slurm), func(i int) bool { return n.slurm[i].Start.After(t) })
	var out []Ref
	if i > 0 {
		out = append(out, n.slurm[i-1].Ref)
	}
	if i < len(n.slurm) {
		out = append(out, n.slurm[i].Ref)
	}
	return out
}

func sortedTimes(m map[int64]time.Time) []time.Time {
	out := make([]time.Time, 0, len(m))
	for _, t := range m {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

// ---- XLR-002: signs of hidden mining (S2) ----

type signal struct {
	layer              Layer
	start, end, detect time.Time
	ev                 Evidence
	peer, proc, gpu    string
	procs              []*TRec // host records a list matched
	flows              bool    // flow records a list matched
	regular            bool    // small flows at regular intervals
	recs               []int   // the listed flow records, as indexes into ix.flows
	uncounted          bool    // says too little to count toward the severity
	push               *pushed // set on regular flows that mostly send, as a push of metrics does
}

func ruleHiddenMiner(ix *index) ruleOut {
	sigs := map[wkey][]signal{}
	add := func(k wkey, s signal) { sigs[k] = append(sigs[k], s) }

	// GPU: every stretch of utilization that stays high and flat.
	for k, byGPU := range ix.usage {
		for gpu, pts := range byGPU {
			for _, s := range ix.steady(pts) {
				s.gpu = gpu
				add(k, s)
			}
		}
	}

	// Network: small flows to one outside peer at regular intervals.
	type peerKey struct {
		wkey
		Peer string
		Port int
	}
	byPeer := map[peerKey][]int{}
	known, noSize := 0, 0
	for i, f := range ix.flows {
		// A sampled record holds about one byte in N of what was sent.
		small := ix.cfg.BeaconMaxBytes
		if s := f.Sampling; s != nil && *s > 1 {
			small /= *s
		}
		if f.PeerScope != ScopeExternal || f.Peer == "" || f.BytesOut+f.BytesIn > small {
			continue
		}
		// Without both counts a flow cannot be called small.
		if f.NoOut || f.NoIn {
			noSize++
			continue
		}
		if ix.knownPeer(f) {
			known++
			continue
		}
		pk := peerKey{wkey{f.Node, f.Namespace, f.Pod}, f.Peer, f.PeerPort}
		byPeer[pk] = append(byPeer[pk], i)
	}
	for pk, idx := range byPeer {
		for _, s := range ix.beacons(idx) {
			s.peer = pk.Peer
			if pk.Port != 0 {
				s.peer = fmt.Sprintf("%s:%d", pk.Peer, pk.Port)
			}
			s.ev.Reason = fmt.Sprintf("%d small flows to %s outside the cluster at regular intervals", s.ev.Records, shownPeer(pk.Peer, pk.Port))
			// Those to a listed peer are listed records, which the list
			// signal of the peer holds.
			listed := false
			if l := ix.cfg.Lists; l != nil {
				_, listed = l.Peer(pk.Peer, pk.Port)
				if !listed {
					_, listed = l.Peer(ix.flows[idx[0]].PeerName, pk.Port)
				}
			}
			s.regular = !listed
			if s.push != nil {
				s.push.peer, s.push.port = pk.Peer, pk.Port
				if listed {
					s.push = nil
				}
			}
			add(pk.wkey, s)
		}
	}

	// Host: a GPU process that is not one of the pod's own, or is named like a miner.
	for k, pts := range ix.procs {
		if k.Pod == "" {
			continue
		}
		for _, s := range ix.oddProcess(k, pts) {
			add(k, s)
		}
	}

	keys := make([]wkey, 0, len(sigs))
	for k := range sigs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
	var out ruleOut
	out.unjudged = addCount(out.unjudged, noSize, "outside flow record(s) have no byte count, so they were not checked for regular small traffic")
	gaps, notes := ix.utilizationGaps()
	out.unjudged = append(out.unjudged, gaps...)
	out.notes = append(out.notes, notes...)
	ix.reportUnmeasured(&out, ix.unmeasured())
	if known > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d small flows to declared known peers were not checked for regularity", known))
	}
	for _, k := range keys {
		ss := sigs[k]
		sort.SliceStable(ss, func(i, j int) bool {
			if !ss[i].start.Equal(ss[j].start) {
				return ss[i].start.Before(ss[j].start)
			}
			if ss[i].layer != ss[j].layer {
				return layerOrder(ss[i].layer) < layerOrder(ss[j].layer)
			}
			if ss[i].peer != ss[j].peer {
				return ss[i].peer < ss[j].peer
			}
			return ss[i].gpu < ss[j].gpu
		})
		out.findings = append(out.findings, ix.groupSignals(k, ss)...)
	}
	if l := ix.cfg.Lists; l != nil {
		ix.addListSignals(&out)
	}
	notePushes(&out)
	ix.nameNodeFindings(out.findings)
	// After the naming: a static pod's records are never a job's.
	out.findings = append(out.findings, ix.staticPoolFindings()...)
	return out
}

// nameNodeFindings puts the findings of a node on a Slurm job. It runs when a
// finding holds all its evidence, so that every record that carries the name is
// judged: a listed flow that reaches further takes the name away. Regular
// flows alone name nobody, and name says so. A finding that rests on GPU
// records alone, or that only gained process matches without any flow, is left
// as it is.
func (ix *index) nameNodeFindings(fs []Finding) {
	who := ix.attribution(ix.sacctSeen())
	for i := range fs {
		f := &fs[i]
		if f.Entities.Pod == "" && f.Entities.Namespace == "" && (f.flows || f.regular || f.listed) {
			who.name(f, f.Entities.Node)
		}
	}
}

// groupSignals makes one finding of the signals of a workload whose windows
// overlap: they corroborate each other. ss must be sorted by start.
func (ix *index) groupSignals(k wkey, ss []signal) []Finding {
	var out []Finding
	var group []signal
	var groupEnd time.Time
	flush := func() {
		if len(group) == 0 {
			return
		}
		f := Finding{Entities: Entities{Node: k.Node, Namespace: k.Namespace, Pod: k.Pod, Tenant: k.Namespace}}
		f.Window.Start = group[0].start
		for _, s := range group {
			f.add(s)
		}
		out = append(out, f)
		group = nil
	}
	for _, s := range ss {
		if len(group) > 0 && s.start.After(groupEnd.Add(ix.cfg.Skew)) {
			flush()
		}
		if len(group) == 0 {
			groupEnd = s.end
		}
		group = append(group, s)
		groupEnd = maxTime(groupEnd, s.end)
	}
	flush()
	return out
}

// add puts the evidence of a signal into a finding.
func (f *Finding) add(s signal) {
	s.ev.uncounted = s.uncounted
	if s.push != nil {
		f.pushes = append(f.pushes, *s.push)
	}
	f.Evidence = append(f.Evidence, s.ev)
	f.procs = append(f.procs, s.procs...)
	f.flows = f.flows || s.flows
	f.regular = f.regular || s.regular
	f.recs = append(f.recs, s.recs...)
	f.Window.Start = minTime(f.Window.Start, s.start)
	f.Window.End = maxTime(f.Window.End, s.end)
	f.DetectableAt = maxTime(f.DetectableAt, s.detect)
	if s.peer != "" && f.Entities.Peer == "" {
		f.Entities.Peer = s.peer
	}
	if s.flows && f.listedPeer == "" {
		f.listedPeer = s.peer
	}
	if s.proc != "" {
		f.Entities.Process = s.proc
	}
	if s.gpu != "" {
		f.Entities.GPU = s.gpu
	}
}

// A regular flow that sends at least pushRatio times what it receives looks
// like a push of metrics or of a training tracker: data leaves and little
// comes back. It changes nothing about the severity, since a miner can pad
// what it sends at no cost. It only adds a note that says how to declare the
// peer.
const pushRatio = 4

// pushed is what regular flows to one peer moved, when most of them mostly
// send.
type pushed struct {
	peer       string
	port       int
	sent, recv int64
}

// shownPeer writes a peer of a flow record with its port. joinedFlows made sure
// that the peer is an address, a name on the operator's lists, or the stand-in
// for an unlisted name, which hideNames completes. So it is not quoted here.
func shownPeer(peer string, port int) string {
	if port != 0 {
		return fmt.Sprintf("%s:%d", peer, port)
	}
	return peer
}

// pushed returns the totals of the flows if 3 in 4 of them mostly send, and
// nil if not. A flow without a count of bytes received says nothing.
func (ix *index) pushed(idx []int) *pushed {
	n := 0
	var p pushed
	for _, i := range idx {
		f := ix.flows[i]
		p.sent, p.recv = addBytes(p.sent, f.BytesOut), addBytes(p.recv, f.BytesIn)
		if f.BytesIn > 0 && f.BytesOut/pushRatio >= f.BytesIn {
			n++
		}
	}
	if 4*n < 3*len(idx) {
		return nil
	}
	return &p
}

// notePushes says, on each finding with regular flows that mostly send, what
// was measured: a tracker or metrics server looks like that, and so does a
// miner that pads what it sends. It suggests no setting to copy.
func notePushes(out *ruleOut) {
	type senders struct {
		workloads  map[wkey]bool
		namespaces map[string]bool
	}
	to := map[string]*senders{} // by the peer as it is shown
	for _, f := range out.findings {
		for _, p := range f.pushes {
			peer := shownPeer(p.peer, p.port)
			s := to[peer]
			if s == nil {
				s = &senders{map[wkey]bool{}, map[string]bool{}}
				to[peer] = s
			}
			s.workloads[wkey{f.Entities.Node, f.Entities.Namespace, f.Entities.Pod}] = true
			if f.Entities.Namespace != "" {
				s.namespaces[f.Entities.Namespace] = true
			}
		}
	}
	who := func(s *senders) string {
		from := fmt.Sprintf("from %d namespaces", len(s.namespaces))
		switch len(s.namespaces) {
		case 0:
			from = "none of them a pod"
		case 1:
			from = "all of one namespace"
		}
		return fmt.Sprintf("%d workload(s) send such flows there, %s", len(s.workloads), from)
	}
	const check = "Check who runs this address. Only if it is your own tracker or metrics server, and the address is yours alone, declare it with --known-peers: a miner behind the same address would be rated low too"
	for i := range out.findings {
		f := &out.findings[i]
		told := map[string]bool{}
		for _, p := range f.pushes {
			peer := shownPeer(p.peer, p.port)
			if told[peer] || len(told) >= shownPeers {
				continue
			}
			told[peer] = true
			f.Notes = append(f.Notes, fmt.Sprintf("%s sent to %s and %s received: these flows mostly send; %s. A miner that pads what it sends looks the same. %s",
				kib(p.sent), peer, kib(p.recv), who(to[peer]), check))
		}
	}
	peers := slices.Sorted(maps.Keys(to))
	slices.SortStableFunc(peers, func(a, b string) int { return len(to[b].workloads) - len(to[a].workloads) })
	for i, peer := range peers {
		if len(to[peer].workloads) > 1 && i < shownPeers {
			out.notes = append(out.notes, fmt.Sprintf("flows to %s mostly send; %s. %s", peer, who(to[peer]), check))
		}
	}
}

// kib writes a number of bytes in KiB, rounded up.
func kib(n int64) string {
	k := n / 1024
	if n%1024 > 0 {
		k++
	}
	return fmt.Sprintf("%d KiB", k)
}

// windowSamples is the fewest utilization values a window is judged on.
const windowSamples = 10

// runPause is how long a pod may leave no record of any kind before what
// follows is read as a new run: a pod name used again, or a restart.
const runPause = 10 * time.Minute

// podLoad is what the records of one pod say about when its load is known.
type podLoad struct {
	runs    [][2]time.Time // unbroken stretches of records of any kind
	records []time.Time    // times with a GPU usage record
	values  []time.Time    // times with a utilization value
}

// gpuPods are the pods that have a GPU: by the pod inventory, by a process that
// holds one, or by a usage record.
func (ix *index) gpuPods() []wkey {
	pods := map[wkey]bool{}
	for k := range ix.usage {
		pods[k] = true
	}
	for k, js := range ix.pods {
		if len(js) > 0 && ix.requestsGPU(k) {
			pods[k] = true
		}
	}
	for k, ps := range ix.procs {
		if slices.ContainsFunc(ps, func(p procPt) bool { return holdsGPUDevice(p.Rec.Devices) }) {
			pods[k] = true
		}
	}
	maps.DeleteFunc(pods, func(k wkey, _ bool) bool { return k.Pod == "" })
	return slices.SortedFunc(maps.Keys(pods), func(a, b wkey) int { return strings.Compare(a.String(), b.String()) })
}

// podSeen is when records of a pod were written.
type podSeen struct {
	at []time.Time // every telemetry and flow record
	// since is when the pod is first known to have a GPU: its first telemetry
	// record if the inventory gives it one, else its first usage record or
	// process that holds one. What came before says nothing about its load.
	since time.Time
	// noRequest is set when the pod has inventory records and every one of
	// them says it requested no GPU and has no unresolved claim.
	noRequest bool
}

func (ix *index) requestsGPU(k wkey) bool {
	return slices.ContainsFunc(ix.pods[k], func(j *Job) bool { return j.GPUs > 0 })
}

func (ix *index) podTimes() map[wkey]podSeen {
	seen := map[wkey]podSeen{}
	inventory, asks := map[wkey]bool{}, map[wkey]bool{}
	for i, k := range ix.keys {
		if k.Pod == "" {
			continue
		}
		r := &ix.ds.Telemetry[i]
		if r.Type == telemetry.TypePod {
			inventory[k] = true
			asks[k] = asks[k] || r.GPURequest == nil || *r.GPURequest != 0 || r.UnresolvedClaims > 0
		}
		p := seen[k]
		p.at = append(p.at, r.Time)
		holds := ix.requestsGPU(k) || r.Type == telemetry.TypeGPUUsage || r.Type == telemetry.TypeGPUProcess && holdsGPUDevice(r.Devices)
		if holds && (p.since.IsZero() || r.Time.Before(p.since)) {
			p.since = r.Time
		}
		seen[k] = p
	}
	for k, flows := range ix.bySrc {
		if p, ok := seen[k]; ok && k.Pod != "" {
			for _, i := range flows {
				p.at = append(p.at, ix.flows[i].Time)
			}
			seen[k] = p
		}
	}
	for k, p := range seen {
		p.noRequest = inventory[k] && !asks[k]
		seen[k] = p
	}
	return seen
}

func (ix *index) podLoad(k wkey, seen podSeen) podLoad {
	var l podLoad
	at := slices.SortedFunc(slices.Values(seen.at), time.Time.Compare)
	first, _ := slices.BinarySearchFunc(at, seen.since, time.Time.Compare)
	at = at[first:]
	// Records further apart than runPause are still one run where the node
	// collects that rarely.
	pause := runPause
	if n := ix.nodes[k.Node]; n != nil {
		pause = max(pause, 2*n.Interval)
	}
	from := 0
	for i := 1; i <= len(at); i++ {
		if i == len(at) || at[i].Sub(at[i-1]) > pause {
			l.runs = append(l.runs, [2]time.Time{at[from], at[i-1]})
			from = i
		}
	}
	for _, pts := range ix.usage[k] {
		for _, p := range pts {
			l.records = append(l.records, p.T)
			if p.Has[0] {
				l.values = append(l.values, p.T)
			}
		}
	}
	for _, ts := range []*[]time.Time{&l.records, &l.values} {
		slices.SortFunc(*ts, time.Time.Compare)
		*ts = slices.CompactFunc(*ts, time.Time.Equal)
	}
	return l
}

// timesIn are the times, in order, that fall in a run.
func timesIn(at []time.Time, run [2]time.Time) []time.Time {
	from, _ := slices.BinarySearchFunc(at, run[0], time.Time.Compare)
	to, found := slices.BinarySearchFunc(at, run[1], time.Time.Compare)
	if found {
		to++
	}
	return at[from:to]
}

// unknownFor is the longest time of a run without a utilization value.
func unknownFor(run [2]time.Time, values []time.Time) time.Duration {
	var longest time.Duration
	last := run[0]
	for _, t := range timesIn(values, run) {
		longest, last = max(longest, t.Sub(last)), t
	}
	return max(longest, run[1].Sub(last))
}

// lacksLoad says that the load of a pod with a GPU is unknown for some of its
// time: it has no utilization value at all, or the values stop while it goes on.
func (ix *index) lacksLoad(k wkey, seen podSeen) bool {
	l := ix.podLoad(k, seen)
	return len(l.values) == 0 || slices.ContainsFunc(l.runs, func(run [2]time.Time) bool { return unknownFor(run, l.values) > runPause })
}

// fullWindow reports whether some window holds enough samples to be judged.
func (ix *index) fullWindow(at []time.Time) bool {
	win := ix.cfg.SteadyWindow
	i := 0
	for j, t := range at {
		for t.Sub(at[i]) > win {
			i++
		}
		if j-i+1 >= windowSamples && t.Sub(at[i]) >= win*9/10 {
			return true
		}
	}
	return false
}

// utilizationGaps says which load of pods with a GPU could not be judged, over
// runs of a window or longer. GPU memory alone says nothing about load, so a
// missing utilization value is never read as an idle GPU.
// A pod that requested no GPU, holds a device and never has a usage record, as
// a GPU exporter or a device plugin, is only named in a note, unless it talks to
// a listed pool.
func (ix *index) utilizationGaps() (unjudged, notes []string) {
	if !ix.has[GPU] {
		return nil, nil
	}
	win := ix.cfg.SteadyWindow
	var unknown, never, tooFar, tooFew, listed int
	var holders, unnamed []string
	shared := ix.sharedNodes()
	times := ix.podTimes()
	for _, k := range ix.gpuPods() {
		l := ix.podLoad(k, times[k])
		if len(l.records) == 0 && times[k].noRequest && ix.holdsDevice(k) {
			if ix.talksToListed(k) {
				listed++
			} else {
				holders = append(holders, k.Namespace+"/"+k.Pod)
			}
			continue
		}
		// Rounds the agent marked as not measured are no gap here:
		// reportUnmeasured names the pod and says what that means.
		var marked []time.Time
		for _, pts := range ix.usage[k] {
			for _, p := range pts {
				if p.Unmeasured {
					marked = append(marked, p.T)
				}
			}
		}
		if len(marked) > 0 {
			l.values = append(l.values, marked...)
			slices.SortFunc(l.values, time.Time.Compare)
			l.values = slices.CompactFunc(l.values, time.Time.Equal)
		}
		// A pod on a shared GPU that the exporter does not name has no values
		// of its own. That is how sharing looks, so it is no gap, unless the
		// pod talks to a listed pool.
		if !ix.talksToListed(k) {
			if values, ok := ix.coverShared(shared[k.Node], k, l); ok {
				l.values = values
				unnamed = append(unnamed, k.Namespace+"/"+k.Pod)
			}
		}
		var is [4]bool
		for _, run := range l.runs {
			if run[1].Sub(run[0]) < win {
				continue
			}
			records := timesIn(l.records, run)
			switch {
			case unknownFor(run, l.values) >= win:
				is[0] = true
			// Usage records that cover less than a window are a short pod,
			// however long flows go on around it.
			case len(records) == 0 || records[len(records)-1].Sub(records[0]) < win:
			case ix.fullWindow(timesIn(l.values, run)):
			case ix.fullWindow(records):
				is[3] = true
			default:
				is[2] = true
			}
			// A GPU without any value beside ones that have them.
			for _, pts := range ix.usage[k] {
				var at []time.Time
				valued := false
				for _, p := range pts {
					if !p.T.Before(run[0]) && !p.T.After(run[1]) {
						at, valued = append(at, p.T), valued || p.Has[0] || p.Unmeasured
					}
				}
				if !valued && len(at) > 0 && slices.MaxFunc(at, time.Time.Compare).Sub(slices.MinFunc(at, time.Time.Compare)) >= win {
					is[1] = true
				}
			}
		}
		if is[0] {
			unknown++
		} else if is[1] {
			never++
		}
		if is[2] {
			tooFar++
		}
		if is[3] {
			tooFew++
		}
	}
	var out []string
	say := func(n int, format string, args ...any) {
		if n > 0 {
			out = append(out, fmt.Sprintf(format, append([]any{n}, args...)...))
		}
	}
	say(unknown, "%d pod(s) with a GPU have %s or more without a utilization value, so their load then was not judged", dur(win))
	say(never, "%d pod(s) have a GPU whose usage records carry no utilization value, so its load was not judged")
	say(tooFar, "%d pod(s) have records too far apart to judge %s of load (a collection interval over 3 minutes), so they were not judged", dur(win))
	say(tooFew, "%d pod(s) have too few utilization values to judge %s of load, so they were not judged", dur(win))
	say(listed, "%d pod(s) hold a GPU device without requesting one, talk to a listed pool and have no utilization values, so their load was not judged")
	// gpuPods has no order of its own.
	slices.Sort(holders)
	slices.Sort(unnamed)
	if len(holders) > 0 {
		notes = append(notes, fmt.Sprintf("%d pod(s) hold a GPU device without requesting one and have no utilization values, as a GPU exporter or a device plugin does, so their load was not judged: %s", len(holders), namesAndMore(holders)))
	}
	if len(unnamed) > 0 {
		notes = append(notes, fmt.Sprintf("%d pod(s) on a shared GPU have %s or more without a utilization value of their own, so their load then was not judged: %s. dcgm-exporter names one pod per shared GPU, and KUBERNETES_VIRTUAL_GPUS=true alone can report 0 for every pod there. A miner in such a pod that uses a pool on none of your lists is not found. A pod with a GPU of its own that lost both its usage and its process records, on a GPU seen nowhere else, looks the same and is named here too", len(unnamed), dur(win), namesAndMore(unnamed)))
	}
	return out, notes
}

// coverShared counts the rounds in which pod k has no value only because its
// GPU is shared as if they had one: where it holds a GPU that another pod is
// named for, with the check XLR-005 uses, and where it holds none yet or at
// all, see idleOnShared. It reports true only if that closes every gap of a
// window or more.
func (ix *index) coverShared(shared *sharedNode, k wkey, l podLoad) ([]time.Time, bool) {
	gap := func(values []time.Time) bool {
		win := ix.cfg.SteadyWindow
		return slices.ContainsFunc(l.runs, func(run [2]time.Time) bool {
			return run[1].Sub(run[0]) >= win && unknownFor(run, values) >= win
		})
	}
	n := ix.nodes[k.Node]
	if shared == nil || n == nil || !gap(l.values) {
		return nil, false
	}
	values := slices.Clone(l.values)
	for _, rd := range n.Rounds {
		if _, named := rd.Usage[k]; named || rd.Usages == 0 {
			continue
		}
		if _, holds := rd.ProcPods[k]; holds {
			// In a cut round the check can only say that it does not know.
			if v := ix.shared(shared, rd, k, false); v == shareExcused || rd.Cut && v == shareUnknown {
				values = append(values, rd.T)
			}
		} else if n.FirstProc != (Ref{}) && ix.idleOnShared(shared, rd, k) {
			// Only a node with process records can say the pod holds nothing.
			values = append(values, rd.T)
		}
	}
	slices.SortFunc(values, time.Time.Compare)
	values = slices.CompactFunc(values, time.Time.Equal)
	return values, !gap(values)
}

// idleOnShared reports whether pod k, which asked for a GPU and holds none in
// round rd, may be waiting on a shared one: the pods of the node ask for more
// GPUs than it has, and every GPU seen is named for another pod with a request.
func (ix *index) idleOnShared(n *sharedNode, rd *round, k wkey) bool {
	unix := rd.T.Unix()
	if n.mig || n.gpus == 0 || n.all[unix] {
		return false
	}
	requests := func(p wkey) int {
		if j := ix.podAt(p, rd.T); j != nil && j.GPUs > 0 {
			return min(j.GPUs, maxGPUs)
		}
		return 0
	}
	asked := 0
	for p := range rd.Pods {
		asked += requests(p)
	}
	// A cut list does not give the sum, nor the request of every pod.
	if requests(k) == 0 || !rd.Cut && asked <= n.gpus {
		return false
	}
	for g := range n.gpus {
		p, ok := n.first[unix][strconv.Itoa(g)]
		if !ok || p == k || requests(p) == 0 && !(rd.Cut && ix.podAt(p, rd.T) == nil) {
			return false
		}
	}
	return true
}

func (ix *index) holdsDevice(k wkey) bool {
	return slices.ContainsFunc(ix.procs[k], func(p procPt) bool { return holdsGPUDevice(p.Rec.Devices) })
}

func (ix *index) talksToListed(k wkey) bool {
	l := ix.cfg.Lists
	return l != nil && slices.ContainsFunc(ix.bySrc[k], func(i int) bool {
		return ix.onPoolList(ix.flows[i])
	})
}

// steady finds every stretch where utilization stays high and flat for a
// full window. A stretch ends with the first window that is not flat; the
// search goes on after it, so an early flat stretch cannot hide a later one.
func (ix *index) steady(pts []usagePt) []signal {
	return ix.loads(pts, ix.cfg.SteadyMaxStdDev)
}

// loads finds every stretch where utilization stays high for a full window and
// varies by at most maxSD.
func (ix *index) loads(pts []usagePt, maxSD float64) []signal {
	var ps []usagePt
	for _, p := range pts {
		if p.Has[0] {
			ps = append(ps, p)
		}
	}
	win := ix.cfg.SteadyWindow
	var out []signal
	var sum, sq float64
	i := 0
	open := false
	var s signal
	var refs []Ref
	var why string
	// The memory the load used, if every sample of the stretch says.
	var fb float64
	allFB := true
	memory := func(p usagePt) {
		fb, allFB = max(fb, p.FB), allFB && p.Has[1]
	}
	closeStretch := func() {
		if open {
			if allFB {
				why += fmt.Sprintf("; it used at most %.1f GiB of GPU memory", math.Ceil(fb/1024*10)/10)
			}
			s.ev = ix.evidence(GPU, why, refs)
			out = append(out, s)
			open, refs = false, nil
		}
	}
	for j, p := range ps {
		sum += p.Util
		sq += p.Util * p.Util
		for p.T.Sub(ps[i].T) > win {
			sum -= ps[i].Util
			sq -= ps[i].Util * ps[i].Util
			i++
		}
		n := float64(j - i + 1)
		mean := sum / n
		sd := math.Sqrt(math.Max(0, sq/n-mean*mean))
		ok := n >= windowSamples && p.T.Sub(ps[i].T) >= win*9/10 && mean >= ix.cfg.SteadyMinUtil && sd <= maxSD
		switch {
		case ok && !open:
			open = true
			s = signal{layer: GPU, start: ps[i].T, end: p.T, detect: p.T}
			fb, allFB = 0, true
			for _, q := range ps[i : j+1] {
				refs = append(refs, q.Ref)
				memory(q)
			}
			why = fmt.Sprintf("utilization stayed flat at about %.0f%% (standard deviation %.1f) for %s", mean, sd, dur(win))
			if math.IsInf(maxSD, 1) {
				why = fmt.Sprintf("the GPU was busy, at about %.0f%% on average over %s,", mean, dur(win))
			}
		case ok:
			s.end = p.T
			refs = append(refs, p.Ref)
			memory(p)
		default:
			closeStretch()
		}
	}
	closeStretch()
	return out
}

// beacons finds runs of flows (indexes into ix.flows, in time order) that
// come at regular intervals. Flows of the same second count once. Regularity
// is judged over a sliding window of BeaconMinFlows flows, so a single
// earlier contact or a pause does not hide a run that starts later.
func (ix *index) beacons(idx []int) []signal {
	var at []int // positions in idx: one flow per distinct second
	for p, i := range idx {
		if len(at) == 0 || ix.flows[i].Time.Unix() != ix.flows[idx[at[len(at)-1]]].Time.Unix() {
			at = append(at, p)
		}
	}
	k := ix.cfg.BeaconMinFlows - 1 // gaps in one window
	if len(at) <= k {
		return nil
	}
	when := func(n int) time.Time { return ix.flows[idx[at[n]]].Time }
	gap := func(n int) float64 { return when(n).Sub(when(n - 1)).Seconds() }
	var out []signal
	var sum, sq float64
	runStart, runEnd := -1, -1 // flows of the current run, as positions in at
	var detect time.Time
	flush := func() {
		if runStart < 0 {
			return
		}
		last := len(idx) // duplicates of the run's last second belong to it
		if runEnd+1 < len(at) {
			last = at[runEnd+1]
		}
		var refs []Ref
		for _, i := range idx[at[runStart]:last] {
			refs = append(refs, ix.flows[i].Ref)
		}
		out = append(out, signal{layer: Network, start: when(runStart), end: when(runEnd), detect: detect, ev: ix.evidence(Network, "", refs), push: ix.pushed(idx[at[runStart]:last])})
		runStart = -1
	}
	for n := 1; n < len(at); n++ {
		g := gap(n)
		sum += g
		sq += g * g
		if n > k {
			old := gap(n - k)
			sum -= old
			sq -= old * old
		}
		if n < k {
			continue
		}
		mean := sum / float64(k)
		regular := mean > 0 && math.Sqrt(math.Max(0, sq/float64(k)-mean*mean))/mean <= ix.cfg.BeaconMaxCV
		switch {
		case regular && runStart < 0:
			runStart, runEnd, detect = n-k, n, when(n)
		case regular:
			runEnd = n
		case runStart >= 0 && n-k > runEnd:
			flush() // the window has left the run behind
		}
	}
	flush()
	return out
}

// oddProcess looks at the GPU processes of one pod (in time order). It
// returns up to two signals: a process named like a miner, and processes
// that joined after the pod's own had settled and stayed.
//
// The late processes are judged together, not name by name: a process that
// calls itself something else every round is still one process that stays.
// "Stayed" means rounds that add up to ProcMinSpan within twice that time,
// so a tool that someone runs for a few minutes now and then does not count.
func (ix *index) oddProcess(k wkey, pts []procPt) []signal {
	type ident struct {
		name  string
		times map[int64]time.Time
		refs  []Ref
	}
	ids := map[string]*ident{}
	var miners []*ident
	lateTimes := map[int64]time.Time{}
	var lateRefs []Ref
	var lateNames []string
	for _, p := range pts {
		key := p.Rec.Comm + "\x00" + p.Rec.Exe
		base := strings.ToLower(p.Rec.Exe[strings.LastIndex(p.Rec.Exe, "/")+1:])
		miner := contains(ix.cfg.MinerNames, strings.ToLower(p.Rec.Comm)) || contains(ix.cfg.MinerNames, base)
		id := ids[key]
		if id == nil {
			id = &ident{name: procName(p.Rec), times: map[int64]time.Time{}}
			ids[key] = id
			switch {
			case miner:
				miners = append(miners, id)
			case p.T.Sub(pts[0].T) > ix.cfg.ProcSettle:
				lateNames = append(lateNames, id.name)
				id.name = "" // marks a late process
			}
		}
		id.times[p.T.Unix()] = p.T
		id.refs = append(id.refs, p.Rec.Ref)
		if id.name == "" {
			lateTimes[p.T.Unix()] = p.T
			lateRefs = append(lateRefs, p.Rec.Ref)
		}
	}
	var out []signal
	// Named like a miner: no need to stay long.
	var s signal
	var reasons []string
	var refs []Ref
	for _, id := range miners {
		if len(id.times) < ix.cfg.MinRounds {
			continue
		}
		ts := sortedTimes(id.times)
		if len(reasons) == 0 {
			s = signal{layer: Host, start: ts[0], end: ts[len(ts)-1], detect: ts[ix.cfg.MinRounds-1], proc: id.name}
		} else {
			if ts[0].Before(s.start) {
				s.start = ts[0]
			}
			s.end = maxTime(s.end, ts[len(ts)-1])
		}
		reasons = append(reasons, fmt.Sprintf("process %s is named like a known miner", id.name))
		refs = append(refs, id.refs...)
	}
	if len(reasons) > 0 {
		s.ev = ix.evidence(Host, strings.Join(reasons, "; "), refs)
		out = append(out, s)
	}
	// Joined late and stayed.
	need := ix.cfg.MinRounds
	within := 2 * ix.cfg.ProcMinSpan
	if n := ix.nodes[k.Node]; n != nil && n.Interval > 0 {
		if r := int((ix.cfg.ProcMinSpan + n.Interval - 1) / n.Interval); r > need {
			need = r
		}
		// The window must be able to hold the rounds it asks for, also on a
		// node that reports seldom. Half the rounds may be missing.
		if w := 2 * time.Duration(need) * n.Interval; w > within {
			within = w
		}
	}
	ts := sortedTimes(lateTimes)
	for i, j := 0, 0; j < len(ts); j++ {
		for ts[j].Sub(ts[i]) > within {
			i++
		}
		if j-i+1 < need {
			continue
		}
		what := "process " + lateNames[0]
		if len(lateNames) > 1 {
			what = fmt.Sprintf("processes under %d names (%s)", len(lateNames), some(lateNames))
		}
		why := fmt.Sprintf("%s took a GPU device %s after the pod's first GPU process and held it in %d rounds", what, dur(ts[0].Sub(pts[0].T)), len(ts))
		sig := signal{layer: Host, start: ts[i], end: ts[len(ts)-1], detect: ts[j], ev: ix.evidence(Host, why, lateRefs)}
		if len(lateNames) == 1 {
			sig.proc = lateNames[0]
		}
		out = append(out, sig)
		break
	}
	return out
}

// ---- XLR-003: large outbound data volume (S4) ----

func ruleOutflow(ix *index) ruleOut {
	firstSeen := map[string]time.Time{} // tenant or node, and peer
	seenKey := func(f Flow) string {
		who := f.Namespace
		if who == "" {
			who = "node:" + f.Node
		}
		return who + "\x00" + f.Peer
	}
	for _, f := range ix.flows {
		if f.PeerScope == ScopeExternal {
			if _, ok := firstSeen[seenKey(f)]; !ok {
				firstSeen[seenKey(f)] = f.Time
			}
		}
	}
	var flowStart time.Time
	if len(ix.flows) > 0 {
		flowStart = ix.flows[0].Time
	}

	keys := make([]wkey, 0, len(ix.bySrc))
	for k := range ix.bySrc {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })

	win := ix.cfg.OutflowWindow
	limit := float64(ix.cfg.OutflowBytes)
	var out ruleOut
	burst, noSize := 0, 0
	owner := ix.attribution(ix.sacctSeen())
	for _, k := range keys {
		// A record no longer than the window counts in full at its start. A
		// longer one is an aggregate: its bytes are spread evenly over the
		// interval it covers, so it adds to every window it overlaps and
		// leaves a window only when its interval has.
		var short, long []int
		for _, i := range ix.bySrc[k] {
			if f := ix.flows[i]; f.PeerScope == ScopeExternal && f.NoOut {
				noSize++
			} else if f.PeerScope == ScopeExternal && f.BytesOut > 0 {
				if flowEnd(f).Sub(f.Time) > win {
					long = append(long, i)
				} else {
					short = append(short, i)
				}
			}
		}
		if len(short)+len(long) == 0 {
			continue
		}
		prefix := make([]float64, len(short)+1)
		for n, i := range short {
			prefix[n+1] = prefix[n] + float64(ix.flows[i].BytesOut)
		}
		// shortIn is the sum of the short records that start in [a, b].
		shortIn := func(a, b time.Time) float64 {
			lo := sort.Search(len(short), func(n int) bool { return !ix.flows[short[n]].Time.Before(a) })
			hi := sort.Search(len(short), func(n int) bool { return ix.flows[short[n]].Time.After(b) })
			return prefix[hi] - prefix[lo]
		}
		// The long records as a rate that changes at their starts and ends.
		type event struct {
			t  time.Time
			dr float64
		}
		var evs []event
		cands := make([]time.Time, 0, len(short)+4*len(long))
		for _, i := range short {
			cands = append(cands, ix.flows[i].Time)
			if len(long) > 0 {
				// With long records the sum can also peak in the window that
				// is about to lose this record.
				cands = append(cands, ix.flows[i].Time.Add(win))
			}
		}
		for _, i := range long {
			f := ix.flows[i]
			end := flowEnd(f)
			rate := float64(f.BytesOut) / end.Sub(f.Time).Seconds()
			evs = append(evs, event{f.Time, rate}, event{end, -rate})
			// A window sum peaks when one of its edges is on a start or an end.
			cands = append(cands, f.Time.Add(win), end, end.Add(win))
		}
		sort.SliceStable(evs, func(a, b int) bool { return evs[a].t.Before(evs[b].t) })
		cum, rate := make([]float64, len(evs)), make([]float64, len(evs))
		for n, e := range evs {
			if n > 0 {
				cum[n] = cum[n-1] + rate[n-1]*e.t.Sub(evs[n-1].t).Seconds()
				rate[n] = rate[n-1]
			}
			rate[n] += e.dr
		}
		// longUntil is what the long records sent up to t.
		longUntil := func(t time.Time) float64 {
			n := sort.Search(len(evs), func(n int) bool { return evs[n].t.After(t) }) - 1
			if n < 0 {
				return 0
			}
			return cum[n] + rate[n]*t.Sub(evs[n].t).Seconds()
		}
		sort.Slice(cands, func(a, b int) bool { return cands[a].Before(cands[b]) })

		inEpisode := map[int]bool{}
		open := false
		var from, to, detect time.Time
		closeEpisode := func() {
			if !open {
				return
			}
			open = false
			var idx []int
			for _, i := range ix.bySrc[k] {
				f := ix.flows[i]
				if f.PeerScope != ScopeExternal || f.BytesOut <= 0 {
					continue
				}
				isLong := flowEnd(f).Sub(f.Time) > win
				if (isLong && !f.Time.After(to) && !flowEnd(f).Before(from)) || (!isLong && !f.Time.Before(from) && !f.Time.After(to)) {
					idx = append(idx, i)
					inEpisode[i] = true
				}
			}
			if len(idx) > 0 {
				out.findings = append(out.findings, ix.outflowFinding(k, idx, from, to, detect, firstSeen, seenKey, flowStart, owner))
			}
		}
		for n, t := range cands {
			if n > 0 && t.Equal(cands[n-1]) {
				continue
			}
			sum := shortIn(t.Add(-win), t) + longUntil(t) - longUntil(t.Add(-win))
			switch {
			case sum >= limit && !open:
				open, from, to, detect = true, t.Add(-win), t, t
			case sum >= limit:
				to = t
			case open && t.Sub(to) > win:
				closeEpisode()
			}
		}
		closeEpisode()
		// A long record that holds more than the limit in total, in no
		// window that reached it: the traffic may have come in one burst or
		// evenly, the record does not say.
		for _, i := range long {
			if !inEpisode[i] && float64(ix.flows[i].BytesOut) >= limit {
				burst++
			}
		}
	}
	out.unjudged = addCount(out.unjudged, noSize, "outside flow record(s) have no count of bytes sent, so what they sent is not in any total")
	if burst > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d flow record(s) cover more than %s and hold %s or more each; spread evenly they stay under the limit, but a burst inside them cannot be ruled out", burst, dur(win), gib(ix.cfg.OutflowBytes)))
	}
	out.withheld()
	return out
}

func (ix *index) outflowFinding(k wkey, idx []int, from, to, detect time.Time, firstSeen map[string]time.Time, seenKey func(Flow) string, flowStart time.Time, owner *attribution) Finding {
	var total int64
	perPeer := map[string]int64{}
	var refs []Ref
	long := 0
	start, end := to, from
	for _, i := range idx {
		f := ix.flows[i]
		b, a, z := f.BytesOut, f.Time, flowEnd(f)
		if z.Sub(a) > ix.cfg.OutflowWindow {
			// Only the part of a long record that lies in the episode counts.
			long++
			a, z = maxTime(a, from), minTime(z, to)
			b = int64(float64(b) * z.Sub(a).Seconds() / flowEnd(f).Sub(f.Time).Seconds())
		} else {
			z = a
		}
		start, end = minTime(start, a), maxTime(end, z)
		total = addBytes(total, b)
		perPeer[f.Peer] = addBytes(perPeer[f.Peer], b)
		refs = append(refs, f.Ref)
	}
	peer := ""
	for p, b := range perPeer {
		if b > perPeer[peer] || (b == perPeer[peer] && p < peer) || peer == "" {
			peer = p
		}
	}
	reason := fmt.Sprintf("%s sent to outside the cluster between %s and %s (the limit is %s in %s)",
		gib(total), stamp(start), stamp(end), gib(ix.cfg.OutflowBytes), dur(ix.cfg.OutflowWindow))
	if long > 0 {
		reason += fmt.Sprintf("; %d record(s) cover more than %s and were spread evenly over their duration", long, dur(ix.cfg.OutflowWindow))
	}
	if peer != "" {
		reason += ", mostly to " + peer
		probe := ix.flows[idx[0]]
		probe.Peer = peer
		// Only say "new" when the flow data starts early enough to know.
		if seen := firstSeen[seenKey(probe)]; !seen.Before(start.Add(-ix.cfg.NewPeerAge)) && flowStart.Before(start.Add(-ix.cfg.NewPeerAge)) {
			reason += fmt.Sprintf("; this source's tenant first contacted that destination %s before the transfer", dur(start.Sub(seen)))
		}
	}
	f := Finding{
		Entities:     Entities{Node: k.Node, Namespace: k.Namespace, Pod: k.Pod, Tenant: k.Namespace, Peer: peer},
		Window:       Window{start, end},
		DetectableAt: detect,
		Evidence:     []Evidence{ix.evidence(Network, reason, refs)},
	}
	job := ix.podAt(k, start)
	switch {
	case k.Pod == "":
		// Over the whole of every record, not only the episode: a record may
		// start before the job or run on past it.
		first, last := ix.flows[idx[0]].Time, flowEnd(ix.flows[idx[0]])
		for _, i := range idx[1:] {
			first, last = minTime(first, ix.flows[i].Time), maxTime(last, flowEnd(ix.flows[i]))
		}
		js := ix.slurmAt(k.Node, first, last)
		if ix.hasSacct {
			owner.nameFlows(&f, k.Node, first, last, "flow records")
		}
		if len(js) == 0 && ix.hasSacct && !ix.inventory(k.Node) {
			none := fmt.Sprintf("no Slurm job in the sacct file held %s during the transfer", k.Node)
			if owner.seen.covers(first, last, ix.cfg.Skew) {
				f.Evidence = append(f.Evidence, ix.absence(Scheduler, none, ix.nearestJobs(k.Node, first)...))
			} else {
				f.Notes = append(f.Notes, none+"; "+unlisted)
			}
		}
	case job == nil && ix.inventoryAt(k.Node, start) && ix.inventory(k.Node):
		f.Evidence = append(f.Evidence, ix.absence(Scheduler,
			fmt.Sprintf("the pod inventory of %s has no pod %s/%s at that time", k.Node, k.Namespace, k.Pod), ix.nodes[k.Node].FirstPod))
	case job != nil && job.GPUs > 0:
		f.Entities.Job = job.ID
		var urefs []Ref
		var usum float64
		unknown := false
		for _, pts := range ix.usage[k] {
			for _, p := range pts {
				unknown = unknown || p.Unmeasured && !p.T.Before(start) && !p.T.After(end)
				if p.Has[0] && !p.T.Before(start) && !p.T.After(end) {
					usum += p.Util
					urefs = append(urefs, p.Ref)
				}
			}
		}
		if len(urefs) >= 3 && usum/float64(len(urefs)) < ix.cfg.IdleUtil {
			f.Evidence = append(f.Evidence, ix.evidence(GPU,
				fmt.Sprintf("the pod holds %d GPU(s) and their mean utilization was %.1f%% during the transfer", job.GPUs, usum/float64(len(urefs))), urefs))
		} else if unknown {
			// An idle GPU that nobody measured is no evidence: say why the
			// severity has no step for it.
			f.Notes = append(f.Notes, "GPU usage of the pod was unknown for some or all of the transfer (the exporter gave 0 for it and wrote the GPU's load on a line without a pod), so an idle GPU could not count toward the severity")
		}
		if n := ix.nodes[k.Node]; ix.has[Host] && n != nil && n.Procs > 0 {
			held := false
			for _, p := range ix.procs[k] {
				if !p.T.Before(start.Add(-ix.cfg.Skew)) && !p.T.After(end.Add(ix.cfg.Skew)) {
					held = true
					break
				}
			}
			if !held {
				f.Evidence = append(f.Evidence, ix.absence(Host,
					fmt.Sprintf("no process of the pod held a GPU device during the transfer, although the pod holds %d GPU(s) and the agent reports GPU processes on %s", job.GPUs, k.Node)+
						ix.unreadNote(k.Node, start.Add(-ix.cfg.Skew), end.Add(ix.cfg.Skew)), n.FirstProc))
			}
		}
	}
	return f
}

// knownPeer reports whether the operator declared the peer of f.
func (ix *index) knownPeer(f Flow) bool {
	return knownName(ix.cfg.KnownPeers, f.Peer, f.PeerPort)
}

// ---- XLR-004: traffic between jobs of unrelated tenants (S5) ----

// owners returns the jobs behind one end of a flow at time t.
func (ix *index) owners(node, ns, pod string, t time.Time) []*Job {
	if pod != "" {
		if node != "" {
			if j := ix.podAt(wkey{node, ns, pod}, t); j != nil {
				return []*Job{j}
			}
			return nil
		}
		var out []*Job
		for _, j := range ix.podByName[[2]string{ns, pod}] {
			if ix.covers(j, t) {
				out = append(out, j)
			}
		}
		return out
	}
	if node == "" {
		return nil
	}
	return ix.slurmAt(node, t, t)
}

func jobIDs(js []*Job) string {
	var ids []string
	for _, j := range js {
		ids = append(ids, j.ID)
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}

func ruleCrossTenant(ix *index) ruleOut {
	noSize := 0
	type pair struct{ a, b string }
	type acc struct {
		src, dst               wkey
		srcJobs, dstJobs       []*Job
		flows                  int
		bytes                  int64
		refs                   []Ref
		first, last, detect    time.Time
		ambiguous, established bool
		past                   map[string]string // ends whose job cannot be named, and why
	}
	owner := ix.attribution(ix.sacctSeen())
	accs := map[pair]*acc{}
	var order []pair
	unresolved, noTenant, shared, disputed := 0, 0, 0, 0
	for _, f := range ix.flows {
		// A declared address with no pod or node has no tenant to cross to.
		if f.PeerScope != ScopeCluster || (f.PeerPod == "" && f.PeerNode == "" && ix.knownPeer(f)) {
			continue
		}
		src := ix.owners(f.Node, f.Namespace, f.Pod, f.Time)
		dst := ix.owners(f.PeerNode, f.PeerNamespace, f.PeerPod, f.Time)
		if len(src) == 0 || len(dst) == 0 {
			unresolved++
			continue
		}
		conflict := false
		for _, j := range append(append([]*Job{}, src...), dst...) {
			conflict = conflict || j.Conflict
		}
		if conflict {
			disputed++
			continue
		}
		st, dt := tenantsOf(src), tenantsOf(dst)
		// A job without account and user has no tenant. That is not the
		// same as "related": it cannot be judged.
		if contains(st, "") || contains(dt, "") {
			noTenant++
			continue
		}
		platform, related := false, false
		for _, t := range st {
			platform = platform || contains(ix.cfg.PlatformTenants, t)
			related = related || contains(dt, t)
		}
		for _, t := range dt {
			platform = platform || contains(ix.cfg.PlatformTenants, t)
		}
		if platform {
			continue
		}
		if related {
			if len(st) > 1 || len(dt) > 1 {
				shared++ // only related because several tenants hold an end
			}
			continue
		}
		sk := wkey{f.Node, f.Namespace, f.Pod}
		dk := wkey{f.PeerNode, f.PeerNamespace, f.PeerPod}
		if f.PeerPod != "" {
			dk.Node = dst[0].Nodes[0]
		}
		// Both directions of a conversation are one finding.
		p := pair{sk.String() + "|" + jobIDs(src), dk.String() + "|" + jobIDs(dst)}
		if p.a > p.b {
			p.a, p.b = p.b, p.a
		}
		a := accs[p]
		if a == nil {
			a = &acc{src: sk, dst: dk, srcJobs: src, dstJobs: dst, first: f.Time, past: map[string]string{}}
			accs[p] = a
			order = append(order, p)
		}
		for _, e := range []struct {
			k    wkey
			jobs []*Job
		}{{sk, src}, {dk, dst}} {
			key := e.k.String() + "|" + jobIDs(e.jobs)
			if e.k.Pod == "" && a.past[key] == "" {
				if why := owner.flowEndOwner(e.k.Node, e.jobs, f.Time, flowEnd(f)); why != "" {
					a.past[key] = why
				}
			}
		}
		a.flows++
		if f.NoOut || f.NoIn {
			noSize++
		}
		a.bytes = addBytes(a.bytes, addBytes(f.BytesOut, f.BytesIn))
		a.refs = append(a.refs, f.Ref)
		a.last = f.Time
		a.ambiguous = a.ambiguous || len(st) > 1 || len(dt) > 1
		if !a.established && (a.flows >= ix.cfg.CrossMinFlows || a.bytes >= ix.cfg.CrossMinBytes) {
			a.established, a.detect = true, f.Time
		}
	}
	var out ruleOut
	out.unjudged = addCount(out.unjudged, noSize, "cluster flow(s) between tenants have no byte count, so a small contact cannot be told from a large one by its size")
	for _, p := range order {
		a := accs[p]
		st, dt := strings.Join(tenantsOf(a.srcJobs), ", "), strings.Join(tenantsOf(a.dstJobs), ", ")
		f := Finding{
			Entities: Entities{
				Node: a.src.Node, Namespace: a.src.Namespace, Pod: a.src.Pod, Tenant: st, Job: jobIDs(a.srcJobs),
				Peer: a.dst.String(), PeerTenant: dt, PeerJob: jobIDs(a.dstJobs),
			},
			Window: Window{a.first, a.last}, DetectableAt: a.detect,
			thin: !a.established, ambiguous: a.ambiguous,
		}
		if !a.established {
			f.DetectableAt = a.first
		}
		// end says who held one end, or why that is not said.
		told := false // the first half of the reason carries the verb
		end := func(k wkey, jobs []*Job, job, tenant *string) string {
			why := a.past[k.String()+"|"+jobIDs(jobs)]
			if why == "" {
				verb := "belongs "
				if told {
					verb = ""
				}
				told = true
				if k.Pod == "" {
					if note := restsOnRunning("the name rests on", jobs...); note != "" {
						f.Notes = append(f.Notes, note)
					}
					owner.restsOnExport(&f, jobs...)
				}
				// Several tenants hold the end: the flow is of one of
				// them, so none is put down as its tenant.
				if len(tenantsOf(jobs)) > 1 {
					of := *tenant
					*job, *tenant = "", ""
					return fmt.Sprintf("%s %sto one of tenant %s", jobIDs(jobs), verb, of)
				}
				return fmt.Sprintf("%s %sto tenant %s", jobIDs(jobs), verb, *tenant)
			}
			*job, *tenant = "", ""
			// Both ends often lack the same thing; it is said once.
			if note := why + ", so no job or tenant is named for that end"; !slices.Contains(f.Notes, note) {
				f.Notes = append(f.Notes, note)
			}
			return fmt.Sprintf("the job behind the flows of %s cannot be told", k.Node)
		}
		who := end(a.src, a.srcJobs, &f.Entities.Job, &f.Entities.Tenant)
		who += " and " + end(a.dst, a.dstJobs, &f.Entities.PeerJob, &f.Entities.PeerTenant)
		var jrefs []Ref
		for _, j := range append(append([]*Job{}, a.srcJobs...), a.dstJobs...) {
			jrefs = append(jrefs, j.Ref)
		}
		f.Evidence = []Evidence{
			ix.evidence(Scheduler, who, jrefs),
			ix.evidence(Network, fmt.Sprintf("%d flows, %d bytes in total, between %s and %s", a.flows, a.bytes, a.src, a.dst), a.refs),
		}
		if a.ambiguous {
			f.Notes = append(f.Notes, "more than one tenant held an end of the flow at that time, so the join is not unique")
		}
		out.findings = append(out.findings, f)
	}
	if shared > 0 {
		// Unjudged, not a finding: on a shared node this is every flow, and
		// a low finding for each would bury the ones that say something.
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d cluster flows were not judged because several tenants hold one end at that time and the two ends share a tenant, so the flow may or may not cross tenants", shared))
	}
	if disputed > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d cluster flows had an end held by a job whose sacct rows contradict each other and were not judged", disputed))
	}
	if unresolved > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d cluster flows had an end that maps to no job or pod at that time and were not judged", unresolved))
	}
	if noTenant > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d cluster flows had an end whose job has no tenant (no account and no user in the sacct output) and were not judged", noTenant))
	}
	return out
}

// ---- XLR-005: telemetry stopped or contradicts another layer (S7) ----

func ruleTelemetry(ix *index) ruleOut {
	var out ruleOut
	noHeartbeat, explained := 0, 0
	var declared, checked []string

	// Silence: a node with a pod inventory stops reporting for a while.
	for _, name := range ix.names {
		n := ix.nodes[name]
		if n.PodRounds < 10 || n.Interval <= 0 {
			// Not applicable only where the operator said so. Missing
			// inventory alone proves nothing: a stopped agent looks the same.
			if contains(ix.cfg.SlurmNodes, name) && n.PodRounds == 0 {
				declared = append(declared, name)
			} else {
				noHeartbeat++
			}
			continue
		}
		if contains(ix.cfg.SlurmNodes, name) {
			checked = append(checked, name)
		}
		thr := time.Duration(ix.cfg.GapFactor * float64(n.Interval))
		if thr < ix.cfg.GapMin {
			thr = ix.cfg.GapMin
		}
		check := func(before *round, b time.Time, after *round) {
			a := before.T
			if b.Sub(a) <= thr {
				return
			}
			f := Finding{Entities: Entities{Node: name}, Window: Window{a, b}, DetectableAt: a.Add(thr)}
			ctx := []Ref{before.First}
			what := fmt.Sprintf("%s reported nothing for %s, from %s to %s; it normally reports every %s", name, dur(b.Sub(a)), stamp(a), stamp(b), dur(n.Interval))
			if after != nil {
				ctx = append(ctx, after.First)
			} else {
				what = fmt.Sprintf("%s reported nothing after %s, while the recording goes on until %s; it normally reports every %s", name, stamp(a), stamp(b), dur(n.Interval))
			}
			f.Evidence = append(f.Evidence, ix.absence(Host, what, ctx...))

			// The node was alive at a and due again one interval later: the
			// silence proper starts there. Only a flow record that lies
			// inside it shows that the node was up. One that merely overlaps
			// it (an hourly total) shows nothing either way.
			from, to := a.Add(n.Interval+ix.cfg.Skew), b.Add(-ix.cfg.Skew)
			netKnows := ix.has[Network] && ix.flowNodes[name] && !ix.flowStart.After(from) && !ix.flowEnd.Before(to)
			coarse := 0
			if netKnows {
				lo := sort.Search(len(ix.flows), func(i int) bool { return ix.flows[i].Time.After(from.Add(-maxFlowSecond * time.Second)) })
				var refs []Ref
				var bytes int64
				for _, fl := range ix.flows[lo:] {
					if !fl.Time.Before(to) {
						break
					}
					if fl.Node != name && fl.PeerNode != name {
						continue
					}
					switch end := flowEnd(fl); {
					case fl.Time.After(from) && end.Before(to):
						refs = append(refs, fl.Ref)
						bytes = addBytes(bytes, addBytes(fl.BytesOut, fl.BytesIn))
					case end.After(from):
						coarse++
					}
				}
				switch {
				case len(refs) > 0:
					f.Evidence = append(f.Evidence, ix.evidence(Network,
						fmt.Sprintf("%d flows (%d bytes) to or from %s during the silence, so the node was up", len(refs), bytes, name), refs))
				case coarse == 0:
					explained++ // no traffic either: the node was down or idle
					return
				}
			}
			var jrefs []Ref
			var names []string
			for _, j := range ix.slurmAt(name, a, b) {
				if !j.Conflict && !j.Start.After(a) && (j.End.IsZero() || !j.End.Before(b)) {
					jrefs = append(jrefs, j.Ref)
					names = append(names, "job "+j.ID)
				}
			}
			sort.Strings(names)
			// A cut list does not show that a pod had gone.
			if held, then := wholeFor(n, before, -1), wholeFor(n, after, 1); held != nil && then != nil {
				var ks []wkey
				for k, uid := range held.PodUID {
					if _, ok := then.Pods[k]; ok && then.PodUID[k] == uid {
						ks = append(ks, k)
					}
				}
				sort.Slice(ks, func(i, j int) bool { return ks[i].String() < ks[j].String() })
				for _, k := range ks {
					jrefs = append(jrefs, held.Pods[k], then.Pods[k])
					names = append(names, k.Namespace+"/"+k.Pod)
				}
			}
			if len(names) > 0 {
				f.Evidence = append(f.Evidence, ix.evidence(Scheduler,
					fmt.Sprintf("%d workload(s) held %s before and after the silence (%s)", len(names), name, some(names)), jrefs))
			}
			if len(f.Evidence) < 2 {
				return // nothing ran there and nothing contradicts the silence
			}
			switch {
			case len(f.Evidence) == 2 && coarse > 0:
				f.thin = true
				f.Notes = append(f.Notes, fmt.Sprintf("%d flow record(s) overlap the silence but cover a longer time, so they are too coarse to tell a stopped agent from a node that was down", coarse))
			case !netKnows:
				f.thin = true
				f.Notes = append(f.Notes, "without flow records for this node and time a stopped agent cannot be told from a node that was down")
			}
			out.findings = append(out.findings, f)
		}
		for i := 0; i+1 < len(n.Rounds); i++ {
			check(n.Rounds[i], n.Rounds[i+1].T, n.Rounds[i+1])
		}
		check(n.Rounds[len(n.Rounds)-1], ix.end, nil)
	}

	// Contradiction: the gpu and the host layer disagree about one pod.
	type acc struct {
		refs  []Ref
		times []time.Time
	}
	noProc, noUsage := map[wkey]*acc{}, map[wkey]*acc{}
	// Rounds left out because the GPU is shared, or may be.
	onShared, maybeShared := map[wkey]int{}, map[wkey]int{}
	note := func(m map[wkey]*acc, k wkey, t time.Time, r Ref) {
		a := m[k]
		if a == nil {
			a = &acc{}
			m[k] = a
		}
		a.refs, a.times = append(a.refs, r), append(a.times, t)
	}
	shared := ix.sharedNodes()
	judge := func(m map[wkey]*acc, rd *round, k wkey, r Ref, named bool) {
		switch ix.shared(shared[k.Node], rd, k, named) {
		case shareExcused:
			onShared[k]++
		case shareUnknown:
			maybeShared[k]++
		default:
			note(m, k, rd.T, r)
		}
	}
	// Pods that a cut list did not have, and whose processes may be among
	// those that no pod is known for.
	unmatched := map[wkey]bool{}
	allNameless := ix.namelessProcs()
	for _, name := range ix.names {
		nameless := allNameless[name]
		for _, rd := range ix.nodes[name].Rounds {
			if rd.Procs > 0 {
				for k, u := range rd.Usage {
					if _, ok := rd.ProcAny[k]; !ok && u.Has[0] && u.Util >= activeUtil {
						// A pod that no round lists, or a new one of its name,
						// has processes that carry only its UID.
						if _, listed := rd.Pods[k]; rd.Cut && !listed && (len(ix.pods[k]) == 0 || nameless[rd.T.Unix()]) {
							unmatched[k] = true
							continue
						}
						judge(noProc, rd, k, u.Ref, true)
					}
				}
			}
			if rd.Usages > 0 {
				for k, ref := range rd.ProcPods {
					if j := ix.podAt(k, rd.T); j != nil && j.GPUs > 0 {
						if _, ok := rd.Usage[k]; !ok {
							judge(noUsage, rd, k, ref, false)
						}
					}
				}
			}
		}
	}
	// A pod is named in the note when what was left out could have made a finding.
	leftOut := func(m map[wkey]int) (pods []wkey) {
		for k, n := range m {
			reported := 0
			for _, a := range []*acc{noProc[k], noUsage[k]} {
				if a != nil {
					reported = max(reported, len(a.times))
				}
			}
			if reported < ix.cfg.MismatchRounds && n+reported >= ix.cfg.MismatchRounds {
				pods = append(pods, k)
			}
		}
		return pods
	}
	if pods := leftOut(onShared); len(pods) > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d pod(s) on a shared GPU were not checked for a disagreement between GPU usage and processes: %s. The pods of the node ask for more GPUs than it has, and dcgm-exporter then names one pod per GPU, not always the one that computes. Each pod got its own values only with KUBERNETES_VIRTUAL_GPUS=true, DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID=true, hostPID and the right to list pods together (measured on one A100 with time slicing and dcgm-exporter 4.9.0, not with MPS)", len(pods), someShared(pods)))
	}
	ix.reportUnmeasured(&out, ix.unmeasured())
	if pods := leftOut(maybeShared); len(pods) > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d pod(s) on what may be a shared GPU were not judged, because the GPU request of a pod there is unknown: %s", len(pods), someShared(pods)))
	}
	if len(unmatched) > 0 {
		var pods []string
		for k := range unmatched {
			pods = append(pods, k.Namespace+"/"+k.Pod)
		}
		sort.Strings(pods)
		list := strings.Join(pods[:min(len(pods), 10)], ", ")
		if len(pods) > 10 {
			list += ", ..."
		}
		out.unjudged = append(out.unjudged, fmt.Sprintf("GPU usage of %d pod(s) that a cut pod list did not have was not compared with the processes: %s", len(pods), SafeText(list)))
	}
	emit := func(m map[wkey]*acc, build func(k wkey, a *acc) []Evidence) {
		keys := make([]wkey, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })
		for _, k := range keys {
			a := m[k]
			if len(a.times) < ix.cfg.MismatchRounds {
				continue
			}
			f := Finding{
				Entities:     Entities{Node: k.Node, Namespace: k.Namespace, Pod: k.Pod, Tenant: k.Namespace},
				Window:       Window{a.times[0], a.times[len(a.times)-1]},
				DetectableAt: a.times[ix.cfg.MismatchRounds-1],
				Evidence:     build(k, a),
				Notes:        []string{sharingCause},
			}
			var refs []Ref
			for _, i := range ix.bySrc[k] {
				if t := ix.flows[i].Time; !t.Before(f.Window.Start) && !flowEnd(ix.flows[i]).After(f.Window.End) {
					refs = append(refs, ix.flows[i].Ref)
				}
			}
			if len(refs) > 0 {
				f.Evidence = append(f.Evidence, ix.evidence(Network, fmt.Sprintf("the pod sent %d flows in that time, so it was running", len(refs)), refs))
			}
			out.findings = append(out.findings, f)
		}
	}
	emit(noProc, func(k wkey, a *acc) []Evidence {
		return []Evidence{
			ix.evidence(GPU, fmt.Sprintf("utilization of %d%% or more was attributed to the pod in %d rounds", activeUtil, len(a.times)), a.refs),
			ix.absence(Host, fmt.Sprintf("in the same rounds the agent listed GPU processes on %s, but none in this pod", k.Node)+
				ix.unreadNote(k.Node, a.times[0], a.times[len(a.times)-1]), ix.nodes[k.Node].FirstProc),
		}
	})
	emit(noUsage, func(k wkey, a *acc) []Evidence {
		return []Evidence{
			ix.absence(GPU, fmt.Sprintf("in the same rounds the agent wrote GPU usage for other pods on %s, but none for this pod", k.Node), ix.nodes[k.Node].FirstUse),
			ix.evidence(Host, fmt.Sprintf("a process of the pod held a GPU device in %d rounds, and the pod requests a GPU", len(a.times)), a.refs),
		}
	})

	if explained > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d silence(s) had no traffic to or from the node either and were taken as an outage", explained))
	}
	if ix.stray > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d round(s) are dated more than a day away from the rest of their node's records and were left out", ix.stray))
	}
	if len(declared) > 0 {
		out.na = append(out.na, fmt.Sprintf("the silence check needs a pod inventory as a heartbeat and does not apply to %d node(s) declared as Slurm nodes (%s); a stopped agent on them is not seen", len(declared), some(declared)))
	}
	if len(checked) > 0 {
		out.notes = append(out.notes, fmt.Sprintf("%d node(s) declared as Slurm nodes have a pod inventory and were checked for silence like any other (%s)", len(checked), some(checked)))
	}
	if noHeartbeat > 0 {
		out.unjudged = append(out.unjudged, fmt.Sprintf("%d node(s) have no pod inventory to act as a heartbeat and were not checked for silence (declare Slurm nodes with --slurm-nodes)", noHeartbeat))
	}
	return out
}

// withheld leaves a rule degraded when a finding lacks evidence only because
// no stated period covers its time. A lower severity is right then, but the
// run must not end as if all had been judged.
func (o *ruleOut) withheld() {
	n := 0
	for _, f := range o.findings {
		if slices.ContainsFunc(f.Notes, func(note string) bool { return strings.HasSuffix(note, unlisted) }) {
			n++
		}
	}
	if n > 0 {
		o.unjudged = append(o.unjudged, fmt.Sprintf("in %d finding(s) a missing Slurm job was not counted as evidence, because the sacct output is not known to list every job of that time; give the values of sacct -S and -E as --sacct-span, and export with -D", n))
	}
}
