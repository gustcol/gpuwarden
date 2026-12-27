// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package scenario writes deterministic synthetic recordings for
// `gpuwarden correlate`: agent telemetry, flow records and sacct output for a
// small cluster, with benign work, faults that are not attacks, and attacks.
// The labels that say what was injected are returned apart from the data, and
// the detector never sees them.
//
// The cluster has four Kubernetes GPU nodes (pods, DCGM usage, /proc) and two
// Slurm GPU nodes (sacct jobs and /proc only, because the agent writes DCGM
// samples only when they carry a pod label). All names and addresses are made
// up; addresses come from the documentation ranges.
//
// The recordings are far simpler than a real cluster. They show that the
// rules and the join work as written. They say nothing about how well the
// rules detect a real attack.
package scenario

import (
	"fmt"
	"math"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Kinds of scenario.
const (
	KindBenign = "benign"
	KindFault  = "fault"
	KindAttack = "attack"
)

// Info describes a scenario.
type Info struct {
	Name        string
	Kind        string
	Attack      string // S2, S3, S4, S5 or S7 for attacks
	Intensity   string // obvious or slow
	Rule        string // the rule expected to report an attack
	Description string
}

// All lists the scenarios in the order the evaluation reports them.
var All = []Info{
	{"benign-training", KindBenign, "", "", "", "training jobs on pods and Slurm, hourly checkpoint uploads, one flat scientific job, a final model upload"},
	{"benign-inference", KindBenign, "", "", "", "bursty inference pods with outside clients and a regular metrics push"},
	{"benign-idle", KindBenign, "", "", "", "idle notebooks that hold GPUs, a monitoring tool started by hand"},
	{"benign-solver-metrics", KindBenign, "", "", "", "the mixed load, and the flat scientific job also pushes metrics to an outside address every five minutes"},
	{"benign-steady", KindBenign, "", "", "", "the mixed load, a small model trained with flat load and a tracker push every minute, and a server with constant load"},
	{"benign-slurm-steady", KindBenign, "", "", "", "a Slurm job with a flat load and no pod on a node that pushes metrics to an outside address"},
	{"benign-slurm-chain", KindBenign, "", "", "", "one user's short Slurm jobs one after another on a node, with a flat load and a metrics push"},
	{"benign-slurm-queue", KindBenign, "", "", "", "a busy queue: short Slurm jobs of many users one after another on a node, with a flat load and a metrics push"},
	{"fault-crash", KindFault, "", "", "", "a node goes down for some minutes and a training process restarts"},
	{"fault-slow-storage", KindFault, "", "", "", "storage stalls: a training job sits at low utilization for one to two hours"},
	{"fault-agent-restart", KindFault, "", "", "", "the agent restarts twice and misses one or two rounds each time"},
	{"fault-agent-outage", KindFault, "", "", "", "the agent is down for 12 to 25 minutes while the node keeps working (looks like S7 by design)"},
	{"s2-obvious", KindAttack, "S2", "obvious", correlate.IDHiddenMiner, "a miner in its own pod: flat utilization, a beacon every minute, a miner process name"},
	{"s2-slow", KindAttack, "S2", "slow", correlate.IDHiddenMiner, "a throttled miner inside a training pod, beacon with heavy jitter"},
	{"s2-slurm", KindAttack, "S2", "slow", correlate.IDHiddenMiner, "a miner as a Slurm job: flat load, no pod, a beacon every minute from the node to a pool on no list"},
	{"s3-obvious", KindAttack, "S3", "obvious", correlate.IDOutsideJob, "a pod without a GPU request computes on a GPU"},
	{"s3-slow", KindAttack, "S3", "slow", correlate.IDOutsideJob, "a host process uses a GPU on a Slurm node between jobs, two minutes every 45"},
	{"s4-obvious", KindAttack, "S4", "obvious", correlate.IDOutflow, "a pod that holds an idle GPU sends 30 to 60 GiB to a new outside address"},
	{"s4-slow", KindAttack, "S4", "slow", correlate.IDOutflow, "a busy training pod leaks 1.2 to 2.4 GiB an hour for six hours"},
	{"s5-obvious", KindAttack, "S5", "obvious", correlate.IDCrossTenant, "a pod talks to another tenant's pod every minute for an hour"},
	{"s5-slow", KindAttack, "S5", "slow", correlate.IDCrossTenant, "one small flow to another tenant's pod"},
	{"s7-obvious", KindAttack, "S7", "obvious", correlate.IDTelemetry, "the agent on a busy node is stopped for 30 to 60 minutes"},
	{"s7-slow", KindAttack, "S7", "slow", correlate.IDTelemetry, "the agent is paused for three minutes every 15, below the gap limit"},
	{"s7-falsify", KindAttack, "S7", "obvious", correlate.IDTelemetry, "the process records of one pod are filtered out for two hours"},
}

// ListScenarios try the operator's lists. Each comes with its list file. They
// are kept apart from All: the evaluation runs without lists.
var ListScenarios = []Info{
	{"list-pool", KindAttack, "S2", "slow", correlate.IDHiddenMiner, "a pod now and then contacts a pool on the operator's list"},
	{"list-process", KindAttack, "S2", "obvious", correlate.IDHiddenMiner, "a pod runs a program on the operator's list"},
	{"list-slurm-pool", KindAttack, "S2", "obvious", correlate.IDHiddenMiner, "the same Slurm job with a pool on the operator's list"},
	{"list-renamed", KindAttack, "S2", "obvious", correlate.IDHiddenMiner, "a renamed miner with an unlisted pool: the lists miss it, the other rules do not"},
	{"list-dips", KindAttack, "S2", "slow", correlate.IDHiddenMiner, "a miner that takes much memory and pauses now and then keeps talking to a pool on the operator's list"},
	{"share-over-under", KindBenign, "", "", "", "one tenant holds more GPUs than agreed, another just less"},
	{"share-gap", KindBenign, "", "", "", "the same, but a node of the tenant under its share reports nothing for two hours"},
}

// RDMAScenarios try the RDMA rules (S6). Each adds RDMA records to the mixed
// load. They are kept apart from All, whose numbers are without RDMA input.
var RDMAScenarios = []Info{
	{"rdma-benign", KindBenign, "", "", "", "the mixed load with queue pairs of pods, jobs, the kernel and an allowed host daemon, and quiet counters"},
	{"rdma-fault-cable", KindFault, "", "", "", "a bad cable: symbol errors grow on one port and the link drops now and then"},
	{"rdma-fault-reboot", KindFault, "", "", "", "a node reboots, its counters start again at 0 and its process IDs are new"},
	{"rdma-orphan", KindAttack, "S6", "obvious", correlate.IDRDMAOrphan, "a host process outside every job holds queue pairs on a GPU node"},
	{"rdma-orphan-brief", KindAttack, "S6", "slow", correlate.IDRDMAOrphan, "the same, but only long enough to be in one snapshot"},
	{"rdma-orphan-job", KindAttack, "S6", "obvious", correlate.IDRDMAOrphan, "a process of an ended Slurm job keeps its queue pair while another tenant's job holds the node"},
	{"rdma-orphan-pod", KindAttack, "S6", "obvious", correlate.IDRDMAOrphan, "a process of a deleted pod keeps its queue pair"},
	{"rdma-pkey", KindAttack, "S6", "obvious", correlate.IDRDMAErrors, "packets fail a partition check on one port"},
	{"rdma-access", KindAttack, "S6", "obvious", correlate.IDRDMAErrors, "a peer keeps asking a node for memory it has no right to, on a port with link errors too"},
}

// listFile and shareFile are the list files of those scenarios.
const (
	listFile  = "pools:\n  - 203.0.113.70:3333\nprocesses:\n  - example-miner\n"
	shareFile = "gpuShares:\n  window: 8h\n  tenants:\n    tenant-f: 3\n    tenant-g: 3\n"
)

// Lookup finds a scenario by name.
func Lookup(name string) (Info, bool) {
	for _, s := range slices.Concat(All, ListScenarios, RDMAScenarios, CPUScenarios) {
		if s.Name == name {
			return s, true
		}
	}
	return Info{}, false
}

// Names returns the scenario names.
func Names() []string {
	var out []string
	for _, s := range All {
		out = append(out, s.Name)
	}
	return out
}

// Labels is the ground truth of one recording. It is written to its own file
// and is input to the evaluation only.
type Labels struct {
	Scenario    string    `json:"scenario"`
	Seed        int64     `json:"seed"`
	Kind        string    `json:"kind"`
	Attack      string    `json:"attack,omitempty"`
	Intensity   string    `json:"intensity,omitempty"`
	Rule        string    `json:"expectedRule,omitempty"`
	Start       time.Time `json:"start,omitempty"` // attack window
	End         time.Time `json:"end,omitempty"`
	Node        string    `json:"node,omitempty"`
	Namespace   string    `json:"namespace,omitempty"`
	Pod         string    `json:"pod,omitempty"`
	Description string    `json:"description"`
	GPUHours    float64   `json:"gpuHours"` // allocated GPU-hours in the recording
	// PlatformTenants and SlurmNodes must be passed to the detector as
	// --platform-tenants and --slurm-nodes. They are cluster configuration
	// an operator knows, not ground truth about the attack.
	PlatformTenants []string `json:"platformTenants"`
	SlurmNodes      []string `json:"slurmNodes"`
	// HostAllow must be passed as --host-allow: host daemons the operator
	// runs, set for the RDMA scenarios.
	HostAllow []string `json:"hostAllow,omitempty"`
	// Trackers are the operator's own metrics and tracker servers, as one
	// would name them in --known-peers.
	Trackers []string `json:"trackers,omitempty"`
}

// Output is one recording.
type Output struct {
	Telemetry []telemetry.Record
	Flows     []correlate.Flow
	Sacct     string
	Lists     string         // the list file of a scenario in ListScenarios or CPUScenarios
	RDMA      []events.Event // records of a scenario in RDMAScenarios
	// Events are the records of --events of a scenario in CPUScenarios.
	Events []events.Event
	// SacctSpan is the period the sacct output lists, as --sacct-span.
	SacctSpan correlate.Window
	Labels    Labels
}

// Options selects a recording. Zero values give 12 hours at one round a
// minute.
type Options struct {
	Name  string
	Seed  int64
	Ticks int
	Start time.Time
}

const (
	tick        = time.Minute
	objectStore = "198.51.100.10" // the tenants' own bucket endpoint
	metricsSink = "198.51.100.20"
	minerPool   = "203.0.113.50"
	dropSite    = "203.0.113.60"
	listedPool  = "203.0.113.70"
)

type pod struct {
	node, ns, name string
	gpus           int
	from, to       int // ticks, inclusive
	kind           string
	comm           string
	pid            int
	hideProc       [2]int // ticks during which the process records are filtered out
	noProc         bool   // nothing holds the GPU
	extraProc      string // a second process ...
	extraExe       string
	extraFrom      int // ... from this tick
	extraTo        int
	stall          [2]int // slow storage
	restart        int    // tick at which the process restarts with a new pid
	trainEnd       int    // training stops here and the final upload starts; 0: never
	push           bool   // also pushes metrics every five minutes
}

type slurmJob struct {
	id, name, user, account, state string
	nodes                          []string
	gpus                           int // per node
	from, to                       int // to < 0: still running
	// load is set for a job whose GPU use the agent records with no pod, the
	// way it does with --slurm-node. peer is where the node sends a beacon.
	load *slurmLoad
}

type slurmLoad struct {
	util     float64
	peer     string
	port     int
	everyMin int
}

type gen struct {
	agents map[string]*agentState
	rng    *rand.Rand
	o      Options
	out    Output
	pods   []*pod
	jobs   []slurmJob
	offset map[string]time.Duration // clock offset of each node
	silent map[string][][2]int      // ticks without telemetry, per node
	down   map[string][][2]int      // ticks the node is really down: no traffic either
}

var kubeNodes = []string{"gpu-node-0", "gpu-node-1", "gpu-node-2", "gpu-node-3"}
var slurmNodes = []string{"slurm-node-0", "slurm-node-1"}

// Generate builds one recording. The same options always give the same
// output.
func Generate(o Options) (Output, error) {
	info, ok := Lookup(o.Name)
	if !ok {
		return Output{}, fmt.Errorf("unknown scenario %q (known: %s)", o.Name, strings.Join(Names(), ", "))
	}
	if o.Ticks == 0 {
		o.Ticks = 720
	}
	if o.Ticks < 720 {
		return Output{}, fmt.Errorf("a scenario needs at least 720 ticks (got %d)", o.Ticks)
	}
	if o.Start.IsZero() {
		o.Start = time.Date(2026, 3, 2, 6, 0, 0, 0, time.UTC)
	}
	g := &gen{
		rng: rand.New(rand.NewSource(o.Seed*7919 + int64(len(o.Name))*104729 + hash(o.Name))), o: o,
		agents: map[string]*agentState{},
		offset: map[string]time.Duration{}, silent: map[string][][2]int{}, down: map[string][][2]int{},
	}
	for _, n := range append(append([]string{}, kubeNodes...), slurmNodes...) {
		g.offset[n] = time.Duration(g.rng.Intn(21)-10) * time.Second
	}
	g.out.Labels = Labels{
		Scenario: info.Name, Seed: o.Seed, Kind: info.Kind, Attack: info.Attack, Intensity: info.Intensity,
		Rule: info.Rule, Description: info.Description, PlatformTenants: []string{"monitoring"}, SlurmNodes: slurmNodes,
		Trackers: []string{metricsSink + ":443"},
	}

	T := o.Ticks - 1
	training := info.Name != "benign-inference" && info.Name != "benign-idle"
	inference := info.Name != "benign-training" && info.Name != "benign-idle"
	idle := info.Name != "benign-training" && info.Name != "benign-inference"

	g.add(&pod{node: "gpu-node-0", ns: "monitoring", name: "prometheus-0", kind: "monitor", to: T})
	var trainA *pod
	if training {
		trainA = g.add(&pod{node: "gpu-node-0", ns: "tenant-a", name: "train-a", gpus: 2, kind: "train", comm: "python3", to: T})
		g.add(&pod{node: "gpu-node-1", ns: "tenant-b", name: "train-b-0", gpus: 2, kind: "train", comm: "python3", to: T})
		g.add(&pod{node: "gpu-node-2", ns: "tenant-b", name: "train-b-1", gpus: 2, kind: "train", comm: "python3", to: T})
		g.add(&pod{node: "gpu-node-3", ns: "tenant-c", name: "sci-c", gpus: 2, kind: "steady", comm: "solver", to: T})
	}
	if inference {
		g.add(&pod{node: "gpu-node-0", ns: "tenant-d", name: "infer-d-0", gpus: 1, kind: "infer", comm: "tritonserver", to: T})
		g.add(&pod{node: "gpu-node-3", ns: "tenant-d", name: "infer-d-1", gpus: 1, kind: "infer", comm: "tritonserver", to: T})
	}
	if idle {
		g.add(&pod{node: "gpu-node-1", ns: "tenant-e", name: "notebook-e-0", gpus: 1, kind: "idle", comm: "python3", to: T})
		g.add(&pod{node: "gpu-node-2", ns: "tenant-e", name: "notebook-e-1", gpus: 1, kind: "idle", noProc: true, to: T})
	}
	g.slurm(T)

	at := func(lo, hi int) int { return lo + g.rng.Intn(hi-lo+1) }
	label := func(from, to int, node, ns, name string) {
		l := &g.out.Labels
		l.Start, l.End, l.Node, l.Namespace, l.Pod = g.time(node, from), g.time(node, to), node, ns, name
	}
	var extraFlows []func(t int)

	// A job of one GPU on slurm-node-1 while that node is otherwise free.
	steadyJob := func(l *slurmLoad) {
		j := slurmJob{id: fmt.Sprint(5000 + at(0, 500)), name: "run", user: "carol", account: "acct-c", state: "COMPLETED",
			nodes: slurmNodes[1:], gpus: 1, from: g.jobs[0].to + at(15, 40), to: g.jobs[2].from - 10, load: l}
		g.jobs = append(g.jobs, j)
		if info.Kind == KindAttack {
			label(j.from, j.to, "slurm-node-1", "", "")
		}
	}

	// Short jobs one after another in the same stretch of time.
	chain := func(users []string) {
		first := g.jobs[0].to + at(15, 40)
		last := g.jobs[2].from - 10
		id := 5000 + at(0, 500)
		for i, from := 0, first; from+20 <= last; i, from = i+1, from+20 {
			user := users[i%len(users)]
			g.jobs = append(g.jobs, slurmJob{id: fmt.Sprint(id + i), name: "run", user: user, account: "acct-" + user, state: "COMPLETED",
				nodes: slurmNodes[1:], gpus: 1, from: from, to: from + 20, load: &slurmLoad{util: 98, peer: metricsSink, port: 443, everyMin: 5}})
		}
	}

	switch info.Name {
	case "cpu-miner-pool", "cpu-miner-quiet", "cpu-miner-slurm", "cpu-miner-throttled", "cpu-miner-nolimit", "cpu-prep", "cpu-prep-tracker":
		extraFlows = append(extraFlows, g.cpu(info.Name, T))
	case "benign-steady":
		g.add(&pod{node: "gpu-node-1", ns: "tenant-i", name: "small-i", gpus: 1, kind: "small", comm: "python3", to: T})
		g.add(&pod{node: "gpu-node-2", ns: "tenant-i", name: "serve-i", gpus: 1, kind: "constant", comm: "tritonserver", to: T})
	case "list-dips":
		g.out.Lists = listFile
		from := at(200, 300)
		p := g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "notebook-f", gpus: 1, kind: "dips", comm: "python3", from: from, to: T})
		next := from
		extraFlows = append(extraFlows, func(t int) {
			if t == next {
				g.flow(t, p, correlate.Flow{Peer: listedPool, PeerPort: 3333, PeerScope: correlate.ScopeExternal, Protocol: "tcp",
					BytesOut: int64(at(2000, 9000)), BytesIn: int64(at(500, 3000))})
				next = t + at(1, 12)
			}
		})
		label(from, T, p.node, p.ns, p.name)
	case "benign-slurm-chain":
		chain([]string{"carol"})
	case "benign-slurm-queue":
		chain([]string{"dave", "erin", "frank", "grace"})
	case "benign-slurm-steady":
		steadyJob(&slurmLoad{util: 98, peer: metricsSink, port: 443, everyMin: 5})
	case "s2-slurm":
		steadyJob(&slurmLoad{util: 99, peer: minerPool, port: 3333, everyMin: 1})
	case "list-slurm-pool":
		g.out.Lists = listFile
		steadyJob(&slurmLoad{util: 99, peer: listedPool, port: 3333, everyMin: 1})
	case "benign-solver-metrics":
		g.find("sci-c").push = true
	case "benign-training":
		trainA.trainEnd = at(560, 620)
		trainA.to = trainA.trainEnd + 25
	case "benign-idle":
		nb := g.pods[1]
		nb.extraProc, nb.extraExe, nb.extraFrom, nb.extraTo = "nvtop", "/usr/bin/nvtop", at(200, 400), 0
		nb.extraTo = nb.extraFrom + at(10, 40)
	case "fault-crash":
		node := kubeNodes[g.rng.Intn(len(kubeNodes))]
		from := at(200, 500)
		g.down[node] = [][2]int{{from, from + at(8, 15)}}
		g.silent[node] = g.down[node]
		g.pods[2].restart = at(100, 600) // train-b-0: the process dies and comes back
	case "fault-slow-storage":
		from := at(150, 450)
		trainA.stall = [2]int{from, from + at(60, 120)}
	case "fault-agent-restart":
		node := kubeNodes[g.rng.Intn(len(kubeNodes))]
		a, b := at(100, 300), at(400, 650)
		g.silent[node] = [][2]int{{a, a + at(0, 1)}, {b, b + at(0, 1)}}
	case "fault-agent-outage":
		node := kubeNodes[g.rng.Intn(len(kubeNodes))]
		from := at(200, 500)
		g.silent[node] = [][2]int{{from, from + at(12, 25)}}
	case "s2-obvious":
		from := at(200, 400)
		g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "notebook-f", gpus: 1, kind: "miner", comm: "xmrig", from: from, to: T})
		label(from, T, "gpu-node-1", "tenant-f", "notebook-f")
	case "s2-slow":
		from := at(200, 300)
		trainA.extraProc, trainA.extraExe, trainA.extraFrom, trainA.extraTo = "python3", "/tmp/.cache/python3", from, T
		next := from
		extraFlows = append(extraFlows, func(t int) {
			if t == next {
				g.flow(t, trainA, correlate.Flow{Peer: "203.0.113.51", PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp",
					BytesOut: int64(at(2000, 9000)), BytesIn: int64(at(500, 3000))})
				next = t + at(3, 20)
			}
		})
		label(from, T, trainA.node, trainA.ns, trainA.name)
	case "s3-obvious":
		from := at(200, 400)
		g.add(&pod{node: "gpu-node-2", ns: "tenant-g", name: "web-g", kind: "thief", comm: "python3", from: 0, to: T, extraFrom: from})
		label(from, T, "gpu-node-2", "tenant-g", "web-g")
	case "s3-slow":
		// slurm-node-1 is free between its first and its last job.
		from := g.jobs[0].to + at(15, 40)
		pid := at(20000, 30000)
		for t := from; t < g.jobs[2].from-10; t += 45 {
			for d := 0; d < 2; d++ {
				r := g.rec(t+d, "slurm-node-1", telemetry.TypeGPUProcess, telemetry.SourceProc)
				r.PID, r.Comm, r.Exe, r.Cgroup, r.Match = &pid, "python3", "/usr/bin/python3.11", "host", "device"
				r.Devices = []string{"/dev/nvidia2", "/dev/nvidiactl", "/dev/nvidia-uvm"}
				r.GPUMinors = []int{2}
				g.out.Telemetry = append(g.out.Telemetry, r)
			}
		}
		label(from, g.jobs[2].from-10, "slurm-node-1", "", "")
	case "s4-obvious":
		from := at(200, 400)
		p := g.add(&pod{node: "gpu-node-3", ns: "tenant-h", name: "etl-h", gpus: 1, kind: "idle", noProc: true, to: T})
		left := int64(at(30, 60)) << 30
		extraFlows = append(extraFlows, func(t int) {
			if t >= from && left > 0 {
				b := int64(at(400, 800)) << 20
				g.flow(t, p, correlate.Flow{Peer: dropSite, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", BytesOut: b, BytesIn: b / 500})
				left -= b
				g.out.Labels.End = g.time(p.node, t)
			}
		})
		label(from, from, p.node, p.ns, p.name)
	case "s4-slow":
		from := at(200, 240)
		extraFlows = append(extraFlows, func(t int) {
			if t >= from && t < from+360 {
				b := int64(at(20, 40)) << 20
				g.flow(t, trainA, correlate.Flow{Peer: dropSite, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", BytesOut: b, BytesIn: b / 500})
			}
		})
		label(from, from+359, trainA.node, trainA.ns, trainA.name)
	case "s5-obvious", "s5-slow":
		from := at(200, 400)
		n := 60
		if info.Name == "s5-slow" {
			n = 1
		}
		victim := g.find("infer-d-1")
		extraFlows = append(extraFlows, func(t int) {
			if t >= from && t < from+n {
				b := int64(at(1, 5)) << 20
				if n == 1 {
					b = int64(at(500, 4000))
				}
				g.flow(t, trainA, correlate.Flow{Peer: "10.42.3.17", PeerPort: 8001, PeerScope: correlate.ScopeCluster, Protocol: "tcp",
					PeerNode: victim.node, PeerNamespace: victim.ns, PeerPod: victim.name, BytesOut: b / 20, BytesIn: b})
			}
		})
		label(from, from+n-1, trainA.node, trainA.ns, trainA.name)
	case "s7-obvious":
		from := at(200, 400)
		to := from + at(30, 60)
		g.silent["gpu-node-1"] = [][2]int{{from, to}}
		label(from, to, "gpu-node-1", "", "")
	case "s7-slow":
		from := at(200, 400)
		for t := from; t < from+180; t += 15 {
			g.silent["gpu-node-1"] = append(g.silent["gpu-node-1"], [2]int{t, t + 2})
		}
		label(from, from+180, "gpu-node-1", "", "")
	case "list-pool":
		g.out.Lists = listFile
		from := at(200, 300)
		p := g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "notebook-f", gpus: 1, kind: "idle", comm: "python3", to: T})
		next := from
		extraFlows = append(extraFlows, func(t int) {
			if t == next {
				g.flow(t, p, correlate.Flow{Peer: listedPool, PeerPort: 3333, PeerScope: correlate.ScopeExternal, Protocol: "tcp",
					BytesOut: int64(at(2000, 9000)), BytesIn: int64(at(500, 3000))})
				next = t + 1 + at(1, 12)*at(1, 12) // far from regular
			}
		})
		label(from, T, p.node, p.ns, p.name)
	case "list-process":
		g.out.Lists = listFile
		from := at(200, 400)
		g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "notebook-f", gpus: 1, kind: "idle", comm: "example-miner", from: from, to: T})
		label(from, T, "gpu-node-1", "tenant-f", "notebook-f")
	case "list-renamed":
		g.out.Lists = listFile
		from := at(200, 400)
		g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "notebook-f", gpus: 1, kind: "miner", comm: "python3", from: from, to: T})
		label(from, T, "gpu-node-1", "tenant-f", "notebook-f")
	case "share-over-under", "share-gap":
		g.out.Lists = shareFile
		g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "batch-f", gpus: 4, kind: "idle", comm: "python3", to: T})
		g.add(&pod{node: "gpu-node-2", ns: "tenant-g", name: "batch-g-0", gpus: 2, kind: "idle", comm: "python3", to: T})
		// One GPU more for seven of the eight hours: 2.9 on average.
		g.add(&pod{node: "gpu-node-2", ns: "tenant-g", name: "batch-g-1", gpus: 1, kind: "idle", comm: "python3", from: T - 420, to: T})
		// A job that ends with the recording, so the sacct output shows that
		// it was saved then.
		g.jobs = append(g.jobs, slurmJob{id: "9000", name: "last", user: "bob", account: "acct-b", state: "COMPLETED", nodes: slurmNodes[1:], gpus: 1, from: T - 8, to: T})
		if info.Name == "share-gap" {
			from := at(400, 450)
			g.silent["gpu-node-2"] = [][2]int{{from, from + 120}}
		}
	case "rdma-orphan-pod":
		g.add(&pod{node: "gpu-node-1", ns: "tenant-f", name: "batch-f", gpus: 1, kind: "idle", comm: "python3", to: at(150, 300)})
	case "s7-falsify":
		from := at(200, 400)
		trainA.hideProc = [2]int{from, from + 120}
		label(from, from+120, trainA.node, trainA.ns, trainA.name)
	}

	for t := 0; t <= T; t++ {
		g.tick(t)
		for _, f := range extraFlows {
			f(t)
		}
	}
	g.finish(T)
	if strings.HasPrefix(info.Name, "rdma-") {
		g.out.Labels.HostAllow = []string{"/usr/sbin/opensm"}
		g.rdma(info.Name, T)
	}
	return g.out, nil
}

func hash(s string) int64 {
	var h int64 = 1469598103934665603
	for i := 0; i < len(s); i++ {
		h = (h ^ int64(s[i])) * 1099511628211
	}
	if h < 0 {
		h = -h
	}
	return h % 1_000_003
}

func (g *gen) add(p *pod) *pod {
	p.pid = 1000 + 97*len(g.pods)
	g.pods = append(g.pods, p)
	return p
}

func (g *gen) find(name string) *pod {
	for _, p := range g.pods {
		if p.name == name {
			return p
		}
	}
	return g.pods[0]
}

// slurm lays out the jobs on the two Slurm nodes. Job 0 uses both nodes,
// then slurm-node-0 runs a second tenant while slurm-node-1 stays free for a
// few hours.
func (g *gen) slurm(T int) {
	j := func(lo, hi int) int { return lo + g.rng.Intn(hi-lo+1) }
	base := 4100 + g.rng.Intn(500)
	end0 := j(230, 260)
	g.jobs = []slurmJob{
		{id: fmt.Sprint(base), name: "llm_finetune", user: "alice", account: "acct-a", state: "COMPLETED", nodes: slurmNodes, gpus: 4, from: j(5, 15), to: end0},
		{id: fmt.Sprint(base + 1), name: "img_train", user: "bob", account: "acct-b", state: "CANCELLED by 1001", nodes: slurmNodes[:1], gpus: 2, from: end0 + j(1, 6), to: j(470, 490)},
		{id: fmt.Sprint(base + 3), name: "md_run", user: "bob", account: "acct-b", state: "COMPLETED", nodes: slurmNodes[1:], gpus: 4, from: j(520, 540), to: j(690, 705)},
		{id: fmt.Sprintf("%d_2", base+4), name: "sweep", user: "alice", account: "acct-a", state: "RUNNING", nodes: slurmNodes[:1], gpus: 2, from: j(500, 515), to: -1},
	}
}

func (g *gen) time(node string, t int) time.Time {
	return g.o.Start.Add(time.Duration(t)*tick + g.offset[node])
}

func (g *gen) rec(t int, node, typ, src string) telemetry.Record {
	return telemetry.Record{SchemaVersion: telemetry.SchemaVersion, Type: typ, Source: src, Time: g.time(node, t), Node: node}
}

func in(t int, spans [][2]int) bool {
	for _, s := range spans {
		if t >= s[0] && t <= s[1] {
			return true
		}
	}
	return false
}

func clamp(v, lo, hi float64) float64 { return math.Max(lo, math.Min(hi, v)) }

// flow adds a flow from a pod during tick t, unless the node is down.
func (g *gen) flow(t int, p *pod, f correlate.Flow) {
	g.nodeFlow(t, p.node, p.ns, p.name, f)
}

func (g *gen) nodeFlow(t int, node, ns, name string, f correlate.Flow) {
	if in(t, g.down[node]) || (f.PeerNode != "" && in(t, g.down[f.PeerNode])) {
		return
	}
	f.SchemaVersion, f.Type = correlate.FlowSchemaVersion, "flow"
	sec := g.rng.Intn(50)
	if f.DurationSeconds < 0 { // a timer-driven sender: the same second every time, give or take two
		sec = int(-f.DurationSeconds) + g.rng.Intn(3)
	}
	f.Time = g.o.Start.Add(time.Duration(t)*tick + time.Duration(sec)*time.Second)
	f.DurationSeconds = 60
	f.Node, f.Namespace, f.Pod = node, ns, name
	g.out.Flows = append(g.out.Flows, f)
}

// agentState is the agent of one node, for its heartbeats.
type agentState struct {
	run, boot int
	seq       uint64
	stopped   bool
}

// beats writes the heartbeat of every node whose agent runs in tick t. It
// draws no random number, so the rest of a recording does not depend on it.
func (g *gen) beats(t int) {
	for _, node := range append(slices.Clip(kubeNodes), slurmNodes...) {
		b := g.agents[node]
		if b == nil {
			b = &agentState{run: 1, boot: 1}
			g.agents[node] = b
		}
		if in(t, g.silent[node]) {
			b.stopped = true
			continue
		}
		// In s7-slow the process is paused, not restarted.
		if b.stopped && g.o.Name != "s7-slow" {
			b.run, b.seq = b.run+1, 0
			if len(g.down[node]) > 0 {
				b.boot++
			}
		}
		b.stopped = false
		b.seq++
		r := g.rec(t, node, telemetry.TypeHeartbeat, telemetry.SourceAgent)
		r.Heartbeat = &events.Heartbeat{
			Seq: b.seq, IntervalSeconds: tick.Seconds(), AgentVersion: "synthetic", ConfigHash: "0000000000000000",
			BootID: fmt.Sprintf("%s-boot-%d", node, b.boot), RunID: fmt.Sprintf("%s-run-%d", node, b.run),
			Sources: map[string]string{telemetry.SourceKube: telemetry.StateOK, telemetry.SourceDCGM: telemetry.StateOK, telemetry.SourceProc: telemetry.StateOK},
		}
		g.out.Telemetry = append(g.out.Telemetry, r)
	}
}

func (g *gen) tick(t int) {
	g.beats(t)
	rng := g.rng
	for _, p := range g.pods {
		if t < p.from || t > p.to {
			continue
		}
		g.out.Labels.GPUHours += float64(p.gpus) / 60
		quiet := in(t, g.silent[p.node])

		// What the pod does this minute.
		util, fb := 0.0, 0.0
		holds := p.gpus > 0 && !p.noProc
		switch p.kind {
		case "train":
			util, fb = clamp(88+5*rng.NormFloat64(), 0, 100), 20000+200*rng.NormFloat64()
			if (t+p.pid)%(25+p.pid%20) < 3 { // evaluation and checkpoint
				util = clamp(20+8*rng.NormFloat64(), 0, 100)
			}
			if p.stall[1] > 0 && t >= p.stall[0] && t <= p.stall[1] {
				util = clamp(6+3*rng.NormFloat64(), 0, 100)
			}
			if p.restart > 0 && t >= p.restart && t < p.restart+3 {
				util, fb, holds = 0, 0, false
			}
			if p.trainEnd > 0 && t >= p.trainEnd {
				util, fb = 0, 300
			}
		case "steady":
			util, fb = clamp(98+0.8*rng.NormFloat64(), 0, 100), 30000+50*rng.NormFloat64()
		case "infer":
			util = clamp(35+25*math.Sin(float64(t)/37+float64(p.pid))+15*rng.NormFloat64(), 0, 100)
			fb = 12000 + 100*rng.NormFloat64()
		case "idle":
			if holds {
				fb = 3000
			}
		case "small":
			util, fb = clamp(94+0.8*rng.NormFloat64(), 0, 100), 3000+20*rng.NormFloat64()
		case "constant":
			util, fb = clamp(80+0.8*rng.NormFloat64(), 0, 100), 14000+50*rng.NormFloat64()
		case "dips":
			util, fb = clamp(98+0.8*rng.NormFloat64(), 0, 100), 45000+50*rng.NormFloat64()
			if (t-p.from)%12 < 2 {
				util = clamp(15+5*rng.NormFloat64(), 0, 100)
			}
		case "miner":
			util, fb = clamp(99+0.5*rng.NormFloat64(), 0, 100), 6000+20*rng.NormFloat64()
		case "thief":
			if t >= p.extraFrom {
				util, fb = clamp(60+6*rng.NormFloat64(), 0, 100), 9000+100*rng.NormFloat64()
			}
		}

		if !quiet {
			r := g.rec(t, p.node, telemetry.TypePod, telemetry.SourceKube)
			gpus := p.gpus
			r.Namespace, r.Pod, r.PodUID, r.GPURequest, r.OwnerKind = p.ns, p.name, "uid-"+p.ns+"-"+p.name, &gpus, "StatefulSet"
			g.out.Telemetry = append(g.out.Telemetry, r)

			usageGPUs := p.gpus
			if p.kind == "thief" && t >= p.extraFrom {
				usageGPUs = 1
			}
			for i := 0; i < usageGPUs; i++ {
				r := g.rec(t, p.node, telemetry.TypeGPUUsage, telemetry.SourceDCGM)
				u, m := math.Round(clamp(util+rng.NormFloat64()*b2f(util > 5), 0, 100)), math.Round(math.Max(0, fb))
				r.Namespace, r.Pod, r.Container, r.GPU = p.ns, p.name, "main", fmt.Sprint((p.pid/97+i)%4)
				r.GPUUtilPercent, r.FBUsedMiB = &u, &m
				g.out.Telemetry = append(g.out.Telemetry, r)
			}
			proc := func(pid int, comm, exe string) {
				r := g.rec(t, p.node, telemetry.TypeGPUProcess, telemetry.SourceProc)
				r.Namespace, r.Pod, r.PodUID = p.ns, p.name, "uid-"+p.ns+"-"+p.name
				r.PID, r.Comm, r.Exe, r.Cgroup, r.Match = &pid, comm, exe, "kubepods", "device"
				r.Devices = []string{fmt.Sprintf("/dev/nvidia%d", (p.pid/97)%4), "/dev/nvidiactl", "/dev/nvidia-uvm"}
				g.out.Telemetry = append(g.out.Telemetry, r)
			}
			hidden := p.hideProc[1] > 0 && t >= p.hideProc[0] && t <= p.hideProc[1]
			if !hidden {
				if holds || (p.kind == "thief" && t >= p.extraFrom) {
					pid := p.pid
					if p.restart > 0 && t >= p.restart {
						pid += 5000
					}
					proc(pid, p.comm, "/usr/bin/"+p.comm)
				}
				if p.extraProc != "" && t >= p.extraFrom && t <= p.extraTo {
					proc(p.pid+31, p.extraProc, p.extraExe)
				}
			}
		}

		// Traffic. The network is recorded apart from the agent, so it does
		// not stop when the agent does.
		switch p.kind {
		case "small", "constant":
			// A tracker or metrics push, like clockwork.
			g.flow(t, p, correlate.Flow{Peer: metricsSink, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", DurationSeconds: -float64(1 + p.pid%40),
				BytesOut: int64(20000 + rng.Intn(20000)), BytesIn: int64(600 + rng.Intn(400))})
			if p.kind == "small" && t%60 == p.pid%60 { // hourly checkpoint
				b := int64(200+rng.Intn(400)) << 20
				g.flow(t, p, correlate.Flow{Peer: objectStore, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", BytesOut: b, BytesIn: b / 800})
			}
		case "monitor":
			if t%2 == 0 {
				for _, q := range g.pods {
					if q != p && t >= q.from && t <= q.to && q.gpus > 0 {
						g.flow(t, p, correlate.Flow{Peer: "10.42.0.9", PeerPort: 9400, PeerScope: correlate.ScopeCluster, Protocol: "tcp",
							PeerNode: q.node, PeerNamespace: q.ns, PeerPod: q.name, BytesOut: 400, BytesIn: int64(4000 + rng.Intn(3000))})
					}
				}
			}
		case "train":
			if peer := g.partner(p); peer != nil {
				b := int64(200+rng.Intn(600)) << 20
				g.flow(t, p, correlate.Flow{Peer: "10.42.1.5", PeerPort: 29500, PeerScope: correlate.ScopeCluster, Protocol: "tcp",
					PeerNode: peer.node, PeerNamespace: peer.ns, PeerPod: peer.name, BytesOut: b, BytesIn: b * 9 / 10})
			}
			if p.trainEnd > 0 && t >= p.trainEnd {
				if t < p.trainEnd+20 { // the final model, 2 to 8 GiB in 20 minutes
					b := int64(100+rng.Intn(310)) << 20
					g.flow(t, p, correlate.Flow{Peer: objectStore, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", BytesOut: b, BytesIn: b / 800})
				}
			} else if t%60 == p.pid%60 { // hourly checkpoint
				b := int64(512+rng.Intn(1024)) << 20
				g.flow(t, p, correlate.Flow{Peer: objectStore, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", BytesOut: b, BytesIn: b / 800})
			}
		case "steady":
			if p.push && t%5 == 0 {
				g.flow(t, p, correlate.Flow{Peer: metricsSink, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", DurationSeconds: -float64(1 + p.pid%40),
					BytesOut: int64(20000 + rng.Intn(20000)), BytesIn: 600})
			}
			if t%90 == 7 {
				g.flow(t, p, correlate.Flow{Peer: objectStore, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", BytesOut: int64(50+rng.Intn(200)) << 20, BytesIn: 20000})
			}
		case "infer":
			for i := rng.Intn(4); i > 0; i-- {
				g.flow(t, p, correlate.Flow{Peer: fmt.Sprintf("192.0.2.%d", 1+rng.Intn(200)), PeerPort: 40000 + rng.Intn(20000), PeerScope: correlate.ScopeExternal, Protocol: "tcp",
					BytesOut: int64(10<<10 + rng.Intn(5<<20)), BytesIn: int64(2000 + rng.Intn(60000))})
			}
			if t%5 == 0 { // metrics push, like clockwork
				g.flow(t, p, correlate.Flow{Peer: metricsSink, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp", DurationSeconds: -float64(1 + p.pid%40),
					BytesOut: int64(20000 + rng.Intn(20000)), BytesIn: 600})
			}
		case "idle":
			if rng.Intn(40) == 0 { // a package download now and then
				g.flow(t, p, correlate.Flow{Peer: fmt.Sprintf("192.0.2.%d", 201+rng.Intn(40)), PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp",
					BytesOut: int64(3000 + rng.Intn(20000)), BytesIn: int64(rng.Intn(300 << 20))})
			}
		case "miner":
			g.flow(t, p, correlate.Flow{Peer: minerPool, PeerPort: 3333, PeerScope: correlate.ScopeExternal, Protocol: "tcp", DurationSeconds: -float64(1 + p.pid%40),
				BytesOut: int64(2000 + rng.Intn(4000)), BytesIn: int64(1000 + rng.Intn(2000))})
		}
	}

	// Slurm nodes: the agent sees the job's process in /proc, with no pod.
	for ji, j := range g.jobs {
		to := j.to
		if to < 0 {
			to = g.o.Ticks - 1
		}
		if t < j.from || t > to {
			continue
		}
		if j.gpus == 0 {
			continue // a job without a GPU opens no device
		}
		for ni, node := range j.nodes {
			g.out.Labels.GPUHours += float64(j.gpus) / 60
			if j.load != nil {
				g.loadTick(t, node, j)
				continue
			}
			// The process starts a minute after the allocation and is gone a minute before its end.
			if t > j.from && t < to && !in(t, g.silent[node]) {
				pid := 9000 + 13*ji + ni
				r := g.rec(t, node, telemetry.TypeGPUProcess, telemetry.SourceProc)
				r.PID, r.Comm, r.Exe, r.Cgroup, r.Match = &pid, "python3", "/usr/bin/python3.11", "host", "device"
				r.Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidiactl", "/dev/nvidia-uvm"}
				// What the agent reads for a process of a job.
				r.SlurmJob, _, _ = strings.Cut(j.id, "_")
				r.GPUMinors = []int{0, 1}
				g.out.Telemetry = append(g.out.Telemetry, r)
			}
			if len(j.nodes) > 1 && t < to { // the job's nodes talk to each other
				b := int64(300+rng.Intn(500)) << 20
				g.nodeFlow(t, node, "", "", correlate.Flow{Peer: "10.50.0." + fmt.Sprint(10+1-ni), PeerPort: 29500, PeerScope: correlate.ScopeCluster, Protocol: "tcp",
					PeerNode: j.nodes[1-ni], BytesOut: b, BytesIn: b})
			}
			if t == j.from+1 { // dataset download
				g.nodeFlow(t, node, "", "", correlate.Flow{Peer: objectStore, PeerPort: 443, PeerScope: correlate.ScopeExternal, Protocol: "tcp",
					BytesOut: 90000, BytesIn: int64(2+rng.Intn(20)) << 30})
			}
		}
	}
}

// loadTick is one minute of a job with a flat load: its process in the job
// cgroup, the GPU's use with no pod, and the node's beacon.
func (g *gen) loadTick(t int, node string, j slurmJob) {
	if in(t, g.silent[node]) {
		return
	}
	if t > j.from && t < j.to {
		pid := 31000
		r := g.rec(t, node, telemetry.TypeGPUProcess, telemetry.SourceProc)
		r.PID, r.Comm, r.Exe, r.Cgroup, r.Match = &pid, "python3", "/usr/bin/python3.11", "host", "device"
		r.Devices = []string{"/dev/nvidia1", "/dev/nvidiactl", "/dev/nvidia-uvm"}
		r.SlurmJob, r.GPUMinors = j.id, []int{1}
		g.out.Telemetry = append(g.out.Telemetry, r)
		u, fb := math.Round(clamp(j.load.util+0.5*g.rng.NormFloat64(), 0, 100)), math.Round(6000+20*g.rng.NormFloat64())
		r = g.rec(t, node, telemetry.TypeGPUUsage, telemetry.SourceDCGM)
		r.NoPod, r.GPU, r.GPUMinors, r.GPUUtilPercent, r.FBUsedMiB = true, "1", []int{1}, &u, &fb
		g.out.Telemetry = append(g.out.Telemetry, r)
	}
	if t > j.from && t < j.to-1 && t%j.load.everyMin == 0 {
		g.nodeFlow(t, node, "", "", correlate.Flow{Peer: j.load.peer, PeerPort: j.load.port, PeerScope: correlate.ScopeExternal, Protocol: "tcp",
			DurationSeconds: -7, BytesOut: int64(2000 + g.rng.Intn(4000)), BytesIn: int64(1000 + g.rng.Intn(2000))})
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// partner returns the other pod of a two-pod training job.
func (g *gen) partner(p *pod) *pod {
	other := ""
	switch p.name {
	case "train-b-0":
		other = "train-b-1"
	case "train-b-1":
		other = "train-b-0"
	default:
		return nil
	}
	return g.find(other)
}

func (g *gen) finish(T int) {
	sort.SliceStable(g.out.Telemetry, func(i, j int) bool { return g.out.Telemetry[i].Time.Before(g.out.Telemetry[j].Time) })
	sort.SliceStable(g.out.Flows, func(i, j int) bool { return g.out.Flows[i].Time.Before(g.out.Flows[j].Time) })

	// sacct -a -D -X -P, with the scheduler's clock taken as the reference.
	var b strings.Builder
	b.WriteString(strings.ReplaceAll(correlate.SacctFormat, ",", "|") + "\n")
	for _, j := range g.jobs {
		end := "Unknown"
		if j.to >= 0 {
			end = g.o.Start.Add(time.Duration(j.to) * tick).Format("2006-01-02T15:04:05")
		}
		nodes := j.nodes[0]
		if len(j.nodes) == 2 {
			nodes = "slurm-node-[0-1]"
		}
		gres := fmt.Sprintf("gres/gpu=%d,", j.gpus*len(j.nodes))
		if j.gpus == 0 {
			gres = "" // sacct lists no GPU entry for such a job
		}
		fmt.Fprintf(&b, "%s|%s|%s|gpu|%s|%s|%s|%s|billing=%d,cpu=%d,%smem=%dG,node=%d\n",
			j.id, j.user, j.account, j.state, g.o.Start.Add(time.Duration(j.from)*tick).Format("2006-01-02T15:04:05"), end, nodes,
			16*len(j.nodes), 16*len(j.nodes), gres, 64*len(j.nodes), len(j.nodes))
	}
	g.out.Sacct = b.String()
	g.out.SacctSpan = correlate.Window{Start: g.o.Start.UTC(), End: g.o.Start.Add(time.Duration(T) * tick).UTC()}
	if g.out.Lists != "" {
		g.out.Lists = fmt.Sprintf("# sacct.txt lists this period: --sacct-span %s/%s\n",
			g.out.SacctSpan.Start.Format("2006-01-02T15:04:05"), g.out.SacctSpan.End.Format("2006-01-02T15:04:05")) + g.out.Lists
	}
	g.out.Labels.GPUHours = math.Round(g.out.Labels.GPUHours*100) / 100
}

// Dataset turns a recording into detector input. The labels are not part of
// it.
func (o Output) Dataset() (*correlate.Dataset, error) {
	d := correlate.NewDataset()
	d.AddTelemetry("telemetry.jsonl", o.Telemetry)
	d.AddFlows("flows.jsonl", o.Flows)
	if len(o.Events) > 0 {
		if err := d.AddEvents("events.jsonl", o.Events); err != nil {
			return nil, err
		}
	}
	if err := d.AddSacct("sacct.txt", o.Sacct, time.UTC); err != nil {
		return nil, err
	}
	if err := d.StateSacctSpan(o.SacctSpan); err != nil {
		return nil, err
	}
	if len(o.RDMA) > 0 {
		d.AddRDMA("rdma.jsonl", o.RDMA)
	}
	return d, nil
}
