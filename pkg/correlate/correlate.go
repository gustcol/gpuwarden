// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package correlate joins saved records from four layers (scheduler, GPU,
// network, host) and runs expert rules over the joined view. It reads files
// only: it contacts no cluster and changes nothing.
//
// The layers are:
//
//   - scheduler: Slurm jobs from saved sacct output, and the pod inventory in
//     the agent's telemetry;
//   - gpu: gpu_usage records in the telemetry (DCGM);
//   - host: gpu_process records in the telemetry (/proc);
//   - network: flow records (docs/flows-schema.md). GPUWarden has no collector
//     for these yet.
//
// A finding lists its evidence layer by layer. Its severity follows the number
// of layers that contribute evidence, so one signal on its own never rates
// above low. A rule that lacks a layer it needs is reported as not evaluated,
// never as clean. The same input always gives the same output. There is no
// machine learning here; docs/CORRELATE.md describes the rules and limits.
package correlate

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/baseline"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// SchemaVersion is the value of schemaVersion in the JSON report.
const SchemaVersion = "1"

// Layer names one of the four sources of evidence.
type Layer string

// The layers.
const (
	Scheduler Layer = "scheduler"
	GPU       Layer = "gpu"
	Network   Layer = "network"
	Host      Layer = "host"
)

// Layers lists the layers in the order reports use.
var Layers = []Layer{Scheduler, GPU, Network, Host}

// Rule ids.
const (
	IDOutsideJob  = "XLR-001" // S3: GPU use without a matching allocation
	IDHiddenMiner = "XLR-002" // S2: steady compute, regular small external traffic, unexpected process
	IDOutflow     = "XLR-003" // S4: large outbound volume to outside the cluster
	IDCrossTenant = "XLR-004" // S5: traffic between jobs of unrelated tenants
	IDTelemetry   = "XLR-005" // S7: telemetry stopped or contradicting other layers
	IDOverShare   = "XLR-006" // waste: more GPUs allocated than agreed; only with Config.Lists
	IDNewSource   = "XLR-007" // S1: an unusual job shortly after a login from a new source
	IDCPUMiner    = "XLR-030" // S2: CPU pinned without a GPU, with a pool or quiet connection; only with --events
	IDHeartbeat   = "XLR-040" // S7: the agent heartbeat shows a gap or a change

	// Only with RDMA input.
	IDRDMAOrphan = "XLR-020" // S6: RDMA resource tied to no job or pod
	IDRDMAErrors = "XLR-021" // S6: partition and memory access error counters
	IDRDMALink   = "XLR-022" // fault: link error counters
)

// Rule states.
const (
	StatusEvaluated    = "evaluated"     // every layer the rule uses was present
	StatusDegraded     = "degraded"      // the rule ran, but a corroborating layer is missing
	StatusNotEvaluated = "not_evaluated" // a layer the rule needs is missing
)

// Evidence is what one layer contributes to a finding.
type Evidence struct {
	Layer     Layer    `json:"layer"`
	Reason    string   `json:"reason"`
	Records   int      `json:"records"` // how many source records support the reason
	Refs      []string `json:"refs"`    // a few of them, as "file:line"
	uncounted bool     // does not count toward the severity
	beside    bool     // shown, but no sign of its own, so not counted
}

// Entities names what a finding is about. Empty fields are left out.
type Entities struct {
	Node       string `json:"node,omitempty"`
	Tenant     string `json:"tenant,omitempty"`
	Job        string `json:"job,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Pod        string `json:"pod,omitempty"`
	PodUID     string `json:"podUid,omitempty"` // only where no pod name is known
	GPU        string `json:"gpu,omitempty"`
	PID        *int   `json:"pid,omitempty"`
	Process    string `json:"process,omitempty"`
	Device     string `json:"device,omitempty"`  // RDMA device and port, mlx5_0/1
	Counter    string `json:"counter,omitempty"` // RDMA port counter
	Peer       string `json:"peer,omitempty"`
	PeerTenant string `json:"peerTenant,omitempty"`
	PeerJob    string `json:"peerJob,omitempty"`
	User       string `json:"user,omitempty"` // XLR-007 only
	// UnlistedNames is set with the peer "unlisted-name": how many different
	// DNS names on no list the workload contacted.
	UnlistedNames int `json:"unlistedNames,omitempty"`
}

// Window is the time span the evidence covers.
type Window struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

// Finding is one result of a rule.
type Finding struct {
	ID         string           `json:"id"`
	Scenario   string           `json:"scenario"`
	Title      string           `json:"title"`
	Severity   anomaly.Severity `json:"severity"`
	Confidence float64          `json:"confidence"` // 0 to 1
	Entities   Entities         `json:"entities"`
	Window     Window           `json:"window"`
	// DetectableAt is the time of the record that completed the evidence. A
	// live detector could not have reported earlier than this.
	DetectableAt time.Time  `json:"detectableAt"`
	Evidence     []Evidence `json:"evidence"`
	Notes        []string   `json:"notes,omitempty"`

	pushes []pushed // peers of regular flows that mostly send
	thin   bool     // the evidence is thin, so the severity is capped at low
	// daemonsOnly: every process of the finding is at the path of one of
	// NVIDIA's daemons. It is rated medium at most.
	daemonsOnly bool
	unverified  bool     // XLR-007: the login is from a text log
	jobs        []string // XLR-007: the jobs the finding is about
	account     string   // XLR-007: the user as users are compared
	ambiguous   bool     // the join to a job was not unique
	// To put a finding about a node on a job: the host records a list matched,
	// whether listed flows and regular ones are part of it, and whether a list
	// alone made it.
	procs   []*TRec
	flows   bool
	regular bool
	listed  bool
	// The listed flow records, as indexes into the flows, and the first peer
	// they show.
	recs       []int
	listedPeer string
	// The finding was named and also holds regular flows, which the name does
	// not rest on.
	besideRegular bool
}

// RuleStatus says whether a rule ran.
type RuleStatus struct {
	ID       string   `json:"id"`
	Scenario string   `json:"scenario"`
	Title    string   `json:"title"`
	Status   string   `json:"status"`
	Reason   string   `json:"reason,omitempty"`
	Findings int      `json:"findings"`
	Notes    []string `json:"notes,omitempty"`
	// NotApplicable lists where a check of the rule cannot run by design,
	// as declared by the operator. It is kept apart from what is missing:
	// it does not make the rule degraded.
	NotApplicable []string `json:"notApplicable,omitempty"`
	// DeclaredPlatformPods are all the pods XLR-001 left out because of
	// Config.PlatformNamespaces. A note names only some of them.
	DeclaredPlatformPods []anomaly.PlatformPod `json:"declaredPlatformPods,omitempty"`
	// optional marks a rule that did not run because the input was made
	// without what it reads. That alone does not make a report incomplete.
	optional bool
}

// LayerStatus says what was read for a layer.
type LayerStatus struct {
	Layer   Layer    `json:"layer"`
	Status  string   `json:"status"` // present, absent, empty or unreadable
	Records int      `json:"records"`
	Sources []string `json:"sources,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	// UnreadPods are the pods whose processes the agent could not all read,
	// namespace/pod, only on the host layer.
	UnreadPods []string `json:"unreadPods,omitempty"`
}

// Layer states.
const (
	LayerPresent    = "present"
	LayerAbsent     = "absent"
	LayerEmpty      = "empty"
	LayerUnreadable = "unreadable"
	LayerDegraded   = "degraded" // usable, but an input failed to load or rows were left out
)

// Report is the result of Analyze.
type Report struct {
	SchemaVersion string        `json:"schemaVersion"`
	SkewSeconds   float64       `json:"skewSeconds"`
	Layers        []LayerStatus `json:"layers"`
	Rules         []RuleStatus  `json:"rules"`
	Findings      []Finding     `json:"findings"`
	// Hints say how a setting of the run could be wrong. They are no
	// finding and change no exit code.
	Hints []string `json:"hints,omitempty"`
	// flatJobLoads are the loads XLR-002 only names in a note, kept for tests.
	flatJobLoads []Finding
}

// Incomplete reports whether a rule was not evaluated or ran degraded, or an
// input that was given could not be read in full. A report that is
// incomplete is not a clean result, whatever its findings.
func (r Report) Incomplete() bool {
	for _, s := range r.Rules {
		if s.Status != StatusEvaluated && !s.optional {
			return true
		}
	}
	for _, l := range r.Layers {
		if l.Status == LayerDegraded || l.Status == LayerUnreadable {
			return true
		}
	}
	return false
}

// NothingEvaluated reports whether no rule ran at all.
func (r Report) NothingEvaluated() bool {
	for _, s := range r.Rules {
		if s.Status != StatusNotEvaluated {
			return false
		}
	}
	return true
}

// Config tunes the rules. Use DefaultConfig and change fields.
type Config struct {
	// Skew is the clock error allowed when records of two layers are joined on
	// time: a job counts as running from Skew before its start to Skew after
	// its end.
	Skew time.Duration

	// MinUtil and MinFBMiB are the smallest GPU usage counted as use.
	MinUtil  float64
	MinFBMiB float64
	// MinRounds is how many collection rounds a condition must show up in
	// before XLR-001 and the process signal of XLR-002 report it.
	MinRounds int
	// HostAllow lists host processes that may hold an NVIDIA device outside a
	// job. An entry that starts with "/" is the absolute path of the
	// executable and must equal the record's exe. Any other entry is a comm
	// name; a process sets its own comm, so a name is accepted only for a
	// record without exe, and the rule reports how many records it let pass
	// that way.
	HostAllow []string
	// SlurmNodes are nodes the operator declares to be Slurm nodes without a
	// pod inventory. Checks that need the inventory do not apply to them and
	// are reported as not applicable. This is never inferred from the data:
	// a node that merely sends no inventory may have a failed or stopped
	// agent.
	SlurmNodes []string
	// GPUIndexNodes are nodes on which the operator says that Slurm GPU index
	// N is the device /dev/nvidiaN and DCGM GPU N. Slurm numbers GPUs by PCI
	// bus (or by gres.conf), the kernel numbers devices on its own, so this is
	// not assumed. It matters only with scontrol input.
	GPUIndexNodes []string
	// GPUConstrainedNodes are nodes on which the operator says that Slurm
	// runs with ConstrainDevices=yes, so a job can only open the GPUs it was
	// given. Elsewhere a program may open every GPU, and what a job holds is
	// not compared with what it was given. It matters only with scontrol
	// input.
	GPUConstrainedNodes []string
	// Exemptions are platform pods that hold a GPU without a request.
	Exemptions []anomaly.Exemption
	// PlatformNamespaces are declared platform namespaces, as for anomaly: a
	// GPU process of a DaemonSet pod there is no XLR-001 evidence. The pod is
	// noted. GPU usage attributed to it still counts.
	PlatformNamespaces []string

	// XLR-002.
	SteadyWindow    time.Duration // length of the utilization window
	SteadyMinUtil   float64       // mean utilization the window must reach
	SteadyMaxStdDev float64       // largest standard deviation still called steady
	BeaconMinFlows  int           // flows to one external peer before regularity is judged
	BeaconMaxBytes  int64         // largest flow still called small
	BeaconMaxCV     float64       // largest coefficient of variation of the gaps between flows
	ProcSettle      time.Duration // processes seen this soon after the first one are the pod's own
	ProcMinSpan     time.Duration // a later process must stay this long to count: mining is sustained
	KnownPeers      []string      // expected peers ("address" or "address:port"), such as a metrics sink or a storage server
	MinerNames      []string      // comm names of well-known miners, lower case

	// XLR-003.
	OutflowWindow time.Duration // sliding window for outbound volume
	OutflowBytes  int64         // bytes to outside the cluster in one window
	IdleUtil      float64       // mean utilization below this is an idle GPU
	NewPeerAge    time.Duration // a destination first seen this soon before the transfer is new

	// XLR-004.
	PlatformTenants []string // tenants that may talk to every tenant (monitoring, ingress)
	CrossMinFlows   int      // fewer flows than this, and fewer bytes than CrossMinBytes, is a single contact
	CrossMinBytes   int64

	// XLR-005.
	GapMin         time.Duration // a gap is at least this long
	GapFactor      float64       // and at least this many collection intervals
	MismatchRounds int           // rounds two layers must disagree before it is reported

	// Only, when set, names the rules to run. Follow mode judges a few of
	// them; the others are not listed in the report at all.
	Only []string

	// Lists are the operator's own lists. Nil means none. Their pool and
	// process entries only ever add evidence or findings to XLR-002. With GPU
	// shares in them, XLR-006 runs.
	Lists *lists.Lists

	// XLR-007, which reads the login and job events of Dataset.LoadEvents.
	// History keeps what is learned about each user; Analyze adds to it.
	// Nil means that only the events of this run are the history.
	History      *baseline.Store
	KnownSources []KnownSource
	// LoginDomains are removed, with their "@", from the end of login names,
	// where the logins spell a user otherwise than the jobs do.
	LoginDomains []string
}

// DefaultConfig returns the defaults documented in docs/CORRELATE.md. They are
// starting values: none was tuned on a real cluster.
func DefaultConfig() Config {
	return Config{
		Skew:            30 * time.Second,
		MinUtil:         1,
		MinFBMiB:        1,
		MinRounds:       3,
		Exemptions:      anomaly.DefaultExemptions(),
		SteadyWindow:    30 * time.Minute,
		SteadyMinUtil:   70,
		SteadyMaxStdDev: 2,
		BeaconMinFlows:  8,
		BeaconMaxBytes:  1 << 20,
		BeaconMaxCV:     0.25,
		ProcSettle:      10 * time.Minute,
		ProcMinSpan:     15 * time.Minute,
		MinerNames:      []string{"xmrig", "ethminer", "t-rex", "lolminer", "nbminer", "gminer", "phoenixminer", "teamredminer", "cgminer", "bfgminer"},
		OutflowWindow:   time.Hour,
		OutflowBytes:    5 << 30,
		IdleUtil:        5,
		NewPeerAge:      time.Hour,
		CrossMinFlows:   3,
		CrossMinBytes:   64 << 10,
		GapMin:          3 * time.Minute,
		GapFactor:       4,
		MismatchRounds:  5,
	}
}

// Validate rejects settings the rules cannot work with.
func (c Config) Validate() error {
	switch {
	case c.Skew < 0 || c.Skew > time.Hour:
		return fmt.Errorf("skew must be between 0 and 1h (got %s)", c.Skew)
	case c.MinRounds < 1:
		return fmt.Errorf("min rounds must be at least 1 (got %d)", c.MinRounds)
	case c.SteadyWindow <= 0 || c.OutflowWindow <= 0:
		return fmt.Errorf("windows must be longer than 0")
	case c.OutflowBytes < 1:
		return fmt.Errorf("outflow bytes must be at least 1 (got %d)", c.OutflowBytes)
	case c.GapMin <= 0 || !(c.GapFactor > 0):
		return fmt.Errorf("gap settings must be greater than 0")
	case c.BeaconMinFlows < 3:
		return fmt.Errorf("beacon flows must be at least 3 (got %d)", c.BeaconMinFlows)
	case c.MismatchRounds < 1:
		return fmt.Errorf("mismatch rounds must be at least 1 (got %d)", c.MismatchRounds)
	}
	return nil
}

// ruleOut is what a rule returns.
type ruleOut struct {
	findings []Finding
	notes    []string // for the reader's information
	na       []string // checks that do not apply, by the operator's declaration
	unjudged []string // records the rule could not judge: each one makes the rule degraded
	// platformPods are the declared platform pods that were left out.
	platformPods []anomaly.PlatformPod
	flat         []Finding // said in a note, not found
}

// ruleDef describes one rule: what it needs and how to run it.
type ruleDef struct {
	id, scenario, title string
	uses                []Layer // every layer the rule reads
	// avail returns the rule state for the layers that are present, with a
	// reason when the rule is degraded or cannot run.
	avail func(has func(Layer) bool) (status, reason string)
	run   func(ix *index) ruleOut
	// optional: when the rule is not evaluated, the report is not incomplete
	// for that alone.
	optional bool
	// rdma says why the RDMA input cannot serve the rule, or "".
	rdma func(*rdmaData) string
}

func missing(has func(Layer) bool, ls ...Layer) []string {
	var out []string
	for _, l := range ls {
		if !has(l) {
			out = append(out, string(l))
		}
	}
	return out
}

var ruleDefs = []ruleDef{
	{
		id: IDOutsideJob, scenario: "S3", title: "GPU use without a matching allocation",
		uses: []Layer{Scheduler, GPU, Host},
		avail: func(has func(Layer) bool) (string, string) {
			if !has(Scheduler) {
				return StatusNotEvaluated, "needs the scheduler layer to know what was allocated"
			}
			if !has(GPU) && !has(Host) {
				return StatusNotEvaluated, "needs the gpu or the host layer to see GPU use"
			}
			if m := missing(has, GPU, Host); len(m) > 0 {
				return StatusDegraded, "no " + m[0] + " layer, so findings cannot rate above medium"
			}
			return StatusEvaluated, ""
		},
		run: ruleOutsideJob,
	},
	{
		id: IDHiddenMiner, scenario: "S2", title: "Signs of hidden mining in a workload",
		uses: []Layer{Scheduler, GPU, Network, Host},
		avail: func(has func(Layer) bool) (string, string) {
			m := missing(has, GPU, Network, Host)
			switch len(m) {
			case 3:
				return StatusNotEvaluated, "needs at least one of the gpu, network and host layers"
			case 0:
				return StatusEvaluated, ""
			}
			return StatusDegraded, "no " + strings.Join(m, " or ") + " layer, so fewer signals can corroborate each other"
		},
		run: ruleHiddenMiner,
	},
	{
		id: IDOutflow, scenario: "S4", title: "Large outbound data volume",
		uses: []Layer{Scheduler, GPU, Network, Host},
		avail: func(has func(Layer) bool) (string, string) {
			if !has(Network) {
				return StatusNotEvaluated, "needs the network layer"
			}
			if m := missing(has, Scheduler, GPU, Host); len(m) > 0 {
				return StatusDegraded, "no " + strings.Join(m, " or ") + " layer to corroborate the transfer"
			}
			return StatusEvaluated, ""
		},
		run: ruleOutflow,
	},
	{
		id: IDCrossTenant, scenario: "S5", title: "Traffic between jobs of unrelated tenants",
		uses: []Layer{Scheduler, Network},
		avail: func(has func(Layer) bool) (string, string) {
			if m := missing(has, Scheduler, Network); len(m) > 0 {
				return StatusNotEvaluated, "needs the " + strings.Join(m, " and the ") + " layer"
			}
			return StatusEvaluated, ""
		},
		run: ruleCrossTenant,
	},
	{
		id: IDTelemetry, scenario: "S7", title: "Telemetry stopped or contradicts another layer",
		uses: []Layer{Scheduler, GPU, Network, Host},
		avail: func(has func(Layer) bool) (string, string) {
			if !has(GPU) && !has(Host) && !has(Scheduler) {
				return StatusNotEvaluated, "needs agent telemetry (pod inventory, gpu or host records)"
			}
			if m := missing(has, Scheduler, GPU, Network, Host); len(m) > 0 {
				return StatusDegraded, "no " + strings.Join(m, " or ") + " layer, so some checks did not run"
			}
			return StatusEvaluated, ""
		},
		run: ruleTelemetry,
	},
}

// RuleInfo describes a rule for listings.
type RuleInfo struct{ ID, Scenario, Title string }

// Rules lists the rules in id order.
func Rules() []RuleInfo {
	var out []RuleInfo
	for _, d := range slices.Concat(ruleDefs, []ruleDef{shareRule, accountRule(&Dataset{})}, rdmaRules, []ruleDef{cpuRule, heartbeatRule(&Dataset{})}) {
		out = append(out, RuleInfo{d.id, d.scenario, d.title})
	}
	return out
}

// Analyze runs every rule whose layers are present. cfg should come from
// DefaultConfig; zero values are not filled in.
func Analyze(ds *Dataset, cfg Config) Report {
	rep := Report{SchemaVersion: SchemaVersion, SkewSeconds: cfg.Skew.Seconds(), Findings: []Finding{}}
	state := map[Layer]LayerStatus{}
	var check metricsCheck
	for _, l := range Layers {
		st := ds.Status(l)
		if l == Scheduler && !ds.removed[l] {
			check = ds.checkMetrics(cfg.Skew)
			check.apply(&st)
		}
		if l == Network && !ds.removed[l] {
			if n := ds.unlistedNames(cfg); n > 0 {
				st.Notes = append(st.Notes, fmt.Sprintf("%d DNS name(s) on none of your lists were counted and not kept", n))
			}
		}
		state[l] = st
		rep.Layers = append(rep.Layers, st)
	}
	has := func(l Layer) bool { return state[l].Status == LayerPresent || state[l].Status == LayerDegraded }
	ix := newIndex(ds, cfg, has)
	for _, u := range ds.Usage {
		if x := u.Usage; u.Pod == "" && u.PodUID == "" && u.JobID == "" &&
			(x.CPULimitCores == nil && x.CPUCores >= 1 || x.CPULimitCores != nil && x.CPUCores >= cpuPinnedShare**x.CPULimitCores) {
			ix.staticBusy++
		}
	}
	if check.missing {
		ix.exportGap = check.gap
	}
	defs := ruleDefs
	if cfg.Lists != nil && len(cfg.Lists.Shares()) > 0 {
		defs = append(slices.Clip(defs), shareRule)
	}
	logins := slices.ContainsFunc(ds.Events, func(r AccountRecord) bool { return r.Kind == events.KindLogin })
	options := cfg.History != nil || len(cfg.KnownSources) > 0 || len(cfg.LoginDomains) > 0
	if ds.askAccounts || ds.accountsGap != "" || logins || options || ds.loginSource || ds.collected {
		defs = append(slices.Clip(defs), accountRule(ds))
	}
	if ds.given["rdma"] {
		defs = append(slices.Clip(defs), rdmaRules...)
	}
	if ds.askCPU || len(ds.Usage) > 0 || ds.collected {
		defs = append(slices.Clip(defs), cpuRule)
	}
	defs = append(slices.Clip(defs), heartbeatRule(ds))
	// One --events flag feeds XLR-007, with logins and jobs, and XLR-030, with
	// records of a node. A file for one of them does not ask for the other.
	// Job records and the options of XLR-007 serve only that rule, so any of
	// them asks for it.
	noAccounts := len(ds.Events) == 0 && cfg.History == nil && len(cfg.KnownSources) == 0 && len(cfg.LoginDomains) == 0
	// With logins and jobs alone nobody asked for the rules that read the
	// layers either.
	accountsOnly := ds.eventNode == 0 && len(ds.Events) > 0
	eventsOnly := accountsOnly && !ds.given["telemetry"] && !ds.given["sacct"] && !ds.given["flows"] && !ds.given["rdma"]
	for _, d := range defs {
		if cfg.Only != nil && !slices.Contains(cfg.Only, d.id) {
			continue
		}
		st := RuleStatus{ID: d.id, Scenario: d.scenario, Title: d.title}
		st.Status, st.Reason = d.avail(has)
		if d.rdma != nil && st.Status != StatusNotEvaluated {
			if r := d.rdma(&ds.rdma); r != "" {
				st.Status, st.Reason = StatusNotEvaluated, r
			}
		}
		if st.Status == StatusNotEvaluated && d.rdma != nil {
			rep.Rules = append(rep.Rules, st)
			continue
		}
		// Some rules need more of a layer than that it is there.
		switch {
		case st.Status == StatusNotEvaluated:
		case d.id == IDOutflow && noByteCounts(ix.flows):
			st.Status, st.Reason = StatusNotEvaluated, "needs byte counts, and no flow record says what was sent"
		case d.id == IDCPUMiner && len(ds.Usage) == 0:
			st.Status, st.Reason = StatusNotEvaluated, "needs CPU use records (gpuwarden events --from node), and --events held none"
		}
		if st.Status == StatusNotEvaluated {
			st.optional = d.optional || eventsOnly && d.id != IDNewSource
			if ds.badEvents == "" {
				st.optional = st.optional || d.id == IDCPUMiner && accountsOnly || d.id == IDNewSource && noAccounts && ds.eventNode > 0
			}
			var why []string
			for _, l := range Layers {
				if s := state[l]; !has(l) {
					why = append(why, fmt.Sprintf("%s is %s", l, s.Status))
				}
			}
			if len(why) > 0 {
				st.Reason += " (" + strings.Join(why, ", ") + ")"
			}
			// A collection that does not collect what a rule reads says so,
			// and nothing more.
			switch {
			case !ds.collected:
			case d.id == IDNewSource && ds.loginSource:
				st.optional = false
			case d.id == IDNewSource && !ds.askAccounts && !logins && !options:
				st.optional, st.Reason = true, "this collection has no login source"
			case d.id == IDCPUMiner && !ds.askCPU && len(ds.Usage) == 0 && ds.nodeSource:
				st.optional, st.Reason = true, "this collection has no CPU records: its node source gave none"
			case d.id == IDCPUMiner && !ds.askCPU && len(ds.Usage) == 0:
				st.optional, st.Reason = true, "this collection has no node source"
			}
			if d.id == IDNewSource && ds.accountsGap != "" {
				st.optional, st.Reason = false, st.Reason+"; "+ds.accountsGap
			}
			rep.Rules = append(rep.Rules, st)
			continue
		}
		out := d.run(ix)
		for _, f := range out.flat {
			f.ID, f.Scenario, f.Title = d.id, d.scenario, d.title
			rate(&f)
			rep.flatJobLoads = append(rep.flatJobLoads, f)
		}
		fs := out.findings
		for i := range fs {
			fs[i].ID, fs[i].Scenario, fs[i].Title = d.id, d.scenario, d.title
			rate(&fs[i])
		}
		// The rule ran. It is evaluated only if every layer it reads was
		// read in full, the layers cover the same nodes and time, and it
		// could judge every record.
		why := []string{}
		if st.Reason != "" {
			why = append(why, st.Reason)
		}
		for _, l := range d.uses {
			if s := state[l]; s.Status == LayerDegraded {
				why = append(why, fmt.Sprintf("the %s layer is degraded (%s)", l, s.Reason))
			}
		}
		if d.id == IDNewSource && ds.accountsGap != "" {
			why = append(why, ds.accountsGap)
		}
		why = append(why, ix.coverage(d.uses)...)
		why = append(why, out.unjudged...)
		if len(why) > 0 {
			st.Status, st.Reason = StatusDegraded, strings.Join(why, "; ")
		}
		if note := ix.staticNote(); note != "" && slices.Contains(d.uses, Network) {
			out.notes = append(out.notes, note)
		}
		st.Findings, st.Notes, st.NotApplicable = len(fs), out.notes, out.na
		st.DeclaredPlatformPods = out.platformPods
		rep.Rules = append(rep.Rules, st)
		rep.Findings = append(rep.Findings, fs...)
	}
	corroborate(ix, rep.Findings, cfg.Skew)
	ix.noteSharedLoad(rep.Findings)
	if h := ix.platformHint(); h != "" {
		rep.Hints = append(rep.Hints, h)
	}
	ix.hideNames(&rep)
	sort.SliceStable(rep.Findings, func(i, j int) bool {
		a, b := rep.Findings[i], rep.Findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		if !a.Window.Start.Equal(b.Window.Start) {
			return a.Window.Start.Before(b.Window.Start)
		}
		return entityKey(a.Entities) < entityKey(b.Entities)
	})
	return rep
}

func entityKey(e Entities) string {
	return strings.Join([]string{e.Node, e.Namespace, e.Pod, e.Job, e.Process, e.Peer, e.PeerJob, e.GPU, e.Device, e.Counter, e.PodUID, strconv.Itoa(e.UnlistedNames), e.User}, "\x00")
}

const thinNote = "the evidence is thin, so the severity is capped at low"

// rate sets severity and confidence from the number of layers that contribute
// evidence: one layer is low, two are medium, three or more are high. Thin
// evidence is capped at low, and a join that was not unique lowers the
// confidence.
func rate(f *Finding) {
	seen := map[Layer]bool{}
	uncounted := false
	for _, e := range f.Evidence {
		if e.uncounted {
			uncounted = true
			continue
		}
		if !e.beside {
			seen[e.Layer] = true
		}
	}
	if uncounted {
		f.Notes = append(f.Notes, "the listed name is an interpreter, which ordinary training also runs, so it does not count toward the severity")
	}
	switch n := len(seen); {
	case n >= 3:
		f.Severity, f.Confidence = anomaly.High, 0.85
	case n == 2:
		f.Severity, f.Confidence = anomaly.Medium, 0.6
	default:
		f.Severity, f.Confidence = anomaly.Low, 0.3
	}
	if f.daemonsOnly && f.Severity == anomaly.High {
		f.Severity, f.Confidence = anomaly.Medium, 0.6
	}
	if f.thin {
		if f.Severity != anomaly.Low {
			f.Notes = append(f.Notes, thinNote)
		}
		f.Severity = anomaly.Low
		f.Confidence = min(f.Confidence, 0.4)
	}
	if f.ambiguous {
		f.Confidence -= 0.1
	}
	// Without a listed flow, the regular ones are the whole network layer. A
	// finding about a node has no GPU layer, so only the processes remain.
	if f.besideRegular && !f.flows && f.Severity == anomaly.Medium {
		f.Notes = append(f.Notes, "the severity is medium only because of the regular flows, which are not attributed; without them it would be low")
	}
	sort.SliceStable(f.Evidence, func(i, j int) bool { return layerOrder(f.Evidence[i].Layer) < layerOrder(f.Evidence[j].Layer) })
}

func layerOrder(l Layer) int {
	for i, x := range Layers {
		if x == l {
			return i
		}
	}
	return len(Layers)
}
