// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// Config configures an Agent. Empty optional fields turn that source off.
type Config struct {
	Node     string
	Interval time.Duration
	DCGMURL  string    // DCGM exporter /metrics URL
	HostPID  bool      // scan ProcRoot for processes holding /dev/nvidia*
	ProcRoot string    // default /proc
	Pods     PodSource // pods on this node (needed for gpuRequest and for cgroup to pod mapping)
	Out      io.Writer // JSON lines
	Client   *http.Client
	Now      func() time.Time
	Logf     func(format string, args ...any)
	Version  string // agent version, written in every heartbeat
	// SlurmNode says that the node is not in Kubernetes: the use of a GPU
	// that no pod is named for is recorded as use of that GPU.
	SlurmNode bool
}

// maxJobStates bounds the source_state records of Slurm jobs in a round.
const maxJobStates = 256

// readTime is now, for the records of a Slurm node.
func (a *Agent) readTime() *time.Time {
	t := a.cfg.Now().UTC().Truncate(time.Millisecond)
	return &t
}

// Agent collects telemetry for one node.
type Agent struct {
	cfg     Config
	Metrics *Metrics
	mu      sync.Mutex // serializes writes to Out
	w       *Writer
	// dcgmLacked is what the last DCGM scrape lacked, "" for nothing or for a
	// scrape that failed for another reason.
	dcgmLacked string
	scan       ScanOptions // replaced in tests
	turn       int         // rounds scanned
	blindSaid  bool        // the refused processes were logged
	budgetSaid bool        // the processes left out by the budget were logged
	// nodeNotice is the last notice of the pod source, see KubePods.
	nodeNotice string
	beat       events.Heartbeat // Seq is that of the last round
	heartbeat  Record           // of the last round
}

// NewAgent returns an Agent.
func NewAgent(cfg Config) *Agent {
	if cfg.ProcRoot == "" {
		cfg.ProcRoot = "/proc"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	a := &Agent{cfg: cfg, Metrics: NewMetrics()}
	a.beat = events.Heartbeat{AgentVersion: cfg.Version, ConfigHash: configHash(cfg), BootID: bootID(cfg.ProcRoot), RunID: runID(cfg.Now()), IntervalSeconds: cfg.Interval.Seconds()}
	if cfg.Out != nil {
		a.w = NewWriter(cfg.Out)
	}
	return a
}

// reportWaiting gives a pod that had not started its GPU request, and marks its
// claims as unresolved, when this round attributes GPU use to it: the pod list
// may be a moment older than the reading. It changes recs in place.
func reportWaiting(recs []Record, byName map[[2]string]PodInfo, sources map[string]string) {
	used := map[[2]string]bool{}
	for _, r := range recs {
		if r.Type == TypeGPUProcess || r.Type == TypeGPUUsage {
			used[[2]string{r.Namespace, r.Pod}] = true
		}
	}
	for i := range recs {
		key := [2]string{recs[i].Namespace, recs[i].Pod}
		if recs[i].Type != TypePod || !used[key] {
			continue
		}
		p := byName[key]
		if p.WaitingGPUs > 0 {
			recs[i].GPURequest = ip(p.GPURequest + p.WaitingGPUs)
		}
		if p.WaitingClaims > 0 {
			recs[i].UnresolvedClaims += p.WaitingClaims
			sources[SourceKube] = StatePartial
		}
	}
}

// Collect runs one collection round and returns the records. The heartbeat of
// the round is not among them: Run writes it after them. A source that
// fails is logged and counted in the metrics; the other sources still report.
// The error is non-nil only when every enabled source failed.
func (a *Agent) Collect(ctx context.Context) ([]Record, error) {
	now := a.cfg.Now().UTC().Truncate(time.Second)
	base := Record{SchemaVersion: SchemaVersion, Time: now, Node: a.cfg.Node}
	var recs []Record
	enabled, failed := 0, 0
	sources := map[string]string{SourceKube: StateOff, SourceDCGM: StateOff, SourceProc: StateOff}

	byUID := map[string]PodInfo{}
	byName := map[[2]string]PodInfo{}
	if a.cfg.Pods != nil {
		enabled++
		sources[SourceKube] = StateOK
		pods, err := a.cfg.Pods.Pods(ctx)
		if n, ok := a.cfg.Pods.(interface{ NodeNotice() string }); ok && n.NodeNotice() != a.nodeNotice {
			a.nodeNotice = n.NodeNotice()
			if a.nodeNotice != "" {
				a.cfg.Logf("%s", a.nodeNotice)
			}
		}
		if err != nil {
			failed++
			sources[SourceKube] = StateError
			a.fail(SourceKube, err)
			// A round cut off by a shutdown says nothing about the sources.
			if ctx.Err() == nil {
				state := base
				state.Type, state.Source, state.State, state.PodListCut = TypeSourceState, SourceKube, StateError, true
				recs = append(recs, state)
			}
		} else {
			if n, ok := a.cfg.Pods.(interface{ ClaimNotice() string }); ok && n.ClaimNotice() != "" && ctx.Err() == nil {
				sources[SourceKube] = StatePartial
				a.fail(SourceKube, errors.New(n.ClaimNotice()))
				// Says in the records that this round's inventory is not to
				// be taken as complete.
				state := base
				state.Type, state.Source, state.State = TypeSourceState, SourceKube, StatePartial
				cut, ok := a.cfg.Pods.(interface{ PodListCut() bool })
				state.PodListCut = ok && cut.PodListCut()
				recs = append(recs, state)
			}
			sort.Slice(pods, func(i, j int) bool {
				if pods[i].Namespace != pods[j].Namespace {
					return pods[i].Namespace < pods[j].Namespace
				}
				return pods[i].Name < pods[j].Name
			})
			for _, p := range pods {
				if p.UnresolvedClaims > 0 {
					sources[SourceKube] = StatePartial
				}
				byUID[p.UID] = p
				byName[[2]string{p.Namespace, p.Name}] = p
				r := base
				r.Type, r.Source = TypePod, SourceKube
				r.Namespace, r.Pod, r.PodUID = p.Namespace, p.Name, p.UID
				r.GPURequest = ip(p.GPURequest)
				r.OwnerKind = p.OwnerKind
				r.UnresolvedClaims = p.UnresolvedClaims
				r.LostClaims = p.LostClaims
				r.PodNotRead, r.LargeClaims, r.UnreadClaims = p.NotRead, p.LargeClaims, p.UnreadClaims
				recs = append(recs, r)
			}
		}
	}

	dcgmRead := false
	if a.cfg.DCGMURL != "" {
		enabled++
		dcgmAt := a.readTime()
		sc, err := FetchDCGM(ctx, a.cfg.Client, a.cfg.DCGMURL)
		a.dcgmCoverage(sc, err)
		switch {
		case err != nil:
			sources[SourceDCGM] = StateError
		case !sc.HasFB || !sc.HasUtil || sc.Invalid > 0 || sc.Malformed > 0:
			sources[SourceDCGM] = StatePartial
		default:
			sources[SourceDCGM] = StateOK
		}
		// A fault counts also when the scrape held no usage metric.
		for _, x := range sc.Xids {
			r := base
			r.Type, r.Source = TypeGPUXid, SourceDCGM
			r.Namespace, r.Pod = x.Namespace, x.Pod
			r.GPU, r.GPUInstance, r.GPUUUID, r.Xid = x.GPU, x.Instance, x.UUID, ip(x.Code)
			r.GPUComputeInstance = x.ComputeInstance
			if p, ok := byName[[2]string{x.Namespace, x.Pod}]; ok {
				r.PodUID = p.UID
			}
			recs = append(recs, r)
		}
		if err != nil {
			failed++
		} else {
			dcgmRead = true
			for _, u := range sc.Usage {
				r := base
				r.Type, r.Source = TypeGPUUsage, SourceDCGM
				r.Namespace, r.Pod, r.Container = u.Namespace, u.Pod, u.Container
				r.GPU, r.GPUUUID = u.GPU, u.UUID
				r.FBUsedMiB, r.GPUUtilPercent, r.ZeroUnknown = u.FBUsedMiB, u.UtilPercent, u.ZeroUnknown
				if p, ok := byName[[2]string{u.Namespace, u.Pod}]; ok {
					r.PodUID = p.UID
				}
				recs = append(recs, r)
			}
			if a.cfg.SlurmNode {
				read := base
				read.ReadTime = dcgmAt
				recs = append(recs, a.gpuUsage(read, sc.Unowned)...)
			}
		}
	}

	if a.cfg.HostPID {
		enabled++
		state := base
		state.Type, state.Source, state.State = TypeSourceState, SourceProc, StateError
		start := time.Now()
		opt := a.scan
		opt.Turn = a.turn
		a.turn++
		opt.Slurm = a.cfg.SlurmNode
		var procAt *time.Time
		if a.cfg.SlurmNode {
			procAt = a.readTime()
		}
		scan, err := ScanProcWith(a.cfg.ProcRoot, opt)
		sources[SourceProc] = StateOK
		switch {
		case err != nil:
			sources[SourceProc] = StateError
		case scan.Unreadable > 0:
			sources[SourceProc] = StatePartial
		}
		if err != nil {
			failed++
			a.fail(SourceProc, err)
			recs = append(recs, state)
		} else {
			a.Metrics.SetGauge("gpuwarden_agent_proc_scan_seconds", time.Since(start).Seconds())
			a.Metrics.SetGauge("gpuwarden_agent_proc_unreadable_processes", float64(scan.Unreadable))
			a.Metrics.SetGauge("gpuwarden_agent_proc_budget_skipped_processes", float64(scan.Skipped))
			a.Metrics.SetGauge("gpuwarden_agent_proc_scanned_processes", float64(scan.Scanned))
			if n := scan.Unreadable - scan.Skipped; n > 0 && !a.blindSaid {
				a.blindSaid = true
				a.cfg.Logf("source %s: %d of %d processes could not be read, so the host view is incomplete: %s", SourceProc, n, scan.Scanned, a.blindReason())
			}
			if scan.Skipped > 0 && !a.budgetSaid {
				a.budgetSaid = true
				a.cfg.Logf("source %s: %d processes did not fit in the time budget, so the host view is incomplete", SourceProc, scan.Skipped)
			}
			if scan.Unreadable > 0 {
				r := state
				r.UnreadableProcesses, r.HostMountNS = scan.Unreadable, scan.HostMountNS
				jobs := slices.Sorted(maps.Keys(scan.UnreadableJobs))
				r.UnreadableJobsOmitted = max(0, len(jobs)-maxJobStates)
				recs = append(recs, r)
				for _, job := range jobs[:min(len(jobs), maxJobStates)] {
					r := state
					r.SlurmJob, r.UnreadableProcesses = job, scan.UnreadableJobs[job]
					recs = append(recs, r)
				}
				for _, uid := range slices.Sorted(maps.Keys(scan.UnreadablePods)) {
					r := state
					r.PodUID, r.UnreadableProcesses = uid, scan.UnreadablePods[uid]
					if p, ok := byUID[uid]; ok {
						r.Namespace, r.Pod = p.Namespace, p.Name
					}
					recs = append(recs, r)
				}
			}
			for _, h := range scan.Hits {
				r := base
				r.Type, r.Source = TypeGPUProcess, SourceProc
				r.PID = ip(h.PID)
				r.Devices = h.Devices
				r.PodUID, r.ContainerID = h.PodUID, h.ContainerID
				r.Match, r.Cgroup, r.Comm, r.Exe = h.Match, h.Cgroup, h.Comm, h.Exe
				r.ExeVerified, r.ExeMismatch = h.ExeVerified, h.ExeMismatch
				r.SlurmJob, r.GPUMinors, r.CapMinors = h.SlurmJob, h.GPUMinors, h.CapMinors
				r.SlurmStep, r.SlurmReason = h.SlurmStep, h.SlurmReason
				r.ProcessStart, r.ReadTime = h.Start, procAt
				r.UID, r.MountNS, r.SystemdUnit = h.UID, h.MountNS, h.SystemdUnit
				if p, ok := byUID[h.PodUID]; ok && h.PodUID != "" {
					r.Namespace, r.Pod = p.Namespace, p.Name
				}
				recs = append(recs, r)
			}
			// Says that the node was checked. Not alone: a round with
			// nothing else must not look like one with records.
			if scan.Unreadable == 0 && len(recs) > 0 {
				state.State, state.HostMountNS = StateOK, scan.HostMountNS
				recs = append(recs, state)
			}
		}
	}

	// Says that the exporter was read: a GPU the round does not name had no
	// pod and no Xid value then. Like the proc state, not alone in a round.
	if dcgmRead && len(recs) > 0 {
		state := base
		state.Type, state.Source, state.State = TypeSourceState, SourceDCGM, StateOK
		recs = append(recs, state)
	}

	// Both GPU sources were read by now.
	reportWaiting(recs, byName, sources)

	// Kept apart from recs: a round with nothing to report has a heartbeat
	// and no records.
	a.beat.Seq++
	beat := a.beat
	beat.Sources = sources
	hb := base
	hb.Type, hb.Source, hb.Heartbeat = TypeHeartbeat, SourceAgent, &beat
	a.heartbeat = hb

	a.Metrics.Inc("gpuwarden_agent_collections_total", nil)
	a.Metrics.SetGauge("gpuwarden_agent_last_collection_timestamp_seconds", float64(now.Unix()))
	for _, r := range recs {
		a.Metrics.Inc("gpuwarden_agent_records_total", map[string]string{"type": r.Type})
	}
	if enabled > 0 && failed == enabled {
		return recs, fmt.Errorf("all %d sources failed", enabled)
	}
	return recs, nil
}

// dcgmCoverage reports how much of what the agent reads the last scrape held,
// and the error if it failed. A failed scrape held nothing. What is missing is
// logged when it changes, not on every round. Other errors are logged as they
// come.
func (a *Agent) dcgmCoverage(sc DCGMScrape, err error) {
	count, lacked := 0, ""
	if !sc.HasFB {
		count, lacked = count+1, "GPU memory"
	}
	if !sc.HasUtil {
		count, lacked = count+1, "GPU utilization"
	}
	a.Metrics.SetGauge("gpuwarden_agent_dcgm_unattributed_samples", float64(sc.Unattributed))
	a.Metrics.SetGauge("gpuwarden_agent_dcgm_invalid_samples", float64(sc.Invalid))
	a.Metrics.SetGauge("gpuwarden_agent_dcgm_missing_metrics", float64(count))
	switch {
	case errors.Is(err, ErrNoGPUMetrics):
		lacked = "both"
	case err != nil:
		lacked = ""
	}
	changed := lacked != a.dcgmLacked
	a.dcgmLacked = lacked
	switch {
	case lacked == "both" && !changed:
		a.countFailure(SourceDCGM)
	case err != nil:
		a.fail(SourceDCGM, err)
	case lacked != "" && changed:
		a.cfg.Logf("source %s: the exporter served no usable %s metric, so it is left out of the records; this is not zero use", SourceDCGM, lacked)
	}
}

// Capability numbers from linux/capability.h.
const capDACOverride, capDACReadSearch, capSysPtrace = 1, 2, 19

// blindReason says which capability is missing to read other users' processes.
func (a *Agent) blindReason() string {
	data, err := readSmall(filepath.Join(a.cfg.ProcRoot, "self", "status"))
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			v, ok := strings.CutPrefix(line, "CapEff:")
			if !ok {
				continue
			}
			eff, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				break
			}
			var missing []string
			if eff&(1<<capDACReadSearch|1<<capDACOverride) == 0 {
				missing = append(missing, "CAP_DAC_READ_SEARCH")
			}
			if eff&(1<<capSysPtrace) == 0 {
				missing = append(missing, "CAP_SYS_PTRACE")
			}
			if len(missing) > 0 {
				return "missing " + strings.Join(missing, " and ")
			}
			return "both capabilities are there, so a security module such as AppArmor or SELinux may be refusing"
		}
	}
	return "reading other users' processes needs CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE"
}

func (a *Agent) countFailure(source string) {
	a.Metrics.Inc("gpuwarden_agent_source_errors_total", map[string]string{"source": source})
}

func (a *Agent) fail(source string, err error) {
	a.countFailure(source)
	a.cfg.Logf("source %s: %v", source, err)
}

// emit writes records to Out, if set.
func (a *Agent) emit(recs []Record) error {
	if a.w == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range recs {
		if err := a.w.Write(r); err != nil {
			return err
		}
	}
	return nil
}

// Run collects every Interval until ctx ends. If once is true it collects a
// single round and returns. A failed round is logged; only a write error to
// Out stops the agent.
func (a *Agent) Run(ctx context.Context, once bool) error {
	for {
		recs, err := a.Collect(ctx)
		if err != nil {
			a.cfg.Logf("collection: %v", err)
		}
		a.heartbeat.Heartbeat.Once = once
		// A round cut off by a shutdown says nothing about the sources, so it
		// gets no heartbeat.
		if ctx.Err() == nil {
			recs = append(recs, a.heartbeat)
			a.Metrics.Inc("gpuwarden_agent_records_total", map[string]string{"type": TypeHeartbeat})
		}
		if werr := a.emit(recs); werr != nil {
			return fmt.Errorf("writing telemetry: %w", werr)
		}
		if once {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(a.cfg.Interval):
		}
	}
}
