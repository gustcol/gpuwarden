// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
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
}

// Agent collects telemetry for one node.
type Agent struct {
	cfg     Config
	Metrics *Metrics
	mu      sync.Mutex // serializes writes to Out
	w       *Writer
	// dcgmMissing is the metric the last DCGM scrape lacked, "" for none.
	dcgmMissing string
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
	if cfg.Out != nil {
		a.w = NewWriter(cfg.Out)
	}
	return a
}

// Collect runs one collection round and returns the records. A source that
// fails is logged and counted in the metrics; the other sources still report.
// The error is non-nil only when every enabled source failed.
func (a *Agent) Collect(ctx context.Context) ([]Record, error) {
	now := a.cfg.Now().UTC().Truncate(time.Second)
	base := Record{SchemaVersion: SchemaVersion, Time: now, Node: a.cfg.Node}
	var recs []Record
	enabled, failed := 0, 0

	byUID := map[string]PodInfo{}
	byName := map[[2]string]PodInfo{}
	if a.cfg.Pods != nil {
		enabled++
		pods, err := a.cfg.Pods.Pods(ctx)
		if err != nil {
			failed++
			a.fail(SourceKube, err)
		} else {
			sort.Slice(pods, func(i, j int) bool {
				if pods[i].Namespace != pods[j].Namespace {
					return pods[i].Namespace < pods[j].Namespace
				}
				return pods[i].Name < pods[j].Name
			})
			for _, p := range pods {
				byUID[p.UID] = p
				byName[[2]string{p.Namespace, p.Name}] = p
				r := base
				r.Type, r.Source = TypePod, SourceKube
				r.Namespace, r.Pod, r.PodUID = p.Namespace, p.Name, p.UID
				r.GPURequest = ip(p.GPURequest)
				r.OwnerKind = p.OwnerKind
				r.UnresolvedClaims = p.UnresolvedClaims
				recs = append(recs, r)
			}
		}
	}

	if a.cfg.DCGMURL != "" {
		enabled++
		sc, err := FetchDCGM(ctx, a.cfg.Client, a.cfg.DCGMURL)
		if err == nil || errors.Is(err, ErrNoGPUMetrics) {
			a.dcgmCoverage(sc)
		}
		if err != nil {
			failed++
			a.fail(SourceDCGM, err)
		} else {
			for _, u := range sc.Usage {
				r := base
				r.Type, r.Source = TypeGPUUsage, SourceDCGM
				r.Namespace, r.Pod, r.Container = u.Namespace, u.Pod, u.Container
				r.GPU, r.GPUUUID = u.GPU, u.UUID
				r.FBUsedMiB, r.GPUUtilPercent = u.FBUsedMiB, u.UtilPercent
				if p, ok := byName[[2]string{u.Namespace, u.Pod}]; ok {
					r.PodUID = p.UID
				}
				recs = append(recs, r)
			}
		}
	}

	if a.cfg.HostPID {
		enabled++
		scan, err := ScanProc(a.cfg.ProcRoot)
		if err != nil {
			failed++
			a.fail(SourceProc, err)
		} else {
			a.Metrics.SetGauge("gpuwarden_agent_proc_unreadable_processes", float64(scan.Unreadable))
			a.Metrics.SetGauge("gpuwarden_agent_proc_scanned_processes", float64(scan.Scanned))
			for _, h := range scan.Hits {
				r := base
				r.Type, r.Source = TypeGPUProcess, SourceProc
				r.PID = ip(h.PID)
				r.Devices = h.Devices
				r.PodUID, r.ContainerID = h.PodUID, h.ContainerID
				r.Match, r.Cgroup, r.Comm, r.Exe = h.Match, h.Cgroup, h.Comm, h.Exe
				if p, ok := byUID[h.PodUID]; ok && h.PodUID != "" {
					r.Namespace, r.Pod = p.Namespace, p.Name
				}
				recs = append(recs, r)
			}
		}
	}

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

// dcgmCoverage reports how much of what the agent reads the exporter served.
// A missing metric is logged when it changes, not on every round. A scrape
// with neither metric is a source error, logged by the caller.
func (a *Agent) dcgmCoverage(sc DCGMScrape) {
	missing, count := "", 0
	if !sc.HasFB {
		missing, count = "GPU memory", count+1
	}
	if !sc.HasUtil {
		missing, count = "GPU utilization", count+1
	}
	a.Metrics.SetGauge("gpuwarden_agent_dcgm_unattributed_samples", float64(sc.Unattributed))
	a.Metrics.SetGauge("gpuwarden_agent_dcgm_invalid_samples", float64(sc.Invalid))
	a.Metrics.SetGauge("gpuwarden_agent_dcgm_missing_metrics", float64(count))
	if count != 1 {
		missing = ""
	}
	if missing != "" && missing != a.dcgmMissing {
		a.cfg.Logf("source %s: the exporter served no usable %s metric, so it is left out of the records; this is not zero use", SourceDCGM, missing)
	}
	a.dcgmMissing = missing
}

func (a *Agent) fail(source string, err error) {
	a.Metrics.Inc("gpuwarden_agent_source_errors_total", map[string]string{"source": source})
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
