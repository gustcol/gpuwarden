// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

var t0 = time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

// world builds small datasets by hand. One tick is one minute.
type world struct {
	recs  []telemetry.Record
	flows []Flow
	sacct []string
	spans []Window // the periods stated for the sacct file
}

func at(tick int) time.Time { return t0.Add(time.Duration(tick) * time.Minute) }

func (w *world) rec(tick int, node, typ, src string) telemetry.Record {
	return telemetry.Record{SchemaVersion: "1", Type: typ, Source: src, Time: at(tick), Node: node}
}

func (w *world) pod(from, to int, node, ns, pod string, gpus int) {
	for t := from; t <= to; t++ {
		r := w.rec(t, node, telemetry.TypePod, telemetry.SourceKube)
		g := gpus
		r.Namespace, r.Pod, r.PodUID, r.GPURequest = ns, pod, "uid-"+ns+"-"+pod, &g
		w.recs = append(w.recs, r)
	}
}

func (w *world) usage(from, to int, node, ns, pod string, util func(t int) float64) {
	for t := from; t <= to; t++ {
		r := w.rec(t, node, telemetry.TypeGPUUsage, telemetry.SourceDCGM)
		u, fb := util(t), 8000.0
		r.Namespace, r.Pod, r.GPU, r.GPUUtilPercent, r.FBUsedMiB = ns, pod, "0", &u, &fb
		w.recs = append(w.recs, r)
	}
}

func (w *world) proc(from, to int, node, ns, pod, comm string) {
	for t := from; t <= to; t++ {
		r := w.rec(t, node, telemetry.TypeGPUProcess, telemetry.SourceProc)
		pid := 4000 + len(comm)
		r.Namespace, r.Pod, r.Comm, r.PID = ns, pod, comm, &pid
		r.Devices = []string{"/dev/nvidia0", "/dev/nvidiactl"}
		r.Cgroup = "kubepods"
		if pod == "" {
			r.Cgroup = "host"
		}
		w.recs = append(w.recs, r)
	}
}

// onGPU moves the usage and the processes of a pod to another GPU.
func (w *world) onGPU(pod string, gpu int) {
	for i := range w.recs {
		switch r := &w.recs[i]; {
		case r.Pod != pod:
		case r.Type == telemetry.TypeGPUUsage:
			r.GPU = strconv.Itoa(gpu)
		case r.Type == telemetry.TypeGPUProcess:
			r.Devices = []string{fmt.Sprintf("/dev/nvidia%d", gpu), "/dev/nvidiactl"}
		}
	}
}

func (w *world) flow(tick int, node, ns, pod string, out int64, mod func(*Flow)) {
	f := Flow{SchemaVersion: "1", Type: "flow", Time: at(tick), Node: node, Namespace: ns, Pod: pod,
		Peer: "203.0.113.9", PeerPort: 443, PeerScope: ScopeExternal, BytesOut: out}
	if mod != nil {
		mod(&f)
	}
	w.flows = append(w.flows, f)
}

func (w *world) job(id, account, nodes string, from, to int) {
	end := "Unknown"
	if to >= 0 {
		end = at(to).Format(sacctTime)
	}
	w.sacct = append(w.sacct, fmt.Sprintf("%s|alice|%s|gpu|COMPLETED|%s|%s|%s|billing=8,cpu=8,gres/gpu=2,node=1",
		id, account, at(from).Format(sacctTime), end, nodes))
}

// ds builds the dataset; layers named in drop are left out.
func (w *world) ds(t *testing.T, drop ...Layer) *Dataset {
	t.Helper()
	d := NewDataset()
	d.AddTelemetry("telemetry.jsonl", w.recs)
	if w.flows != nil {
		d.AddFlows("flows.jsonl", w.flows)
	}
	if w.sacct != nil {
		text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + strings.Join(w.sacct, "\n") + "\n"
		if err := d.AddSacct("sacct.txt", text, time.UTC); err != nil {
			t.Fatal(err)
		}
		for _, s := range w.spans {
			if err := d.StateSacctSpan(s); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, l := range drop {
		d = d.Without(l)
	}
	return d
}

func flat(v float64) func(int) float64 { return func(int) float64 { return v } }

// bumpy is a training-like utilization: high, with a dip every 20 minutes.
func bumpy(t int) float64 {
	if t%20 < 3 {
		return 20
	}
	return 85 + float64(t%7)
}

func run(t *testing.T, d *Dataset) Report {
	t.Helper()
	return Analyze(d, DefaultConfig())
}

func findings(rep Report, id string) []Finding {
	var out []Finding
	for _, f := range rep.Findings {
		if f.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func status(rep Report, id string) RuleStatus {
	for _, s := range rep.Rules {
		if s.ID == id {
			return s
		}
	}
	return RuleStatus{}
}

func layers(f Finding) string {
	var out []string
	for _, e := range f.Evidence {
		out = append(out, string(e.Layer))
	}
	return strings.Join(out, ",")
}

func one(t *testing.T, rep Report, id string) Finding {
	t.Helper()
	fs := findings(rep, id)
	if len(fs) != 1 {
		t.Fatalf("%s: %d findings, want 1: %+v", id, len(fs), fs)
	}
	f := fs[0]
	if f.Window.Start.IsZero() || f.Window.End.Before(f.Window.Start) || f.DetectableAt.IsZero() {
		t.Errorf("%s: bad window or detection time: %+v %v", id, f.Window, f.DetectableAt)
	}
	for _, e := range f.Evidence {
		if e.Reason == "" || len(e.Refs) == 0 {
			t.Errorf("%s: %s evidence without reason or reference: %+v", id, e.Layer, e)
		}
	}
	return f
}

func none(t *testing.T, rep Report, id string) {
	t.Helper()
	if fs := findings(rep, id); len(fs) != 0 {
		t.Errorf("%s: unexpected findings: %+v", id, fs)
	}
	if s := status(rep, id); s.Status == StatusNotEvaluated {
		t.Errorf("%s was not evaluated: %s", id, s.Reason)
	}
}

func notEvaluated(t *testing.T, rep Report, id, wantReason string) {
	t.Helper()
	s := status(rep, id)
	if s.Status != StatusNotEvaluated || !strings.Contains(s.Reason, wantReason) {
		t.Errorf("%s: status %q reason %q, want not_evaluated mentioning %q", id, s.Status, s.Reason, wantReason)
	}
	if fs := findings(rep, id); len(fs) != 0 {
		t.Errorf("%s: findings from a rule that was not evaluated: %+v", id, fs)
	}
	if !rep.Incomplete() {
		t.Error("report with a rule that was not evaluated must be incomplete")
	}
}

// base is a busy, legitimate node: a training pod with its process.
func base() *world {
	w := &world{}
	w.pod(0, 120, "n1", "team-a", "train", 1)
	w.usage(0, 120, "n1", "team-a", "train", bumpy)
	w.proc(0, 120, "n1", "team-a", "train", "python3")
	// Ordinary traffic over the whole time, so the network layer covers it.
	for i := 0; i <= 120; i += 10 {
		w.flow(i, "n1", "team-a", "train", int64(1000+i*37%900), func(f *Flow) { f.Peer = fmt.Sprintf("192.0.2.%d", 100+i) })
	}
	return w
}

// ---- XLR-001 ----

func TestOutsideJobPodWithoutRequest(t *testing.T) {
	w := base()
	w.pod(0, 120, "n1", "team-b", "web", 0)
	w.usage(50, 60, "n1", "team-b", "web", flat(40))
	w.proc(50, 60, "n1", "team-b", "web", "python3")
	f := one(t, run(t, w.ds(t)), IDOutsideJob)
	if f.Severity != anomaly.High || layers(f) != "scheduler,gpu,host" || f.Entities.Pod != "web" {
		t.Errorf("got %s %s %+v", f.Severity, layers(f), f.Entities)
	}
	if !f.DetectableAt.Equal(at(52)) {
		t.Errorf("detectable at %s, want the third round", f.DetectableAt)
	}
	// One sensor alone, joined with the inventory, stays below high.
	f = one(t, run(t, w.ds(t, Host)), IDOutsideJob)
	if f.Severity != anomaly.Medium {
		t.Errorf("without host: %s", f.Severity)
	}
}

func TestOutsideJobHostProcessAndSacct(t *testing.T) {
	w := base()
	w.job("100", "acct-a", "s[1-2]", 0, 40)
	w.job("101", "acct-b", "s1", 80, -1)
	w.proc(10, 30, "s1", "", "", "python3") // inside job 100
	w.proc(50, 60, "s1", "", "", "python3") // between the jobs
	w.proc(90, 99, "s1", "", "", "python3") // inside job 101, still running
	w.span(0, 120)
	f := one(t, run(t, w.ds(t)), IDOutsideJob)
	if f.Severity != anomaly.Medium || layers(f) != "scheduler,host" || f.Entities.Node != "s1" {
		t.Errorf("got %s %s %+v", f.Severity, layers(f), f.Entities)
	}
	if !f.Window.Start.Equal(at(50)) || !f.Window.End.Equal(at(60)) {
		t.Errorf("window %+v", f.Window)
	}
}

func TestOutsideJobBenign(t *testing.T) {
	w := base()
	w.job("100", "acct-a", "s1", 10, 40)
	// The process shows up 20s before sacct says the job started and lingers
	// 20s after: inside the default skew.
	for _, sec := range []int{-20, 0, 60, 1800 + 20} {
		r := w.rec(10, "s1", telemetry.TypeGPUProcess, telemetry.SourceProc)
		r.Time = at(10).Add(time.Duration(sec) * time.Second)
		pid := 7
		r.PID, r.Comm, r.Devices, r.Cgroup = &pid, "python3", []string{"/dev/nvidia0"}, "host"
		w.recs = append(w.recs, r)
	}
	// Two rounds only: below MinRounds.
	w.pod(0, 120, "n1", "team-b", "web", 0)
	w.usage(50, 51, "n1", "team-b", "web", flat(40))
	// A platform pod may hold a GPU without a request.
	w.pod(0, 120, "n1", "gpu-operator", "nvidia-dcgm-exporter-abc", 0)
	w.proc(0, 120, "n1", "gpu-operator", "nvidia-dcgm-exporter-abc", "dcgm-exporter")
	none(t, run(t, w.ds(t)), IDOutsideJob)

	cfg := DefaultConfig()
	cfg.Skew = 5 * time.Second
	if fs := findings(Analyze(w.ds(t), cfg), IDOutsideJob); len(fs) != 0 {
		// 2 rounds outside the job at 5s skew: still below MinRounds.
		t.Errorf("5s skew: %+v", fs)
	}
	cfg.MinRounds = 2
	if fs := findings(Analyze(w.ds(t), cfg), IDOutsideJob); len(fs) != 2 {
		t.Errorf("5s skew, 2 rounds: %d findings, want 2 (host process and web pod)", len(fs))
	}
}

func TestOutsideJobNotEvaluated(t *testing.T) {
	w := base()
	w.pod(0, 120, "n1", "team-b", "web", 0)
	w.usage(50, 60, "n1", "team-b", "web", flat(40))
	notEvaluated(t, run(t, w.ds(t, Scheduler)), IDOutsideJob, "scheduler")
	notEvaluated(t, run(t, w.ds(t, GPU, Host)), IDOutsideJob, "gpu or the host")
	// A host process on a node the scheduler layer knows nothing about is
	// not judged, and the rule says so.
	w2 := base()
	w2.proc(10, 30, "elsewhere", "", "", "python3")
	rep := run(t, w2.ds(t))
	none(t, rep, IDOutsideJob)
	if s := status(rep, IDOutsideJob); s.Status != StatusDegraded || !strings.Contains(s.Reason, "not judged") {
		t.Errorf("want a degraded rule that names the records it did not judge: %+v", s)
	}
}

// ---- XLR-002 ----

func miner(w *world) {
	w.pod(0, 120, "n1", "team-m", "notebook", 1)
	w.usage(0, 120, "n1", "team-m", "notebook", func(t int) float64 { return 99 + float64(t%2) })
	w.proc(0, 120, "n1", "team-m", "notebook", "xmrig")
	for t := 0; t <= 120; t++ {
		w.flow(t, "n1", "team-m", "notebook", 3000, func(f *Flow) { f.Peer, f.PeerPort = "203.0.113.50", 3333 })
	}
}

func TestHiddenMinerAllSignals(t *testing.T) {
	w := base()
	miner(w)
	f := one(t, run(t, w.ds(t)), IDHiddenMiner)
	if f.Severity != anomaly.High || layers(f) != "gpu,network,host" || f.Entities.Pod != "notebook" {
		t.Errorf("got %s %s %+v", f.Severity, layers(f), f.Entities)
	}
	if f.Entities.Peer != "203.0.113.50:3333" || f.Entities.Process != "xmrig" {
		t.Errorf("entities %+v", f.Entities)
	}
	if got := f.DetectableAt; got.Before(at(27)) || got.After(at(31)) {
		t.Errorf("detectable at %s, want about one steady window in", got)
	}
}

func TestHiddenMinerOneSignalStaysLow(t *testing.T) {
	// A flat but legitimate job: only the gpu layer has something to say.
	w := base()
	w.pod(0, 120, "n1", "team-s", "solver", 1)
	w.usage(0, 120, "n1", "team-s", "solver", flat(98))
	w.proc(0, 120, "n1", "team-s", "solver", "solver")
	f := one(t, run(t, w.ds(t)), IDHiddenMiner)
	if f.Severity != anomaly.Low || layers(f) != "gpu" || f.Confidence > 0.4 {
		t.Errorf("got %s %s conf %.2f", f.Severity, layers(f), f.Confidence)
	}
	// A regular metrics push alone, and a tool started later alone, too.
	w = base()
	for t := 0; t <= 120; t += 5 {
		w.flow(t, "n1", "team-a", "train", 20000, func(f *Flow) { f.Peer = "198.51.100.20" })
	}
	if f := one(t, run(t, w.ds(t)), IDHiddenMiner); f.Severity != anomaly.Low || layers(f) != "network" {
		t.Errorf("beacon alone: %s %s", f.Severity, layers(f))
	}
	w = base()
	w.proc(60, 90, "n1", "team-a", "train", "nvtop")
	if f := one(t, run(t, w.ds(t)), IDHiddenMiner); f.Severity != anomaly.Low || layers(f) != "host" {
		t.Errorf("new process alone: %s %s", f.Severity, layers(f))
	}
}

func TestHiddenMinerBenign(t *testing.T) {
	w := base()
	// Irregular small flows and large regular ones are not a beacon.
	for i, t := range []int{3, 4, 11, 30, 31, 55, 70, 71, 100, 118} {
		w.flow(t, "n1", "team-a", "train", int64(1000*(i+1)), func(f *Flow) { f.Peer = "192.0.2.7" })
	}
	for t := 0; t <= 120; t += 10 {
		w.flow(t, "n1", "team-a", "train", 300<<20, func(f *Flow) { f.Peer = "198.51.100.10" })
	}
	// A second process that starts with the pod is the pod's own.
	w.proc(2, 120, "n1", "team-a", "train", "python3-worker")
	none(t, run(t, w.ds(t)), IDHiddenMiner)
}

func TestHiddenMinerLayers(t *testing.T) {
	w := base()
	miner(w)
	rep := run(t, w.ds(t, Host))
	if f := one(t, rep, IDHiddenMiner); f.Severity != anomaly.Medium {
		t.Errorf("without host: %s", f.Severity)
	}
	if s := status(rep, IDHiddenMiner); s.Status != StatusDegraded || !strings.Contains(s.Reason, "host") {
		t.Errorf("status %+v", s)
	}
	notEvaluated(t, run(t, w.ds(t, GPU, Network, Host)), IDHiddenMiner, "gpu, network and host")
}

// ---- XLR-003 ----

func TestOutflowWithIdleGPU(t *testing.T) {
	w := base()
	w.pod(0, 120, "n1", "team-x", "etl", 1)
	w.usage(0, 120, "n1", "team-x", "etl", flat(0))
	for t := 30; t <= 70; t++ {
		w.flow(t, "n1", "team-x", "etl", 1<<30, func(f *Flow) { f.Peer = "203.0.113.60" })
	}
	f := one(t, run(t, w.ds(t)), IDOutflow)
	if f.Severity != anomaly.High || layers(f) != "gpu,network,host" || f.Entities.Peer != "203.0.113.60" {
		t.Errorf("got %s %s %+v", f.Severity, layers(f), f.Entities)
	}
	if !f.DetectableAt.Equal(at(34)) { // the fifth GiB
		t.Errorf("detectable at %s", f.DetectableAt)
	}
	if !strings.Contains(f.Evidence[1].Reason, "41.0 GiB") {
		t.Errorf("reason %q", f.Evidence[1].Reason)
	}
}

func TestOutflowAloneStaysLow(t *testing.T) {
	// The busy training pod uploads a lot: only the network layer speaks.
	w := base()
	for t := 30; t <= 40; t++ {
		w.flow(t, "n1", "team-a", "train", 1<<30, nil)
	}
	f := one(t, run(t, w.ds(t)), IDOutflow)
	if f.Severity != anomaly.Low || layers(f) != "network" {
		t.Errorf("got %s %s", f.Severity, layers(f))
	}
}

func TestOutflowBenign(t *testing.T) {
	w := base()
	// Checkpoints of 1 GiB an hour, large downloads and traffic inside the
	// cluster are below the limit or not outbound.
	w.flow(10, "n1", "team-a", "train", 1<<30, nil)
	w.flow(70, "n1", "team-a", "train", 1<<30, nil)
	w.flow(20, "n1", "team-a", "train", 0, func(f *Flow) { f.BytesIn = 50 << 30 })
	w.flow(21, "n1", "team-a", "train", 50<<30, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "n2" })
	none(t, run(t, w.ds(t)), IDOutflow)
}

func TestOutflowNotEvaluated(t *testing.T) {
	w := base()
	notEvaluated(t, run(t, w.ds(t, Network)), IDOutflow, "network")
	w.flows = nil
	rep := run(t, w.ds(t))
	notEvaluated(t, rep, IDOutflow, "network is absent")
}

func TestOutflowFromNodeWithoutJob(t *testing.T) {
	w := base()
	w.job("100", "acct-a", "s1", 0, 20)
	w.span(0, 120)
	for t := 60; t <= 70; t++ {
		w.flow(t, "s1", "", "", 1<<30, nil)
	}
	f := one(t, run(t, w.ds(t)), IDOutflow)
	if f.Severity != anomaly.Medium || layers(f) != "scheduler,network" {
		t.Errorf("got %s %s", f.Severity, layers(f))
	}
}

// ---- XLR-004 ----

func crossFlow(f *Flow) {
	f.PeerScope, f.Peer, f.PeerNode, f.PeerNamespace, f.PeerPod = ScopeCluster, "10.0.0.7", "n2", "team-b", "db"
}

func TestCrossTenantPods(t *testing.T) {
	w := base()
	w.pod(0, 120, "n2", "team-b", "db", 0)
	for t := 40; t <= 50; t++ {
		w.flow(t, "n1", "team-a", "train", 1<<20, crossFlow)
	}
	// The reply direction is the same conversation.
	w.flow(45, "n2", "team-b", "db", 500, func(f *Flow) {
		f.PeerScope, f.PeerNode, f.PeerNamespace, f.PeerPod = ScopeCluster, "n1", "team-a", "train"
	})
	f := one(t, run(t, w.ds(t)), IDCrossTenant)
	if f.Severity != anomaly.Medium || layers(f) != "scheduler,network" {
		t.Errorf("got %s %s", f.Severity, layers(f))
	}
	if f.Entities.Tenant != "team-a" || f.Entities.PeerTenant != "team-b" || f.Evidence[1].Records != 12 {
		t.Errorf("entities %+v, %d flows", f.Entities, f.Evidence[1].Records)
	}
}

func TestCrossTenantSingleContactIsLow(t *testing.T) {
	w := base()
	w.pod(0, 120, "n2", "team-b", "db", 0)
	w.flow(40, "n1", "team-a", "train", 400, crossFlow)
	f := one(t, run(t, w.ds(t)), IDCrossTenant)
	if f.Severity != anomaly.Low {
		t.Errorf("got %s", f.Severity)
	}
}

func TestCrossTenantBenign(t *testing.T) {
	w := base()
	w.pod(0, 120, "n2", "team-a", "train-1", 1)
	w.pod(0, 120, "n2", "monitoring", "prometheus", 0)
	for t := 40; t <= 50; t++ {
		// Same tenant on two nodes.
		w.flow(t, "n1", "team-a", "train", 1<<20, func(f *Flow) {
			f.PeerScope, f.PeerNode, f.PeerNamespace, f.PeerPod = ScopeCluster, "n2", "team-a", "train-1"
		})
		// A declared platform tenant scrapes everyone.
		w.flow(t, "n2", "monitoring", "prometheus", 2000, func(f *Flow) {
			f.PeerScope, f.PeerNode, f.PeerNamespace, f.PeerPod = ScopeCluster, "n1", "team-a", "train"
		})
	}
	// Slurm: job 100 (acct-a) hands s1 to job 101 (acct-b) at tick 60, and a
	// flow from s2, still held by acct-a, arrives 10s later. With the default
	// skew the old job may still own s1, so this is not reported.
	w.job("100", "acct-a", "s[1-2]", 0, 60)
	w.job("101", "acct-b", "s1", 60, 110)
	w.job("102", "acct-a", "s2", 60, 110)
	w.flow(60, "s2", "", "", 5<<20, func(f *Flow) {
		f.Time = at(60).Add(10 * time.Second)
		f.PeerScope, f.PeerNode = ScopeCluster, "s1"
	})
	w.span(0, 120) // without it no Slurm end is named
	cfg := DefaultConfig()
	cfg.PlatformTenants = []string{"monitoring"}
	rep := Analyze(w.ds(t), cfg)
	none(t, rep, IDCrossTenant)

	// With no skew allowed the hand-over flow is a cross-tenant contact.
	cfg.Skew = 0
	if fs := findings(Analyze(w.ds(t), cfg), IDCrossTenant); len(fs) != 1 || fs[0].Entities.PeerTenant != "acct-b" {
		t.Errorf("skew 0: %+v", fs)
	}
	// Without the platform tenant the scrape is reported.
	if fs := findings(run(t, w.ds(t)), IDCrossTenant); len(fs) != 1 || fs[0].Entities.Tenant != "monitoring" {
		t.Errorf("no platform tenants: %+v", fs)
	}
}

func TestCrossTenantNotEvaluated(t *testing.T) {
	w := base()
	w.pod(0, 120, "n2", "team-b", "db", 0)
	w.flow(40, "n1", "team-a", "train", 1<<20, crossFlow)
	notEvaluated(t, run(t, w.ds(t, Scheduler)), IDCrossTenant, "scheduler")
	notEvaluated(t, run(t, w.ds(t, Network)), IDCrossTenant, "network")
	// An end that maps to no pod is not judged, with a note.
	w = base()
	w.flow(40, "n1", "team-a", "train", 1<<20, crossFlow)
	rep := run(t, w.ds(t))
	none(t, rep, IDCrossTenant)
	if s := status(rep, IDCrossTenant); s.Status != StatusDegraded || !strings.Contains(s.Reason, "not judged") {
		t.Errorf("want a degraded rule that names the flows it did not judge: %+v", s)
	}
}

// ---- XLR-005 ----

// silent removes every telemetry record of node between two ticks, exclusive.
func (w *world) silent(node string, from, to int) {
	var keep []telemetry.Record
	for _, r := range w.recs {
		if r.Node == node && r.Time.After(at(from)) && r.Time.Before(at(to)) {
			continue
		}
		keep = append(keep, r)
	}
	w.recs = keep
}

func TestTelemetrySilenceWhileNodeIsBusy(t *testing.T) {
	w := base()
	w.pod(0, 120, "n2", "team-b", "other", 1) // another node keeps reporting
	for t := 0; t <= 120; t++ {
		w.flow(t, "n1", "team-a", "train", 1<<20, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "n2" })
	}
	w.silent("n1", 40, 70)
	f := one(t, run(t, w.ds(t)), IDTelemetry)
	if f.Severity != anomaly.High || layers(f) != "scheduler,network,host" || f.Entities.Node != "n1" {
		t.Errorf("got %s %s %+v", f.Severity, layers(f), f.Entities)
	}
	if !f.Window.Start.Equal(at(40)) || !f.Window.End.Equal(at(70)) || !f.DetectableAt.Equal(at(44)) {
		t.Errorf("window %+v detectable %s", f.Window, f.DetectableAt)
	}
	// The agent never comes back.
	w.silent("n1", 40, 1000)
	f = one(t, run(t, w.ds(t)), IDTelemetry)
	if f.Severity != anomaly.Medium || layers(f) != "network,host" {
		t.Errorf("open silence: %s %s", f.Severity, layers(f))
	}
}

func TestTelemetrySilenceBenign(t *testing.T) {
	// A node that goes down sends no traffic either: an outage, not a finding.
	w := base()
	w.pod(0, 120, "n2", "team-b", "other", 1)
	for t := 0; t <= 120; t++ {
		if t <= 40 || t >= 70 {
			w.flow(t, "n1", "team-a", "train", 1<<20, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "n2" })
		}
	}
	w.silent("n1", 40, 70)
	var kept []Flow
	for _, f := range w.flows {
		if f.Time.Before(at(41)) || f.Time.After(at(69)) {
			kept = append(kept, f)
		}
	}
	w.flows = kept
	// An agent restart that costs three rounds is below the gap limit.
	w.silent("n2", 90, 94)
	rep := run(t, w.ds(t))
	none(t, rep, IDTelemetry)
	if s := status(rep, IDTelemetry); len(s.Notes) == 0 || !strings.Contains(s.Notes[0], "outage") {
		t.Errorf("want a note about the outage: %+v", s.Notes)
	}
}

func TestTelemetryContradiction(t *testing.T) {
	// The gpu layer says the pod computes; the host layer lists GPU processes
	// on the node, but none in that pod.
	w := base()
	w.pod(0, 120, "n1", "team-b", "quiet", 1)
	w.usage(0, 120, "n1", "team-b", "quiet", bumpy)
	w.proc(0, 30, "n1", "team-b", "quiet", "python3")
	f := one(t, run(t, w.ds(t)), IDTelemetry)
	if f.Severity != anomaly.Medium || layers(f) != "gpu,host" || f.Entities.Pod != "quiet" {
		t.Errorf("got %s %s %+v", f.Severity, layers(f), f.Entities)
	}
	// The other way round: a process holds the device, usage is missing.
	w = base()
	w.pod(0, 120, "n1", "team-b", "quiet", 1)
	w.usage(0, 30, "n1", "team-b", "quiet", bumpy)
	w.proc(0, 120, "n1", "team-b", "quiet", "python3")
	w.onGPU("quiet", 1) // its own GPU: two pods of a node on one GPU is sharing
	w.flow(60, "n1", "team-b", "quiet", 1000, nil)
	f = one(t, run(t, w.ds(t)), IDTelemetry)
	if f.Severity != anomaly.High || layers(f) != "gpu,network,host" {
		t.Errorf("got %s %s", f.Severity, layers(f))
	}
}

func TestTelemetryNotEvaluatedAndDegraded(t *testing.T) {
	w := base()
	d := NewDataset()
	d.AddFlows("flows.jsonl", w.flows)
	notEvaluated(t, Analyze(d, DefaultConfig()), IDTelemetry, "agent telemetry")

	rep := run(t, w.ds(t, Network))
	if s := status(rep, IDTelemetry); s.Status != StatusDegraded || !strings.Contains(s.Reason, "network") {
		t.Errorf("status %+v", s)
	}
	if !rep.Incomplete() {
		t.Error("a degraded rule makes the report incomplete")
	}
}

// ---- across rules ----

func TestCleanNodeHasNoFindings(t *testing.T) {
	rep := run(t, base().ds(t))
	if len(rep.Findings) != 0 || rep.Incomplete() {
		t.Errorf("findings %+v rules %+v", rep.Findings, rep.Rules)
	}
}

func TestNoSingleLayerFindingRatesAboveLow(t *testing.T) {
	w := base()
	miner(w)
	w.pod(0, 120, "n1", "team-x", "etl", 1)
	for t := 30; t <= 70; t++ {
		w.flow(t, "n1", "team-x", "etl", 1<<30, nil)
	}
	for _, keep := range Layers {
		d := w.ds(t)
		for _, l := range Layers {
			if l != keep {
				d = d.Without(l)
			}
		}
		rep := Analyze(d, DefaultConfig())
		for _, f := range rep.Findings {
			if f.Severity != anomaly.Low {
				t.Errorf("only %s: %s rated %s", keep, f.ID, f.Severity)
			}
		}
		if !rep.Incomplete() {
			t.Errorf("only %s: report must be incomplete", keep)
		}
	}
}

func TestAnalyzeIsDeterministic(t *testing.T) {
	w := base()
	miner(w)
	w.pod(0, 120, "n2", "team-b", "db", 0)
	for t := 40; t <= 50; t++ {
		w.flow(t, "n1", "team-a", "train", 1<<20, crossFlow)
	}
	dump := func() string {
		b, err := json.Marshal(run(t, w.ds(t)))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	a := dump()
	for i := 0; i < 5; i++ {
		if b := dump(); a != b {
			t.Fatal("two runs over the same input differ")
		}
	}
}

// An address the operator declared, with no pod or node behind it, has no
// tenant: it is not an end that could not be resolved.
func TestCrossTenantKnownPeer(t *testing.T) {
	storage := func(f *Flow) { f.PeerScope, f.Peer, f.PeerPort = ScopeCluster, "10.0.0.50", 2049 }
	for _, c := range []struct {
		known []string
		want  bool
	}{{nil, true}, {[]string{"10.0.0.9"}, true}, {[]string{"10.0.0.50"}, false}, {[]string{"10.0.0.50:2049"}, false}} {
		w := base()
		w.flow(1, "n1", "team-a", "train", 10, storage)
		cfg := DefaultConfig()
		cfg.KnownPeers = c.known
		s := status(Analyze(w.ds(t), cfg), IDCrossTenant)
		if got := strings.Contains(allNotes(s), "maps to no job or pod"); got != c.want {
			t.Errorf("%v: %+v", c.known, s)
		}
	}
}

// A record that starts before the job and runs into it is not evidence that no
// job held the node.
func TestLongTransferThatRunsIntoAJobIsNotOutsideEveryJob(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 10, 60)
	w.span(0, 90)
	w.flow(5, "s1", "", "", 50<<30, func(f *Flow) { f.DurationSeconds = 50 * 60 })
	fs := findings(Analyze(w.ds(t), DefaultConfig()), IDOutflow)
	if len(fs) != 1 {
		t.Fatalf("%+v", fs)
	}
	f := fs[0]
	all := strings.Join(f.Notes, "; ")
	for _, ev := range f.Evidence {
		all += "; " + ev.Reason
	}
	if strings.Contains(all, "no Slurm job") || f.Entities.Job != "" || f.Entities.Tenant != "" {
		t.Errorf("%+v: %s", f.Entities, all)
	}
}

// A claim taken away from a running pod must not leave XLR-001 blind because
// of the round it was unresolved in.
func TestOutsideJobAfterLostClaim(t *testing.T) {
	w := base()
	podUID(w, 0, 4, "n1", "team-b", "web", "u", 0, nil)
	podUID(w, 5, 5, "n1", "team-b", "web", "u", 0, func(r *telemetry.Record) { r.UnresolvedClaims = 1 })
	podUID(w, 6, 66, "n1", "team-b", "web", "u", 0, func(r *telemetry.Record) { r.LostClaims = 1 })
	w.usage(0, 66, "n1", "team-b", "web", flat(60))
	if f := one(t, run(t, w.ds(t)), IDOutsideJob); f.Entities.Pod != "web" {
		t.Errorf("%+v", f.Entities)
	}
}
