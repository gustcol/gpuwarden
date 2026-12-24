// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Regression tests for the findings of the security review and the code
// review of the first version. Each one failed before its fix.

func layerStatus(rep Report, l Layer) LayerStatus {
	for _, s := range rep.Layers {
		if s.Layer == l {
			return s
		}
	}
	return LayerStatus{}
}

func allNotes(s RuleStatus) string { return s.Reason + " | " + strings.Join(s.Notes, " | ") }

// ---- input ----

func TestExpandNodesCannotPassTheCap(t *testing.T) {
	for _, list := range []string{
		"a[1-[1-9999]]", "a]b[0-9999]", "a[0-99]]b[0-99][0-99]", "a[[0-9]]", "]a", "a[0-9]]",
		"a[0-99][0-99][0-99]", "n[0-10000]", strings.Repeat("n[0-999],", 11) + "x",
	} {
		names, err := expandNodes(list)
		if err == nil {
			t.Errorf("%q: accepted, %d names", list, len(names))
		}
	}
	names, err := expandNodes("gpu[01-03,7],cpu1,r[1-2]n[1-2]")
	if err != nil || strings.Join(names, " ") != "gpu01 gpu02 gpu03 gpu7 cpu1 r1n1 r1n2 r2n1 r2n2" {
		t.Errorf("%v %v", names, err)
	}
}

func TestSacctTotalNodeCap(t *testing.T) {
	var b strings.Builder
	b.WriteString("JobID|State|Start|End|NodeList\n")
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&b, "%d|RUNNING|2026-03-01T00:00:00|Unknown|n[0-9999]\n", i)
	}
	if _, err := ReadSacct(strings.NewReader(b.String()), 0, time.UTC); err == nil || !strings.Contains(err.Error(), "node entries") {
		t.Errorf("want an error about the total number of node entries, got %v", err)
	}
}

// One row that cannot be read must not discard the file: the row is
// skipped and counted, and the layer and the rules that rest on it say so.
func TestSacctBadRowIsSkippedAndCounted(t *testing.T) {
	w := base()
	w.job("100", "acct-a", "s1", 0, 40)
	w.sacct = append(w.sacct, "101|alice|acct-a|gpu|COMPLETED|not-a-time|2026-03-01T01:00:00|s1|gres/gpu=1")
	w.job("102", "acct-a", "s1", 80, 100)
	w.proc(10, 30, "s1", "", "", "python3")
	w.proc(85, 95, "s1", "", "", "python3")
	d := w.ds(t)
	if len(d.Jobs) != 2 {
		t.Fatalf("%d jobs, want the 2 good rows", len(d.Jobs))
	}
	rep := run(t, d)
	st := layerStatus(rep, Scheduler)
	if st.Status != LayerDegraded || !strings.Contains(strings.Join(st.Notes, " "), "1 row") {
		t.Errorf("scheduler layer: %+v", st)
	}
	if s := status(rep, IDOutsideJob); s.Status != StatusDegraded || !strings.Contains(allNotes(s), "scheduler") {
		t.Errorf("XLR-001: %+v", s)
	}
	if len(findings(rep, IDOutsideJob)) != 0 || !rep.Incomplete() {
		t.Errorf("findings %+v incomplete %v", rep.Findings, rep.Incomplete())
	}
	// GPU use that only the skipped row could explain is still reported,
	// with a note that says the job may be in that row.
	w.proc(50, 58, "s1", "", "", "python3")
	f := one(t, run(t, w.ds(t)), IDOutsideJob)
	if !strings.Contains(strings.Join(f.Notes, " "), "could not be read") || f.Confidence >= 0.6 {
		t.Errorf("notes %v confidence %.2f", f.Notes, f.Confidence)
	}
}

// A sacct file that cannot be read makes the run incomplete even when the
// pod inventory keeps the scheduler layer usable.
func TestUnreadableSchedulerSourceMakesTheRunIncomplete(t *testing.T) {
	w := base()
	d := w.ds(t)
	if err := d.LoadSacct("/nonexistent/sacct.txt", time.UTC); err == nil {
		t.Fatal("want an error")
	}
	rep := run(t, d)
	if st := layerStatus(rep, Scheduler); st.Status != LayerDegraded || !strings.Contains(st.Reason, "sacct.txt") {
		t.Errorf("scheduler layer: %+v", st)
	}
	if !rep.Incomplete() {
		t.Error("the report must be incomplete")
	}
}

// comm and exe are under the tenant's control: an over-long value is cut and
// marked, the record and the file are kept.
func TestLongCommAndExeAreTruncated(t *testing.T) {
	long := strings.Repeat("x", 10000)
	line := strings.Replace(podLine, `"type":"pod"`, `"type":"gpu_process","pid":1,"devices":["/dev/nvidia0","/dev/`+long+`"],"comm":"`+long+`","exe":"/`+long+`"`, 1)
	d := NewDataset()
	d.given["telemetry"] = true
	recs, cut, err := readTelemetry(strings.NewReader(podLine+"\n"+line+"\n"), 0)
	if err != nil || len(recs) != 2 || cut != 1 {
		t.Fatalf("recs %d cut %d err %v", len(recs), cut, err)
	}
	r := recs[1]
	for _, v := range []string{r.Comm, r.Exe, r.Devices[1]} {
		if len(v) > maxPathBytes+len(truncMark) || !strings.HasSuffix(v, truncMark) {
			t.Errorf("value of %d bytes is not cut and marked", len(v))
		}
	}
	d.Telemetry, d.truncated = recs, cut
	d.Sources = []string{"t"}
	if st := d.Status(Host); !strings.Contains(strings.Join(st.Notes, " "), "1 record") {
		t.Errorf("host layer: %+v", st)
	}
	// Other names still fail the line.
	bad := strings.Replace(podLine, `"pod":"p"`, `"pod":"`+long+`"`, 1)
	if _, _, err := readTelemetry(strings.NewReader(bad+"\n"), 0); err == nil {
		t.Error("want an error for an over-long pod name")
	}
}

// One bad GPU value must not throw away the recording. The value is dropped,
// the record and the rest of the file stay, and the report is incomplete.
func TestGPUValueOutOfRangeIsLeftOut(t *testing.T) {
	usage := func(values string) string {
		return strings.Replace(podLine, `"type":"pod"`, `"type":"gpu_usage","gpu":"0",`+values, 1)
	}
	for _, v := range []string{`"gpuUtilPercent":-1`, `"fbUsedMiB":-3`, `"fbUsedMiB":1e300`} {
		path := filepath.Join(t.TempDir(), "t.jsonl")
		text := podLine + "\n" + usage(v) + "\n" + usage(`"gpuUtilPercent":100,"fbUsedMiB":5`) + "\n"
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		d := NewDataset()
		if err := d.LoadTelemetry(path); err != nil {
			t.Errorf("%s: %v", v, err)
			continue
		}
		if len(d.Telemetry) != 3 || d.Telemetry[1].GPUUtilPercent != nil || d.Telemetry[1].FBUsedMiB != nil {
			t.Errorf("%s: records = %+v", v, d.Telemetry)
		}
		st := d.Status(GPU)
		if st.Status != LayerDegraded || !strings.Contains(st.Reason, "1 GPU value(s)") ||
			!strings.Contains(st.Reason, "t.jsonl:2") || len(st.Notes) != 1 {
			t.Errorf("%s: gpu layer = %+v", v, st)
		}
		if !Analyze(d, DefaultConfig()).Incomplete() {
			t.Errorf("%s: the report reads as complete", v)
		}
		if st := d.Without(GPU).Status(GPU); st.Status != LayerAbsent || len(st.Notes) != 0 {
			t.Errorf("%s: without the gpu layer = %+v", v, st)
		}
	}
}

// A utilization above 100 is a pod with several busy processes. It is read as
// 100, so the signal stays, and the report says so.
func TestUtilizationAbove100IsCapped(t *testing.T) {
	for _, v := range []string{"100.5", "250", "1e200"} {
		line := strings.Replace(podLine, `"type":"pod"`, `"type":"gpu_usage","gpu":"0","gpuUtilPercent":`+v, 1)
		recs, err := ReadTelemetry(strings.NewReader(line+"\n"), 0)
		if err != nil || len(recs) != 1 || recs[0].GPUUtilPercent == nil || *recs[0].GPUUtilPercent != 100 {
			t.Errorf("%s: records=%+v err=%v", v, recs, err)
			continue
		}
		d := NewDataset()
		d.Sources, d.Telemetry = []string{"t"}, recs
		d.given["telemetry"] = true
		st := d.Status(GPU)
		if st.Status != LayerPresent || len(st.Notes) != 1 || !strings.Contains(st.Notes[0], "1 utilization value(s) above 100") {
			t.Errorf("%s: gpu layer = %+v", v, st)
		}
	}
}

func TestSafeTextStripsBidiControls(t *testing.T) {
	got := SafeText("pod\u202eevil\u2066x\u2069\u200f\u061c ok")
	if strings.ContainsAny(got, "\u202e\u2066\u2069\u200f\u061c") {
		t.Errorf("%q", got)
	}
}

// ---- XLR-001 ----

func hostProc(w *world, tick int, node, comm, exe string) {
	r := w.rec(tick, node, telemetry.TypeGPUProcess, telemetry.SourceProc)
	pid := 77
	r.PID, r.Comm, r.Exe, r.Devices, r.Cgroup = &pid, comm, exe, []string{"/dev/nvidia0"}, "host"
	w.recs = append(w.recs, r)
}

// The allowlist matches the executable path. A name that the process sets
// itself is accepted only when the record has no exe, and that is reported.
func TestHostAllowMatchesTheExecutable(t *testing.T) {
	w := base()
	w.job("100", "acct-a", "s1", 0, 5)
	for i := 20; i < 30; i++ {
		hostProc(w, i, "s1", "nvidia-persistenced", "/tmp/.x/miner")
	}
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"nvidia-persistenced", "/usr/bin/nvidia-persistenced"}
	if fs := findings(Analyze(w.ds(t), cfg), IDOutsideJob); len(fs) != 1 {
		t.Fatalf("a process that only borrows the name must be reported: %+v", fs)
	}

	w = base()
	w.job("100", "acct-a", "s1", 0, 5)
	for i := 20; i < 30; i++ {
		hostProc(w, i, "s1", "renamed", "/usr/bin/nvidia-persistenced")
		hostProc(w, i, "s2", "nvidia-persistenced", "")
	}
	rep := Analyze(w.ds(t), cfg)
	if fs := findings(rep, IDOutsideJob); len(fs) != 0 {
		t.Errorf("allowed by path, and by name without exe: %+v", fs)
	}
	if s := status(rep, IDOutsideJob); !strings.Contains(allNotes(s), "10 record") || !strings.Contains(allNotes(s), "name only") {
		t.Errorf("want a note about records allowed by name only: %+v", s)
	}
}

func podUID(w *world, from, to int, node, ns, pod, uid string, gpus int, mod func(*telemetry.Record)) {
	for i := from; i <= to; i++ {
		r := w.rec(i, node, telemetry.TypePod, telemetry.SourceKube)
		g := gpus
		r.Namespace, r.Pod, r.PodUID, r.GPURequest = ns, pod, uid, &g
		if mod != nil {
			mod(&r)
		}
		w.recs = append(w.recs, r)
	}
}

// A pod name that was once used with a GPU request must not cover a later
// pod of the same name that requests none.
func TestReusedPodNameDoesNotInheritTheRequest(t *testing.T) {
	w := base()
	podUID(w, 0, 0, "n1", "team-b", "web", "old", 1, nil)
	podUID(w, 1, 60, "n1", "team-b", "web", "new", 0, nil)
	w.usage(5, 60, "n1", "team-b", "web", flat(60))
	w.proc(5, 60, "n1", "team-b", "web", "python3")
	f := one(t, run(t, w.ds(t)), IDOutsideJob)
	if f.Severity != anomaly.High {
		t.Errorf("got %s", f.Severity)
	}
}

func TestUnresolvedClaimsAreCountedAsUnjudged(t *testing.T) {
	w := base()
	podUID(w, 0, 60, "n1", "team-b", "web", "u", 0, func(r *telemetry.Record) { r.UnresolvedClaims = 1 })
	w.usage(5, 60, "n1", "team-b", "web", flat(60))
	rep := run(t, w.ds(t))
	if fs := findings(rep, IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	if s := status(rep, IDOutsideJob); s.Status != StatusDegraded || !strings.Contains(allNotes(s), "claims") {
		t.Errorf("want a degraded rule with a note about unresolved claims: %+v", s)
	}
}

// A host process that changes its name every round is still one node using
// a GPU outside a job.
func TestRenamingHostProcessIsCountedPerNode(t *testing.T) {
	w := base()
	w.job("100", "acct-a", "s1", 0, 5)
	w.span(0, 120)
	for i := 20; i < 60; i++ {
		hostProc(w, i, "s1", fmt.Sprintf("w%d", i), fmt.Sprintf("/tmp/w%d", i))
	}
	f := one(t, run(t, w.ds(t)), IDOutsideJob)
	if f.Entities.Node != "s1" || f.Severity != anomaly.Medium || !f.DetectableAt.Equal(at(22)) {
		t.Errorf("%+v", f)
	}
}

func TestCPUOnlySlurmJobDoesNotCoverGPUUse(t *testing.T) {
	gpuJob := "90|bob|acct-b|gpu|COMPLETED|2026-03-01T00:00:00|2026-03-01T00:05:00|s9|billing=1,cpu=1,gres/gpu=1,node=1"
	w := base()
	w.sacct = []string{gpuJob, "100|alice|acct-a|cpu|RUNNING|2026-03-01T00:00:00|Unknown|s1|billing=1,cpu=1,mem=4G,node=1"}
	w.proc(10, 30, "s1", "", "", "python3")
	w.span(0, 120)
	f := one(t, run(t, w.ds(t)), IDOutsideJob)
	if !strings.Contains(f.Evidence[0].Reason, "no GPU") {
		t.Errorf("reason %q", f.Evidence[0].Reason)
	}
	// A job whose GPU count sacct did not give is not judged.
	w = base()
	w.sacct = []string{gpuJob, "100|alice|acct-a|cpu|RUNNING|2026-03-01T00:00:00|Unknown|s1|"}
	w.proc(10, 30, "s1", "", "", "python3")
	rep := run(t, w.ds(t))
	if fs := findings(rep, IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	if s := status(rep, IDOutsideJob); s.Status != StatusDegraded || !strings.Contains(allNotes(s), "GPU count") {
		t.Errorf("%+v", s)
	}
}

// A pod UID in the cgroup that the inventory knows is that pod, also in
// rounds where the inventory was not read.
func TestInventoryBlipIsNotAFinding(t *testing.T) {
	w := &world{}
	w.usage(0, 60, "n1", "team-a", "train", bumpy)
	for i := 0; i <= 60; i++ {
		blip := i >= 20 && i < 25
		if !blip {
			podUID(w, i, i, "n1", "team-a", "train", "u-train", 1, nil)
		}
		r := w.rec(i, "n1", telemetry.TypeGPUProcess, telemetry.SourceProc)
		pid := 5
		r.PID, r.Comm, r.Devices, r.PodUID, r.Cgroup = &pid, "python3", []string{"/dev/nvidia0"}, "u-train", "kubepods"
		if !blip {
			r.Namespace, r.Pod = "team-a", "train"
		}
		w.recs = append(w.recs, r)
	}
	w.flow(1, "n1", "team-a", "train", 1000, nil)
	rep := run(t, w.ds(t))
	if len(rep.Findings) != 0 {
		t.Errorf("%+v", rep.Findings)
	}
}

// ---- XLR-002 ----

func beaconFlows(w *world, from, to, step int, pod string) {
	for i := from; i < to; i += step {
		w.flow(i, "n1", "team-a", pod, 3000, func(f *Flow) { f.Peer = "203.0.113.5" })
	}
}

func longBase(n int) *world {
	w := &world{}
	w.pod(0, n, "n1", "team-a", "train", 1)
	w.usage(0, n, "n1", "team-a", "train", bumpy)
	w.proc(0, n, "n1", "team-a", "train", "python3")
	return w
}

func TestBeaconIsFoundAfterAnEarlyContactOrWithDuplicates(t *testing.T) {
	w := longBase(300)
	w.flow(0, "n1", "team-a", "train", 3000, func(f *Flow) { f.Peer = "203.0.113.5" })
	beaconFlows(w, 200, 300, 1, "train")
	f := one(t, run(t, w.ds(t)), IDHiddenMiner)
	if layers(f) != "network" || f.Window.Start.Before(at(199)) {
		t.Errorf("%s %+v", layers(f), f.Window)
	}
	w = longBase(300)
	beaconFlows(w, 200, 300, 1, "train")
	beaconFlows(w, 200, 300, 1, "train") // every flow twice
	one(t, run(t, w.ds(t)), IDHiddenMiner)
}

// A flat stretch that ends before the beacon starts must not hide a later
// flat stretch that overlaps it.
func TestLaterSteadyStretchIsKept(t *testing.T) {
	w := longBase(300)
	w.pod(0, 300, "n1", "team-m", "m", 1)
	w.usage(0, 300, "n1", "team-m", "m", func(i int) float64 {
		if i < 40 || i >= 100 {
			return 99
		}
		return 10
	})
	w.proc(0, 300, "n1", "team-m", "m", "app")
	for i := 150; i < 300; i++ {
		w.flow(i, "n1", "team-m", "m", 3000, func(f *Flow) { f.Peer = "203.0.113.5" })
	}
	fs := findings(run(t, w.ds(t)), IDHiddenMiner)
	var got []string
	for _, f := range fs {
		got = append(got, string(f.Severity)+":"+layers(f))
	}
	if strings.Join(got, " ") != "medium:gpu,network low:gpu" {
		t.Errorf("got %v", got)
	}
}

// A tool that someone runs for a few minutes is not a process that mines.
func TestShortLivedLateProcessIsNotASignal(t *testing.T) {
	w := base()
	w.proc(60, 63, "n1", "team-a", "train", "nvidia-smi")
	none(t, run(t, w.ds(t)), IDHiddenMiner)
}

func TestKnownPeersAreNotBeacons(t *testing.T) {
	w := base()
	for i := 0; i <= 120; i += 5 {
		w.flow(i, "n1", "team-a", "train", 20000, func(f *Flow) { f.Peer = "198.51.100.20" })
	}
	cfg := DefaultConfig()
	cfg.KnownPeers = []string{"198.51.100.20"}
	if fs := findings(Analyze(w.ds(t), cfg), IDHiddenMiner); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

// ---- XLR-003 ----

func TestCoarseFlowRecordIsSpreadOverItsDuration(t *testing.T) {
	w := base()
	w.flow(0, "n1", "team-a", "train", 6<<30, func(f *Flow) { f.DurationSeconds = 86400 })
	none(t, run(t, w.ds(t)), IDOutflow)
	// 30 GiB in a day is still under 5 GiB an hour; 200 GiB is not.
	w.flow(0, "n1", "team-a", "train", 200<<30, func(f *Flow) { f.DurationSeconds = 86400 })
	one(t, run(t, w.ds(t)), IDOutflow)
}

func TestByteSumsDoNotOverflow(t *testing.T) {
	w := base()
	for i := 0; i < 9000; i++ {
		w.flow(1, "n1", "team-a", "train", 1<<50, func(f *Flow) { f.Time = f.Time.Add(time.Duration(i%50) * time.Second) })
	}
	f := one(t, run(t, w.ds(t)), IDOutflow)
	if strings.Contains(f.Evidence[0].Reason, "-") && !strings.Contains(f.Evidence[0].Reason, "2026-") {
		t.Errorf("reason %q", f.Evidence[0].Reason)
	}
	if !strings.Contains(f.Evidence[0].Reason, "8589934592.0 GiB") {
		t.Errorf("want the sum to stop at the largest value: %q", f.Evidence[0].Reason)
	}
}

// ---- XLR-004 ----

func TestEmptyTenantIsUnjudgedNotRelated(t *testing.T) {
	w := base()
	w.sacct = []string{}
	head := "JobID|State|Start|End|NodeList\n1|RUNNING|2026-03-01T00:00:00|Unknown|s1\n2|RUNNING|2026-03-01T00:00:00|Unknown|s2\n"
	for i := 0; i < 60; i++ {
		w.flow(i, "s1", "", "", 1<<20, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "s2" })
	}
	d := NewDataset()
	d.AddTelemetry("t", w.recs)
	d.AddFlows("f", w.flows)
	if err := d.AddSacct("s", head, time.UTC); err != nil {
		t.Fatal(err)
	}
	rep := run(t, d)
	if s := status(rep, IDCrossTenant); s.Status != StatusDegraded || !strings.Contains(allNotes(s), "tenant") || len(findings(rep, IDCrossTenant)) != 0 {
		t.Errorf("%+v", s)
	}
}

func TestSharedTenantFlowsAreCounted(t *testing.T) {
	w := base()
	w.job("1", "a1", "s1", 0, 100)
	w.job("2", "a2", "s2", 0, 100)
	w.job("3", "a1", "s2", 0, 100)
	for i := 0; i < 60; i++ {
		w.flow(i, "s1", "", "", 1<<20, func(f *Flow) { f.PeerScope, f.PeerNode = ScopeCluster, "s2" })
	}
	rep := run(t, w.ds(t))
	if s := status(rep, IDCrossTenant); s.Status != StatusDegraded || !strings.Contains(allNotes(s), "60 cluster flows") || !strings.Contains(allNotes(s), "share") {
		t.Errorf("%+v", s)
	}
}

// ---- XLR-005 ----

// The only node that reports stops, and the flows go on: that is a silence.
func TestSilenceOfTheOnlyNodeIsSeenThroughFlows(t *testing.T) {
	w := &world{}
	w.pod(0, 59, "n1", "team-a", "train", 1)
	w.usage(0, 59, "n1", "team-a", "train", bumpy)
	w.proc(0, 59, "n1", "team-a", "train", "python3")
	for i := 0; i < 300; i += 2 {
		w.flow(i, "n1", "team-a", "train", 5<<20, func(f *Flow) { f.Peer = fmt.Sprintf("198.51.100.%d", i%200) })
	}
	f := one(t, run(t, w.ds(t)), IDTelemetry)
	if layers(f) != "network,host" || !f.Window.Start.Equal(at(59)) {
		t.Errorf("%s %+v", layers(f), f.Window)
	}
}

// Hourly flow aggregates cannot say whether a node was up during a
// 45-minute silence. That is not an outage and not a clean result.
func TestCoarseFlowsDoNotExplainASilence(t *testing.T) {
	w := longBase(300)
	w.silent("n1", 65, 110)
	for i := 0; i < 300; i += 60 {
		w.flow(i, "n1", "team-a", "train", 50<<20, func(f *Flow) { f.DurationSeconds = 3600 })
	}
	rep := run(t, w.ds(t))
	f := one(t, rep, IDTelemetry)
	if f.Severity != anomaly.Low || !strings.Contains(strings.Join(f.Notes, " "), "coarse") {
		t.Errorf("%s %v", f.Severity, f.Notes)
	}
}

// A single record with a date far in the future must not make every other
// node look silent.
func TestFutureRecordDoesNotCreateASilence(t *testing.T) {
	w := longBase(60)
	w.pod(0, 11, "n2", "team-b", "x", 0)
	far := w.rec(0, "n2", telemetry.TypePod, telemetry.SourceKube)
	g := 0
	far.Time, far.Namespace, far.Pod, far.GPURequest = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), "team-b", "x", &g
	w.recs = append(w.recs, far)
	for i := 0; i < 63; i++ {
		w.flow(i, "n1", "team-a", "train", 9, func(f *Flow) { f.Peer = fmt.Sprintf("198.51.100.%d", i) })
	}
	rep := run(t, w.ds(t))
	if fs := findings(rep, IDTelemetry); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
	if s := status(rep, IDTelemetry); !strings.Contains(allNotes(s), "left out") {
		t.Errorf("want a note about the stray record: %+v", s)
	}
}

// ---- coverage ----

// One flow record does not make the network layer cover twelve hours of
// telemetry on another node.
func TestThinNetworkCoverageDegradesTheRules(t *testing.T) {
	w := longBase(720)
	w.flow(0, "n2", "", "", 10, nil)
	rep := run(t, w.ds(t))
	for _, id := range []string{IDHiddenMiner, IDOutflow, IDCrossTenant, IDTelemetry} {
		if s := status(rep, id); s.Status != StatusDegraded || !strings.Contains(allNotes(s), "flow") {
			t.Errorf("%s: %+v", id, s)
		}
	}
	if !rep.Incomplete() {
		t.Error("the report must be incomplete")
	}
	// Flows on the node for the whole time: evaluated.
	w = longBase(720)
	for i := 0; i <= 720; i += 7 {
		w.flow(i, "n1", "team-a", "train", 1000+int64(i*37%900), func(f *Flow) { f.Peer = fmt.Sprintf("198.51.100.%d", i%5) })
	}
	rep = run(t, w.ds(t))
	if s := status(rep, IDOutflow); s.Status != StatusEvaluated {
		t.Errorf("full coverage: %+v", s)
	}
}

// ---- cost ----

// The interval index returns what a plain scan returns.
func TestSlurmAtMatchesAPlainScan(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	w := base()
	for i := 0; i < 400; i++ {
		from := rng.Intn(1000)
		to := from + rng.Intn(200)
		if rng.Intn(10) == 0 {
			to = -1
		}
		w.job(fmt.Sprint(1000+i), "a", "s1", from, to)
	}
	d := w.ds(t)
	ix := newIndex(d, DefaultConfig(), func(Layer) bool { return true })
	for i := 0; i < 2000; i++ {
		a := at(rng.Intn(1300) - 50)
		b := a.Add(time.Duration(rng.Intn(3)) * time.Duration(rng.Intn(90)) * time.Minute)
		want := map[string]bool{}
		for j := range d.Jobs {
			if ix.overlaps(&d.Jobs[j], a, b) {
				want[d.Jobs[j].ID] = true
			}
		}
		got := ix.slurmAt("s1", a, b)
		if len(got) != len(want) {
			t.Fatalf("[%s, %s]: %d jobs, want %d", a, b, len(got), len(want))
		}
		for _, j := range got {
			if !want[j.ID] {
				t.Fatalf("job %s is not in the plain scan", j.ID)
			}
		}
	}
}

func TestManyShortJobsAndFlowsStayFast(t *testing.T) {
	const n = 20000
	var s strings.Builder
	s.WriteString("JobID|State|Start|End|NodeList|AllocTRES|Account\n")
	fl := make([]Flow, 0, n)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&s, "%d|COMPLETED|2026-03-01T00:00:00|2026-03-01T00:00:01|s1|gres/gpu=1|a\n", i)
		fl = append(fl, Flow{SchemaVersion: "1", Type: "flow", Time: at(60).Add(time.Duration(i%3000) * time.Second), Node: "s1",
			Peer: "x", PeerScope: ScopeCluster, PeerNode: "s1", BytesOut: 1})
	}
	d := NewDataset()
	d.AddFlows("f", fl)
	if err := d.AddSacct("s", s.String(), time.UTC); err != nil {
		t.Fatal(err)
	}
	costtest.Within(t, "analyze", 5*time.Second, func() { Analyze(d, DefaultConfig()) })
}
