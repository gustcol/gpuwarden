// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// held adds a process that holds GPU 0 of s1 in the rounds from to to. An
// empty job is a process in no job cgroup.
func held(w *world, from, to, pid int, job, exe string, minors ...int) {
	for t := from; t <= to; t++ {
		r := w.rec(t, "s1", telemetry.TypeGPUProcess, telemetry.SourceProc)
		id := pid
		r.PID, r.Comm, r.Exe, r.Cgroup = &id, "python3", exe, telemetry.CgroupHost
		r.Devices, r.GPUMinors, r.SlurmJob = []string{"/dev/nvidia0"}, minors, job
		w.recs = append(w.recs, r)
	}
}

// gpuNode is a Slurm node that job 1 holds with a GPU, and a process of the
// job on it.
func gpuNode() *world {
	w := base()
	w.job("1", "a", "s1", 0, 200)
	held(w, 0, 60, 10, "1", "/usr/bin/python3.11", 0)
	w.recs = append(w.recs, beating("s1", t0)...)
	return w
}

func besideJob(t *testing.T, w *world, change func(*Config)) (Report, []Finding, string) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.SlurmNodes = []string{"s1"}
	if change != nil {
		change(&cfg)
	}
	w.recs = sampled(w.recs)
	rep := Analyze(w.ds(t), cfg)
	st := status(rep, IDOutsideJob)
	return rep, findings(rep, IDOutsideJob), strings.Join(st.Notes, " | ")
}

// Without scontrol a process in no job cgroup is found on a node whose job
// holds GPUs.
func TestHostProcessBesideAGPUJob(t *testing.T) {
	w := gpuNode()
	held(w, 20, 30, 99, "", "/usr/bin/python3.11", 0)
	rep, fs, _ := besideJob(t, w, nil)
	if len(fs) != 1 || fs[0].Severity != anomaly.Medium || fs[0].Entities.Node != "s1" || !strings.Contains(strings.Join(fs[0].Notes, " "), "not known whose GPU") {
		t.Fatalf("%+v %+v", fs, status(rep, IDOutsideJob))
	}
	// --host-allow is the way to say that it belongs there.
	if _, fs, notes := besideJob(t, w, func(c *Config) { c.HostAllow = []string{"/usr/bin/python3.11"} }); len(fs) != 0 || notes != "" {
		t.Errorf("allowed: %+v %q", fs, notes)
	}
	// One round is not enough.
	w = gpuNode()
	held(w, 20, 20, 99, "", "/usr/bin/python3.11", 0)
	if _, fs, _ := besideJob(t, w, nil); len(fs) != 0 {
		t.Errorf("one round: %+v", fs)
	}
}

// What cannot be told to be outside every job is not judged, never clean.
func TestHostProcessThatCannotBePlaced(t *testing.T) {
	older := gpuNode()
	held(older, 20, 30, 99, "", "/usr/bin/python3.11")
	unaware := base()
	unaware.job("1", "a", "s1", 0, 200)
	held(unaware, 20, 30, 99, "", "/usr/bin/python3.11", 0)
	for name, w := range map[string]*world{"older agent": older, "no job cgroup recognized": unaware} {
		rep, fs, _ := besideJob(t, w, nil)
		if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "cannot be told to be outside") {
			t.Errorf("%s: %+v %s %q", name, fs, st.Status, st.Reason)
		}
	}
}

func TestNVIDIADaemonsBesideAGPUJob(t *testing.T) {
	w := gpuNode()
	for i, path := range nvidiaDaemons {
		held(w, 0, 60, 100+i, "", path, 0)
	}
	rep, fs, notes := besideJob(t, w, nil)
	if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusEvaluated {
		t.Fatalf("%+v %s %q", fs, st.Status, st.Reason)
	}
	for _, path := range nvidiaDaemons {
		if !strings.Contains(notes, "under "+path+",") || !strings.Contains(notes, "(s1: 61 from 1 process(es), on GPU 0 while job(s) 1 hold the node)") {
			t.Errorf("no note on %s: %q", path, notes)
		}
	}
	// Only --host-allow removes the note.
	if _, _, notes := besideJob(t, w, func(c *Config) { c.HostAllow = nvidiaDaemons }); notes != "" {
		t.Errorf("allowed: %q", notes)
	}

	// A daemon alone on a node where no job cgroup was seen is no reason to
	// call the run incomplete.
	w = base()
	w.job("1", "a", "s1", 0, 200)
	held(w, 0, 60, 100, "", "/usr/bin/nvidia-persistenced", 0)
	w.recs = append(w.recs, beating("s1", t0)...)
	rep, fs, _ = besideJob(t, w, nil)
	if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusEvaluated {
		t.Errorf("daemon alone: %+v %s %q", fs, st.Status, st.Reason)
	}
}

// Neither a daemon's name nor its path hides a process that turns up later.
func TestNotADaemon(t *testing.T) {
	for _, c := range []struct{ comm, exe string }{
		{"nvidia-persiste", "/tmp/nvidia-persistenced"},
		{"dcgm-exporter", "/home/a/usr/bin/dcgm-exporter"},
		{"dcgm-exporter", "/usr/bin/dcgm-exporter (deleted)"},
		{"dcgm-exporter", "/usr/bin/dcgm-exporter"}, // later than the recording's start
	} {
		w := gpuNode()
		held(w, 20, 30, 99, "", c.exe, 0)
		w.recs[len(w.recs)-1].Comm = c.comm
		if _, fs, _ := besideJob(t, w, nil); len(fs) != 1 {
			t.Errorf("%s: %+v", c.exe, fs)
		}
	}
}

// A daemon that comes back with a restarted agent is there from its start.
func TestDaemonAtAgentStart(t *testing.T) {
	w := gpuNode()
	held(w, 20, 30, 99, "", "/usr/bin/nvidia-persistenced", 0)
	w.recs = sampled(w.recs)
	d := w.ds(t)
	beat := w.rec(20, "s1", telemetry.TypeHeartbeat, telemetry.SourceAgent)
	beat.Heartbeat = &events.Heartbeat{Seq: 1, AgentVersion: "v", ConfigHash: "c", RunID: "r", IntervalSeconds: 60, Sources: map[string]string{}}
	d.addRecord(TRec{Record: beat})
	if fs := findings(Analyze(d, DefaultConfig()), IDOutsideJob); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

// Job processes on a shared node are noted, not judged.
func TestJobProcessesOnASharedNode(t *testing.T) {
	w := gpuNode()
	w.job("2", "b", "s1", 0, 200)
	held(w, 20, 30, 20, "2", "/usr/bin/python3.11", 0)
	rep, fs, notes := besideJob(t, w, nil)
	if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusEvaluated || !strings.Contains(notes, "two or more GPU jobs shared") {
		t.Errorf("%+v %s %q", fs, st.Status, notes)
	}
}

// beats adds the heartbeats of one agent run to s1, also for rounds with
// nothing else.
func beats(w *world, t *testing.T, to int) *Dataset {
	t.Helper()
	w.recs = sampled(w.recs)
	d := w.ds(t)
	for i := 0; i <= to; i++ {
		r := w.rec(i, "s1", telemetry.TypeHeartbeat, telemetry.SourceAgent)
		r.Heartbeat = &events.Heartbeat{Seq: uint64(i + 1), AgentVersion: "v", ConfigHash: "c", RunID: "r", IntervalSeconds: 60, Sources: map[string]string{}}
		d.addRecord(TRec{Record: r})
	}
	return d
}

// Whoever comes first on an idle node was not there when the agent started.
func TestLateImpostorOnAnIdleNode(t *testing.T) {
	for from, found := range map[int]int{0: 0, 2: 0, 5: 0, 6: 1, 100: 1} {
		w := base()
		w.job("1", "a", "s1", 0, 200)
		held(w, from, from+20, 99, "", "/usr/bin/nvidia-persistenced", 0)
		held(w, from+21, from+30, 10, "1", "/usr/bin/python3.11", 0)
		if fs := findings(Analyze(beats(w, t, from+30), DefaultConfig()), IDOutsideJob); len(fs) != found {
			t.Errorf("from round %d: %+v", from, fs)
		}
	}
}

// A first scan that could not read every process does not make the daemon a
// latecomer, but the start does not last for ever.
func TestDaemonAfterPartialScans(t *testing.T) {
	for _, c := range []struct{ partial, from, found int }{{3, 5, 0}, {3, 6, 1}, {50, 6, 1}} {
		w := gpuNode()
		held(w, c.from, c.from+20, 99, "", "/usr/bin/nvidia-persistenced", 0)
		for i := range c.partial {
			r := w.rec(i, "s1", telemetry.TypeSourceState, telemetry.SourceProc)
			r.State = telemetry.StateError
			w.recs = append(w.recs, r)
		}
		if _, fs, _ := besideJob(t, w, nil); len(fs) != c.found {
			t.Errorf("%+v: %+v", c, fs)
		}
	}
}

// Of two processes under one daemon path it cannot be told which is the daemon.
func TestTwoUnderOneDaemonPath(t *testing.T) {
	w := gpuNode()
	held(w, 0, 60, 100, "", "/usr/bin/nvidia-persistenced", 0)
	held(w, 0, 60, 101, "", "/usr/bin/nvidia-persistenced", 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 1 || strings.Contains(notes, "NVIDIA's daemon") || !strings.Contains(notes, "at once on s1") ||
		!strings.Contains(strings.Join(fs[0].Notes, " "), "more than one process ran under /usr/bin/nvidia-persistenced") {
		t.Errorf("%+v %q", fs, notes)
	}
	// A round or two of a second process is a fork.
	w = gpuNode()
	held(w, 0, 60, 100, "", "/usr/bin/nvidia-persistenced", 0)
	held(w, 1, 2, 101, "", "/usr/bin/nvidia-persistenced", 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 0 || !strings.Contains(notes, "of 2 process(es)") {
		t.Errorf("fork: %+v %q", fs, notes)
	}
}

// Too few rounds for a finding are no reason to call the run incomplete.
func TestBriefUnplacedProcess(t *testing.T) {
	w := base()
	w.job("1", "a", "s1", 0, 200)
	held(w, 20, 21, 99, "", "/usr/bin/nvidia-smi", 0)
	rep, fs, notes := besideJob(t, w, nil)
	if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusEvaluated || !strings.Contains(notes, "fewer rounds than --min-rounds") {
		t.Errorf("%+v %s %q %q", fs, st.Status, st.Reason, notes)
	}
}

// sacct cannot show that a job had no shard or MPS share, so such a process is
// noted and never a finding, whatever else is in the file.
func TestJobWithoutGPUHoldsOne(t *testing.T) {
	row := func(id, node, tres string) string {
		return id + "|bob|b|cpu|COMPLETED|" + at(0).Format(sacctTime) + "|" + at(200).Format(sacctTime) + "|" + node + "|billing=8,cpu=8," + tres + "node=1"
	}
	for name, c := range map[string]struct {
		rows []string
		said bool
	}{
		"shards the accounting does not record": {[]string{row("2", "s1", "")}, true},
		"a shard job elsewhere":                 {[]string{row("2", "s1", ""), row("3", "s2", "gres/shard=2,")}, true},
		"no count":                              {[]string{row("2", "s1", "gres/gpu=x,")}, true},
		"rows that contradict":                  {[]string{row("2", "s1", ""), row("2", "s1", "gres/gpu=1,")}, true},
		"its own row shows shards":              {[]string{row("2", "s1", "gres/shard=2,")}, false},
	} {
		w := gpuNode()
		w.sacct = append(w.sacct, c.rows...)
		held(w, 20, 30, 20, "2", "/usr/bin/python3.11", 0)
		_, fs, notes := besideJob(t, w, nil)
		if len(fs) != 0 || strings.Contains(notes, "job 2 on s1 in 11 round(s)") != c.said {
			t.Errorf("%s: %+v %q", name, fs, notes)
		}
	}
	// A job number that sacct does not list may be an array task.
	w := gpuNode()
	held(w, 20, 30, 20, "777", "/usr/bin/python3.11", 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 0 || !strings.Contains(notes, "job 777 on s1") {
		t.Errorf("unlisted: %+v %q", fs, notes)
	}
}

// A process that keeps only a mapping of the GPU has no device number.
func TestMappedGPUOutsideEveryJob(t *testing.T) {
	w := gpuNode()
	held(w, 20, 30, 99, "", "/usr/bin/python3.11")
	for i := range w.recs {
		if w.recs[i].SlurmJob == "" {
			w.recs[i].Match = telemetry.MatchPath
		}
	}
	rep, fs, _ := besideJob(t, w, nil)
	if st := status(rep, IDOutsideJob); len(fs) != 1 || st.Status != StatusEvaluated {
		t.Errorf("%+v %s %q", fs, st.Status, st.Reason)
	}
}

// Use outside every job that was too short for a finding is said.
func TestBriefProcessBesideAGPUJob(t *testing.T) {
	w := gpuNode()
	held(w, 20, 21, 99, "", "/usr/bin/python3.11", 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 0 || !strings.Contains(notes, "did not last --min-rounds") {
		t.Errorf("%+v %q", fs, notes)
	}
}

// A Kubernetes node runs the daemons outside every pod, with no job anywhere.
func TestNVIDIADaemonsOnAKubernetesNode(t *testing.T) {
	node := func() *world {
		w := base()
		w.pod(0, 60, "s1", "ns", "train", 1)
		return w
	}
	w := node()
	held(w, 0, 60, 1135, "", "/usr/bin/nvidia-persistenced", 0)
	rep, fs, notes := besideJob(t, w, func(c *Config) { c.SlurmNodes = nil })
	if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusEvaluated || !strings.Contains(notes, "outside every pod and job") || !strings.Contains(notes, "(s1: 61 from 1 process(es))") {
		t.Fatalf("%+v %s %q %q", fs, st.Status, st.Reason, notes)
	}
	if _, fs, notes := besideJob(t, w, func(c *Config) { c.HostAllow = []string{"/usr/bin/nvidia-persistenced"} }); len(fs) != 0 || notes != "" {
		t.Errorf("allowed: %+v %q", fs, notes)
	}
	// Later, under another path, or two at once: a finding.
	for name, add := range map[string]func(w *world){
		"later":      func(w *world) { held(w, 20, 30, 1135, "", "/usr/bin/nvidia-persistenced", 0) },
		"other path": func(w *world) { held(w, 0, 60, 1135, "", "/tmp/nvidia-persistenced", 0) },
		"two at once": func(w *world) {
			held(w, 0, 60, 1135, "", "/usr/bin/nvidia-persistenced", 0)
			held(w, 0, 60, 1136, "", "/usr/bin/nvidia-persistenced", 0)
		},
	} {
		w := node()
		add(w)
		if _, fs, _ := besideJob(t, w, nil); len(fs) != 1 {
			t.Errorf("%s: %+v", name, fs)
		}
	}
}

// idleSlurmNode is s1 while its only jobs run elsewhere, with the heartbeats of
// its agent.
func idleSlurmNode() *world {
	w := base()
	w.job("1", "a", "s2", 0, 200)
	for i := range 61 {
		r := w.rec(i, "s1", telemetry.TypeHeartbeat, telemetry.SourceAgent)
		r.Heartbeat = &events.Heartbeat{Seq: uint64(i + 1), AgentVersion: "v", ConfigHash: "c", RunID: "r", IntervalSeconds: 60, Sources: map[string]string{}}
		w.recs = append(w.recs, r)
	}
	return w
}

func TestNVIDIADaemonsOnAnIdleSlurmNode(t *testing.T) {
	w := idleSlurmNode()
	held(w, 0, 60, 1135, "", "/usr/bin/nvidia-persistenced", 0)
	rep, fs, notes := besideJob(t, w, nil)
	if st := status(rep, IDOutsideJob); len(fs) != 0 || st.Status != StatusEvaluated || !strings.Contains(notes, "(s1: 61 from 1 process(es))") {
		t.Fatalf("%+v %s %q %q", fs, st.Status, st.Reason, notes)
	}
	w = idleSlurmNode()
	held(w, 20, 30, 1135, "", "/usr/bin/nvidia-persistenced", 0)
	if _, fs, _ := besideJob(t, w, nil); len(fs) != 1 {
		t.Errorf("later: %+v", fs)
	}
	// Without heartbeats nothing marks the rounds of an idle node, and the
	// next thing recorded would count as the second round.
	w = base()
	w.job("1", "a", "s2", 0, 200)
	held(w, 0, 0, 1, "", "/usr/bin/nv-hostengine", 0)
	held(w, 20, 40, 1135, "", "/usr/bin/nvidia-persistenced", 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 1 || strings.Contains(notes, "NVIDIA's daemon") {
		t.Errorf("no heartbeats: %+v %q", fs, notes)
	}
}

// The agent writes a pod cgroup without a UID for a pod it cannot name.
func TestUnnamedPodIsNotADaemon(t *testing.T) {
	w := base()
	w.pod(0, 60, "s1", "ns", "train", 1)
	held(w, 0, 60, 1135, "", "/usr/bin/nvidia-persistenced", 0)
	for i := range w.recs {
		if w.recs[i].Type == telemetry.TypeGPUProcess {
			w.recs[i].Cgroup = telemetry.CgroupKubepods
		}
	}
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 1 || strings.Contains(notes, "NVIDIA's daemon") {
		t.Errorf("%+v %q", fs, notes)
	}
}

// A tenant's program that takes a daemon's short name stays a finding on both
// kinds of node.
func TestShortNameOfADaemon(t *testing.T) {
	kube := base()
	kube.pod(0, 60, "s1", "ns", "train", 1)
	for name, w := range map[string]*world{"Kubernetes": kube, "idle Slurm": idleSlurmNode()} {
		held(w, 0, 60, 99, "", "/home/a/nvidia-persistenced", 0)
		for i := range w.recs {
			if w.recs[i].Type == telemetry.TypeGPUProcess {
				w.recs[i].Comm = "nvidia-persiste"
			}
		}
		if _, fs, notes := besideJob(t, w, nil); len(fs) != 1 || strings.Contains(notes, "NVIDIA's daemon") {
			t.Errorf("%s: %+v %q", name, fs, notes)
		}
	}
}

// With scontrol a daemon on a node with a GPU job gets the same note, and the
// same limits. Load on a GPU that no job was given is not a daemon's.
func TestNVIDIADaemonsWithScontrol(t *testing.T) {
	load := func(gpu string) []telemetry.Record {
		var out []telemetry.Record
		for i := range 5 {
			util := 90.0
			out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Time: mid.Add(time.Duration(i) * time.Minute), Node: "n1", GPU: gpu, GPUUtilPercent: &util})
		}
		return out
	}
	daemon := func(gpu int, path string, from time.Time) []telemetry.Record {
		recs := gpuProc("n1", "", 1135, gpu, from)
		for i := range recs {
			recs[i].Exe, recs[i].Comm = path, "nvidia-persiste"
		}
		return recs
	}
	const path = "/usr/bin/nvidia-persistenced"
	run := func(recs []telemetry.Record, declared bool) Report {
		c := twoJobs()
		d := NewDataset()
		d.AddTelemetry("agent.jsonl", sampled(slices.Concat(recs, beating("n1", mid))))
		if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
			t.Fatal(err)
		}
		if err := d.AddScontrolJobs("jobs.json", jobsDoc(c.records...), nil); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		if declared {
			cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = c.declared, c.declared
		}
		return Analyze(d, cfg)
	}
	jobs := gpuProc("n1", "100", 1, 0, mid)
	for name, c := range map[string]struct {
		recs     []telemetry.Record
		declared bool
		found    int
	}{
		"on a job's GPU":        {slices.Concat(jobs, daemon(0, path, mid)), true, 1},
		"indices not declared":  {slices.Concat(jobs, daemon(0, path, mid)), false, 0},
		"load on a job's GPU":   {slices.Concat(jobs, daemon(0, path, mid), load("0")), true, 1},
		"on an idle free GPU":   {slices.Concat(jobs, daemon(3, path, mid)), true, 0},
		"short name, elsewhere": {slices.Concat(jobs, daemon(0, "/tmp/nvidia-persistenced", mid)), true, 1},
		"later":                 {slices.Concat(jobs, daemon(0, path, mid.Add(30*time.Minute))), true, 1},
	} {
		rep := run(c.recs, c.declared)
		if fs := findings(rep, IDOutsideJob); len(fs) != c.found {
			t.Errorf("%s: %+v %+v", name, fs, status(rep, IDOutsideJob))
		}
	}
	// Without heartbeats nothing shows who was there when the recording
	// started, and the finding stays as it was.
	d := NewDataset()
	d.AddTelemetry("agent.jsonl", slices.Concat(jobs, daemon(0, path, mid)))
	c := twoJobs()
	if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.AddScontrolJobs("jobs.json", jobsDoc(c.records...), nil); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = c.declared, c.declared
	if fs := findings(Analyze(d, cfg), IDOutsideJob); len(fs) != 1 {
		t.Errorf("no heartbeats: %+v", fs)
	}
	// The finding on a job's GPU says what to check, and --host-allow ends
	// it. On a free GPU the note says so.
	on := findings(run(slices.Concat(jobs, daemon(0, path, mid)), true), IDOutsideJob)
	if len(on) != 1 || !strings.Contains(strings.Join(on[0].Notes, " "), path+" may be NVIDIA's own daemon") {
		t.Errorf("on a job's GPU: %+v", on)
	}
	allowed := twoJobs()
	a := NewDataset()
	a.AddTelemetry("agent.jsonl", sampled(slices.Concat(jobs, daemon(0, path, mid), beating("n1", mid))))
	if err := a.AddSacct("sacct.txt", SacctFormatHeader+"\n"+strings.Join(allowed.sacct, "\n")+"\n", nil); err != nil {
		t.Fatal(err)
	}
	if err := a.AddScontrolJobs("jobs.json", jobsDoc(allowed.records...), nil); err != nil {
		t.Fatal(err)
	}
	with := DefaultConfig()
	with.GPUIndexNodes, with.GPUConstrainedNodes, with.HostAllow = allowed.declared, allowed.declared, []string{path}
	if fs := findings(Analyze(a, with), IDOutsideJob); len(fs) != 0 {
		t.Errorf("allowed: %+v", fs)
	}
	if st := status(run(slices.Concat(jobs, daemon(3, path, mid)), true), IDOutsideJob); !strings.Contains(strings.Join(st.Notes, " "), "GPU 3 of no job") {
		t.Errorf("note: %v", st.Notes)
	}
	// Load on a free GPU keeps the daemon's process in the finding.
	rep := run(slices.Concat(jobs, daemon(3, path, mid), load("3")), true)
	fs := findings(rep, IDOutsideJob)
	if len(fs) != 1 || !slices.ContainsFunc(fs[0].Evidence, func(e Evidence) bool { return e.Layer == Host }) {
		t.Errorf("load on a free GPU: %+v", fs)
	}
}

// The agent writes GPU usage only for pods: UsageFromSamples drops every line
// without one. Records with no pod, as use(w, ..., "") and sampled make them,
// are for when it writes them too; TestDaemonsWithWhatTheAgentWrites shows what
// happens to real records.
func use(w *world, from, to int, pod string) {
	for t := from; t <= to; t++ {
		r := w.rec(t, "s1", telemetry.TypeGPUUsage, "dcgm")
		util := 97.0
		r.GPU, r.GPUUtilPercent = "0", &util
		if pod != "" {
			r.Namespace, r.Pod = "ns", pod
		}
		w.recs = append(w.recs, r)
	}
}

// Use that nobody was given is not excused by the path of the process.
func TestDaemonPathUnderLoad(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for name, c := range map[string]struct {
		world func() *world
		found bool
	}{
		"idle Slurm node": {func() *world { w := idleSlurmNode(); use(w, 0, 60, ""); return w }, true},
		"no pod asks":     {func() *world { w := base(); w.pod(0, 60, "s1", "ns", "web", 0); use(w, 0, 60, ""); return w }, true},
		"others name pods": {func() *world {
			w := base()
			w.pod(0, 60, "s1", "ns", "train", 1)
			use(w, 0, 60, "")
			use(w, 0, 0, "train")
			return w
		}, true},
		"exporter names no pods": {func() *world { w := base(); w.pod(0, 60, "s1", "ns", "train", 1); use(w, 0, 60, ""); return w }, false},
		"the pod's own":          {func() *world { w := base(); w.pod(0, 60, "s1", "ns", "train", 1); use(w, 0, 60, "train"); return w }, false},
	} {
		w := c.world()
		held(w, 0, 60, 1135, "", path, 0)
		_, fs, notes := besideJob(t, w, func(cfg *Config) { cfg.SlurmNodes = nil })
		said := strings.Contains(notes, "NVIDIA's daemon")
		host := slices.ContainsFunc(fs, func(f Finding) bool {
			return slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Layer == Host })
		})
		if host != c.found || said == c.found {
			t.Errorf("%s: %+v %q", name, fs, notes)
		}
	}
}

// A restart of the agent does not make a latecomer one that was there before.
func TestAgentRestartVouchesForNoLatecomer(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	restart := func(w *world, at int) {
		r := w.rec(at, "s1", telemetry.TypeHeartbeat, telemetry.SourceAgent)
		r.Heartbeat = &events.Heartbeat{Seq: 1, AgentVersion: "v", ConfigHash: "c", RunID: "r2", IntervalSeconds: 60, Sources: map[string]string{}}
		w.recs = append(w.recs, r)
	}
	for name, node := range map[string]func() *world{"idle": idleSlurmNode, "busy": gpuNode} {
		for _, at := range []int{30, 40, 60} {
			w := node()
			held(w, 20, 60, 99, "", path, 0)
			restart(w, at)
			if _, fs, _ := besideJob(t, w, nil); len(fs) != 1 {
				t.Errorf("%s, restart at %d: %+v", name, at, fs)
			}
			// An update of the agent on a healthy node.
			w = node()
			held(w, 0, 60, 99, "", path, 0)
			restart(w, at)
			if _, fs, notes := besideJob(t, w, nil); len(fs) != 0 || !strings.Contains(notes, "NVIDIA's daemon") {
				t.Errorf("%s, update at %d: %+v %q", name, at, fs, notes)
			}
		}
	}
	// After a reboot the daemon is another process, there at the new start.
	w := idleSlurmNode()
	held(w, 0, 20, 1135, "", path, 0)
	restart(w, 30)
	held(w, 30, 60, 1201, "", path, 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 0 || !strings.Contains(notes, "of 2 process(es)") {
		t.Errorf("reboot: %+v %q", fs, notes)
	}
}

// Beside a GPU job, too, load that must be nobody's is not excused, and only
// heartbeats show who was there from the start.
func TestDaemonBesideAJobUnderLoad(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	run := func(w *world, gpus string) ([]Finding, string) {
		cfg := DefaultConfig()
		cfg.SlurmNodes = []string{"s1"}
		d := NewDataset()
		d.AddTelemetry("t.jsonl", sampled(w.recs))
		text := SacctFormatHeader + "\n" + strings.ReplaceAll(strings.Join(w.sacct, "\n"), "gres/gpu=2", "gres/gpu="+gpus)
		if err := d.AddSacct("sacct.txt", text+"\n", nil); err != nil {
			t.Fatal(err)
		}
		rep := Analyze(d, cfg)
		return findings(rep, IDOutsideJob), strings.Join(status(rep, IDOutsideJob).Notes, " | ")
	}
	node := func(loaded ...string) *world {
		w := gpuNode()
		held(w, 0, 60, 99, "", path, 0, 1)
		for i := range w.recs {
			if w.recs[i].Exe == path {
				w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1"}
			}
		}
		for _, g := range loaded {
			use(w, 0, 60, "")
			for i := len(w.recs) - 61; i < len(w.recs); i++ {
				w.recs[i].GPU = g
			}
		}
		return w
	}
	// One job with one GPU and load on two: one of them is nobody's.
	if fs, notes := run(node("0", "1"), "1"); len(fs) != 1 || strings.Contains(notes, "NVIDIA's daemon") {
		t.Errorf("more load than given: %+v %q", fs, notes)
	}
	// With load on one it may be the job's, and the note says so.
	if fs, notes := run(node("1"), "1"); len(fs) != 0 || !strings.Contains(notes, "load on GPU 1 could not be tied to an allocation") {
		t.Errorf("may be the job's: %+v %q", fs, notes)
	}
	if fs, notes := run(node(), "1"); len(fs) != 0 || strings.Contains(notes, "could not be tied") {
		t.Errorf("no load: %+v %q", fs, notes)
	}
	w := node()
	w.recs = slices.DeleteFunc(w.recs, func(r telemetry.Record) bool { return r.Type == telemetry.TypeHeartbeat })
	if fs, _ := run(w, "1"); len(fs) != 1 {
		t.Errorf("no heartbeats: %+v", fs)
	}
}

// beating is the heartbeats of the agent of a node, ten rounds from the start.
func beating(node string, from time.Time) []telemetry.Record {
	var out []telemetry.Record
	for i := range 10 {
		out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeHeartbeat, Source: telemetry.SourceAgent, Time: from.Add(time.Duration(i) * time.Minute), Node: node,
			Heartbeat: &events.Heartbeat{Seq: uint64(i + 1), AgentVersion: "v", ConfigHash: "c", RunID: "r", IntervalSeconds: 60, Sources: map[string]string{}}})
	}
	return out
}

// idleUse adds rounds of gpu_usage of an idle GPU that shows a little memory.
// The agent does not write usage without a pod yet.
func idleUse(w *world, node string, from, to int) {
	for t := from; t <= to; t++ {
		r := w.rec(t, node, telemetry.TypeGPUUsage, "dcgm")
		util, fb := 0.0, 4.0
		r.GPU, r.GPUUtilPercent, r.FBUsedMiB = "0", &util, &fb
		w.recs = append(w.recs, r)
	}
}

// hostFindings are the findings that rest on a process outside every pod and
// job.
func hostFindings(fs []Finding) []Finding {
	return slices.DeleteFunc(fs, func(f Finding) bool {
		return !slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Layer == Host })
	})
}

// What an idle GPU shows on a healthy node does not take the daemon's note
// away.
func TestDaemonOnAnIdleGPUWithSomeMemory(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for name, world := range map[string]func() *world{
		"idle Slurm":  func() *world { return idleSlurmNode() },
		"busy Slurm":  gpuNode,
		"no pod asks": func() *world { w := base(); w.pod(0, 60, "s1", "ns", "web", 0); return w },
		"GPU free later": func() *world {
			w := base()
			w.pod(0, 60, "s1", "ns", "web", 0)
			w.pod(0, 5, "s1", "ns", "train", 1)
			use(w, 0, 5, "train")
			return w
		},
	} {
		w := world()
		held(w, 0, 60, 1135, "", path, 0)
		idleUse(w, "s1", 10, 60)
		_, fs, notes := besideJob(t, w, func(cfg *Config) {
			if strings.Contains(name, "pod") || strings.Contains(name, "free") {
				cfg.SlurmNodes = nil
			}
		})
		if len(hostFindings(fs)) != 0 || !strings.Contains(notes, "NVIDIA's daemon") || strings.Contains(notes, "could not be tied") {
			t.Errorf("%s: %+v %q", name, fs, notes)
		}
	}
}

// While the pod list is not read, the use of a pod is not nobody's.
func TestDaemonWhilePodListFails(t *testing.T) {
	w := base()
	w.pod(0, 39, "s1", "ns", "train", 1)
	w.pod(50, 60, "s1", "ns", "train", 1)
	use(w, 0, 60, "")
	held(w, 0, 60, 1135, "", "/usr/bin/nvidia-persistenced", 0)
	w.recs = append(w.recs, beating("s1", t0)...)
	_, fs, notes := besideJob(t, w, func(cfg *Config) { cfg.SlurmNodes = nil })
	if len(hostFindings(fs)) != 0 || !strings.Contains(notes, "could not be tied") {
		t.Errorf("%+v %q", fs, notes)
	}
}

// Use that shows for a round or two after a job or pod ended does not add up.
func TestDaemonAfterAnEnd(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for name, c := range map[string]struct {
		linger int
		found  bool
	}{"two rounds": {2, false}, "longer": {6, true}} {
		slurm, kube := idleSlurmNode(), base()
		kube.pod(0, 60, "s1", "ns", "web", 0)
		for i := range 4 {
			from := 10 * (i + 1)
			id := fmt.Sprint(100 + i)
			// The job ends between two rounds.
			slurm.job(id, "a", "s1", from, from+3)
			use(slurm, from, from+3+c.linger, "")
			pod := "train-" + id
			kube.pod(from, from+3, "s1", "ns", pod, 1)
			use(kube, from, from+3, pod)
			use(kube, from+4, from+3+c.linger, "")
		}
		for kind, w := range map[string]*world{"Slurm": slurm, "Kubernetes": kube} {
			held(w, 0, 60, 1135, "", path, 0)
			_, fs, notes := besideJob(t, w, func(cfg *Config) {
				if kind == "Kubernetes" {
					cfg.SlurmNodes = nil
				}
			})
			if (len(hostFindings(fs)) > 0) != c.found || !c.found && !strings.Contains(notes, "load on GPU 0 could not be tied") {
				t.Errorf("%s, %s: %+v %q", kind, name, fs, notes)
			}
		}
	}
}

// A stream of short jobs or pods with one GPU does not hide load on GPUs they
// never had.
func TestDaemonUnderLoadBesideShortJobs(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for _, every := range []int{2, 3} {
		slurm, kube := idleSlurmNode(), base()
		kube.pod(0, 100, "s1", "ns", "web", 0)
		for from := 1; from < 100; from += every {
			id := fmt.Sprint(1000 + from)
			slurm.job(id, "a", "s1", from, from)
			slurm.sacct[len(slurm.sacct)-1] = strings.ReplaceAll(slurm.sacct[len(slurm.sacct)-1], "gres/gpu=2", "gres/gpu=1")
			kube.pod(from, from, "s1", "ns", "train-"+id, 1)
		}
		for kind, w := range map[string]*world{"Slurm": slurm, "Kubernetes": kube} {
			held(w, 0, 100, 1135, "", path, 0, 1, 2, 3)
			for i := range w.recs {
				if w.recs[i].Exe == path {
					w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"}
				}
			}
			for _, g := range []string{"0", "1", "2", "3"} {
				use(w, 0, 100, "")
				for i := len(w.recs) - 101; i < len(w.recs); i++ {
					w.recs[i].GPU = g
				}
			}
			_, fs, notes := besideJob(t, w, func(cfg *Config) {
				if kind == "Kubernetes" {
					cfg.SlurmNodes = nil
				}
			})
			if len(hostFindings(fs)) == 0 || strings.Contains(notes, "NVIDIA's daemon") {
				t.Errorf("%s every %d: %+v %q", kind, every, fs, notes)
			}
		}
	}
}

// Where the exporter names no pods, the requests of the pods are what can
// account for use, one GPU each.
func TestDaemonLoadAgainstPodRequests(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for loaded, found := range map[int]bool{1: false, 2: true} {
		w := base()
		w.pod(0, 60, "s1", "ns", "train", 1)
		held(w, 0, 60, 1135, "", path, 0, 1)
		for i := range w.recs {
			if w.recs[i].Exe == path {
				w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1"}
			}
		}
		for g := range loaded {
			use(w, 0, 60, "")
			for i := len(w.recs) - 61; i < len(w.recs); i++ {
				w.recs[i].GPU = strconv.Itoa(g)
			}
		}
		_, fs, notes := besideJob(t, w, func(cfg *Config) { cfg.SlurmNodes = nil })
		if (len(hostFindings(fs)) > 0) != found {
			t.Errorf("%d loaded: %+v %q", loaded, fs, notes)
		}
	}
}

// shortJobs is a busy node with four GPUs: every minute a job or pod starts on
// the next GPU, runs for three rounds, and its load shows for one more.
func shortJobs(kind string, named bool) *world {
	w := base()
	if kind == "Slurm" {
		w = idleSlurmNode()
	} else {
		w.pod(0, 40, "s1", "ns", "web", 0)
	}
	for from := 1; from < 30; from++ {
		g, id := from%4, fmt.Sprint(2000+from)
		usage := func(t int, pod string) {
			use(w, t, t, pod)
			w.recs[len(w.recs)-1].GPU = strconv.Itoa(g)
		}
		if kind == "Slurm" {
			w.job(id, "a", "s1", from, from+2)
			w.sacct[len(w.sacct)-1] = strings.ReplaceAll(w.sacct[len(w.sacct)-1], "gres/gpu=2", "gres/gpu=1")
			held(w, from, from+2, 3000+from, id, "/usr/bin/python3.11", g)
			for i := len(w.recs) - 3; i < len(w.recs); i++ {
				w.recs[i].Devices = []string{"/dev/nvidia" + strconv.Itoa(g)}
			}
			for t := from; t <= from+3; t++ {
				usage(t, "")
			}
			continue
		}
		w.pod(from, from+2, "s1", "ns", "train-"+id, 1)
		for t := from; t <= from+2; t++ {
			pod := ""
			if named {
				pod = "train-" + id
			}
			usage(t, pod)
		}
		usage(from+3, "")
	}
	held(w, 0, 40, 1135, "", "/usr/bin/nvidia-persistenced", 0, 1, 2, 3)
	for i := range w.recs {
		if w.recs[i].Exe == "/usr/bin/nvidia-persistenced" {
			w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"}
		}
	}
	return w
}

func TestDaemonOnABusyNodeWithShortJobs(t *testing.T) {
	for _, c := range []struct {
		kind  string
		named bool
	}{{"Slurm", false}, {"Kubernetes", false}, {"Kubernetes", true}} {
		_, fs, notes := besideJob(t, shortJobs(c.kind, c.named), func(cfg *Config) {
			if c.kind == "Kubernetes" {
				cfg.SlurmNodes = nil
			}
		})
		if len(hostFindings(fs)) != 0 || !strings.Contains(notes, "NVIDIA's daemon") || !strings.Contains(notes, "right after a job or pod ended was excused in ") {
			t.Errorf("%+v: %+v %q", c, fs, notes)
		}
	}
}

// Where the records say which GPU an ended pod had, only that one is excused.
func TestDaemonAfterAnEndOnAnotherGPU(t *testing.T) {
	for gpu, found := range map[string]bool{"0": false, "1": true} {
		w := base()
		w.pod(0, 60, "s1", "ns", "web", 0)
		for i := range 4 {
			from := 10 * (i + 1)
			pod := "train-" + strconv.Itoa(i)
			w.pod(from, from+3, "s1", "ns", pod, 1)
			use(w, from, from+3, pod)
			use(w, from+4, from+5, "")
			w.recs[len(w.recs)-2].GPU, w.recs[len(w.recs)-1].GPU = gpu, gpu
		}
		held(w, 0, 60, 1135, "", "/usr/bin/nvidia-persistenced", 0, 1)
		for i := range w.recs {
			if w.recs[i].Exe == "/usr/bin/nvidia-persistenced" {
				w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1"}
			}
		}
		_, fs, notes := besideJob(t, w, func(cfg *Config) { cfg.SlurmNodes = nil })
		if (len(hostFindings(fs)) > 0) != found || !found && !strings.Contains(notes, "excused in 8 round(s), on GPU 0") {
			t.Errorf("GPU %s: %+v %q", gpu, fs, notes)
		}
	}
}

// Nothing says which GPU a share is on, so load beside a share job is nobody's
// as far as the records go, however many shards it has.
func TestDaemonUnderLoadBesideAShareJob(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for _, tres := range []string{"gres/shard=1", "gres/shard=4", "gres/shard:a100=64,gres/shard=64", "gres/mps=50"} {
		for _, every := range []int{0, 3} {
			for loaded, found := range map[int]bool{0: false, 1: true, 4: true} {
				w := idleSlurmNode()
				add := func(id string, from, to int) {
					w.job(id, "a", "s1", from, to)
					w.sacct[len(w.sacct)-1] = strings.ReplaceAll(w.sacct[len(w.sacct)-1], "gres/gpu=2", tres)
				}
				if every == 0 {
					add("500", 0, 100)
				}
				for from := 1; every > 0 && from < 100; from += every {
					add(fmt.Sprint(1000+from), from, from)
				}
				// A GPU job long ago, so that sacct is known to list GPUs.
				w.job("7", "a", "s2", 0, 1)
				held(w, 0, 100, 1135, "", path, 0, 1, 2, 3)
				for i := range w.recs {
					if w.recs[i].Exe == path {
						w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"}
					}
				}
				for g := range loaded {
					use(w, 0, 100, "")
					for i := len(w.recs) - 101; i < len(w.recs); i++ {
						w.recs[i].GPU = strconv.Itoa(g)
					}
				}
				_, fs, notes := besideJob(t, w, nil)
				// With a job only now and then, rounds without one have
				// load that nothing accounts for.
				want := found
				if (len(hostFindings(fs)) > 0) != want {
					t.Errorf("%s every %d, %d loaded: %+v %q", tres, every, loaded, fs, notes)
				}
			}
		}
	}
}

// Without scontrol a healthy node with four shard jobs keeps the finding:
// nothing says that the load is theirs.
func TestDaemonOnABusyShardNode(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	w := idleSlurmNode()
	for g := range 4 {
		id := fmt.Sprint(500 + g)
		w.job(id, "a", "s1", 0, 100)
		w.sacct[len(w.sacct)-1] = strings.ReplaceAll(w.sacct[len(w.sacct)-1], "gres/gpu=2", "gres/shard=1")
		held(w, 0, 100, 3000+g, id, "/usr/bin/python3.11", g)
		use(w, 0, 100, "")
		for i := len(w.recs) - 101; i < len(w.recs); i++ {
			w.recs[i].GPU = strconv.Itoa(g)
		}
	}
	w.job("7", "a", "s2", 0, 1)
	held(w, 0, 100, 1135, "", path, 0, 1, 2, 3)
	for i := range w.recs {
		if w.recs[i].Exe == path {
			w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"}
		}
	}
	_, fs, notes := besideJob(t, w, nil)
	if len(fs) != 1 || fs[0].Severity != anomaly.Low || strings.Contains(notes, "NVIDIA's daemon") {
		t.Errorf("%+v %q", fs, notes)
	}
}

// Records need not show every GPU of a job, or only its own, and the order of
// the jobs decides nothing.
func TestDaemonAfterAnEndWithPartialRecords(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	devices := func(w *world, exe string, gpus ...string) {
		for i := range w.recs {
			if w.recs[i].Exe != exe {
				continue
			}
			w.recs[i].Devices = nil
			for _, g := range gpus {
				w.recs[i].Devices = append(w.recs[i].Devices, "/dev/nvidia"+g)
			}
		}
	}
	for name, jobs := range map[string][]struct {
		count string
		minor []int
	}{
		"two GPUs, one recorded":    {{"2", []int{0}}},
		"the first could take both": {{"1", []int{0, 1}}, {"1", []int{0}}},
		"the other order":           {{"1", []int{0}}, {"1", []int{0, 1}}},
	} {
		w := idleSlurmNode()
		var ids []string
		for k := range 4 {
			from := 10 * (k + 1)
			for n, c := range jobs {
				id := fmt.Sprint(600 + 10*k + n)
				ids = append(ids, id)
				w.job(id, "a", "s1", from, from+3)
				w.sacct[len(w.sacct)-1] = strings.ReplaceAll(w.sacct[len(w.sacct)-1], "gres/gpu=2", "gres/gpu="+c.count)
				exe := "/usr/bin/job" + id
				held(w, from, from+3, 3000+len(ids), id, exe, c.minor...)
				var names []string
				for _, m := range c.minor {
					names = append(names, strconv.Itoa(m))
				}
				devices(w, exe, names...)
			}
			for _, g := range []string{"0", "1"} {
				use(w, from, from+5, "")
				for i := len(w.recs) - 6; i < len(w.recs); i++ {
					w.recs[i].GPU = g
				}
			}
		}
		held(w, 0, 60, 1135, "", path, 0, 1)
		devices(w, path, "0", "1")
		_, fs, notes := besideJob(t, w, nil)
		if len(hostFindings(fs)) != 0 || !strings.Contains(notes, "right after a job or pod ended") {
			t.Errorf("%s: %+v %q", name, fs, notes)
		}
	}
}

func TestShareIndices(t *testing.T) {
	for in, want := range map[string][]int{
		"2/4,0/4": {0}, "2/4,0/4,1/4": {0, 2}, "IDX:1": {1}, "IDX:0-1": {0, 1}, "IDX:x": nil,
		"": nil, "CNT:1/4": nil, strings.Repeat("1/4,", maxIdxText): nil,
	} {
		if got := shareIndices(in); !slices.Equal(got, want) {
			t.Errorf("%.20q: %v, want %v", in, got, want)
		}
	}
}

// sampled adds idle samples of the GPUs that a daemon path holds, where the
// records have none. The agent does not write usage without a pod yet.
func sampled(recs []telemetry.Record) []telemetry.Record {
	type sample struct {
		node, gpu string
		at        int64
	}
	seen := map[sample]bool{}
	for _, r := range recs {
		if r.Type == telemetry.TypeGPUUsage {
			seen[sample{r.Node, r.GPU, r.Time.Unix()}] = true
		}
	}
	out := slices.Clone(recs)
	for _, r := range recs {
		if r.Type != telemetry.TypeGPUProcess || !slices.Contains(nvidiaDaemons, r.Exe) {
			continue
		}
		gpus, _ := deviceGPUs(&TRec{Record: r})
		for _, g := range gpus {
			k := sample{r.Node, strconv.Itoa(g), r.Time.Unix()}
			if seen[k] {
				continue
			}
			seen[k] = true
			util, fb := 0.0, 0.0
			out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: "dcgm", Time: r.Time, Node: r.Node, GPU: k.gpu, GPUUtilPercent: &util, FBUsedMiB: &fb})
		}
	}
	return out
}

// Without a record of the usage of a GPU there is no load to check, and the
// process stays a finding that says so. A sample missed now and then does not
// count.
func TestDaemonWithoutUsageRecords(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	nodes := map[string]func() *world{
		"Kubernetes": func() *world { w := base(); w.pod(0, 60, "s1", "ns", "web", 0); return w },
		"idle Slurm": idleSlurmNode,
		"busy Slurm": gpuNode,
	}
	for name, node := range nodes {
		for kind, c := range map[string]struct {
			sample func(tick int) string // the GPU sampled in a round, or ""
			found  bool
		}{
			"all rounds": {func(int) string { return "1" }, false},
			"two missed": {func(i int) string {
				if i == 20 || i == 21 {
					return ""
				}
				return "1"
			}, false},
			"none":        {func(int) string { return "" }, true},
			"another GPU": {func(int) string { return "0" }, true},
			"ten rounds missed": {func(i int) string {
				if i >= 20 && i < 30 {
					return ""
				}
				return "1"
			}, true},
		} {
			w := node()
			held(w, 0, 60, 1135, "", path, 1)
			for i := len(w.recs) - 61; i < len(w.recs); i++ {
				w.recs[i].Devices = []string{"/dev/nvidia1"}
			}
			for i := range 61 {
				if g := c.sample(i); g != "" {
					r := w.rec(i, "s1", telemetry.TypeGPUUsage, "dcgm")
					util := 0.0
					r.GPU, r.GPUUtilPercent = g, &util
					w.recs = append(w.recs, r)
				}
			}
			cfg := DefaultConfig()
			if name != "Kubernetes" {
				cfg.SlurmNodes = []string{"s1"}
			}
			rep := Analyze(w.ds(t), cfg)
			fs := hostFindings(findings(rep, IDOutsideJob))
			said := len(fs) == 1 && strings.Contains(strings.Join(fs[0].Notes, " "), "no usage was recorded for GPU 1, so "+path)
			// Beside a job the note says what could not be checked.
			found := c.found && name != "busy Slurm"
			noted := strings.Contains(strings.Join(status(rep, IDOutsideJob).Notes, " "), "for GPU 1, so load there could not be checked")
			if noted != (c.found && name == "busy Slurm") {
				t.Errorf("%s, %s: note %v", name, kind, status(rep, IDOutsideJob).Notes)
			}
			if (len(fs) > 0) != found || said != found {
				t.Errorf("%s, %s: %+v", name, kind, findings(rep, IDOutsideJob))
			}
		}
	}
}

// Where scontrol names the GPU of a shard job, load on it is that job's.
func TestDaemonBesideAShardThatScontrolPlaces(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for gpu, found := range map[string]bool{"0": false, "1": true} {
		j := oneNode(100, "n1", "shard:2(2/4,0/4)")
		var recs []telemetry.Record
		for i := range 10 {
			at, util, pid := s0.Add(time.Duration(i)*time.Minute), 90.0, 1135
			recs = append(recs,
				telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: telemetry.SourceProc, Time: at, Node: "n1", PID: &pid, Comm: "nvidia-persiste", Exe: path, Cgroup: telemetry.CgroupHost, Devices: []string{"/dev/nvidia0", "/dev/nvidia1"}},
				telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Source: "dcgm", Time: at, Node: "n1", GPU: gpu, GPUUtilPercent: &util})
		}
		d := NewDataset()
		d.AddTelemetry("agent.jsonl", sampled(slices.Concat(recs, beating("n1", s0))))
		sacct := allocRow("100", "a1", "n1", 0, s0, s0.Add(time.Hour)) + "\n" + allocRow("101", "a2", "n2", 1, s0, s0.Add(time.Hour))
		if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+sacct+"\n", nil); err != nil {
			t.Fatal(err)
		}
		if err := d.AddScontrolJobs("jobs.json", jobsDoc(j), nil); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = []string{"n1"}, []string{"n1"}
		rep := Analyze(d, cfg)
		if (len(hostFindings(findings(rep, IDOutsideJob))) > 0) != found {
			t.Errorf("load on GPU %s: %+v %+v", gpu, findings(rep, IDOutsideJob), status(rep, IDOutsideJob))
		}
	}
}

// Healthy busy nodes: nvidia-persistenced from the start beside a GPU job, with
// no records of usage, or with a shard job on a second GPU.
func TestDaemonBesideAJobOnAHealthyNode(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for name, c := range map[string]struct {
		shard  bool
		loaded []string
		found  bool
	}{
		"no usage records":              {false, nil, false},
		"a shard job beside, both load": {true, []string{"0", "1"}, false},
		"load on more than given":       {true, []string{"0", "1", "2", "3"}, true},
	} {
		w := gpuNode()
		if c.shard {
			w.job("2", "b", "s1", 0, 200)
			w.sacct[len(w.sacct)-1] = strings.ReplaceAll(w.sacct[len(w.sacct)-1], "gres/gpu=2", "gres/shard=1")
			held(w, 0, 60, 11, "2", "/usr/bin/python3.11", 1)
		}
		w.sacct[0] = strings.ReplaceAll(w.sacct[0], "gres/gpu=2", "gres/gpu=1")
		held(w, 0, 60, 1135, "", path, 0, 1, 2, 3)
		for i := range w.recs {
			if w.recs[i].Exe == path {
				w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"}
			}
		}
		for _, g := range c.loaded {
			use(w, 0, 60, "")
			for i := len(w.recs) - 61; i < len(w.recs); i++ {
				w.recs[i].GPU = g
			}
		}
		// Not through besideJob, which adds the samples that are missing.
		cfg := DefaultConfig()
		rep := Analyze(w.ds(t), cfg)
		if fs := hostFindings(findings(rep, IDOutsideJob)); (len(fs) > 0) != c.found {
			t.Errorf("%s: %+v %+v", name, fs, status(rep, IDOutsideJob))
		}
	}
}

// scraped is the usage of one scrape of an A100 that two pods shared, at every
// round: all of it, or only the metric whose name keep matches.
func scraped(t *testing.T, w *world, keep string) {
	t.Helper()
	text, err := os.ReadFile("../telemetry/testdata/dcgm-shared-vgpu.prom")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(text), "\n") {
		if strings.Contains(l, keep) {
			lines = append(lines, l)
		}
	}
	samples, bad, err := telemetry.ParseExposition(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if err != nil || bad != 0 {
		t.Fatal(bad, err)
	}
	usage := telemetry.UsageFromSamples(samples).Usage
	if len(usage) != 2 || !usage[0].ZeroUnknown || !usage[1].ZeroUnknown {
		t.Fatalf("%q: %+v", keep, usage)
	}
	for i := 0; i <= 60; i++ {
		for _, u := range usage {
			r := w.rec(i, "s1", telemetry.TypeGPUUsage, "dcgm")
			r.Namespace, r.Pod, r.GPU = u.Namespace, u.Pod, u.GPU
			r.FBUsedMiB, r.GPUUtilPercent, r.ZeroUnknown = u.FBUsedMiB, u.UtilPercent, u.ZeroUnknown
			w.recs = append(w.recs, r)
		}
	}
}

// On a time sliced node the exporter may not know whose the load is. The pods
// on the GPU account for it; without one that was given a GPU nothing does.
func TestDaemonBesideUnmeasuredUse(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	for _, keep := range []string{"", "DCGM_FI_DEV_FB_USED_BYTES", "DCGM_FI_DEV_GPU_UTIL_RATIO"} {
		for _, given := range []int{1, 0} {
			w := base()
			w.pod(0, 60, "s1", "tenant-a", "gpw-share-a", given)
			w.pod(0, 60, "s1", "tenant-b", "gpw-share-b", given)
			scraped(t, w, keep)
			held(w, 0, 60, 1135, "", path, 0)
			rep := Analyze(w.ds(t), DefaultConfig())
			fs := hostFindings(findings(rep, IDOutsideJob))
			notes := strings.Join(status(rep, IDOutsideJob).Notes, " | ")
			if given == 1 && (len(fs) != 0 || !strings.Contains(notes, "load on GPU 0 could not be put down to a pod")) {
				t.Errorf("%q, pods with a GPU: %+v %q", keep, fs, notes)
			}
			if given == 0 && (len(fs) != 1 || strings.Contains(notes, "NVIDIA's daemon")) {
				t.Errorf("%q, no pod was given the GPU: %+v %q", keep, fs, notes)
			}
		}
	}
}

// A usage record without any value checks nothing.
func TestDaemonBesideAUsageRecordWithoutAValue(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	w := base()
	w.pod(0, 60, "s1", "ns", "web", 0)
	for i := 0; i <= 60; i++ {
		r := w.rec(i, "s1", telemetry.TypeGPUUsage, "dcgm")
		r.GPU = "0"
		w.recs = append(w.recs, r)
	}
	held(w, 0, 60, 1135, "", path, 0)
	fs := hostFindings(findings(Analyze(w.ds(t), DefaultConfig()), IDOutsideJob))
	if len(fs) != 1 || !strings.Contains(strings.Join(fs[0].Notes, " "), "no usage was recorded for GPU 0") {
		t.Errorf("%+v", fs)
	}
}

// exported adds, in every round, the usage that the agent makes of the text of
// an exporter.
func exported(t *testing.T, w *world, text string) {
	t.Helper()
	samples, bad, err := telemetry.ParseExposition(strings.NewReader(text))
	if err != nil || bad != 0 {
		t.Fatal(bad, err)
	}
	usage := telemetry.UsageFromSamples(samples).Usage
	for i := 0; i <= 60; i++ {
		for _, u := range usage {
			r := w.rec(i, "s1", telemetry.TypeGPUUsage, "dcgm")
			r.Namespace, r.Pod, r.GPU = u.Namespace, u.Pod, u.GPU
			r.FBUsedMiB, r.GPUUtilPercent, r.ZeroUnknown = u.FBUsedMiB, u.UtilPercent, u.ZeroUnknown
			w.recs = append(w.recs, r)
		}
	}
}

// Which nodes get the note today, with the records the agent can write:
// nvidia-persistenced from the start on all four GPUs of a healthy node.
func TestDaemonsWithWhatTheAgentWrites(t *testing.T) {
	const path = "/usr/bin/nvidia-persistenced"
	// An exporter line for every GPU, with the pod where one has it.
	text := func(pods int) string {
		var b strings.Builder
		for g := range 4 {
			label := ""
			if g < pods {
				label = fmt.Sprintf(`,namespace="ns",pod="train-%d"`, g)
			}
			fmt.Fprintf(&b, "DCGM_FI_DEV_GPU_UTIL{gpu=\"%d\"%s} 0\n", g, label)
		}
		return b.String()
	}
	kube := func(pods int) *world {
		w := base()
		w.pod(0, 60, "s1", "ns", "web", 0)
		for g := range pods {
			w.pod(0, 60, "s1", "ns", fmt.Sprintf("train-%d", g), 1)
		}
		return w
	}
	for name, c := range map[string]struct {
		world func() *world
		pods  int
		found bool
	}{
		"pods on all four GPUs":    {func() *world { return kube(4) }, 4, false},
		"one GPU free":             {func() *world { return kube(3) }, 3, true},
		"no GPU pod":               {func() *world { return kube(0) }, 0, true},
		"Slurm without a GPU job":  {idleSlurmNode, 0, true},
		"Slurm held by a GPU job":  {gpuNode, 0, false},
		"Slurm with scontrol jobs": {gpuNode, 0, true},
	} {
		w := c.world()
		exported(t, w, text(c.pods))
		held(w, 0, 60, 1135, "", path, 0, 1, 2, 3)
		for i := range w.recs {
			if w.recs[i].Exe == path {
				w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1", "/dev/nvidia2", "/dev/nvidia3"}
			}
		}
		cfg := DefaultConfig()
		if strings.HasPrefix(name, "Slurm") {
			cfg.SlurmNodes = []string{"s1"}
		}
		ds := w.ds(t)
		if name == "Slurm with scontrol jobs" {
			if err := ds.AddScontrolJobs("jobs.json", jobsDoc(sjob{id: 1, account: "a", start: t0, end: t0.Add(200 * time.Minute), nodeList: "s1", nodes: []string{"s1|gpu:a100:2(IDX:0-1)"}}), nil); err != nil {
				t.Fatal(err)
			}
			cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = []string{"s1"}, []string{"s1"}
		}
		rep := Analyze(ds, cfg)
		fs := hostFindings(findings(rep, IDOutsideJob))
		noted := strings.Contains(strings.Join(status(rep, IDOutsideJob).Notes, " "), "NVIDIA's daemon")
		if (len(fs) > 0) != c.found || noted == c.found {
			t.Errorf("%s: %+v %+v", name, fs, status(rep, IDOutsideJob))
		}
		// --host-allow is the way out until the agent records free GPUs.
		cfg.HostAllow = []string{path}
		if fs := hostFindings(findings(Analyze(ds, cfg), IDOutsideJob)); len(fs) != 0 {
			t.Errorf("%s, allowed: %+v", name, fs)
		}
	}
}
