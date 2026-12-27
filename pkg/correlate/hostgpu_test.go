// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"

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
	return w
}

func besideJob(t *testing.T, w *world, change func(*Config)) (Report, []Finding, string) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.SlurmNodes = []string{"s1"}
	if change != nil {
		change(&cfg)
	}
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
		if !strings.Contains(notes, "under "+path+",") || !strings.Contains(notes, "(s1: 61 from 1 process(es))") {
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
