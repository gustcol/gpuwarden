// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"errors"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func (w *world) unread(from, to int, node string) {
	for t := from; t <= to; t++ {
		r := w.rec(t, node, telemetry.TypeSourceState, telemetry.SourceProc)
		r.State, r.UnreadableProcesses = telemetry.StateError, 14
		w.recs = append(w.recs, r)
	}
}

func hostLayer(rep Report) LayerStatus {
	for _, l := range rep.Layers {
		if l.Layer == Host {
			return l
		}
	}
	return LayerStatus{}
}

func TestUnreadProcessesDegradeTheHostLayer(t *testing.T) {
	w := base()
	if rep := run(t, w.ds(t)); hostLayer(rep).Status != LayerPresent {
		t.Fatalf("before: %+v", hostLayer(rep))
	}
	w.unread(0, 120, "n1")
	rep := run(t, w.ds(t))
	if l := hostLayer(rep); l.Status != LayerDegraded || !strings.Contains(l.Reason, "14") || !rep.Incomplete() {
		t.Errorf("host layer: %+v", l)
	}
	if len(rep.Findings) != 0 {
		t.Errorf("a gap is no finding by itself: %+v", rep.Findings)
	}
	// Left out, the layer takes its states with it.
	if l := hostLayer(run(t, w.ds(t, Host))); l.Status != LayerAbsent {
		t.Errorf("without host: %+v", l)
	}
}

func TestUnreadProcessesWithoutAnyGPUProcess(t *testing.T) {
	w := &world{}
	w.pod(0, 30, "n1", "team-a", "train", 1)
	w.unread(0, 30, "n1")
	rep := run(t, w.ds(t))
	if l := hostLayer(rep); l.Status != LayerUnreadable || l.Records != 0 || !rep.Incomplete() {
		t.Errorf("host layer: %+v", l)
	}
	// State records are no rounds, so they cannot keep a stopped node alive.
	w = &world{}
	w.unread(0, 30, "n1")
	if rep = run(t, w.ds(t)); len(rep.Findings) != 0 {
		t.Errorf("states alone: %+v", rep.Findings)
	}
}

// A tenant that is unreadable must not remove or lower a contradiction.
func TestUnreadProcessesKeepTheContradiction(t *testing.T) {
	w := base()
	w.pod(0, 120, "n1", "team-b", "quiet", 1)
	w.usage(0, 120, "n1", "team-b", "quiet", bumpy)
	w.proc(0, 30, "n1", "team-b", "quiet", "python3")
	before := one(t, run(t, w.ds(t)), IDTelemetry)
	w.unread(40, 120, "n1")
	after := one(t, run(t, w.ds(t)), IDTelemetry)
	if after.Severity != before.Severity || layers(after) != layers(before) {
		t.Errorf("got %s %s", after.Severity, layers(after))
	}
	said := false
	for _, e := range after.Evidence {
		said = said || strings.Contains(e.Reason, "could not read every process")
	}
	if !said {
		t.Errorf("evidence does not say it: %+v", after.Evidence)
	}
}

func TestReadTelemetryKeepsStatesAndOldRecords(t *testing.T) {
	old := `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T12:00:00Z","node":"n","pid":1,"devices":["/dev/nvidia0"]}`
	state := `{"schemaVersion":"1","type":"source_state","source":"proc","time":"2026-03-01T12:00:00Z","node":"n\u001b[2J","state":"error","unreadableProcesses":-5}`
	recs, err := ReadTelemetry(strings.NewReader(old+"\n"+state+"\n"), 0)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %+v", err, recs)
	}
	d := NewDataset()
	for _, r := range recs {
		d.addRecord(r)
	}
	d.given["telemetry"] = true
	l := d.Status(Host)
	if l.Status != LayerDegraded || strings.ContainsRune(l.Reason, 0x1b) || strings.Contains(l.Reason, "-5") {
		t.Errorf("host layer: %+v", l)
	}
}

// State records must not be rounds or evidence: the rules see the same
// records with and without them.
func TestStatesStayOutOfTheTelemetry(t *testing.T) {
	w := base()
	w.unread(0, 120, "n1")
	d := w.ds(t)
	if len(d.States) != 121 {
		t.Fatalf("states = %d", len(d.States))
	}
	for _, r := range d.Telemetry {
		if r.Type == telemetry.TypeSourceState {
			t.Fatal("a state record is among the telemetry")
		}
	}
	// Leaving another layer out keeps what is known about the host view.
	for _, l := range []Layer{Scheduler, GPU, Network} {
		if got := hostLayer(run(t, w.ds(t, l))); got.Status != LayerDegraded {
			t.Errorf("without %s: %+v", l, got)
		}
	}
}

func TestUnreadOnAnAlreadyDegradedHostLayer(t *testing.T) {
	w := base()
	w.unread(0, 120, "n1")
	d := w.ds(t)
	d.fail("other.jsonl", []Layer{Host}, errors.New("broken"))
	l := hostLayer(run(t, d))
	if l.Status != LayerDegraded || !strings.Contains(l.Reason, "broken") || !strings.Contains(l.Reason, "could not read every process") {
		t.Errorf("host layer: %+v", l)
	}
}

func TestUnreadPodsAndOldRecordings(t *testing.T) {
	w := base()
	l := hostLayer(run(t, w.ds(t)))
	if !strings.Contains(strings.Join(l.Notes, "\n"), "no source_state record") || l.Status != LayerPresent {
		t.Errorf("old recording: %+v", l)
	}
	r := w.rec(1, "n1", telemetry.TypeSourceState, telemetry.SourceProc)
	r.State, r.Namespace, r.Pod = telemetry.StateError, "team-z", "x\x1b"
	w.recs = append(w.recs, r)
	l = hostLayer(run(t, w.ds(t)))
	if len(l.UnreadPods) != 1 || l.UnreadPods[0] != "team-z/x?" || strings.Contains(strings.Join(l.Notes, "\n"), "no source_state record") {
		t.Errorf("pods: %+v", l)
	}
}

func TestUnreadNoteKeepsToTheNodeAndTheTime(t *testing.T) {
	w := base()
	w.unread(10, 20, "n1")
	r := w.rec(50, "n2", telemetry.TypeSourceState, telemetry.SourceProc)
	r.State = telemetry.StateOK
	w.recs = append(w.recs, r)
	ix := &index{ds: w.ds(t)}
	for _, c := range []struct {
		node     string
		from, to int
		said     bool
	}{
		{"n1", 0, 120, true}, {"n1", 20, 30, true}, {"n1", 0, 10, true},
		{"n1", 0, 9, false}, {"n1", 21, 120, false}, {"n2", 0, 120, false},
	} {
		if got := ix.unreadNote(c.node, at(c.from), at(c.to)); (got != "") != c.said {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// The outflow rule says that no process of the pod held a device. With a gap
// in the host view it says that too, and rates the finding the same.
func TestUnreadProcessesInTheOutflowEvidence(t *testing.T) {
	w := base()
	w.pod(0, 120, "n1", "team-x", "etl", 1)
	w.usage(0, 120, "n1", "team-x", "etl", flat(0))
	for t := 30; t <= 70; t++ {
		w.flow(t, "n1", "team-x", "etl", 1<<30, func(f *Flow) { f.Peer = "203.0.113.60" })
	}
	before := one(t, run(t, w.ds(t)), IDOutflow)
	w.unread(40, 45, "n1")
	after := one(t, run(t, w.ds(t)), IDOutflow)
	said := false
	for _, e := range after.Evidence {
		said = said || (e.Layer == Host && strings.Contains(e.Reason, "could not read every process"))
	}
	if !said || after.Severity != before.Severity || layers(after) != layers(before) {
		t.Errorf("%s %s: %+v", after.Severity, layers(after), after.Evidence)
	}
}
