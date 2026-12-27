// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"
)

const cutHead = "JobID|User|Account|State|Start|End|NodeList|AllocTRES"
const cutRow = "101|alice|physics|COMPLETED|2026-01-01T10:00:00|2026-01-01T11:00:00|gpu1|billing=8,gres/gpu=16"

func TestSacctCutLastRow(t *testing.T) {
	row2 := strings.Replace(cutRow, "101|", "102|", 1)
	for name, c := range map[string]struct {
		text string
		jobs int
		cut  bool
	}{
		"whole":                      {cutHead + "\n" + cutRow + "\n", 1, false},
		"gpu count cut":              {cutHead + "\n" + cutRow + "\n" + strings.TrimSuffix(row2, "6"), 1, true},
		"whole without a line break": {cutHead + "\n" + cutRow, 0, true},
		"parsable, delimiter":        {cutHead + "|\n" + cutRow + "|", 1, false},
		"parsable, no delimiter":     {cutHead + "|\n" + cutRow, 0, true},
		"parsable header only":       {cutHead + "|", 0, false},
		"header only":                {cutHead, 0, true},
		"spare last column":          {cutHead + "|Comment\n" + cutRow + "|hel", 1, false},
		"spare column not reached":   {cutHead + "|Comment\n" + strings.TrimSuffix(cutRow, "6"), 0, true},
		"crlf":                       {cutHead + "\r\n" + cutRow + "\r\n", 1, false},
	} {
		d := NewDataset()
		if err := d.AddSacct("sacct.txt", c.text, time.UTC); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		st := d.Status(Scheduler)
		if len(d.Jobs) != c.jobs {
			t.Errorf("%s: %d jobs, want %d", name, len(d.Jobs), c.jobs)
		}
		said := strings.Contains(strings.Join(st.Notes, " "), "no line break")
		if said != c.cut {
			t.Errorf("%s: cut said = %v, want %v (%+v)", name, said, c.cut, st)
		}
		if c.cut && st.Status != LayerDegraded && st.Status != LayerUnreadable {
			t.Errorf("%s: status %v is not incomplete", name, st.Status)
		}
	}
}

// A file whose rows are all unreadable is not an empty day.
func TestSacctAllRowsUnreadable(t *testing.T) {
	d := NewDataset()
	if err := d.AddSacct("sacct.txt", cutHead+"\nbroken\nalso|broken\n", time.UTC); err != nil {
		t.Fatal(err)
	}
	st := d.Status(Scheduler)
	if st.Status != LayerUnreadable || !strings.Contains(st.Reason, "2 row(s)") {
		t.Errorf("got %+v", st)
	}
}

// The other saved files already refuse or count a cut last line.
func TestCutLastLineOtherReaders(t *testing.T) {
	flow := `{"time":"2026-01-01T10:00:00Z","srcIP":"192.0.2.1","dstIP":"192.0.2.2","bytes":16}`
	if _, err := ReadFlows(strings.NewReader(flow+"\n"+flow[:len(flow)-2]), 0); err == nil {
		t.Error("a cut flow was read")
	}
	rec := `{"schemaVersion":"1","type":"gpu_usage","node":"n1"}`
	if _, err := ReadTelemetry(strings.NewReader(rec[:len(rec)-1]), 0); err == nil {
		t.Error("a cut telemetry record was read")
	}
	// The ids come first in a listpids row and two columns that are not read
	// follow them, so a row with all five fields has whole ids.
	pids, rejected, err := ReadListPids(strings.NewReader("PID JOBID STEPID LOCALID GLOBALID\n100 7 0 0 0\n101 7"), 0)
	if err != nil || len(pids) != 1 || len(rejected) != 1 {
		t.Errorf("listpids: %v %v %v", pids, rejected, err)
	}
}
