// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"
)

// A shard job beside no GPU job on its node, while a GPU job runs elsewhere.
func TestShardJobAloneOnANode(t *testing.T) {
	gpuJob := allocRow("100", "a1", "n2", 1, s0, s0.Add(time.Hour))
	shardJob := allocRow("101", "a2", "n1", 0, s0, s0.Add(time.Hour))
	for name, c := range map[string]struct {
		row   string
		found int
	}{
		"not in the accounting": {shardJob, 1},
		"shards recorded":       {shardJob + ",gres/shard=2", 0},
		"MPS recorded":          {shardJob + ",gres/mps=50", 0},
	} {
		d := NewDataset()
		d.AddTelemetry("agent.jsonl", gpuProc("n1", "101", 2, 0, mid))
		if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+gpuJob+"\n"+c.row+"\n", nil); err != nil {
			t.Fatal(err)
		}
		fs := findings(Analyze(d, DefaultConfig()), IDOutsideJob)
		if len(fs) != c.found {
			t.Errorf("%s: %+v", name, fs)
		} else if c.found == 1 && !strings.Contains(fs[0].Evidence[0].Reason, "AccountingStorageTRES") {
			t.Errorf("%s: %q", name, fs[0].Evidence[0].Reason)
		}
	}
	// A shard job covers its own processes only.
	d := NewDataset()
	d.AddTelemetry("agent.jsonl", gpuProc("n1", "", 9, 0, mid))
	if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+gpuJob+"\n"+shardJob+",gres/shard=2\n", nil); err != nil {
		t.Fatal(err)
	}
	if fs := findings(Analyze(d, DefaultConfig()), IDOutsideJob); len(fs) != 1 || strings.Contains(fs[0].Evidence[0].Reason, "AccountingStorageTRES") {
		t.Errorf("outside the shard job: %+v", fs)
	}
	// scontrol settles it without the accounting.
	c := slurmCase{
		sacct:    []string{gpuJob, shardJob},
		records:  []sjob{oneNode(101, "n1", "shard:2(2/4,0/4)")},
		recs:     gpuProc("n1", "101", 2, 0, mid),
		declared: []string{"n1"},
	}
	c.records[0].account = "a2"
	if fs, st := c.run(t); len(fs) != 0 {
		t.Errorf("with scontrol: %+v %s", fs, st.Reason)
	}
	c.recs = gpuProc("n1", "", 9, 0, mid)
	if fs, st := c.run(t); len(fs) != 1 {
		t.Errorf("outside the shard job with scontrol: %+v %s", fs, st.Reason)
	}
}

// Rows of one job that disagree are not judged, whichever comes first, and a
// shard job beside them changes nothing for a process of another job.
func TestShardRowsThatContradict(t *testing.T) {
	gpuJob := allocRow("100", "a1", "n2", 1, s0, s0.Add(time.Hour))
	plain := allocRow("101", "a2", "n1", 0, s0, s0.Add(time.Hour))
	shard := plain + ",gres/shard=2"
	other := allocRow("101", "a9", "n1", 0, s0, s0.Add(time.Hour))
	analyze := func(job string, rows ...string) Report {
		d := NewDataset()
		d.AddTelemetry("agent.jsonl", gpuProc("n1", job, 2, 0, mid))
		if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+gpuJob+"\n"+strings.Join(rows, "\n")+"\n", nil); err != nil {
			t.Fatal(err)
		}
		return Analyze(d, DefaultConfig())
	}
	for name, rows := range map[string][]string{
		"two accounts":                 {shard, other},
		"two accounts, other order":    {other, shard},
		"one run, one shard row":       {shard, plain},
		"one run, the shard row later": {plain, shard},
	} {
		rep := analyze("101", rows...)
		if st := status(rep, IDOutsideJob); len(findings(rep, IDOutsideJob)) != 0 || !strings.Contains(st.Reason, "contradict each other") {
			t.Errorf("%s: %s %q %v", name, st.Status, st.Reason, st.Notes)
		}
	}
	// Job 777 is not in sacct. Anyone can submit the shard job beside it.
	alone, beside := findings(analyze("777", plain), IDOutsideJob), findings(analyze("777", shard), IDOutsideJob)
	if len(alone) != 1 || len(beside) != 1 || alone[0].Severity != beside[0].Severity {
		t.Errorf("unlisted job: %+v beside a shard job %+v", alone, beside)
	}
}

// Beside a GPU job, rows that contradict each other get the note.
func TestContradictingShardRowsBesideAGPUJob(t *testing.T) {
	w := gpuNode()
	row := "2|bob|b|cpu|COMPLETED|" + at(0).Format(sacctTime) + "|" + at(200).Format(sacctTime) + "|s1|billing=8,cpu=8,node=1"
	w.sacct = append(w.sacct, row, row+",gres/shard=2")
	held(w, 20, 30, 20, "2", "/usr/bin/python3.11", 0)
	if _, fs, notes := besideJob(t, w, nil); len(fs) != 0 || !strings.Contains(notes, "job 2 on s1") {
		t.Errorf("%+v %q", fs, notes)
	}
}
