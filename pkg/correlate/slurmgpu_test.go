// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// End to end cases for XLR-001 with scontrol input. All data is synthetic.
//
// Node n1 has two or more GPUs. Job 100 (account a1) was given GPU 0 and job
// 101 (account a2) GPU 1, both for the whole hour.

type slurmCase struct {
	sacct    []string // rows: id|account|start|end|node|gpus
	records  []sjob
	pids     string
	recs     []telemetry.Record
	declared []string // --gpu-index-nodes
	loose    []string // nodes without ConstrainDevices; others of declared have it
	unstated bool     // the period of the sacct output is not stated
	span     *Window  // the stated period; nil states a day around the records
}

func allocRow(id, account, node string, gpus int, start, end time.Time) string {
	e := "Unknown"
	if !end.IsZero() {
		e = end.Format(sacctTime)
	}
	return fmt.Sprintf("%s|alice|%s|p|RUNNING|%s|%s|%s|cpu=8,gres/gpu=%d", id, account, start.Format(sacctTime), e, node, gpus)
}

// gpuProc is one process in each of five rounds, a minute apart.
func gpuProc(node, cgroupJob string, pid, gpu int, from time.Time) []telemetry.Record {
	var out []telemetry.Record
	for i := range 5 {
		p := pid
		out = append(out, telemetry.Record{
			SchemaVersion: "1", Type: telemetry.TypeGPUProcess, Source: "proc", Time: from.Add(time.Duration(i) * time.Minute),
			Node: node, PID: &p, Comm: "python", Cgroup: "host", SlurmJob: cgroupJob,
			Devices: []string{fmt.Sprintf("/dev/nvidia%d", gpu), "/dev/nvidiactl"}, GPUMinors: []int{gpu},
		})
	}
	return out
}

func twoJobs() slurmCase {
	a := oneNode(100, "n1", "gpu:a100:1(IDX:0)")
	b := oneNode(101, "n1", "gpu:a100:1(IDX:1)")
	b.account = "a2"
	return slurmCase{
		sacct: []string{
			allocRow("100", "a1", "n1", 1, s0, s0.Add(time.Hour)),
			allocRow("101", "a2", "n1", 1, s0, s0.Add(time.Hour)),
		},
		records:  []sjob{a, b},
		declared: []string{"n1"},
	}
}

var mid = s0.Add(10 * time.Minute)

func (c slurmCase) run(t *testing.T) ([]Finding, RuleStatus) {
	t.Helper()
	d := NewDataset()
	d.AddTelemetry("agent.jsonl", c.recs)
	if err := d.AddSacct("sacct.txt", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
		t.Fatal(err)
	}
	if !c.unstated {
		span := Window{s0.Add(-24 * time.Hour), s0.Add(24 * time.Hour)}
		if c.span != nil {
			span = *c.span
		}
		if err := d.StateSacctSpan(span); err != nil {
			t.Fatal(err)
		}
	}
	if c.records != nil {
		if err := d.AddScontrolJobs("jobs.json", jobsDoc(c.records...), nil); err != nil {
			t.Fatal(err)
		}
	}
	if c.pids != "" {
		if err := d.AddListPids("n1", "pids.txt", "PID JOBID STEPID LOCALID GLOBALID\n"+c.pids); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.GPUIndexNodes = c.declared
	for _, n := range []string{"n1", "n2"} {
		if !slices.Contains(c.loose, n) {
			cfg.GPUConstrainedNodes = append(cfg.GPUConstrainedNodes, n)
		}
	}
	rep := Analyze(d, cfg)
	var fs []Finding
	for _, f := range rep.Findings {
		if f.ID == IDOutsideJob {
			fs = append(fs, f)
		}
	}
	return fs, rep.Rules[0]
}

const SacctFormatHeader = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES"

func TestSlurmGPUOwner(t *testing.T) {
	cat := func(a ...[]telemetry.Record) []telemetry.Record {
		var out []telemetry.Record
		for _, r := range a {
			out = append(out, r...)
		}
		return out
	}
	cases := []struct {
		name     string
		edit     func(*slurmCase)
		want     string // "job gpu" of each finding
		unjudged string // part of the rule's reason
	}{
		{name: "each job on its own GPU", edit: func(c *slurmCase) {
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 1, mid))
		}},
		{name: "normal multi-GPU training on two nodes", edit: func(c *slurmCase) {
			c.sacct = []string{allocRow("100", "a1", "n[1-2]", 5, s0, s0.Add(time.Hour))}
			c.records = []sjob{{id: 100, start: s0, nodeList: "n[1-2]", nodes: []string{"n1|gpu:a100:2(IDX:0,2)", "n2|gpu:a100:3(IDX:1-3)"}}}
			c.declared = []string{"n1", "n2"}
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "100", 2, 2, mid),
				gpuProc("n2", "100", 3, 1, mid), gpuProc("n2", "100", 4, 2, mid), gpuProc("n2", "100", 5, 3, mid))
		}},
		{name: "GPU of job A used by job B", want: "101 0", edit: func(c *slurmCase) {
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 0, mid))
		}},
		{name: "the same without the index declaration", want: "100, 101 0", edit: func(c *slurmCase) {
			c.declared = nil
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 0, mid))
		}},
		{name: "more GPUs than the job was given, no declaration", want: "101 0,1", edit: func(c *slurmCase) {
			c.declared = nil
			c.recs = cat(gpuProc("n1", "101", 2, 0, mid), gpuProc("n1", "101", 3, 1, mid))
		}},
		{name: "one wrong GPU without declaration is not judged", unjudged: "--gpu-index-nodes", edit: func(c *slurmCase) {
			c.declared = nil
			c.recs = gpuProc("n1", "101", 2, 0, mid)
		}},
		{name: "a job without a GPU beside a GPU job", want: "102 0", edit: func(c *slurmCase) {
			c.sacct = append(c.sacct, allocRow("102", "a3", "n1", 0, s0, s0.Add(time.Hour)))
			j := oneNode(102, "n1", "")
			j.account = "a3"
			c.records = append(c.records, j)
			c.declared = nil
			c.recs = gpuProc("n1", "102", 9, 0, mid)
		}},
		{name: "outside every job on a GPU no job holds", want: " 3", edit: func(c *slurmCase) {
			c.recs = gpuProc("n1", "", 9, 3, mid)
		}},
		{name: "outside every job, no declaration", unjudged: "--gpu-index-nodes", edit: func(c *slurmCase) {
			c.declared = nil
			c.recs = gpuProc("n1", "", 9, 3, mid)
		}},
		{name: "allowed host process", edit: func(c *slurmCase) {
			c.recs = gpuProc("n1", "", 9, 3, mid)
			for i := range c.recs {
				c.recs[i].Comm = "nv-hostengine"
			}
		}},
		{name: "one job ended between snapshots and has no record", unjudged: "no usable scontrol record", edit: func(c *slurmCase) {
			c.records = c.records[:1]
			c.recs = cat(gpuProc("n1", "101", 2, 1, mid), gpuProc("n1", "", 9, 3, mid))
		}},
		{name: "snapshot older than the job's requeue", unjudged: "no usable scontrol record", edit: func(c *slurmCase) {
			c.records[1].start = s0.Add(-3 * time.Hour) // the run the snapshot saw
			c.records[1].nodes = []string{"n1|gpu:a100:1(IDX:1)"}
			c.recs = cat(gpuProc("n1", "101", 2, 0, mid), gpuProc("n1", "", 9, 3, mid))
		}},
		{name: "sacct older than a job the snapshot shows", unjudged: "no usable scontrol record", edit: func(c *slurmCase) {
			c.sacct = c.sacct[:1]
			c.recs = gpuProc("n1", "", 2, 1, mid)
		}},
		{name: "a job neither file shows", unjudged: "cannot be told", edit: func(c *slurmCase) {
			c.recs = gpuProc("n1", "555", 2, 3, mid)
		}},
		{name: "node missing from the record", unjudged: "no usable scontrol record", edit: func(c *slurmCase) {
			c.records[1].nodes = nil
			c.recs = gpuProc("n1", "101", 2, 0, mid)
		}},
		{name: "shards", unjudged: "shared", edit: func(c *slurmCase) {
			c.records[1].nodes = []string{"n1|shard:2(2/4,0/4)"}
			c.sacct[1] = allocRow("101", "a2", "n1", 0, s0, s0.Add(time.Hour))
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 0, mid), gpuProc("n1", "", 9, 3, mid))
		}},
		{name: "MIG instances of one GPU", unjudged: "shared", edit: func(c *slurmCase) {
			c.records[0].nodes = []string{"n1|gpu:1g.5gb:1(IDX:0)"}
			c.records[1].nodes = []string{"n1|gpu:1g.5gb:1(IDX:1)"}
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 0, mid))
		}},
		{name: "suspended job keeps its GPU", unjudged: "suspended", edit: func(c *slurmCase) {
			c.declared = nil
			c.records[0].suspended = true
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 0, mid))
		}},
		{name: "one job ends as the next starts on its GPU", want: " 0", edit: func(c *slurmCase) {
			c.sacct = []string{allocRow("100", "a1", "n1", 1, s0, mid), allocRow("101", "a2", "n1", 1, mid, time.Time{})}
			c.records[0].end = mid
			c.records[1] = sjob{id: 101, account: "a2", start: mid, nodeList: "n1", nodes: []string{"n1|gpu:a100:1(IDX:0)"}}
			c.recs = cat(gpuProc("n1", "100", 1, 0, mid.Add(-4*time.Minute)), gpuProc("n1", "101", 2, 0, mid),
				gpuProc("n1", "", 9, 0, mid.Add(-2*time.Minute)))
		}},
		{name: "job from listpids alone", want: "101 0", edit: func(c *slurmCase) {
			c.pids = "2 101 0 0 0\n"
			c.recs = gpuProc("n1", "", 2, 0, mid)
		}},
		{name: "cgroup and listpids disagree", unjudged: "contradict", edit: func(c *slurmCase) {
			c.pids = "2 100 0 0 0\n"
			c.recs = gpuProc("n1", "101", 2, 0, mid)
		}},
		{name: "job cgroup named by SLUID", want: "101 0", edit: func(c *slurmCase) {
			c.records[1].sluid = "s0123456789ABC"
			c.recs = gpuProc("n1", "s0123456789ABC", 2, 0, mid)
		}},
		{name: "array task found by its raw id", want: "90_3 0", edit: func(c *slurmCase) {
			c.sacct[1] = allocRow("90_3", "a2", "n1", 1, s0, s0.Add(time.Hour))
			c.records[1].arrayJob, c.records[1].arrayTask = 90, 3
			c.recs = gpuProc("n1", "101", 2, 0, mid)
		}},
		{name: "utilized GPU no job holds", want: " 3", edit: func(c *slurmCase) {
			for i := range 5 {
				util, fb := 80.0, 2000.0
				at := mid.Add(time.Duration(i) * time.Minute)
				c.recs = append(c.recs,
					telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Time: at, Node: "n1", GPU: "3", GPUUtilPercent: &util},
					telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage, Time: at, Node: "n1", GPU: "2", FBUsedMiB: &fb})
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := twoJobs()
			tc.edit(&c)
			if tc.name == "allowed host process" {
				// The allowlist needs a Config; a name is accepted without exe.
				d := NewDataset()
				d.AddTelemetry("a", c.recs)
				if err := d.AddSacct("s", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
					t.Fatal(err)
				}
				if err := d.AddScontrolJobs("j", jobsDoc(c.records...), nil); err != nil {
					t.Fatal(err)
				}
				cfg := DefaultConfig()
				cfg.GPUIndexNodes, cfg.HostAllow = c.declared, []string{"nv-hostengine"}
				if rep := Analyze(d, cfg); len(rep.Findings) != 0 {
					t.Fatalf("%+v", rep.Findings)
				}
				return
			}
			fs, st := c.run(t)
			var got []string
			for _, f := range fs {
				got = append(got, f.Entities.Job+" "+f.Entities.GPU)
			}
			if strings.Join(got, "; ") != tc.want {
				t.Fatalf("findings %q, want %q (%s)", got, tc.want, st.Reason)
			}
			for _, f := range fs {
				if f.Severity.Rank() < 2 {
					t.Errorf("severity %s", f.Severity)
				}
			}
			if tc.unjudged != "" && !strings.Contains(st.Reason, tc.unjudged) {
				t.Errorf("reason %q does not say %q", st.Reason, tc.unjudged)
			}
		})
	}
}

// Without scontrol input a process of job 101 on the GPU of job 100 is not
// seen, and the report says nothing about GPUs: the gap this input closes.
func TestSlurmWithoutScontrolStopsAtTheNode(t *testing.T) {
	c := twoJobs()
	c.records = nil
	c.recs = gpuProc("n1", "101", 2, 0, mid)
	fs, st := c.run(t)
	if len(fs) != 0 || strings.Contains(st.Reason, "GPU record") {
		t.Fatal(fs, st.Reason)
	}
}
