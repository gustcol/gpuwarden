// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// loadRecs is 30 minutes of one GPU at a flat load, held by a process of each
// of the jobs.
func loadRecs(change func(*telemetry.Record), jobs ...string) string {
	var b strings.Builder
	start := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 30; i++ {
		at := start.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		r := telemetry.Record{GPUMinors: []int{2}}
		if change != nil {
			change(&r)
		}
		fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":%q,"node":"n1","noPod":true,"mig":%v,"gpu":"0","gpuUtilPercent":99`, at, r.MIG)
		if len(r.GPUMinors) == 1 {
			fmt.Fprintf(&b, `,"gpuMinors":[%d]`, r.GPUMinors[0])
		}
		b.WriteString("}\n")
		for n, job := range jobs {
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":%q,"node":"n1","pid":%d,"cgroup":"host","slurmJob":%q,"gpuMinors":[2],"devices":["/dev/nvidia2"],"comm":"python","exe":"/usr/bin/python3"}`+"\n", at, 100+n, job)
		}
	}
	return b.String()
}

// pathOnly keeps the processes of the recording as those of a mapping that the
// agent could not check: the name, and no device number.
func pathOnly(recs string) string {
	var b strings.Builder
	for line := range strings.Lines(recs) {
		if strings.Contains(line, `"gpu_process"`) {
			line = strings.NewReplacer(`,"gpuMinors":[2]`, ``, `,"gpuMinors":[3]`, ``, `"devices":`, `"deviceMatch":"path","devices":`, `"pid":`, `"pid":3`).Replace(line)
			b.WriteString(line)
		}
	}
	return b.String()
}

// monitoring keeps the processes of the recording as those outside every job.
func monitoring(recs string) string {
	var b strings.Builder
	for line := range strings.Lines(recs) {
		if strings.Contains(line, `"gpu_process"`) {
			b.WriteString(strings.Replace(line, `,"slurmJob":"8"`, ``, 1))
		}
	}
	return b.String()
}

// otherGPU keeps the processes of the recording and puts them on GPU 3.
func otherGPU(recs string) string {
	var b strings.Builder
	for line := range strings.Lines(recs) {
		if strings.Contains(line, `"gpu_process"`) {
			b.WriteString(strings.NewReplacer(`[2]`, `[3]`, `nvidia2`, `nvidia3`, `"pid":100`, `"pid":200`).Replace(line))
		}
	}
	return b.String()
}

func TestSlurmLoadOwner(t *testing.T) {
	sacct := "JobID|User|Account|State|Start|End|NodeList|AllocTRES\n" +
		"7|alice|a|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n1|gres/gpu=1\n" +
		"8|bob|b|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n1|gres/gpu=1\n"
	cases := []struct {
		name, telem, job, note string
		findings               int
		allow                  string
	}{
		{name: "one job", telem: loadRecs(nil, "7"), job: "7", findings: 1},
		{name: "two jobs on one GPU", telem: loadRecs(nil, "7", "8"), note: "2 jobs held the GPU during the load (7, 8)", findings: 1},
		{name: "a job sacct does not know", telem: loadRecs(nil, "9"), note: "in no job that can be told", findings: 1},
		{name: "one known and one unknown job", telem: loadRecs(nil, "7", "9"), note: "in no job that can be told", findings: 1},
		{name: "a process on another GPU", telem: loadRecs(nil, "7") + otherGPU(loadRecs(nil, "8")), job: "7", findings: 1},
		{name: "a GPU named but not tied to a number", telem: loadRecs(nil, "7") + pathOnly(loadRecs(nil, "8")), note: "could not tie the name", findings: 1},
		{name: "another GPU named but not tied to a number", telem: loadRecs(nil, "7") + pathOnly(otherGPU(loadRecs(nil, "8"))), job: "7", findings: 1},
		{name: "a path match that has the number", telem: strings.ReplaceAll(loadRecs(nil, "7"), `"devices":`, `"deviceMatch":"path","devices":`), job: "7", findings: 1},
		{name: "the monitoring named but not tied to a number", telem: loadRecs(nil, "7") + pathOnly(monitoring(loadRecs(nil, "8"))), job: "7", findings: 1, allow: "/usr/bin/python3"},
		{name: "no process on this GPU", telem: loadRecs(nil) + otherGPU(loadRecs(nil, "7")), note: "no process of a Slurm job", findings: 1},
		{name: "no process record at all", telem: loadRecs(nil), findings: 0},
		{name: "no device number", telem: loadRecs(func(r *telemetry.Record) { r.GPUMinors = nil }, "7"), note: "no device number", findings: 1},
		{name: "a process that holds a MIG instance too", telem: strings.ReplaceAll(loadRecs(nil, "7"), `"devices":`, `"capMinors":[30],"devices":`), note: "also held a MIG instance", findings: 1},
		{name: "MIG", telem: loadRecs(func(r *telemetry.Record) { r.MIG = true }, "7"), findings: 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			recs, err := telemetry.ReadAll(strings.NewReader(c.telem))
			if err != nil {
				t.Fatal(err)
			}
			ds := NewDataset()
			ds.AddTelemetry("t.jsonl", recs)
			if err := ds.AddSacct("sacct.txt", sacct, time.UTC); err != nil {
				t.Fatal(err)
			}
			cfg := DefaultConfig()
			if c.allow != "" {
				cfg.HostAllow = []string{c.allow}
			}
			rep := Analyze(ds, cfg)
			got := loads(rep)
			if len(got) != c.findings {
				t.Fatalf("%d findings, want %d: %+v", len(got), c.findings, got)
			}
			if c.findings == 0 {
				return
			}
			f := got[0]
			if f.Entities.Job != c.job || (c.job == "") != (f.Entities.Tenant == "") {
				t.Errorf("job %q tenant %q, want job %q", f.Entities.Job, f.Entities.Tenant, c.job)
			}
			if c.note != "" && !strings.Contains(strings.Join(f.Notes, "\n"), c.note) {
				t.Errorf("notes %q lack %q", f.Notes, c.note)
			}
		})
	}
}

// MIG samples are not judged for flat load, and are counted.
func TestSlurmLoadCountsMIG(t *testing.T) {
	recs, err := telemetry.ReadAll(strings.NewReader(loadRecs(func(r *telemetry.Record) { r.MIG = true }, "7")))
	if err != nil {
		t.Fatal(err)
	}
	ds := NewDataset()
	ds.AddTelemetry("t.jsonl", recs)
	if rep := Analyze(ds, DefaultConfig()); !strings.Contains(fmt.Sprintf("%+v", rep.Rules), "30 GPU sample(s) with no pod of GPUs cut into MIG") {
		t.Errorf("%+v", rep.Rules)
	}
}

// XLR-001 without scontrol input judges use that names no pod by the node.
func TestSlurmUseWithoutPodOutsideJobs(t *testing.T) {
	head := "JobID|User|Account|State|Start|End|NodeList|AllocTRES\n"
	cases := []struct {
		name, sacct string
		findings    int
	}{
		{"a job with a GPU", "7|alice|a|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n1|gres/gpu=1\n", 0},
		{"no job on the node", "7|alice|a|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n2|gres/gpu=1\n", 1},
		{"a job without a GPU", "7|alice|a|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n1|cpu=4\n" +
			"8|bob|b|COMPLETED|2026-03-01T09:00:00|2026-03-01T12:00:00|n2|gres/gpu=1\n", 1},
	}
	recs, err := telemetry.ReadAll(strings.NewReader(loadRecs(nil)))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		ds := NewDataset()
		ds.AddTelemetry("t.jsonl", recs)
		if err := ds.AddSacct("sacct.txt", head+c.sacct, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := ds.StateSacctSpan(Window{recs[0].Time.Add(-time.Hour), recs[len(recs)-1].Time.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range Analyze(ds, DefaultConfig()).Findings {
			if f.ID == IDOutsideJob {
				n++
			}
		}
		if n != c.findings {
			t.Errorf("%s: %d findings, want %d", c.name, n, c.findings)
		}
	}
	// Without a scheduler layer nothing says who was given the GPU.
	ds := NewDataset()
	ds.AddTelemetry("t.jsonl", recs)
	for _, r := range Analyze(ds, DefaultConfig()).Rules {
		if r.ID == IDOutsideJob && r.Status == StatusEvaluated {
			t.Errorf("XLR-001 without sacct: %+v", r)
		}
	}
}

// loads are the XLR-002 findings of rep and the flat loads of jobs, which are
// only a note.
func loads(rep Report) []Finding {
	return append(findings(rep, IDHiddenMiner), rep.flatJobLoads...)
}
