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

// Regression cases for XLR-001 with scontrol input. All data is synthetic.

func got(fs []Finding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Entities.Job+" "+f.Entities.GPU)
	}
	return strings.Join(out, "; ")
}

func expect(t *testing.T, c slurmCase, want, reason string) []Finding {
	t.Helper()
	fs, st := c.run(t)
	if got(fs) != want {
		t.Errorf("findings %q, want %q (%s)", got(fs), want, st.Reason)
	}
	if !strings.Contains(st.Reason, reason) {
		t.Errorf("reason %q does not say %q", st.Reason, reason)
	}
	return fs
}

// seen adds one round of job 100 on its own GPU, which shows that job cgroups
// are recognized on n1.
func seen() []telemetry.Record { return gpuProc("n1", "100", 1, 0, mid)[:1] }

// A name or comment that holds a whole record changes nothing.
func TestSlurmForgedText(t *testing.T) {
	c := twoJobs()
	c.records[1].name = "a\n" + jobsDoc(oneNode(101, "n1", "gpu:a100:1(IDX:0)"))
	c.records[1].comment = jobsDoc(oneNode(100, "n1", "gpu:a100:1(IDX:1)"))
	c.recs = gpuProc("n1", "101", 2, 0, mid)
	expect(t, c, "101 0", "")
	c.recs = gpuProc("n1", "100", 1, 0, mid)
	expect(t, c, "", "")
}

// Snapshots that disagree about one run of one job are not used.
func TestSlurmSnapshotsDisagree(t *testing.T) {
	for name, edit := range map[string]func(*sjob){
		"other GPU":      func(j *sjob) { j.nodes = []string{"n1|gpu:a100:1(IDX:0)"} },
		"other sacct id": func(j *sjob) { j.arrayJob, j.arrayTask = 90, 3 },
		"other raw id":   func(j *sjob) { j.id, j.arrayJob, j.arrayTask = 102, 101, 0 },
	} {
		t.Run(name, func(t *testing.T) {
			c := twoJobs()
			other := c.records[1]
			edit(&other)
			if name == "other raw id" {
				c.sacct[1] = allocRow("101_0", "a2", "n1", 1, s0, s0.Add(time.Hour))
				c.records[1].arrayJob = 101
				other.id = 102
			}
			d := NewDataset()
			d.AddTelemetry("a", gpuProc("n1", "101", 2, 0, mid))
			if err := d.AddSacct("s", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
				t.Fatal(err)
			}
			for i, doc := range []string{jobsDoc(c.records...), jobsDoc(other)} {
				if err := d.AddScontrolJobs(fmt.Sprint("jobs", i), doc, nil); err != nil {
					t.Fatal(err)
				}
			}
			cfg := DefaultConfig()
			cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = []string{"n1"}, []string{"n1"}
			rep := Analyze(d, cfg)
			if len(rep.Findings) != 0 || !strings.Contains(rep.Rules[0].Reason, "disagree") {
				t.Errorf("%+v / %s", rep.Findings, rep.Rules[0].Reason)
			}
		})
	}
}

// A requeued job has another start, so its two allocations do not disagree.
func TestSlurmRequeueIsNotADisagreement(t *testing.T) {
	c := twoJobs()
	old := c.records[1]
	old.start, old.end = s0.Add(-3*time.Hour), s0.Add(-2*time.Hour)
	old.nodes = []string{"n1|gpu:a100:1(IDX:5)"}
	old.state = "COMPLETED"
	d := NewDataset()
	d.AddTelemetry("a", gpuProc("n1", "101", 2, 0, mid))
	if err := d.AddSacct("s", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
		t.Fatal(err)
	}
	for i, doc := range []string{jobsDoc(old), jobsDoc(c.records...)} {
		if err := d.AddScontrolJobs(fmt.Sprint("jobs", i), doc, nil); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = []string{"n1"}, []string{"n1"}
	rep := Analyze(d, cfg)
	if len(rep.Findings) != 1 || strings.Contains(rep.Rules[0].Reason, "disagree") {
		t.Errorf("%+v / %s", rep.Findings, rep.Rules[0].Reason)
	}
}

// A running job that sacct does not show leaves the run incomplete.
func TestSlurmRunningRecordWithoutRow(t *testing.T) {
	c := twoJobs()
	c.records = append(c.records, oneNode(500, "n2", "gpu:a100:1(IDX:0)"))
	c.recs = gpuProc("n1", "100", 1, 0, mid)
	expect(t, c, "", "match no job of the sacct file")
	c.records[2].state = "COMPLETED"
	expect(t, c, "", "")
}

// A process in no job on a GPU that a job holds.
func TestSlurmOutsideOnHeldGPU(t *testing.T) {
	c := twoJobs()
	c.recs = append(seen(), gpuProc("n1", "", 9, 0, mid)...)
	fs := expect(t, c, " 0", "")
	if len(fs) == 1 && !strings.Contains(fs[0].Evidence[0].Reason, "100") {
		t.Error(fs[0].Evidence[0].Reason)
	}
	// Without one job process on the node nothing shows that job cgroups are
	// recognized there.
	c.recs = gpuProc("n1", "", 9, 0, mid)
	expect(t, c, "", "cannot be told to be outside")
	// A record of an older agent has no GPU numbers and its cgroup is unknown.
	c.recs = gpuProc("n1", "", 9, 0, mid)
	for i := range c.recs {
		c.recs[i].GPUMinors = nil
	}
	c.recs = append(seen(), c.recs...)
	expect(t, c, "", "cannot be told to be outside")
	// The allowlist covers the daemons that hold every GPU.
	c.recs = append(seen(), gpuProc("n1", "", 9, 0, mid)...)
	for i := 1; i < len(c.recs); i++ {
		c.recs[i].Comm, c.recs[i].Exe = "nvidia-persiste", "/usr/bin/nvidia-persistenced"
		c.recs[i].GPUMinors = []int{0, 1, 2, 3}
	}
	expect(t, c, " 0,1,2,3", "") // held and free GPUs alike
}

// A process listpids puts into a job that sacct does not show is not "outside".
func TestSlurmListPidsUnknownJob(t *testing.T) {
	c := twoJobs()
	c.pids = "9 555 0 0 0\n"
	c.recs = append(seen(), gpuProc("n1", "", 9, 3, mid)...)
	expect(t, c, "", "cannot be told")
}

// Changing sets of GPUs are one condition of one job.
func TestSlurmRotatingSets(t *testing.T) {
	for _, cgroup := range []string{"101", ""} {
		c := twoJobs()
		c.recs = seen()
		for i := range 12 {
			r := gpuProc("n1", cgroup, 2, 2+i%7, mid.Add(time.Duration(i)*time.Minute))[:1]
			c.recs = append(c.recs, r...)
		}
		fs := expect(t, c, cgroup+" 2,3,4,5,6,7,8", "")
		if len(fs) == 1 && !strings.Contains(fs[0].Evidence[0].Reason, "2,3,4,5,6,7,8") {
			t.Error(fs[0].Evidence[0].Reason)
		}
	}
}

// Only the capability of a MIG instance says anything about MIG, and it never
// removes what a record of whole GPUs says.
func TestSlurmMIGCapability(t *testing.T) {
	for _, tc := range []struct {
		cap      int
		conflict bool
	}{{1, false}, {2, false}, {12, true}} {
		for _, old := range []bool{false, true} {
			c := twoJobs()
			c.recs = gpuProc("n1", "101", 2, 0, mid)
			c.recs[0].Devices = append(c.recs[0].Devices, fmt.Sprintf("/dev/nvidia-caps/nvidia-cap%d", tc.cap))
			if old {
				c.recs[0].GPUMinors = nil
			} else {
				c.recs[0].CapMinors = []int{tc.cap}
			}
			fs, st := c.run(t)
			if got(fs) != "101 0" || strings.Contains(st.Reason, "MIG capability") != tc.conflict {
				t.Errorf("cap %d old %v: %q %s", tc.cap, old, got(fs), st.Reason)
			}
		}
	}
	// The name of a device node is the tenant's to choose; the number counts.
	c := twoJobs()
	c.recs = gpuProc("n1", "101", 2, 0, mid)
	for i := range c.recs {
		c.recs[i].Devices = append(c.recs[i].Devices, "/dev/nvidia-caps/nvidia-cap30")
	}
	expect(t, c, "101 0", "")
	if _, st := c.run(t); strings.Contains(st.Reason, "MIG capability") {
		t.Error(st.Reason)
	}
}

// Without ConstrainDevices a program may open every GPU.
func TestSlurmUnconstrainedNode(t *testing.T) {
	c := twoJobs()
	c.loose = []string{"n1"}
	for _, job := range []string{"100", "101"} {
		c.recs = append(c.recs, gpuProc("n1", job, 9, 0, mid)...)
	}
	for i := range c.recs {
		c.recs[i].GPUMinors = []int{0, 1}
	}
	expect(t, c, "", "--gpu-constrained-nodes")
	c.declared = nil
	expect(t, c, "", "--gpu-constrained-nodes")
}

// Two records that give one GPU index to two jobs contradict each other.
func TestSlurmSameIndex(t *testing.T) {
	c := twoJobs()
	c.records[1].nodes = []string{"n1|gpu:a100:1(IDX:0)"}
	c.recs = append(gpuProc("n1", "100", 1, 0, mid), gpuProc("n1", "101", 2, 0, mid)...)
	expect(t, c, "", "contradict")
}

// A node no sacct row names may be the same node under another name.
func TestSlurmNodeNotInSacct(t *testing.T) {
	c := twoJobs()
	c.declared = []string{"n1.example.com"}
	for i := range 5 {
		u := 90.0
		c.recs = append(c.recs, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage,
			Time: mid.Add(time.Duration(i) * time.Minute), Node: "n1.example.com", GPU: "0", GPUUtilPercent: &u})
	}
	expect(t, c, "", "no sacct row names")
}
