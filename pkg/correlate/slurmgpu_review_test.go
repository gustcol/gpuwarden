// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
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

// analyze runs XLR-001 over one or more scontrol files.
func analyze(t *testing.T, c slurmCase, docs ...string) ([]Finding, RuleStatus) {
	t.Helper()
	d := NewDataset()
	d.AddTelemetry("a", c.recs)
	if err := d.AddSacct("s", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.StateSacctSpan(Window{s0.Add(-24 * time.Hour), s0.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for i, doc := range docs {
		_ = d.AddScontrolJobs(fmt.Sprint("jobs", i), doc, nil)
	}
	cfg := DefaultConfig()
	cfg.GPUIndexNodes, cfg.GPUConstrainedNodes = c.declared, []string{"n1", "n2"}
	rep := Analyze(d, cfg)
	var fs []Finding
	for _, f := range rep.Findings {
		if f.ID == IDOutsideJob {
			fs = append(fs, f)
		}
	}
	return fs, rep.Rules[0]
}

// finished is the record slurmctld gives after the job ended: no gres_detail.
func finished(j sjob) string {
	j.state, j.tres = "COMPLETED", "cpu=8,gres/gpu=1"
	o := j.object()
	o["gres_detail"] = []string{}
	b, err := json.Marshal(map[string]any{"jobs": []any{o}})
	if err != nil {
		panic(err)
	}
	return string(b)
}

func TestSlurmFinishedRecord(t *testing.T) {
	c := twoJobs()
	c.recs = gpuProc("n1", "101", 2, 0, mid)
	running, fin := jobsDoc(c.records...), finished(c.records[1])
	for name, docs := range map[string][]string{
		"running then finished": {running, fin},
		"finished then running": {fin, running},
	} {
		fs, st := analyze(t, c, docs...)
		if got(fs) != "101 0" || strings.Contains(st.Reason, "disagree") {
			t.Errorf("%s: %q %s", name, got(fs), st.Reason)
		}
	}
	if fs, st := analyze(t, c, fin); len(fs) != 0 || !strings.Contains(st.Reason, "no usable scontrol record") {
		t.Errorf("finished alone: %q %s", got(fs), st.Reason)
	}
	// Requeued: the run that ended and the one that runs now.
	old := c.records[1]
	old.start, old.end = s0.Add(-3*time.Hour), s0.Add(-2*time.Hour)
	fs, st := analyze(t, c, finished(old), running, fin)
	if got(fs) != "101 0" || strings.Contains(st.Reason, "disagree") {
		t.Errorf("requeue: %q %s", got(fs), st.Reason)
	}
	// A record with no detail must not hide that two others differ.
	other := c.records[1]
	other.nodes = []string{"n1|gpu:a100:1(IDX:0)"}
	fs, st = analyze(t, c, running, fin, jobsDoc(other))
	if len(fs) != 0 || !strings.Contains(st.Reason, "disagree") {
		t.Errorf("differ: %q %s", got(fs), st.Reason)
	}
}

// Every sentence of a finding names the GPUs it is true for, and two runs of
// a requeued job are two findings.
func TestSlurmFindingText(t *testing.T) {
	c := twoJobs()
	c.recs = append(seen(), gpuProc("n1", "", 9, 3, mid)...)
	c.recs = append(c.recs, gpuProc("n1", "", 10, 0, mid.Add(5*time.Minute))...)
	fs, _ := analyze(t, c, jobsDoc(c.records...))
	if got(fs) != " 0,3" {
		t.Fatalf("%q", got(fs))
	}
	reason := fs[0].Evidence[0].Reason
	for _, want := range []string{"GPU 3 of n1 is in use outside", "holds GPU 0 of n1"} {
		if !strings.Contains(reason, want) {
			t.Errorf("%q lacks %q", reason, want)
		}
	}

	c = twoJobs()
	r1, r2 := s0, s0.Add(30*time.Minute)
	c.sacct = []string{allocRow("101", "a2", "n1", 1, r1, r1.Add(20*time.Minute)), allocRow("101", "a2", "n1", 1, r2, time.Time{})}
	a := oneNode(101, "n1", "gpu:a100:1(IDX:0)")
	a.account, a.start, a.end = "a2", r1, r1.Add(20*time.Minute)
	b := oneNode(101, "n1", "gpu:a100:1(IDX:1)")
	b.account, b.start, b.end = "a2", r2, r2.Add(time.Hour)
	c.recs = append(gpuProc("n1", "101", 1, 1, r1.Add(5*time.Minute)), gpuProc("n1", "101", 2, 0, r2.Add(5*time.Minute))...)
	fs, _ = analyze(t, c, jobsDoc(a), jobsDoc(b))
	if got(fs) != "101 1; 101 0" {
		t.Errorf("requeue: %q", got(fs))
	}
}

func usage(gpu string, at time.Time, n int) []telemetry.Record {
	var out []telemetry.Record
	for i := range n {
		u := 90.0
		out = append(out, telemetry.Record{SchemaVersion: "1", Type: telemetry.TypeGPUUsage,
			Time: at.Add(time.Duration(i) * time.Minute), Node: "n1", GPU: gpu, GPUUtilPercent: &u})
	}
	return out
}

// The GPU layer raises severity only for a GPU that the processes hold.
func TestSlurmGPUEvidenceSameGPU(t *testing.T) {
	c := twoJobs()
	c.recs = append(seen(), gpuProc("n1", "", 9, 5, mid)...)
	c.recs = append(c.recs, usage("3", mid, 5)...)
	fs, _ := analyze(t, c, jobsDoc(c.records...))
	for _, f := range fs {
		if f.Severity != anomaly.Medium {
			t.Errorf("unrelated GPUs: %s %s", f.Severity, f.Entities.GPU)
		}
	}
	if got(fs) != " 5; "+" 3" && got(fs) != " 3; "+" 5" {
		t.Errorf("unrelated GPUs: %q", got(fs))
	}
	c.recs = append(seen(), gpuProc("n1", "", 9, 3, mid)...)
	c.recs = append(c.recs, usage("3", mid, 5)...)
	fs, _ = analyze(t, c, jobsDoc(c.records...))
	if got(fs) != " 3" || fs[0].Severity != anomaly.High {
		t.Errorf("same GPU: %q %+v", got(fs), fs)
	}
}

// Single rounds hours apart do not last.
func TestSlurmHasToLast(t *testing.T) {
	c := twoJobs()
	c.sacct = []string{allocRow("100", "a1", "n1", 1, s0, time.Time{})}
	c.records = c.records[:1]
	c.recs = seen()
	for i := range 3 {
		c.recs = append(c.recs, gpuProc("n1", "", 1000+i, 3, mid.Add(time.Duration(i*3)*time.Hour))[:1]...)
		c.recs = append(c.recs, usage("2", mid.Add(time.Duration(i*3)*time.Hour), 1)...)
	}
	if fs, _ := analyze(t, c, jobsDoc(c.records...)); len(fs) != 0 {
		t.Errorf("%q", got(fs))
	}
}

// A CPU job alone on a node is reported by the node rule, which counts rounds
// as it did without scontrol input.
func TestSlurmKeepsNodeRule(t *testing.T) {
	c := twoJobs()
	c.sacct = []string{allocRow("102", "a3", "n1", 0, s0, time.Time{}), allocRow("100", "a1", "n2", 1, s0, time.Time{})}
	j := oneNode(102, "n1", "")
	j.account = "a3"
	for i := range 3 {
		c.recs = append(c.recs, gpuProc("n1", "102", 9, 0, mid.Add(time.Duration(i*3)*time.Hour))[:1]...)
	}
	fs, _ := analyze(t, c, jobsDoc(j, oneNode(100, "n2", "gpu:a100:1(IDX:0)")))
	if len(fs) != 1 {
		t.Errorf("%+v", fs)
	}
}

func TestSlurmClusters(t *testing.T) {
	c := twoJobs()
	c.recs = gpuProc("n1", "101", 2, 0, mid)
	mine := strings.ReplaceAll(jobsDoc(c.records...), `"account"`, `"cluster": "one", "account"`)
	other := strings.ReplaceAll(jobsDoc(oneNode(101, "x9", "gpu:a100:1(IDX:0)")), `"account"`, `"cluster": "two", "account"`)
	for _, docs := range [][]string{{mine, other}, {other, mine}} {
		if fs, st := analyze(t, c, docs...); len(fs) != 0 || !strings.Contains(st.Reason, "more than one cluster") {
			t.Errorf("%q %s", got(fs), st.Reason)
		}
	}
	both := strings.Replace(mine, `"cluster": "one"`, `"cluster": "two"`, 1)
	if _, _, err := ReadScontrolJobs(strings.NewReader(both), 0, nil); err == nil {
		t.Error("one file of two clusters was read")
	}
	zero := strings.Replace(jobsDoc(oneNode(7, "n1", "")), `"job_id": 7`, `"job_id": 0`, 1)
	if jobs, rejected, err := ReadScontrolJobs(strings.NewReader(zero), 0, nil); err != nil || len(jobs)+len(rejected) != 0 {
		t.Error("job_id 0:", jobs, rejected, err)
	}
}

func TestSlurmNamesWhatWasNotJudged(t *testing.T) {
	c := twoJobs()
	c.declared = nil
	c.recs = gpuProc("n1", "101", 2, 0, mid)
	_, st := analyze(t, c, jobsDoc(c.records...))
	if !strings.Contains(st.Reason, "job 101 on n1") {
		t.Error(st.Reason)
	}
	d := NewDataset()
	d.AddTelemetry("a", c.recs)
	if err := d.AddSacct("s", SacctFormatHeader+"\n"+strings.Join(c.sacct, "\n")+"\n", nil); err != nil {
		t.Fatal(err)
	}
	if err := d.AddScontrolJobs("j", jobsDoc(c.records...), nil); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.GPUConstrainedNodes = []string{"n1", "gpu-typo"}
	notes := strings.Join(Analyze(d, cfg).Rules[0].Notes, " ")
	if !strings.Contains(notes, "gpu-typo") {
		t.Error(notes)
	}
}

func recsAt(job string, pid int, when ...time.Duration) (out []telemetry.Record) {
	for _, d := range when {
		out = append(out, gpuProc("n1", job, pid, 0, s0.Add(d))[:1]...)
	}
	return out
}

// openJobs is twoJobs with both still running.
func openJobs() slurmCase {
	c := twoJobs()
	c.sacct = []string{allocRow("100", "a1", "n1", 1, s0, time.Time{}), allocRow("101", "a2", "n1", 1, s0, time.Time{})}
	return c
}

// Use that does not last is said; repeated by one run it is a low finding.
func TestSlurmShortUse(t *testing.T) {
	base := func(burst func(m int) bool) slurmCase {
		c := openJobs()
		for m := 1; m < 120; m++ {
			c.recs = append(c.recs, recsAt("100", 1, time.Duration(m)*time.Minute)...)
			if burst(m) {
				c.recs = append(c.recs, recsAt("101", 2, time.Duration(m)*time.Minute)...)
			}
		}
		return c
	}
	c := base(func(m int) bool { return m == 10 || m == 11 })
	fs, st := analyze(t, c, jobsDoc(c.records...))
	notes := strings.Join(st.Notes, " ")
	if len(fs) != 0 || !strings.Contains(notes, "did not last") || !strings.Contains(notes, "job 101 on n1") {
		t.Errorf("once: %q %q", got(fs), notes)
	}
	c = base(func(m int) bool { return m%7 < 2 })
	fs, st = analyze(t, c, jobsDoc(c.records...))
	if got(fs) != "101 0" || fs[0].Severity != anomaly.Low || !strings.Contains(strings.Join(fs[0].Notes, " "), "short bursts") {
		t.Errorf("bursts: %q %+v %q", got(fs), fs, st.Notes)
	}
}

// An agent that runs rarely: its interval is within what may lie between two
// rounds. With too few rounds to tell the interval, nothing is claimed.
func TestSlurmSlowAgent(t *testing.T) {
	for _, step := range []time.Duration{59 * time.Minute, time.Hour + 2*time.Second, 2 * time.Hour} {
		c := openJobs()
		for i := 1; i <= 24; i++ {
			c.recs = append(c.recs, recsAt("101", 2, time.Duration(i)*step)...)
		}
		if fs, st := analyze(t, c, jobsDoc(c.records...)); got(fs) != "101 0" || fs[0].Severity != anomaly.Medium {
			t.Errorf("%s: %q %s", step, got(fs), st.Reason)
		}
		c.recs = c.recs[:5]
		if fs, st := analyze(t, c, jobsDoc(c.records...)); len(fs) != 0 || !strings.Contains(st.Reason, "interval") {
			t.Errorf("%s, 5 rounds: %q %s", step, got(fs), st.Reason)
		}
	}
}

func TestSlurmMixedFileRefusesAll(t *testing.T) {
	c := openJobs()
	c.recs = recsAt("101", 2, 5*time.Minute, 6*time.Minute, 7*time.Minute)
	mixed := `{"jobs":[{"job_id":5,"cluster":"a","job_state":["PENDING"]},{"job_id":6,"cluster":"b","job_state":["PENDING"]}]}`
	for _, docs := range [][]string{{jobsDoc(c.records...), mixed}, {mixed, jobsDoc(c.records...)}} {
		if fs, st := analyze(t, c, docs...); len(fs) != 0 || !strings.Contains(st.Reason, "more than one cluster") {
			t.Errorf("%q %s", got(fs), st.Reason)
		}
	}
}

// A CPU job whose record says nothing is known by sacct to hold no GPU.
func TestSlurmCPUJobFromSacct(t *testing.T) {
	c := twoJobs()
	c.sacct = append(c.sacct, allocRow("102", "a3", "n1", 0, s0, s0.Add(time.Hour)))
	c.recs = gpuProc("n1", "", 9, 3, mid)
	if fs, st := analyze(t, c, jobsDoc(c.records...)); got(fs) != " 3" {
		t.Errorf("%q %s", got(fs), st.Reason)
	}
}
