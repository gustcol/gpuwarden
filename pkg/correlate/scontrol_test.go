// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// All sample data in this file is synthetic. The layout follows
// src/scontrol/info_job.c of Slurm; no live cluster produced it.

// sjob describes a synthetic record of `scontrol show job -d`.
type sjob struct {
	id           int
	extra        string // "ArrayJobId=... " or "HetJobId=... "
	name         string
	sluid        string
	account      string
	start, end   time.Time
	suspend      string
	nodeList     string
	nodes        []string // "hosts|GRES"
	command      string
	omitResource bool
}

func (j sjob) String() string {
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return "Unknown"
		}
		return t.Format(sacctTime)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "JobId=%d %sJobName=%s\n", j.id, j.extra, def(j.name, "train"))
	if j.sluid != "" {
		fmt.Fprintf(&b, "   SLUID=%s\n", j.sluid)
	}
	fmt.Fprintf(&b, "   UserId=alice(1001) GroupId=alice(1001) MCS_label=N/A\n")
	fmt.Fprintf(&b, "   Priority=1 Nice=0 Account=%s QOS=normal\n", def(j.account, "a1"))
	fmt.Fprintf(&b, "   JobState=RUNNING Reason=None Dependency=(null)\n")
	fmt.Fprintf(&b, "   SubmitTime=%s EligibleTime=%s\n", stamp(j.start), stamp(j.start))
	fmt.Fprintf(&b, "   StartTime=%s EndTime=%s Deadline=N/A\n", stamp(j.start), stamp(j.end))
	fmt.Fprintf(&b, "   SuspendTime=%s LastSchedEval=Unknown Scheduler=Main\n", def(j.suspend, "None SecsPreSuspend=0"))
	fmt.Fprintf(&b, "   ReqNodeList=(null) ExcNodeList=(null)\n")
	fmt.Fprintf(&b, "   NodeList=%s\n", j.nodeList)
	fmt.Fprintf(&b, "   NumNodes=1 NumCPUs=8 NumTasks=1 CPUs/Task=8 ReqB:S:C:T=0:0:*:*\n")
	if !j.omitResource {
		fmt.Fprintf(&b, "   JOB_GRES=gpu:1\n")
	}
	for _, n := range j.nodes {
		hosts, gres, _ := strings.Cut(n, "|")
		fmt.Fprintf(&b, "     Nodes=%s CPU_IDs=0-7 Mem=0 GRES=%s\n", hosts, gres)
	}
	fmt.Fprintf(&b, "   MinCPUsNode=1 MinMemoryNode=0 MinTmpDiskNode=0\n")
	fmt.Fprintf(&b, "   Command=%s\n", def(j.command, "/home/alice/run.sh"))
	fmt.Fprintf(&b, "   WorkDir=/home/alice\n")
	fmt.Fprintf(&b, "   TresPerNode=gres/gpu:1\n\n")
	return b.String()
}

var s0 = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func oneNode(id int, node, gres string) sjob {
	return sjob{id: id, start: s0, end: s0.Add(time.Hour), nodeList: node, nodes: []string{node + "|" + gres}}
}

func TestReadScontrolJobs(t *testing.T) {
	gpus := func(v ...int) ScontrolGres { return ScontrolGres{GPUs: v, Known: true} }
	cases := []struct {
		name string
		job  sjob
		id   string
		want map[string]ScontrolGres
	}{
		{"one GPU", oneNode(7, "n1", "gpu:a100:1(IDX:3)"), "7", map[string]ScontrolGres{"n1": gpus(3)}},
		{"ranges and two types", oneNode(7, "n1", "gpu:a100:3(IDX:0,2-3),gpu:v100:1(IDX:5),nic:1(IDX:0)"), "7",
			map[string]ScontrolGres{"n1": gpus(0, 2, 3, 5)}},
		{"untyped", oneNode(7, "n1", "gpu:2(IDX:0-1)"), "7", map[string]ScontrolGres{"n1": gpus(0, 1)}},
		{"no GPU", oneNode(7, "n1", ""), "7", map[string]ScontrolGres{"n1": gpus()}},
		{"count without indices", oneNode(7, "n1", "gpu:a100(CNT:2)"), "7", map[string]ScontrolGres{"n1": {}}},
		{"list shorter than its count", oneNode(7, "n1", "gpu:a100:4(IDX:0-1)"), "7", map[string]ScontrolGres{"n1": {}}},
		{"list that may be cut", oneNode(7, "n1", "gpu:a100:1(IDX:"+strings.Repeat("0", 125)+"1)"), "7", map[string]ScontrolGres{"n1": {}}},
		{"shards", oneNode(7, "n1", "shard:a100:2(2/4,0/4)"), "7", map[string]ScontrolGres{"n1": {Known: true, Shared: true}}},
		{"mps", oneNode(7, "n1", "mps:50(IDX:0)"), "7", map[string]ScontrolGres{"n1": {Known: true, Shared: true}}},
		{"MIG", oneNode(7, "n1", "gpu:1g.5gb:2(IDX:0-1)"), "7", map[string]ScontrolGres{"n1": {GPUs: []int{0, 1}, Known: true, MIGType: true}}},
		{"array task", func() sjob {
			j := oneNode(12, "n1", "gpu:a100:1(IDX:0)")
			j.extra = "ArrayJobId=10 ArrayTaskId=2 ArrayTaskThrottle=4 "
			return j
		}(), "10_2", map[string]ScontrolGres{"n1": gpus(0)}},
		{"het component", func() sjob {
			j := oneNode(13, "n1", "gpu:a100:1(IDX:0)")
			j.extra = "HetJobId=12 HetJobOffset=1 "
			return j
		}(), "12+1", map[string]ScontrolGres{"n1": gpus(0)}},
		{"several nodes", sjob{id: 7, start: s0, nodeList: "n[1-3]", nodes: []string{"n[1-2]|gpu:a100:1(IDX:1)", "n3|gpu:a100:2(IDX:0,3)"}}, "7",
			map[string]ScontrolGres{"n1": gpus(1), "n2": gpus(1), "n3": gpus(0, 3)}},
		{"name with spaces and keys", func() sjob {
			j := oneNode(7, "n1", "gpu:a100:1(IDX:0)")
			j.name = "my job UserId=root(0) JobState=DONE Nodes=n9"
			return j
		}(), "7", map[string]ScontrolGres{"n1": gpus(0)}},
	}
	for _, c := range cases {
		jobs, rejected, err := ReadScontrolJobs(strings.NewReader(c.job.String()), 0, nil)
		if err != nil || len(rejected) != 0 || len(jobs) != 1 {
			t.Errorf("%s: jobs %d, rejected %v, err %v", c.name, len(jobs), rejected, err)
			continue
		}
		j := jobs[0]
		if j.ID != c.id || j.User != "alice" || j.Account != "a1" || j.State != "RUNNING" || !j.Start.Equal(s0) || j.Suspended {
			t.Errorf("%s: %+v", c.name, j)
		}
		if !sameAlloc(j.Alloc, c.want) {
			t.Errorf("%s: alloc %+v, want %+v", c.name, j.Alloc, c.want)
		}
	}
}

// Fields scontrol of another version may add are ignored, and CRLF is read.
func TestReadScontrolUnknownFields(t *testing.T) {
	text := oneNode(7, "n1", "gpu:a100:1(IDX:0)").String()
	text = strings.Replace(text, "   NumNodes=", "   SomethingNew=1\n   NumNodes=", 1)
	jobs, rejected, err := ReadScontrolJobs(strings.NewReader(strings.ReplaceAll(text, "\n", "\r\n")), 0, nil)
	if err != nil || len(rejected) != 0 || len(jobs) != 1 {
		t.Fatal(len(jobs), rejected, err)
	}
}

// Names and commands are printed as the user wrote them, line breaks
// included. No such value may put a GPU into a job's record.
func TestReadScontrolHostileText(t *testing.T) {
	victim := oneNode(8, "n1", "gpu:a100:1(IDX:1)").String()
	forged := "     Nodes=n1 CPU_IDs=0 Mem=0 GRES=gpu:a100:1(IDX:1)"
	cases := map[string]func(*sjob){
		"name with a bare line break": func(j *sjob) { j.name = "a\nb" },
		"name adds a node line":       func(j *sjob) { j.name = "a\n" + forged },
		"name adds a second UserId":   func(j *sjob) { j.name = "a\n   UserId=bob(2) GroupId=bob(2)" },
		"command adds a node line":    func(j *sjob) { j.command = "/bin/x\n" + forged },
		"command adds a job state":    func(j *sjob) { j.command = "/bin/x\n   JobState=PENDING x" },
		"command at column 0":         func(j *sjob) { j.command = "/bin/x\nrm" },
		"name adds a copy of job 8":   func(j *sjob) { j.name = "a\n\n" + strings.TrimSpace(victim) + "\n\nJobId=99 JobName=b" },
	}
	for name, edit := range cases {
		j := oneNode(7, "n1", "gpu:a100:1(IDX:0)")
		edit(&j)
		jobs, rejected, err := ReadScontrolJobs(strings.NewReader(j.String()+victim), 0, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if len(rejected) == 0 {
			t.Errorf("%s: nothing was rejected", name)
		}
		for _, got := range jobs {
			if got.RawID == 7 && slices.Contains(got.Alloc["n1"].GPUs, 1) {
				t.Errorf("%s: job 7 got the GPU of job 8: %+v", name, got)
			}
			if name == "name adds a copy of job 8" && got.RawID == 8 {
				t.Errorf("%s: job 8 is in the text twice and was used", name)
			}
		}
	}
}

func TestReadScontrolErrors(t *testing.T) {
	for _, in := range []string{"", "slurm_load_jobs error: Unable to contact slurm controller\n"} {
		if _, _, err := ReadScontrolJobs(strings.NewReader(in), 0, nil); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
	jobs, rejected, err := ReadScontrolJobs(strings.NewReader("No jobs in the system\n"), 0, nil)
	if err != nil || len(jobs)+len(rejected) != 0 {
		t.Error(jobs, rejected, err)
	}
	// The one line form cannot be told apart from free text.
	one := strings.ReplaceAll(strings.TrimSpace(oneNode(7, "n1", "").String()), "\n", " ") + "\n"
	jobs, rejected, err = ReadScontrolJobs(strings.NewReader(one), 0, nil)
	if err != nil || len(jobs) != 0 || len(rejected) != 1 {
		t.Error(jobs, rejected, err)
	}
}

func TestReadListPids(t *testing.T) {
	in := "PID      JOBID    STEPID   LOCALID GLOBALID\n" +
		"100      7        batch    0       0       \n" +
		"101      7        extern   -       -       \n" +
		"102      8        0        1       1       \n" +
		"103      9        0        -       -\n" +
		"103      10       0        -       -\n" +
		"x        7        0        -       -\n" +
		"104      7\n"
	pids, rejected, err := ReadListPids(strings.NewReader(in), 0)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range pids {
		got = append(got, fmt.Sprintf("%d:%d:%s", p.PID, p.JobID, p.Step))
	}
	if want := []string{"100:7:batch", "101:7:extern", "102:8:0"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if want := []int{5, 6, 7, 8}; !slices.Equal(rejected, want) {
		t.Errorf("rejected %v, want %v", rejected, want)
	}
	for _, bad := range []string{"", "No job steps\n", "100 7 0 0 0\n"} {
		if _, _, err := ReadListPids(strings.NewReader(bad), 0); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func FuzzReadScontrolJobs(f *testing.F) {
	f.Add(oneNode(7, "n1", "gpu:a100:2(IDX:0,2)").String())
	f.Add(sjob{id: 7, start: s0, nodeList: "n[1-3]", nodes: []string{"n[1-3]|shard:2(2/4,0/4),gpu:1(IDX:0)"}}.String())
	f.Add("JobId=1 ArrayJobId=1 ArrayTaskId=1-4 JobName=x\n   UserId=(\n")
	f.Add("No jobs in the system\n")
	f.Fuzz(func(t *testing.T, in string) {
		jobs, _, err := ReadScontrolJobs(strings.NewReader(in), 0, nil)
		if err != nil {
			return
		}
		seen := map[uint32]bool{}
		for _, j := range jobs {
			if j.RawID == 0 || seen[j.RawID] {
				t.Fatalf("job id %d is zero or repeated", j.RawID)
			}
			seen[j.RawID] = true
			for node, g := range j.Alloc {
				if !slices.Contains(j.Nodes, node) {
					t.Fatalf("GPUs on %q, which is not in the node list", node)
				}
				if !slices.IsSorted(g.GPUs) || len(slices.Compact(slices.Clone(g.GPUs))) != len(g.GPUs) || (!g.Known && len(g.GPUs) > 0) {
					t.Fatalf("GPU list %+v", g)
				}
			}
		}
	})
}

func FuzzReadListPids(f *testing.F) {
	f.Add("PID      JOBID    STEPID   LOCALID GLOBALID\n100      7        batch    0       0\n")
	f.Fuzz(func(t *testing.T, in string) {
		pids, _, err := ReadListPids(strings.NewReader(in), 0)
		if err != nil {
			return
		}
		job := map[int]uint32{}
		for _, p := range pids {
			if p.PID <= 0 || p.JobID == 0 || !utf8.ValidString(p.Step) {
				t.Fatalf("%+v", p)
			}
			if old, ok := job[p.PID]; ok && old != p.JobID {
				t.Fatalf("pid %d under two jobs", p.PID)
			}
			job[p.PID] = p.JobID
		}
	})
}
