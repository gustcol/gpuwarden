// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// All sample data in this file is synthetic. The layout follows
// src/scontrol/info_job.c of Slurm; no live cluster produced it.

// sjob describes a synthetic job of `scontrol -d show job --json`.
type sjob struct {
	id                  int
	arrayJob, arrayTask int
	hetJob, hetOffset   int
	name, comment       string
	sluid               string
	account             string
	state               string
	start, end          time.Time
	suspended           bool
	nodeList            string
	nodes               []string // "hosts|GRES"
	tres                string
	noDetail            bool // saved without -d
}

// value is how data_parser prints a number that may be unset.
func value(set bool, n int64) map[string]any {
	if !set {
		n = 0
	}
	return map[string]any{"set": set, "infinite": false, "number": n}
}

func (j sjob) object() map[string]any {
	def := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	stamp := func(t time.Time) map[string]any { return value(!t.IsZero(), t.Unix()) }
	o := map[string]any{
		"job_id": j.id, "name": def(j.name, "train"), "comment": j.comment,
		"user_name": "alice", "account": def(j.account, "a1"), "job_state": []string{def(j.state, "RUNNING")},
		"array_job_id": value(true, int64(j.arrayJob)), "array_task_id": value(j.arrayJob != 0, int64(j.arrayTask)),
		"het_job_id": value(true, int64(j.hetJob)), "het_job_offset": value(true, int64(j.hetOffset)),
		"start_time": stamp(j.start), "end_time": stamp(j.end),
		"suspend_time": value(j.suspended, j.start.Unix()), "pre_sus_time": value(true, 0),
		"nodes": j.nodeList, "tres_alloc_str": j.tres,
	}
	if j.sluid != "" {
		o["step_id"] = map[string]any{"sluid": j.sluid, "job_id": value(true, int64(j.id))}
	}
	if j.noDetail {
		o["gres_detail"] = []string{}
		return o
	}
	var alloc []map[string]any
	detail := []string{}
	for _, n := range j.nodes {
		hosts, gres, _ := strings.Cut(n, "|")
		names, err := expandNodes(hosts)
		if err != nil {
			panic(err)
		}
		for _, name := range names {
			alloc = append(alloc, map[string]any{"index": len(alloc), "name": name})
			detail = append(detail, gres)
		}
	}
	o["gres_detail"] = detail
	o["job_resources"] = map[string]any{"nodes": map[string]any{"list": j.nodeList, "allocation": alloc}}
	return o
}

// jobsDoc is the output of one `scontrol -d show job --json`.
func jobsDoc(jobs ...sjob) string {
	list := []map[string]any{}
	for _, j := range jobs {
		list = append(list, j.object())
	}
	b, err := json.MarshalIndent(map[string]any{"meta": map[string]any{}, "jobs": list, "errors": []any{}}, "", "  ")
	if err != nil {
		panic(err)
	}
	return string(b) + "\n"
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
			j.arrayJob, j.arrayTask = 10, 2
			return j
		}(), "10_2", map[string]ScontrolGres{"n1": gpus(0)}},
		{"het component", func() sjob {
			j := oneNode(13, "n1", "gpu:a100:1(IDX:0)")
			j.hetJob, j.hetOffset = 12, 1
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
		jobs, rejected, err := ReadScontrolJobs(strings.NewReader(jobsDoc(c.job)), 0, nil)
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

// Fields another version may add are ignored.
func TestReadScontrolUnknownFields(t *testing.T) {
	text := strings.Replace(jobsDoc(oneNode(7, "n1", "gpu:a100:1(IDX:0)")), `"account"`, `"something_new": {"a": [1]}, "account"`, 1)
	jobs, rejected, err := ReadScontrolJobs(strings.NewReader(text), 0, nil)
	if err != nil || len(rejected) != 0 || len(jobs) != 1 {
		t.Fatal(len(jobs), rejected, err)
	}
}

// Names and comments are strings of the JSON. Whatever a user writes there,
// a whole record included, stays inside the string.
func TestReadScontrolHostileText(t *testing.T) {
	forged := jobsDoc(oneNode(8, "n1", "gpu:a100:1(IDX:0)"))
	j := oneNode(7, "n1", "gpu:a100:1(IDX:0)")
	j.name = "a\n\nJobId=8 JobName=b\n" + forged
	j.comment = `"}]},{"job_id":8,"gres_detail":["gpu:1(IDX:0)"]},{"x":"` + forged
	jobs, rejected, err := ReadScontrolJobs(strings.NewReader(jobsDoc(j, oneNode(8, "n1", "gpu:a100:1(IDX:1)"))), 0, nil)
	if err != nil || len(rejected) != 0 || len(jobs) != 2 {
		t.Fatal(len(jobs), rejected, err)
	}
	for _, got := range jobs {
		if want := int(got.RawID) - 7; !slices.Equal(got.Alloc["n1"].GPUs, []int{want}) {
			t.Errorf("job %d: %+v", got.RawID, got.Alloc)
		}
	}
}

func TestReadScontrolRecords(t *testing.T) {
	good := oneNode(8, "n1", "gpu:a100:1(IDX:1)")
	read := func(jobs ...sjob) ([]ScontrolJob, []int) {
		t.Helper()
		got, rejected, err := ReadScontrolJobs(strings.NewReader(jobsDoc(jobs...)), 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		return got, rejected
	}
	// Two records of one id: neither is used.
	if got, rejected := read(good, good); len(got) != 0 || len(rejected) != 2 || rejected[0] < 2 || rejected[1] <= rejected[0] {
		t.Error("twice:", len(got), rejected)
	}
	// Saved without -d a running job says nothing about its GPUs.
	bare := oneNode(9, "n1", "")
	bare.noDetail = true
	if got, rejected := read(good, bare); len(got) != 1 || len(rejected) != 1 {
		t.Error("without -d:", len(got), rejected)
	}
	// A GPU in the job's TRES and no detail: unknown, not "none".
	blank := oneNode(9, "n1", "")
	blank.tres = "cpu=8,gres/gpu=1"
	doc := strings.Replace(jobsDoc(blank), `"gres_detail": [
        ""
      ]`, `"gres_detail": []`, 1)
	got, _, err := ReadScontrolJobs(strings.NewReader(doc), 0, nil)
	if err != nil || len(got) != 1 || got[0].Alloc["n1"].Known {
		t.Error("no detail:", got, err)
	}
	// A pending job holds nothing.
	pend := sjob{id: 10, state: "PENDING", noDetail: true}
	if got, rejected := read(pend); len(got) != 1 || len(rejected) != 0 || len(got[0].Alloc) != 0 {
		t.Error("pending:", got, rejected)
	}
}

func TestReadScontrolErrors(t *testing.T) {
	for _, in := range []string{
		"", "slurm_load_jobs error: Unable to contact slurm controller\n",
		"JobId=1 JobName=x\n   UserId=a(1) GroupId=a(1)\n", // the text form
		"No jobs in the system\n", `{"meta":{}}`, `{"jobs":{}}`, `[]`,
		`{"jobs":[],"errors":[{"error":"Unable to contact slurm controller"}]}`,
		jobsDoc(oneNode(7, "n1", ""))[:200],
		strings.TrimSuffix(jobsDoc(), "}\n"),
		jobsDoc() + jobsDoc(),
	} {
		if _, _, err := ReadScontrolJobs(strings.NewReader(in), 0, nil); err == nil {
			t.Errorf("%q: no error", in)
		}
	}
	jobs, rejected, err := ReadScontrolJobs(strings.NewReader(jobsDoc()), 0, nil)
	if err != nil || len(jobs)+len(rejected) != 0 {
		t.Error(jobs, rejected, err)
	}
	// A record of another shape (--json=...+complex) is counted, not guessed.
	text := strings.Replace(jobsDoc(oneNode(7, "n1", "")), `"job_id": 7`, `"job_id": "7"`, 1)
	jobs, rejected, err = ReadScontrolJobs(strings.NewReader(text), 0, nil)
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

// With Contain in PrologFlags the extern step is listed with PID -1, a step
// without a process. It names nobody and is no line that could not be read.
func TestReadListPidsStepWithoutAProcess(t *testing.T) {
	in := "PID      JOBID    STEPID   LOCALID GLOBALID\n" +
		"-1       2        extern   0       0        \n" +
		"66       2        extern   -       -        \n" +
		"-1       3        batch    0       0        \n" +
		"-1       x        extern   0       0        \n" +
		"-2       4        extern   0       0        \n"
	pids, rejected, err := ReadListPids(strings.NewReader(in), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(pids) != 1 || pids[0].PID != 66 || !slices.Equal(rejected, []int{4, 5, 6}) {
		t.Errorf("%+v, rejected %v", pids, rejected)
	}
}

// scontrol prints a sentence instead of the table on a node without steps.
func TestReadListPidsOfAnIdleNode(t *testing.T) {
	const idle = "No job steps exist on this node.\n"
	for _, ok := range []string{idle, "\n" + idle + "\n", idle + idle} {
		if pids, rejected, err := ReadListPids(strings.NewReader(ok), 0); err != nil || len(pids) != 0 || len(rejected) != 0 {
			t.Errorf("%q: %v %v %v", ok, pids, rejected, err)
		}
	}
	for _, bad := range []string{idle + "100 7 0 0 0\n", idle + "PID JOBID STEPID LOCALID GLOBALID\n", "No job steps exist on this\n"} {
		if _, _, err := ReadListPids(strings.NewReader(bad), 0); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func FuzzReadScontrolJobs(f *testing.F) {
	f.Add(jobsDoc(oneNode(7, "n1", "gpu:a100:2(IDX:0,2)")))
	f.Add(jobsDoc(sjob{id: 7, start: s0, nodeList: "n[1-3]", nodes: []string{"n[1-3]|shard:2(2/4,0/4),gpu:1(IDX:0)"}}))
	f.Add(`{"jobs":[{"job_id":1,"array_job_id":{"set":true,"number":1},"job_state":["PENDING"]},null,7]}`)
	f.Add(`{"jobs":[]}`)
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
