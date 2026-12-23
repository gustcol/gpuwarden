// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sacctSample = `JobID|JobName|User|Account|Partition|State|Start|End|NodeList|AllocTRES
100|train_llm|alice|acct-a|gpu|COMPLETED|2026-03-01T00:10:00|2026-03-01T04:00:00|gpu[01-02]|billing=16,cpu=16,gres/gpu=8,mem=128G,node=2
100.batch|batch||acct-a||COMPLETED|2026-03-01T00:10:00|2026-03-01T04:00:00|gpu01|cpu=8,mem=64G,node=1
100.extern|extern||acct-a||COMPLETED|2026-03-01T00:10:00|2026-03-01T04:00:00|gpu[01-02]|billing=16,cpu=16,gres/gpu=8,mem=128G,node=2
101_3|sweep|bob|acct-b|gpu|RUNNING|2026-03-01T05:00:00|Unknown|gpu01|billing=4,cpu=4,gres/gpu:a100=2,node=1
102|queued|bob|acct-b|gpu|PENDING|Unknown|Unknown|None assigned|
103+0|het|carol||gpu|CANCELLED by 1001|2026-03-01T06:00:00|2026-03-01T06:05:00|gpu02|cpu=1,node=1
`

func TestReadSacct(t *testing.T) {
	jobs, err := ReadSacct(strings.NewReader(sacctSample), 0, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 3 {
		t.Fatalf("%d jobs, want 3 (steps and the pending job are skipped): %+v", len(jobs), jobs)
	}
	j := jobs[0]
	if j.ID != "100" || j.Tenant != "acct-a" || j.User != "alice" || j.GPUs != 8 || strings.Join(j.Nodes, ",") != "gpu01,gpu02" ||
		!j.Start.Equal(time.Date(2026, 3, 1, 0, 10, 0, 0, time.UTC)) || j.Ref.Line != 2 {
		t.Errorf("job 100: %+v", j)
	}
	if j := jobs[1]; j.ID != "101_3" || !j.End.IsZero() || j.GPUs != 2 || j.State != "RUNNING" {
		t.Errorf("array job: %+v", j)
	}
	if j := jobs[2]; j.ID != "103+0" || j.Tenant != "carol" || j.State != "CANCELLED" || j.GPUs != 0 {
		t.Errorf("het job: %+v", j)
	}
}

func TestReadSacctVariants(t *testing.T) {
	// --parsable ends lines with the delimiter; columns may come in any
	// order and case; a zone other than UTC shifts the times.
	in := "state|END|start|nodelist|jobid|\nCOMPLETED|2026-03-01T02:00:00|2026-03-01T01:00:00|n1|7|\n"
	loc := time.FixedZone("x", 3600)
	jobs, err := ReadSacct(strings.NewReader(in), 0, loc)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("%v %+v", err, jobs)
	}
	if !jobs[0].Start.Equal(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)) || jobs[0].Tenant != "" {
		t.Errorf("%+v", jobs[0])
	}
}

// A file without a usable header, or one that is too large to hold, fails.
func TestReadSacctFatal(t *testing.T) {
	head := "JobID|State|Start|End|NodeList\n"
	cases := map[string]string{
		"empty":          "",
		"no header":      "100|COMPLETED|2026-03-01T00:00:00|Unknown|n1\n",
		"missing column": "JobID|State|Start|End\n",
		"long line":      head + "100|COMPLETED|2026-03-01T00:00:00|Unknown|" + strings.Repeat("n", maxSacctLine+1) + "\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			jobs, err := ReadSacct(strings.NewReader(in), 0, time.UTC)
			if err == nil {
				t.Fatalf("no error, jobs %+v", jobs)
			}
		})
	}
}

// A row that cannot be read is left out and counted; the rows around it are
// kept. Nothing of the row is quoted anywhere.
func TestReadSacctSkipsBadRows(t *testing.T) {
	head := "JobID|State|Start|End|NodeList\n"
	good := "7|COMPLETED|2026-03-01T00:00:00|Unknown|n7\n"
	cases := map[string]string{
		"short row":            "100|COMPLETED|SECRET-TOKEN\n",
		"delimiter in a field": "100|a|b|COMPLETED|2026-03-01T00:00:00|Unknown|n1\n",
		"bad start":            "100|COMPLETED|SECRET-TOKEN|Unknown|n1\n",
		"bad end":              "100|COMPLETED|2026-03-01T00:00:00|SECRET-TOKEN|n1\n",
		"end before start":     "100|COMPLETED|2026-03-01T01:00:00|2026-03-01T00:00:00|n1\n",
		"bad job id":           "SECRET TOKEN|COMPLETED|2026-03-01T00:00:00|Unknown|n1\n",
		"unbalanced nodelist":  "100|COMPLETED|2026-03-01T00:00:00|Unknown|n[1-2\n",
		"huge nodelist":        "100|COMPLETED|2026-03-01T00:00:00|Unknown|n[0-99999]\n",
		"nested huge nodelist": "100|COMPLETED|2026-03-01T00:00:00|Unknown|a[0-999]b[0-999]c[0-999]\n",
		"invalid utf-8":        "100|COMPLETED|2026-03-01T00:00:00|Unknown|n\xff1\n",
	}
	for name, row := range cases {
		t.Run(name, func(t *testing.T) {
			d := NewDataset()
			if err := d.AddSacct("sacct.txt", head+good+row+good, time.UTC); err != nil {
				t.Fatal(err)
			}
			st := d.Status(Scheduler)
			if len(d.Jobs) != 2 || d.sacctSkipped != 1 || st.Status != LayerDegraded || !strings.Contains(st.Reason, "sacct.txt:3") {
				t.Errorf("jobs %d skipped %d status %+v", len(d.Jobs), d.sacctSkipped, st)
			}
			if strings.Contains(st.Reason, "SECRET") {
				t.Errorf("the status quotes the input: %v", st.Reason)
			}
		})
	}
}

// Files that were saved with a JobName column still load. With JobName as
// the last column the name may hold the delimiter: the row is split into as
// many fields as the header has. In another order such a row is ambiguous
// and is skipped.
func TestReadSacctJobNameWithDelimiter(t *testing.T) {
	last := strings.ReplaceAll(SacctFormat, ",", "|") + "|JobName\n" +
		"100|alice|acct-a|gpu|COMPLETED|2026-03-01T00:00:00|Unknown|n1|gres/gpu=2|a|b||c\n" +
		"101|alice|acct-a|gpu|COMPLETED|2026-03-01T00:00:00|Unknown|n2|gres/gpu=1|\n"
	jobs, skipped, named, _, err := readSacct(strings.NewReader(last), 0, time.UTC)
	if err != nil || len(skipped) != 0 || len(jobs) != 2 || !named {
		t.Fatalf("%v skipped %v jobs %+v", err, skipped, jobs)
	}
	if j := jobs[0]; j.Name != "a|b||c" || j.GPUs != 2 || j.Nodes[0] != "n1" || j.Tenant != "acct-a" {
		t.Errorf("%+v", j)
	}
	if jobs[1].Name != "" || jobs[1].GPUs != 1 {
		t.Errorf("%+v", jobs[1])
	}
	// --parsable: every line ends with the delimiter, also after a name
	// that ends with one. The name keeps what cannot be told apart.
	p := strings.ReplaceAll(SacctFormat, ",", "|") + "|JobName|\n100|alice|acct-a|gpu|COMPLETED|2026-03-01T00:00:00|Unknown|n1|gres/gpu=2|x|y|\n"
	jobs, skipped, _, _, err = readSacct(strings.NewReader(p), 0, time.UTC)
	if err != nil || len(skipped) != 0 || len(jobs) != 1 || jobs[0].Name != "x|y" || jobs[0].GPUs != 2 {
		t.Fatalf("%v %v %+v", err, skipped, jobs)
	}
	old := "JobID|JobName|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n" +
		"100|a|b|alice|acct-a|gpu|COMPLETED|2026-03-01T00:00:00|Unknown|n1|gres/gpu=2\n" +
		"101|plain|alice|acct-a|gpu|COMPLETED|2026-03-01T00:00:00|Unknown|n2|gres/gpu=1\n"
	jobs, skipped, _, _, err = readSacct(strings.NewReader(old), 0, time.UTC)
	if err != nil || len(skipped) != 1 || skipped[0] != 2 || len(jobs) != 1 || jobs[0].ID != "101" {
		t.Fatalf("%v %v %+v", err, skipped, jobs)
	}
}

const flowLine = `{"schemaVersion":"1","type":"flow","time":"2026-03-01T00:00:00Z","node":"n1","peerScope":"external","bytesOut":10,"bytesIn":5}`

func TestReadFlows(t *testing.T) {
	in := flowLine + "\n\n" + `{"schemaVersion":"1","type":"flow","time":"2026-03-01T01:00:00+01:00","durationSeconds":60,"node":"n1","namespace":"a","pod":"p","peer":"203.0.113.1","peerPort":443,"peerScope":"cluster","peerNode":"n2","protocol":"tcp","bytesOut":1,"bytesIn":2,"future":true}` + "\n"
	fs, err := ReadFlows(strings.NewReader(in), 3)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%v %+v", err, fs)
	}
	if fs[1].Ref != (Ref{3, 3}) || !fs[1].Time.Equal(fs[0].Time) || fs[1].PeerNode != "n2" {
		t.Errorf("%+v", fs[1])
	}
}

func TestReadFlowsMalformed(t *testing.T) {
	bad := func(old, new string) string { return flowLine + "\n" + strings.Replace(flowLine, old, new, 1) + "\n" }
	cases := map[string]string{
		"not json":         flowLine + "\nSECRET-TOKEN\n",
		"wrong type":       bad(`"bytesOut":10`, `"bytesOut":"SECRET-TOKEN"`),
		"schema version":   bad(`"schemaVersion":"1"`, `"schemaVersion":"2"`),
		"record type":      bad(`"type":"flow"`, `"type":"SECRET-TOKEN"`),
		"no node":          bad(`"node":"n1"`, `"node":""`),
		"no time":          bad(`"time":"2026-03-01T00:00:00Z",`, ``),
		"scope":            bad(`"peerScope":"external"`, `"peerScope":"SECRET-TOKEN"`),
		"negative bytes":   bad(`"bytesOut":10`, `"bytesOut":-1`),
		"huge bytes":       bad(`"bytesOut":10`, `"bytesOut":9007199254740992`),
		"pod no namespace": bad(`"node":"n1"`, `"node":"n1","pod":"p"`),
		"bad port":         bad(`"node":"n1"`, `"node":"n1","peerPort":70000`),
		"bad duration":     bad(`"node":"n1"`, `"node":"n1","durationSeconds":-5`),
		"long name":        bad(`"node":"n1"`, `"node":"`+strings.Repeat("n", maxNameBytes+1)+`"`),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			fs, err := ReadFlows(strings.NewReader(in), 0)
			if err == nil {
				t.Fatalf("no error, flows %+v", fs)
			}
			if !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("error must name the line and not quote it: %v", err)
			}
		})
	}
}

const podLine = `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T00:00:00Z","node":"n1","namespace":"a","pod":"p","gpuRequest":1}`

func TestReadTelemetry(t *testing.T) {
	in := podLine + "\n\n" + `{"schemaVersion":"1","type":"later_type","source":"x","time":"2026-03-01T00:00:00Z","node":"n1"}` + "\n" +
		strings.Replace(podLine, `"type":"pod"`, `"type":"gpu_process"`, 1) + "\n"
	recs, err := ReadTelemetry(strings.NewReader(in), 0)
	if err != nil || len(recs) != 2 || recs[1].Ref.Line != 4 {
		t.Fatalf("%v %+v", err, recs)
	}
	cases := map[string]string{
		"not json":       "SECRET-TOKEN",
		"schema version": strings.Replace(podLine, `"schemaVersion":"1"`, `"schemaVersion":"SECRET-TOKEN"`, 1),
		"no node":        strings.Replace(podLine, `"node":"n1"`, `"node":""`, 1),
		"wrong type":     strings.Replace(podLine, `"gpuRequest":1`, `"gpuRequest":"SECRET-TOKEN"`, 1),
		"long name":      strings.Replace(podLine, `"pod":"p"`, `"pod":"`+strings.Repeat("p", maxNameBytes+1)+`"`, 1),
	}
	for name, line := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ReadTelemetry(strings.NewReader(podLine+"\n"+line+"\n"), 0)
			if err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("error must name the line and not quote it: %v", err)
			}
		})
	}
}

func TestLoadMarksLayers(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	d := NewDataset()
	if err := d.LoadTelemetry(write("t.jsonl", podLine+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := d.LoadFlows(write("f.jsonl", "broken\n")); err == nil {
		t.Fatal("want an error for a broken flow file")
	}
	if err := d.LoadSacct(filepath.Join(dir, "missing.txt"), time.UTC); err == nil {
		t.Fatal("want an error for a missing sacct file")
	}
	want := map[Layer]string{Scheduler: LayerDegraded, GPU: LayerEmpty, Host: LayerEmpty, Network: LayerUnreadable}
	for l, w := range want {
		if st := d.Status(l); st.Status != w {
			t.Errorf("%s: %s (%s), want %s", l, st.Status, st.Reason, w)
		}
	}
	if st := d.Status(Scheduler); !strings.Contains(st.Reason, "missing.txt") {
		t.Errorf("the unreadable sacct file should be noted: %+v", st)
	}
	if st := NewDataset().Status(Network); st.Status != LayerAbsent {
		t.Errorf("no input: %+v", st)
	}
	// A directory and an empty file are not silently fine.
	d = NewDataset()
	if err := d.LoadFlows(dir); err == nil {
		t.Error("want an error for a directory")
	}
	d = NewDataset()
	if err := d.LoadFlows(write("empty.jsonl", "")); err != nil || d.Status(Network).Status != LayerEmpty {
		t.Errorf("empty file: %v %+v", err, d.Status(Network))
	}
}

func TestSafeText(t *testing.T) {
	got := SafeText("pod\x1b[31m\nfake line\r\u2028\u0085\xff ok")
	if strings.ContainsAny(got, "\x1b\n\r\u2028\u0085") || !strings.HasSuffix(got, " ok") {
		t.Errorf("%q", got)
	}
}

func TestTresGPUs(t *testing.T) {
	cases := map[string]int{
		"billing=8,cpu=8,gres/gpu=2,mem=64G,node=1": 2,
		"gres/gpu:a100=2,gres/gpu=2":                2,
		"gres/gpu:a100=1,gres/gpu:h100=3":           4,
		"cpu=8":                                     0,
		"gres/gpu=many,cpu=8":                       -1,
		"":                                          -1,
		"gres/gpu=-4":                               -1,
		"gres/gpu=x,=,,":                            -1,
	}
	for in, want := range cases {
		if got := tresGPUs(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
}

func FuzzReadSacct(f *testing.F) {
	f.Add(sacctSample)
	f.Add("JobID|State|Start|End|NodeList|\n1|R|2026-03-01T00:00:00|Unknown|a[1-3],b|\n")
	f.Add("jobid|state|start|end|nodelist\n1_[2-5]|X|None|None|None assigned\n")
	f.Fuzz(func(t *testing.T, in string) {
		jobs, err := ReadSacct(strings.NewReader(in), 0, time.UTC)
		if err != nil {
			return
		}
		for _, j := range jobs {
			if j.ID == "" || j.Start.IsZero() || len(j.Nodes) == 0 || len(j.Nodes) > maxJobNodes || (!j.End.IsZero() && j.End.Before(j.Start)) {
				t.Fatalf("accepted a bad job: %+v", j)
			}
		}
	})
}

func FuzzReadFlows(f *testing.F) {
	f.Add(flowLine)
	f.Add(`{"schemaVersion":"1","type":"flow","time":"2026-03-01T00:00:00Z","node":"n","namespace":"a","pod":"b","peerScope":"cluster","bytesOut":1e3,"bytesIn":0}`)
	f.Fuzz(func(t *testing.T, in string) {
		fs, err := ReadFlows(strings.NewReader(in), 0)
		if err != nil {
			return
		}
		d := NewDataset()
		d.AddFlows("f", fs)
		for _, fl := range fs {
			if fl.Node == "" || fl.BytesOut < 0 || fl.BytesIn < 0 || (fl.PeerScope != ScopeCluster && fl.PeerScope != ScopeExternal) {
				t.Fatalf("accepted a bad flow: %+v", fl)
			}
		}
		Analyze(d, DefaultConfig()) // must not panic on anything the reader accepts
	})
}

func FuzzReadTelemetry(f *testing.F) {
	f.Add(podLine)
	f.Add(`{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"2026-03-01T00:00:00Z","node":"n","namespace":"a","pod":"b","gpu":"0","gpuUtilPercent":1e308}`)
	f.Add(`{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T00:00:00Z","node":"n","pid":1,"devices":["/dev/nvidia0",""]}`)
	f.Fuzz(func(t *testing.T, in string) {
		recs, err := ReadTelemetry(strings.NewReader(in), 0)
		if err != nil {
			return
		}
		d := NewDataset()
		d.Sources = []string{"t"}
		d.given["telemetry"] = true
		d.Telemetry = recs
		Analyze(d, DefaultConfig())
	})
}

func FuzzExpandNodes(f *testing.F) {
	for _, s := range []string{"gpu[01-04,07],cpu1", "a[1-[1-9999]]", "a]b[0-9999]", "a[0-99]]b[0-99][0-99]", "r[1-2]n[1-2]", "n[0-9999]", "[", "]", ",,", "a[5-1]", "a[+1-2]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		names, err := expandNodes(in)
		if err != nil {
			return
		}
		if len(names) == 0 || len(names) > maxJobNodes {
			t.Fatalf("%q: %d names", in, len(names))
		}
		for _, n := range names {
			if n == "" || strings.ContainsAny(n, "[], ") {
				t.Fatalf("%q: bad name %q", in, n)
			}
		}
	})
}
