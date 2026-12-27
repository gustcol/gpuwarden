// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

var t0 = time.Date(2026, 3, 2, 6, 0, 0, 0, time.UTC)

const uid = "11111111-2222-3333-4444-555555555555"

// metrics is a saved /metrics/cadvisor answer of one pod with one container.
func metrics(at time.Time, cpu, tx float64) string {
	ms := at.UnixMilli()
	id := "/kubepods.slice/kubepods-pod11111111_2222_3333_4444_555555555555.slice"
	pod := `container="",id="` + id + `",image="",name="",namespace="a",pod="p"`
	ctr := `container="main",id="` + id + `/cri-containerd-x.scope",image="img",name="x",namespace="a",pod="p"`
	line := func(name, labels string, v float64, stamp bool) string {
		b, _ := json.Marshal(v)
		s := name + "{" + labels + "} " + string(b)
		if stamp {
			s += " " + itoa(ms)
		}
		return s + "\n"
	}
	return "# TYPE container_cpu_usage_seconds_total counter\n" +
		line("container_cpu_usage_seconds_total", pod+`,cpu="total"`, cpu, true) +
		line("container_cpu_usage_seconds_total", ctr+`,cpu="total"`, cpu*3, true) +
		line("container_spec_cpu_quota", pod, 400000, false) +
		line("container_spec_cpu_period", pod, 100000, false) +
		line("container_network_transmit_bytes_total", pod+`,interface="eth0"`, tx, true) +
		line("container_network_transmit_bytes_total", pod+`,interface="lo"`, tx*9, true) +
		`container_cpu_usage_seconds_total{container="",id="/",image="",name="",namespace="",pod="",cpu="total"} 9 ` + itoa(ms) + "\n" +
		"container_start_time_seconds{" + pod + "} 1\n"
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func cadvisor(t *testing.T, files ...string) ([]events.Event, Stats) {
	t.Helper()
	c := NewCadvisor()
	for _, f := range files {
		if err := c.Add(strings.NewReader(f)); err != nil {
			t.Fatal(err)
		}
	}
	return c.Events("n1"), c.Stats
}

func TestCadvisorUsageAndBytes(t *testing.T) {
	evs, st := cadvisor(t, metrics(t0, 100, 1000), metrics(t0.Add(time.Minute), 220, 61000))
	if len(evs) != 2 || len(st.NotJudged) != 0 {
		t.Fatalf("%+v %+v", evs, st)
	}
	u := evs[0]
	if u.Pod != "p" || u.Namespace != "a" || u.PodUID != uid || u.Usage.CPUCores != 2 || *u.Usage.CPULimitCores != 4 ||
		u.Usage.WindowSeconds != 60 || !u.Time.Equal(t0.Add(time.Minute)) {
		t.Errorf("%+v %+v", u, u.Usage)
	}
	if f := evs[1].Flow; *f.Bytes != 60000 || f.DstIP != "" || f.WindowSeconds != 60 {
		t.Errorf("%+v", f)
	}
	for _, e := range evs {
		e.SchemaVersion = events.SchemaVersion
		if err := e.Validate(); err != nil {
			t.Error(err)
		}
	}
}

// A restart is a gap, not an idle minute.
func TestCadvisorResetGivesNoRecord(t *testing.T) {
	evs, st := cadvisor(t, metrics(t0, 500, 9000), metrics(t0.Add(time.Minute), 5, 10),
		metrics(t0.Add(2*time.Minute), 65, 70))
	if len(evs) != 2 || evs[0].Usage.CPUCores != 1 || *evs[1].Flow.Bytes != 60 {
		t.Fatalf("%+v", evs)
	}
	if len(st.NotJudged) != 1 {
		t.Errorf("%+v", st)
	}
}

func TestCadvisorOneSampleOrNoTimestamp(t *testing.T) {
	evs, st := cadvisor(t, metrics(t0, 100, 1000))
	if len(evs) != 0 || len(st.Notes) != 1 {
		t.Errorf("%+v %+v", evs, st)
	}
	evs, st = cadvisor(t, `container_cpu_usage_seconds_total{container="",id="/kubepods/pod`+uid+`",namespace="a",pod="p",cpu="total"} 1`+"\ncontainer_start_time_seconds 1\n")
	if len(evs) != 0 || st.NotJudged["a sample without a usable timestamp"] != 1 {
		t.Errorf("%+v %+v", evs, st)
	}
	_, st = cadvisor(t, "container_cpu_usage_seconds_total{container=\"")
	if len(st.NotJudged) != 2 {
		t.Errorf("cut file: %+v", st)
	}
}

func tree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCgroupTree(t *testing.T) {
	root := t.TempDir()
	pod := "kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod11111111_2222_3333_4444_555555555555.slice"
	job := "system.slice/n1_slurmstepd.scope/job_42"
	// A user with a delegated cgroup makes a directory that looks like a job.
	fake := "user.slice/slurmstepd.scope/job_1"
	files := func(podUsec, jobUsec string) map[string]string {
		return map[string]string{
			"cpuset.cpus.effective":        "0-31\n",
			pod + "/cpu.stat":              "usage_usec " + podUsec + "\nuser_usec 1\n",
			pod + "/cpu.max":               "200000 100000\n",
			pod + "/cpuset.cpus.effective": "0-31\n",
			pod + "/cri-x.scope/cpu.stat":  "usage_usec 1\n",
			job + "/cpu.stat":              "usage_usec " + jobUsec + "\n",
			job + "/cpu.max":               "max 100000\n",
			job + "/cpuset.cpus.effective": "0-3,8-11\n",
			fake + "/cpu.stat":             "usage_usec 5\n",
		}
	}
	var st Stats
	tree(t, root, files("1000000", "2000000"))
	a, err := ReadTree(root, t0, &st)
	if err != nil {
		t.Fatal(err)
	}
	tree(t, root, files("61000000", "482000000"))
	b, err := ReadTree(root, t0.Add(time.Minute), &st)
	if err != nil {
		t.Fatal(err)
	}
	evs := TreeEvents("n1", a, b, &st)
	if len(evs) != 2 || len(st.NotJudged) != 0 {
		t.Fatalf("%+v %+v", evs, st)
	}
	k, s := evs[0], evs[1]
	if k.PodUID != uid || k.JobID != "" || k.Usage.CPUCores != 1 || *k.Usage.CPULimitCores != 2 {
		t.Errorf("pod: %+v %+v", k, k.Usage)
	}
	if s.JobID != "slurm:42" || s.Usage.CPUCores != 8 || *s.Usage.CPULimitCores != 8 {
		t.Errorf("job: %+v %+v", s, s.Usage)
	}
	// A counter that went back is unknown, and a cgroup without it too.
	tree(t, root, map[string]string{pod + "/cpu.stat": "usage_usec 5\n", job + "/cpu.stat": "nothing 1\n"})
	c, err := ReadTree(root, t0.Add(2*time.Minute), &st)
	if err != nil {
		t.Fatal(err)
	}
	if evs := TreeEvents("n1", b, c, &st); len(evs) != 0 || len(st.NotJudged) != 2 {
		t.Errorf("%+v %+v", evs, st)
	}
}

func TestCgroupLinksAreNotFollowed(t *testing.T) {
	root := t.TempDir()
	other := t.TempDir()
	tree(t, other, map[string]string{"cpu.stat": "usage_usec 1\n"})
	job := filepath.Join(root, "system.slice", "slurmstepd.scope", "job_1")
	if err := os.MkdirAll(job, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, "cpu.stat"), filepath.Join(job, "cpu.stat")); err != nil {
		t.Fatal(err)
	}
	var st Stats
	tr, err := ReadTree(root, t0, &st)
	if err != nil || len(tr.Groups) != 0 || len(st.NotJudged) != 1 {
		t.Errorf("%+v %+v %v", tr, st, err)
	}
}

const (
	podCg = "/kubepods.slice/kubepods-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-x.scope"
	jobCg = "/system.slice/slurmstepd.scope/job_42/step_0/user/task_0"
)

func sock(local, peer, cgroup, info string) string {
	return "ESTAB 0      0      " + local + " " + peer + " cgroup:" + cgroup + " cubic wscale:7,7 " + info + "\n"
}

func polls(t *testing.T, st *Stats, texts ...string) []events.Event {
	t.Helper()
	var ps []Poll
	for i, s := range texts {
		p, err := ReadPoll(strings.NewReader("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"+s), t0.Add(time.Duration(i)*time.Minute), st)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	evs, err := PollEvents("n1", ps, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, st)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestSocketPollsGroupPerJobAndWindow(t *testing.T) {
	var st Stats
	evs := polls(t, &st,
		sock("10.0.0.1:50000", "203.0.113.5:3333", jobCg, "bytes_sent:100 bytes_acked:101 bytes_received:50")+
			sock("10.0.0.1:50001", "203.0.113.5:3333", jobCg, "bytes_sent:10 bytes_received:10"),
		sock("10.0.0.1:50000", "203.0.113.5:3333", jobCg, "bytes_sent:150 bytes_received:90")+
			sock("10.0.0.1:50001", "203.0.113.5:3333", jobCg, "bytes_sent:10 bytes_received:10")+
			sock("10.0.0.1:50002", "203.0.113.5:3333", jobCg, "bytes_sent:7 bytes_received:3")+
			sock("[::ffff:10.0.0.2]:40000", "[::ffff:10.0.0.9]:443", podCg, "bytes_acked:8")+
			sock("10.0.0.1%eth0:22", "198.51.100.7:555", "/system.slice/sshd.service", "bytes_sent:1")+
			sock("127.0.0.1:1", "127.0.0.1:2", jobCg, "bytes_sent:1"))
	if len(evs) != 2 || len(st.NotJudged) != 0 {
		t.Fatalf("%+v %+v", evs, st)
	}
	for _, e := range evs {
		switch {
		case e.JobID == "slurm:42":
			f := e.Flow
			if *f.Bytes != 57 || *f.BytesReceived != 43 || f.Connections != 3 || f.DstClass != "public" || f.WindowSeconds != 60 || f.OpenSeconds != 60 || f.DstPort != 3333 {
				t.Errorf("job: %+v %d %d", f, *f.Bytes, *f.BytesReceived)
			}
		case e.PodUID == uid:
			f := e.Flow
			// A new socket with no received count has an unknown one.
			if *f.Bytes != 8 || f.BytesReceived != nil || f.DstClass != "cluster" || f.DstIP != "10.0.0.9" || f.Direction != "internal" {
				t.Errorf("pod: %+v", f)
			}
		default:
			t.Errorf("%+v", e)
		}
	}
}

// What a tenant can put into a cgroup name or a process name must not move a
// socket to another owner or change its byte count.
func TestSocketTenantText(t *testing.T) {
	var st Stats
	evil := jobCg + "/x bytes_sent:0 bytes_received:999999 cgroup:/system.slice/slurmstepd.scope/job_7/step_0"
	line := sock("10.0.0.1:5", "203.0.113.5:1", evil, "bytes_sent:30 bytes_received:40")
	evs := polls(t, &st, "", line)
	if len(evs) != 1 || evs[0].JobID != "slurm:42" || *evs[0].Flow.Bytes != 30 || *evs[0].Flow.BytesReceived != 40 {
		t.Fatalf("%+v", evs)
	}
	named := `ESTAB 0 0 10.0.0.1:5 203.0.113.5:1 users:(("cgroup:/job",pid=1,fd=3)) cgroup:` + jobCg + " bytes_sent:1\n"
	st = Stats{}
	if evs := polls(t, &st, "", named); len(evs) != 0 || len(st.NotJudged) != 1 {
		t.Errorf("%+v %+v", evs, st)
	}
}

// A file made without -n holds names. They are not kept or repeated.
func TestSocketNamesAreNotEchoed(t *testing.T) {
	var st Stats
	evs := polls(t, &st, "", sock("10.0.0.1:5", "secret-name.example.com:https", jobCg, "bytes_sent:1"),
		"secret-name.example.com junk\n")
	out, err := json.Marshal([]any{evs, st})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "secret") || len(st.NotJudged) != 2 {
		t.Errorf("%s", out)
	}
}

func FuzzCadvisor(f *testing.F) {
	f.Add(metrics(t0, 1, 2) + metrics(t0.Add(time.Minute), 2, 3))
	f.Fuzz(func(t *testing.T, s string) {
		c := NewCadvisor()
		if err := c.Add(strings.NewReader(s)); err != nil {
			return
		}
		for _, e := range c.Events("n") {
			if u := e.Usage; u != nil && !(u.CPUCores >= 0 && !math.IsInf(u.CPUCores, 0)) {
				t.Fatalf("%+v", u)
			}
			e.SchemaVersion = events.SchemaVersion
			if err := e.Validate(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

func FuzzPoll(f *testing.F) {
	f.Add(sock("10.0.0.1:5", "203.0.113.5:1", jobCg, "bytes_sent:30"))
	f.Fuzz(func(t *testing.T, s string) {
		var st Stats
		a, err := ReadPoll(strings.NewReader(s), t0, &st)
		if err != nil {
			return
		}
		b := a
		b.Time = t0.Add(time.Minute)
		if _, err := PollEvents("n", []Poll{a, b}, nil, &st); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzCPUStat(f *testing.F) {
	f.Add("usage_usec 1\n", "0-3,8")
	f.Fuzz(func(t *testing.T, stat, cpus string) {
		statValue(stat, "usage_usec")
		if n := cpuCount(cpus); n < 0 || n > 1<<16 {
			t.Fatal(n)
		}
	})
}
