// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// The files in testdata are cleaned captures of a kubelet 1.37, of its
// cgroup v2 tree and of ss 6.15 in a kind cluster, whose kubelet root is
// /kubelet.slice. A container of tenant-b/attacker made a cgroup below its own
// that is named like the pod of tenant-b/free.dotted-name, and keeps one CPU
// half busy in it. The names and addresses are made up.

const (
	attackerUID = "84840208-0f0b-c521-ef07-7c8e0a46fe36"
	victimUID   = "31f31d4b-d094-6d11-c028-2a7b48989b68"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// metricsFile is a captured answer. The capture holds the four metrics that
// are read, so one of those that a kubelet writes after them is added.
func metricsFile(t *testing.T, name string) string {
	return fixture(t, name) + "container_start_time_seconds{id=\"/\"} 1\n"
}

const nested = "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/"

// Findings 2 and 3: a nested root, and a cgroup named like another pod's.
func TestRealMetrics(t *testing.T) {
	evs, st := cadvisor(t, metricsFile(t, "metrics-1.txt"), metricsFile(t, "metrics-2.txt"))
	if st.NotJudged[notPodsOwn] == 0 || len(st.NotJudged) != 1 {
		t.Errorf("%+v", st)
	}
	cores, limits := map[string]float64{}, map[string]float64{}
	for _, e := range evs {
		u := e.Usage
		if u == nil {
			continue
		}
		cores[e.Pod] = u.CPUCores
		if u.CPULimitCores != nil {
			limits[e.Pod] = *u.CPULimitCores
		}
		if e.Pod == "free.dotted-name" && (e.PodUID != victimUID || u.CPUCores > 0.1) {
			t.Errorf("the victim got the attacker's CPU: %+v %+v", e, u)
		}
	}
	if limits["pinned"] != 0.5 || limits["restarter"] != 0.2 || limits["burst"] != 0 || limits["attacker"] != 0 {
		t.Errorf("%+v", limits)
	}
	if cores["pinned"] < 0.45 || cores["pinned"] > 0.55 {
		t.Errorf("%+v", cores)
	}
}

// Finding 1: a file that is cut before the limits would show a pod without one.
func TestCutMetricsAreNotUsed(t *testing.T) {
	whole := metricsFile(t, "metrics-2.txt")
	cut := whole[:strings.Index(whole, "\ncontainer_spec_cpu_quota{")+1]
	for name, body := range map[string]string{
		"cut": cut, "empty": "",
		"error text": "Error from server (Forbidden): nodes \"n1\" is forbidden\n",
	} {
		evs, st := cadvisor(t, metricsFile(t, "metrics-1.txt"), body)
		for _, e := range evs {
			if e.Usage != nil {
				t.Errorf("%s: %+v", name, e)
			}
		}
		if len(st.NotJudged) == 0 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

// capturedTree writes a captured tree, one "== path" line before each file.
func capturedTree(t *testing.T, name string) string {
	t.Helper()
	files := map[string]string{}
	path := ""
	for _, line := range strings.SplitAfter(fixture(t, name), "\n") {
		if p, ok := strings.CutPrefix(line, "== "); ok {
			path = strings.TrimSuffix(p, "\n")
			files[path] = ""
			continue
		}
		files[path] += line
	}
	root := t.TempDir()
	tree(t, root, files)
	return root
}

func TestRealCgroupTree(t *testing.T) {
	for _, below := range []string{"", "kubelet.slice"} {
		var st Stats
		var reads []Tree
		for i, name := range []string{"cgroup-1.txt", "cgroup-3.txt"} {
			tr, err := ReadTree(filepath.Join(capturedTree(t, name), below), t0.Add(time.Duration(i)*92*time.Second), &st)
			if err != nil {
				t.Fatal(err)
			}
			reads = append(reads, tr)
		}
		cores := map[string]float64{}
		for _, e := range TreeEvents("n1", reads[0], reads[1], &st) {
			cores[e.PodUID] = e.Usage.CPUCores
		}
		if v, ok := cores[victimUID]; !ok || v > 0.1 || cores[attackerUID] < 0.4 {
			t.Errorf("%q: victim %v, attacker %v", below, v, cores[attackerUID])
		}
		// The static pods of the control plane are read, without a UID.
		if v, ok := cores[""]; !ok || v < 0 || len(st.NotJudged) != 0 || st.Notes[staticUsage] == 0 {
			t.Errorf("%q: %+v", below, st)
		}
	}
}

func realPolls(t *testing.T, st *Stats, texts ...string) []events.Event {
	t.Helper()
	var ps []Poll
	for i, s := range texts {
		p, err := ReadPoll(strings.NewReader(s), t0.Add(time.Duration(i)*time.Minute), st)
		if err != nil {
			t.Fatal(err)
		}
		ps = append(ps, p)
	}
	evs, err := PollEvents("n1", ps, []netip.Prefix{netip.MustParsePrefix("10.244.0.0/16")}, st)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// Findings 2 and 8: sockets below a nested kubelet root, and the counters ss
// leaves out because they are zero.
func TestRealSockets(t *testing.T) {
	var st Stats
	evs := realPolls(t, &st, fixture(t, "ss-pod-1.txt"), fixture(t, "ss-pod-2.txt"), fixture(t, "ss-pod-3.txt"))
	if len(evs) != 4 || len(st.NotJudged) != 0 {
		t.Fatalf("%+v %+v", evs, st)
	}
	for _, e := range evs {
		f := e.Flow
		if e.PodUID == "" || f.Bytes == nil || f.BytesReceived == nil {
			t.Errorf("%+v %+v", e, f)
		} else if f.DstPort == 3333 && *f.BytesReceived != 0 {
			t.Errorf("the idle connection received %d", *f.BytesReceived)
		}
	}
	// On a control plane node the static pods are noted and nothing is left
	// unjudged.
	st = Stats{}
	evs = realPolls(t, &st, fixture(t, "ss-node-1.txt"), fixture(t, "ss-node-2.txt"))
	unnamed := 0
	for _, e := range evs {
		if e.PodUID == "" && e.Pod == "" && e.JobID == "" {
			unnamed++
		}
	}
	if unnamed == 0 || unnamed == len(evs) || len(st.NotJudged) != 0 || st.Notes[staticSocket] == 0 {
		t.Errorf("%d %+v", len(evs), st)
	}
}

// Finding 1: after a poll that says nothing, an old socket is not a new one.
func TestNoSocketIsNewAfterABadPoll(t *testing.T) {
	const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	line := func(sent, received string) string {
		return header + sock("10.244.0.13:43015", "203.0.113.44:443", podCg, "bytes_sent:"+sent+" bytes_received:"+received+" segs_out:9 segs_in:9")
	}
	for name, bad := range map[string]string{
		"empty": "", "error text": "Error: unable to upgrade connection\n",
		"a line that cannot be read": header + "junk\n",
	} {
		var st Stats
		evs := realPolls(t, &st, line("8589934592", "100"), bad, line("8589934692", "200"))
		if len(evs) != 1 || evs[0].Flow.Bytes != nil || evs[0].Flow.BytesReceived != nil || evs[0].Flow.OpenSeconds != 120 {
			t.Errorf("%s: %+v", name, evs)
		}
		if len(st.NotJudged) == 0 {
			t.Errorf("%s: %+v", name, st)
		}
	}
	// After a good poll without the socket it is new.
	var st Stats
	evs := realPolls(t, &st, line("1", "1"), header, line("500", "1"))
	if len(evs) != 1 || *evs[0].Flow.Bytes != 500 || len(st.NotJudged) != 0 {
		t.Errorf("%+v %+v", evs, st)
	}
}

// Finding 2: a nested root is read, and what is not is named.
func TestNestedCgroupRoots(t *testing.T) {
	pod := func(id string) string { return "kubelet-kubepods-besteffort-pod" + id + ".slice" }
	good := strings.TrimPrefix(nested, "/") + pod("11111111_2222_3333_4444_555555555555")
	forged := good + "/cri-containerd-x.scope/" + pod("99999999_2222_3333_4444_555555555555")
	static := strings.TrimPrefix(nested, "/") + pod("b8ae8452da5c8751828e2decbd7b43dd")
	fromHost := "system.slice/docker-0123.scope/" + good
	root := t.TempDir()
	tree(t, root, map[string]string{
		good + "/cpu.stat": "usage_usec 1\n", forged + "/cpu.stat": "usage_usec 1\n",
		static + "/cpu.stat": "usage_usec 1\n", fromHost + "/cpu.stat": "usage_usec 1\n",
	})
	var st Stats
	tr, err := ReadTree(root, t0, &st)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Groups) != 2 || tr.Groups[good].PodUID != uid || !tr.Groups[static].Static {
		t.Errorf("%+v", tr.Groups)
	}
	if st.total() != 1 {
		t.Errorf("%+v", st)
	}
	st = Stats{}
	const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	evs := realPolls(t, &st, header, header+
		sock("10.0.0.1:5", "203.0.113.5:443", "/"+fromHost, "bytes_sent:1")+
		sock("10.0.0.1:6", "203.0.113.5:443", "/"+static, "bytes_sent:1"))
	if len(evs) != 1 || evs[0].PodUID != "" || st.total() != 1 || st.Notes[staticSocket] != 1 {
		t.Errorf("%+v %+v", evs, st)
	}
}

func TestPodCgroup(t *testing.T) {
	const id = "11111111_2222_3333_4444_555555555555"
	for p, want := range map[string]bool{
		"/kubepods.slice/kubepods-pod" + id + ".slice":                              true,
		"/kubepods/burstable/pod" + uid:                                             true,
		"/kubelet/kubepods/besteffort/pod" + uid:                                    true,
		nested + "kubelet-kubepods-besteffort-pod" + id + ".slice":                  true,
		"/kubepods.slice/kubepods-pod" + id + ".slice/kubepods-pod" + id + ".slice": false,
		"/user.slice/kubepods-pod" + id + ".slice":                                  false,
		"/system.slice/x.service/kubepods/pod" + uid:                                false,
		"/kubepods/pod" + uid + "/0123/kubepods/pod" + uid:                          false,
		// telemetry.PodCgroup decides: below kubepods and below no pod.
		"/kubepods.slice/cri-containerd-x.scope/kubepods-pod" + id + ".slice": true,
		"/pod" + uid: false,
	} {
		if _, ok := podCgroup(p); ok != want {
			t.Errorf("%s: %v", p, ok)
		}
	}
}

func TestOtherPodNameFormsAreNotJudged(t *testing.T) {
	for _, name := range []string{"podabcdef0123456789", "pod11111111-2222-3333-4444", "podb8ae8452da5c8751828e2decbd7b43ddff"} {
		var st Stats
		const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
		evs := realPolls(t, &st, header, header+sock("10.0.0.1:5", "203.0.113.5:443", "/kubepods/burstable/"+name, "bytes_sent:1"))
		if len(evs) != 0 || st.total() != 1 {
			t.Errorf("%s: %+v %+v", name, evs, st)
		}
	}
}

// Second review, A: one line without an owner hides only its own socket.
func TestUnownedLineHidesOnlyItsSocket(t *testing.T) {
	const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	for name, c := range map[string]struct {
		line    string
		judged  int
		counted bool
	}{
		"half open":   {"SYN-RECV 0 0 10.0.0.1:3334 203.0.113.9:40000\n", 7, false},
		"removed":     {"FIN-WAIT-2 0 0 10.0.0.1:3334 203.0.113.9:40000 cgroup:unreachable:3f2 cubic segs_out:1 segs_in:1\n", 7, true},
		"same socket": {"SYN-RECV 0 0 10.0.0.1:5007 203.0.113.9:443\n", 6, false},
	} {
		var texts []string
		for i := range 8 {
			port := "500" + string(rune('0'+i))
			body := sock("10.0.0.1:"+port, "203.0.113.9:443", podCg, "bytes_sent:1073741824 bytes_received:1")
			if name != "same socket" || i < 6 {
				body += c.line
			} else if i == 6 {
				body = c.line // the socket of the next poll, still half open
			}
			texts = append(texts, header+body)
		}
		var st Stats
		evs := realPolls(t, &st, texts...)
		judged := 0
		for _, e := range evs {
			if e.Flow.Bytes != nil {
				judged++
			}
		}
		want := c.judged
		if name == "same socket" {
			want = 5
		}
		if judged != want || (st.total() > 0) != c.counted {
			t.Errorf("%s: %d of %d with bytes, %+v", name, judged, len(evs), st)
		}
	}
}

// Second review, B and F.
func TestInventedCgroupsAreNotJudged(t *testing.T) {
	const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	const burst = "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-"
	for _, path := range []string{
		"/kubepods.slice/invented", burst + "podNOTAUID.slice/x.scope",
		burst + "podAAAAAAAA_2222_3333_4444_555555555555.slice/x.scope",
		"/system.slice/slurmstepd.scope/job_abc/step_0/user",
	} {
		var st Stats
		evs := realPolls(t, &st, header, header+sock("10.0.0.1:5", "203.0.113.5:443", path, "bytes_sent:1"))
		if len(evs) != 0 || st.total() != 1 {
			t.Errorf("ss %s: %+v %+v", path, evs, st)
		}
		root := t.TempDir()
		tree(t, root, map[string]string{strings.TrimPrefix(path, "/") + "/cpu.stat": "usage_usec 1\n"})
		st = Stats{}
		if tr, err := ReadTree(root, t0, &st); err != nil || len(tr.Groups) != 0 || st.total() != 1 {
			t.Errorf("tree %s: %+v %+v %v", path, tr.Groups, st, err)
		}
	}
	var st Stats
	evs := realPolls(t, &st, header, header+sock("10.0.0.1:5", "203.0.113.5:443", "/invented", "bytes_sent:1"))
	if len(evs) != 0 || st.total() != 0 {
		t.Errorf("%+v %+v", evs, st)
	}
	// A cgroup below a static pod stays the static pod's.
	static := "/kubepods.slice/kubepods-podb8ae8452da5c8751828e2decbd7b43dd.slice/kubepods-pod11111111_2222_3333_4444_555555555555.slice"
	evs = realPolls(t, &st, header, header+sock("10.0.0.1:5", "203.0.113.5:443", static, "bytes_sent:1"))
	if len(evs) != 1 || evs[0].PodUID != "" {
		t.Errorf("%+v %+v", evs, st)
	}
}

// Second review, C.
func TestRemovedCgroupIsANote(t *testing.T) {
	var st Stats
	lost(&st, &os.PathError{Err: os.ErrNotExist}, "x")
	if st.total() != 0 || len(st.Notes) != 1 {
		t.Errorf("%+v", st)
	}
	lost(&st, os.ErrPermission, "x")
	if st.total() != 1 {
		t.Errorf("%+v", st)
	}
}

// Second review, E: the network series of a forged cgroup gives no bytes to
// the pod it names.
func TestForgedNetworkSeries(t *testing.T) {
	const forged = `container_network_transmit_bytes_total{id="/kubepods/pod99999999-2222-3333-4444-555555555555/0123/kubepods/pod` + uid + `",namespace="a",pod="victim",interface="eth0"} `
	file := func(i int, v string) string {
		at := t0.Add(time.Duration(i) * time.Minute)
		return metrics(at, 100, 1000) + forged + v + " " + itoa(at.UnixMilli()) + "\n"
	}
	evs, st := cadvisor(t, file(0, "1"), file(1, "900000"))
	if st.NotJudged[notPodsOwn] != 2 {
		t.Errorf("%+v", st)
	}
	for _, e := range evs {
		if e.Pod == "victim" {
			t.Errorf("%+v", e)
		}
	}
}

// What a socket without an owner sent is said.
func TestUnownedBytesAreCounted(t *testing.T) {
	const header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
	line := func(sent string) string {
		return header + "ESTAB 0 0 10.0.0.1:9 203.0.113.9:443 cgroup:unreachable:3f2 cubic bytes_sent:" + sent + " segs_out:1 segs_in:1\n" +
			"ESTAB 0 0 127.0.0.1:9 127.0.0.1:10\n"
	}
	var st Stats
	realPolls(t, &st, line("100"), line("5000"))
	if st.NotJudged["socket(s) that can be given to nobody have sent 5000 bytes in all"] != 1 || st.total() != 3 {
		t.Errorf("%+v", st)
	}
}
