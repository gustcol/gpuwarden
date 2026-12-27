// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

const dcgmBody = `# HELP DCGM_FI_DEV_GPU_UTIL GPU utilization (in %).
# TYPE DCGM_FI_DEV_GPU_UTIL gauge
DCGM_FI_DEV_GPU_UTIL{gpu="0",UUID="GPU-aaa",device="nvidia0",modelName="NVIDIA A100",Hostname="n1",container="main",namespace="team-a",pod="train-0"} 87
DCGM_FI_DEV_GPU_UTIL{gpu="1",UUID="GPU-bbb",device="nvidia1",Hostname="n1"} 0
# TYPE DCGM_FI_DEV_FB_USED gauge
DCGM_FI_DEV_FB_USED{gpu="0",UUID="GPU-aaa",container="main",namespace="team-a",pod="train-0"} 20480
DCGM_FI_DEV_FB_USED{gpu="2",UUID="GPU-ccc",exported_container="c",exported_namespace="team-b",exported_pod="web-1"} 512 1700000000000
DCGM_FI_DEV_FB_USED{gpu="1",UUID="GPU-bbb"} 3
DCGM_FI_DEV_POWER_USAGE{gpu="0"} 250.5
this is not a sample
DCGM_FI_DEV_FB_USED{gpu="3",pod="x"
`

func TestParseExposition(t *testing.T) {
	s, skipped, err := ParseExposition(strings.NewReader(dcgmBody))
	if err != nil {
		t.Fatal(err)
	}
	if skipped != 2 {
		t.Errorf("skipped = %d, want 2", skipped)
	}
	if len(s) != 6 {
		t.Fatalf("got %d samples, want 6", len(s))
	}
	if s[0].Name != "DCGM_FI_DEV_GPU_UTIL" || s[0].Labels["pod"] != "train-0" || s[0].Value != 87 {
		t.Errorf("first sample = %+v", s[0])
	}
}

func TestParseExpositionEdgeCases(t *testing.T) {
	in := `m1{a="x\"y\\z\nq",b="c,d}",} 1.5e3
m2 +Inf
m3{} NaN
m4{a = "b"} -Inf
m5 12 1700000000
m6 1 2 3
9bad 1
m7{a=b} 1
`
	s, skipped, _ := ParseExposition(strings.NewReader(in))
	if skipped != 3 {
		t.Errorf("skipped = %d, want 3", skipped)
	}
	if len(s) != 5 {
		t.Fatalf("samples = %+v", s)
	}
	if got := s[0].Labels["a"]; got != "x\"y\\z\nq" {
		t.Errorf("escapes: %q", got)
	}
	if s[0].Labels["b"] != "c,d}" || s[0].Value != 1500 {
		t.Errorf("m1 = %+v", s[0])
	}
	if !math.IsInf(s[1].Value, 1) || !math.IsNaN(s[2].Value) || !math.IsInf(s[3].Value, -1) || s[4].Value != 12 {
		t.Errorf("special values: %+v", s)
	}
}

func TestUsageFromSamples(t *testing.T) {
	s, _, _ := ParseExposition(strings.NewReader(dcgmBody))
	sc := UsageFromSamples(s)
	u, unattr := sc.Usage, sc.Unattributed
	if unattr != 2 {
		t.Errorf("unattributed = %d, want 2", unattr)
	}
	if len(u) != 2 {
		t.Fatalf("usage = %+v", u)
	}
	if u[0].Pod != "train-0" || *u[0].FBUsedMiB != 20480 || *u[0].UtilPercent != 87 || u[0].UUID != "GPU-aaa" {
		t.Errorf("u0 = %+v", u[0])
	}
	if u[1].Namespace != "team-b" || u[1].Container != "c" || u[1].UtilPercent != nil {
		t.Errorf("exported_ labels: %+v", u[1])
	}
}

const testUID = "3f2a1b4c-0000-4111-8222-333344445555"

func TestParseCgroup(t *testing.T) {
	id := strings.Repeat("ab12", 16)
	cases := map[string]string{
		"systemd v2":  "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod3f2a1b4c_0000_4111_8222_333344445555.slice/cri-containerd-" + id + ".scope\n",
		"crio":        "0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod3f2a1b4c_0000_4111_8222_333344445555.slice/crio-" + id + ".scope\n",
		"cgroupfs v1": "11:memory:/kubepods/burstable/pod3f2a1b4c-0000-4111-8222-333344445555/" + id + "\n1:name=systemd:/x\n",
		"guaranteed":  "0::/kubepods.slice/kubepods-pod3f2a1b4c_0000_4111_8222_333344445555.slice/docker-" + id + ".scope\n",
	}
	for name, c := range cases {
		gotUID, gotID := ParseCgroup(c)
		if gotUID != testUID || gotID != id {
			t.Errorf("%s: got %q %q", name, gotUID, gotID)
		}
	}
	if u, _ := ParseCgroup("0::/system.slice/sshd.service\n"); u != "" {
		t.Errorf("host process got uid %q", u)
	}
}

// fakeProc builds a /proc tree. fds maps pid to the symlink targets.
func fakeProc(t *testing.T, fds map[int][]string, cgroups map[int]string) string {
	t.Helper()
	root := t.TempDir()
	for pid, targets := range fds {
		dir := filepath.Join(root, fmt.Sprint(pid), "fd")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i, tg := range targets {
			if err := os.Symlink(tg, filepath.Join(dir, fmt.Sprint(i))); err != nil {
				t.Fatal(err)
			}
		}
		if cg, ok := cgroups[pid]; ok {
			if err := os.WriteFile(filepath.Join(root, fmt.Sprint(pid), "cgroup"), []byte(cg), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// not a process
	_ = os.MkdirAll(filepath.Join(root, "sys"), 0o755)
	return root
}

func podCgroup(runtime string) string {
	return "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod3f2a1b4c_0000_4111_8222_333344445555.slice/" +
		runtime + "-" + strings.Repeat("cd", 32) + ".scope\n"
}

func TestScanProc(t *testing.T) {
	root := fakeProc(t, map[int][]string{
		100: {"/dev/nvidia0", "/dev/nvidiactl", "/dev/null", "socket:[1]"},
		200: {"/dev/null"},
		300: {"/dev/nvidia-uvm"},
	}, map[int]string{100: podCgroup("cri-containerd"), 300: "0::/system.slice/nvidia-persistenced.service\n"})
	// a process whose fd directory cannot be read (a file in its place, since
	// a mode does not stop root)
	if err := os.MkdirAll(filepath.Join(root, "400"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "400", "fd"), nil, 0o000); err != nil {
		t.Fatal(err)
	}
	res, err := ScanProc(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 2 || res.Unreadable != 1 || res.Scanned != 4 {
		t.Fatalf("scan = %+v", res)
	}
	h := res.Hits[0]
	if h.PID != 100 || h.PodUID != testUID || len(h.Devices) != 2 || h.Devices[0] != "/dev/nvidia0" {
		t.Errorf("hit0 = %+v", h)
	}
	if res.Hits[1].PodUID != "" {
		t.Errorf("host process mapped to a pod: %+v", res.Hits[1])
	}
}

func podListJSON() string {
	return `{"items":[
 {"metadata":{"uid":"u1","name":"train-0","namespace":"team-a"},"spec":{"nodeName":"n1","containers":[{"resources":{"limits":{"nvidia.com/gpu":"2"}}}]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"u2","name":"web-0","namespace":"team-a"},"spec":{"nodeName":"n1","containers":[{"resources":{}}]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"u3","name":"mig-0","namespace":"team-b"},"spec":{"nodeName":"n1","containers":[{"resources":{"requests":{"nvidia.com/mig-1g.5gb":"1"}}}]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"u4","name":"done","namespace":"team-b"},"spec":{"nodeName":"n1","containers":[]},"status":{"phase":"Succeeded"}},
 {"metadata":{"uid":"u5","name":"other","namespace":"team-b"},"spec":{"nodeName":"n2","containers":[]},"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}
]}`
}

func TestParsePodList(t *testing.T) {
	pods, err := ParsePodList([]byte(podListJSON()), "n1")
	if err != nil {
		t.Fatal(err)
	}
	if len(pods) != 3 || pods[0].GPURequest != 2 || pods[1].GPURequest != 0 || pods[2].GPURequest != 1 {
		t.Errorf("pods = %+v", pods)
	}
}

func TestAgentCollect(t *testing.T) {
	dcgm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, dcgmBody)
	}))
	defer dcgm.Close()
	kube := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/pods" || r.URL.Query().Get("fieldSelector") != "spec.nodeName=n1" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.String(), 400)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no token", 401)
			return
		}
		fmt.Fprint(w, podListJSON())
	}))
	defer kube.Close()

	root := fakeProc(t, map[int][]string{77: {"/dev/nvidia1"}}, map[int]string{77: podCgroup("cri-containerd")})
	pods := &KubePods{Node: "n1", Base: kube.URL, Client: kube.Client(), Token: func() (string, error) { return "tok", nil }}
	var out bytes.Buffer
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	a := NewAgent(Config{Node: "n1", DCGMURL: dcgm.URL, HostPID: true, ProcRoot: root, Pods: pods, Out: &out, Now: func() time.Time { return now }})
	if err := a.Run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadAll(&out)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, r := range recs {
		count[r.Type]++
		if r.SchemaVersion != "1" || r.Node != "n1" || !r.Time.Equal(now) {
			t.Errorf("bad envelope: %+v", r)
		}
	}
	if count[TypePod] != 3 || count[TypeGPUUsage] != 2 || count[TypeGPUProcess] != 1 {
		t.Fatalf("counts = %v", count)
	}
	for _, r := range recs {
		if r.Type == TypeGPUProcess && (r.PodUID != testUID || *r.PID != 77) {
			t.Errorf("process = %+v", r)
		}
		if r.Type == TypeGPUUsage && r.Pod == "train-0" && r.PodUID != "u1" {
			t.Errorf("usage not joined to inventory: %+v", r)
		}
	}
	m := a.Metrics.Render()
	for _, want := range []string{
		`gpuwarden_agent_collections_total 1`,
		`gpuwarden_agent_records_total{type="gpu_usage"} 2`,
		`gpuwarden_agent_dcgm_unattributed_samples 2`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics missing %q in:\n%s", want, m)
		}
	}
}

func TestAgentProcMapsToPod(t *testing.T) {
	root := fakeProc(t, map[int][]string{9: {"/dev/nvidia0"}}, map[int]string{9: podCgroup("crio")})
	a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root,
		Pods: StaticPods{{UID: testUID, Namespace: "ns", Name: "p"}}})
	recs, err := a.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range recs {
		if r.Type == TypeGPUProcess && r.Namespace == "ns" && r.Pod == "p" {
			found = true
		}
	}
	if !found {
		t.Errorf("process not mapped to pod: %+v", recs)
	}
}

func TestAgentSurvivesFailingSource(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }))
	defer bad.Close()
	a := NewAgent(Config{Node: "n", DCGMURL: bad.URL, Pods: StaticPods{{UID: "u", Namespace: "ns", Name: "p"}}})
	recs, err := a.Collect(context.Background())
	if err != nil || len(recs) != 1 {
		t.Fatalf("recs=%v err=%v", recs, err)
	}
	if !strings.Contains(a.Metrics.Render(), `gpuwarden_agent_source_errors_total{source="dcgm"} 1`) {
		t.Errorf("error not counted:\n%s", a.Metrics.Render())
	}
	b := NewAgent(Config{Node: "n", DCGMURL: bad.URL})
	if _, err := b.Collect(context.Background()); err == nil {
		t.Error("want an error when every source fails")
	}
}

func TestReadAllRejectsOtherVersion(t *testing.T) {
	_, err := ReadAll(strings.NewReader("{\"schemaVersion\":\"2\",\"type\":\"pod\"}\n"))
	if err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("err = %v", err)
	}
}

// The JSON Schema in docs must describe every field the Record type can emit.
func TestSchemaMatchesRecord(t *testing.T) {
	data, err := os.ReadFile("../../docs/telemetry.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	full := Record{SchemaVersion: "1", Type: "x", Source: "x", Node: "n", GPURequest: ip(1), FBUsedMiB: fp(1), GPUUtilPercent: fp(1), ZeroUnknown: true,
		PID: ip(1), Devices: []string{"d"}, Namespace: "n", Pod: "p", PodUID: "u", Container: "c", GPU: "0", GPUUUID: "g", ContainerID: "c", OwnerKind: "DaemonSet", UnresolvedClaims: 1, LostClaims: 1, PodListCut: true, PodNotRead: "too large", LargeClaims: []string{"n/c"}, UnreadClaims: []string{"n/c"}, Match: "device", Cgroup: "host", Comm: "c", Exe: "/x", SlurmJob: "1", GPUMinors: []int{0}, CapMinors: []int{12}, State: StateError, UnreadableProcesses: 1, GPUInstance: "1", GPUComputeInstance: "0", Xid: ip(0), Heartbeat: &events.Heartbeat{}}
	raw, _ := json.Marshal(full)
	var fields map[string]any
	_ = json.Unmarshal(raw, &fields)
	for f := range fields {
		if _, ok := schema.Properties[f]; !ok {
			t.Errorf("field %q is missing from docs/telemetry.schema.json", f)
		}
	}
	for f := range schema.Properties {
		if _, ok := fields[f]; !ok {
			t.Errorf("schema property %q is not a Record field", f)
		}
	}
	if len(schema.Required) == 0 {
		t.Error("schema has no required fields")
	}
}

func TestSyntheticIsDeterministic(t *testing.T) {
	a := Synthetic(SynthOptions{Seed: 5, Ticks: 20})
	b := Synthetic(SynthOptions{Seed: 5, Ticks: 20})
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) || len(a) == 0 {
		t.Error("synthetic output differs between runs")
	}
}

const claimPodList = `{"items":[
 {"metadata":{"uid":"c1","name":"gpu-claim","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"g"}]}}],"resourceClaims":[{"name":"g","resourceClaimName":"my-gpu"}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
 {"metadata":{"uid":"c2","name":"nic-claim","namespace":"t"},"spec":{"nodeName":"n1","containers":[{"resources":{"claims":[{"name":"n"}]}}],"resourceClaims":[{"name":"n","resourceClaimName":"my-nic"}]},"status":{"startTime":"2026-01-01T00:00:01Z","phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}
]}`

// Without a claim index no claim counts as a GPU: a pod with a harmless claim
// must not look like a GPU requester.
func TestParsePodListDoesNotCreditUnresolvedClaims(t *testing.T) {
	pods, err := ParsePodList([]byte(claimPodList), "n1")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pods {
		if p.GPURequest != 0 || p.UnresolvedClaims != 1 {
			t.Errorf("%s: %+v, want no GPU request and one unresolved claim", p.Name, p)
		}
	}
}

// The agent builds the claim index from resource.k8s.io when a pod has claims.
func TestKubePodsResolvesClaimsThroughDRAAPI(t *testing.T) {
	const claims = `{"items":[
 {"metadata":{"name":"my-gpu","namespace":"t","creationTimestamp":"2026-01-01T00:00:00Z"},"spec":{"devices":{"requests":[{"name":"g","exactly":{"deviceClassName":"gpu.nvidia.com"}}]}},"status":{"allocation":{"nodeSelector":{"nodeSelectorTerms":[{"matchFields":[{"key":"metadata.name","operator":"In","values":["n1"]}]}]},"devices":{"results":[{"request":"g","driver":"gpu.nvidia.com","pool":"p","device":"d0"}]}}}},
 {"metadata":{"name":"my-nic","namespace":"t"},"spec":{"devices":{"requests":[{"name":"n","exactly":{"deviceClassName":"nic.example.com"}}]}}}]}`
	for name, serveDRA := range map[string]bool{"api present": true, "api missing": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method != http.MethodGet:
				http.Error(w, "read only", 405)
			case r.URL.Path == "/api/v1/pods":
				fmt.Fprint(w, claimPodList)
			case serveDRA && strings.HasSuffix(r.URL.Path, "/resourceclaims"):
				fmt.Fprint(w, claims)
			case serveDRA && strings.HasPrefix(r.URL.Path, "/apis/resource.k8s.io/v1/"):
				fmt.Fprint(w, `{"items":[]}`)
			default:
				http.NotFound(w, r)
			}
		}))
		kp := &KubePods{Node: "n1", Base: srv.URL, Client: srv.Client()}
		pods, err := kp.Pods(context.Background())
		srv.Close()
		if err != nil {
			t.Fatalf("%s: a missing DRA API must not break the agent: %v", name, err)
		}
		got := map[string]PodInfo{}
		for _, p := range pods {
			got[p.Name] = p
		}
		if serveDRA {
			if g := got["gpu-claim"]; g.GPURequest != 1 || g.UnresolvedClaims != 0 {
				t.Errorf("%s: gpu-claim = %+v", name, g)
			}
			if n := got["nic-claim"]; n.GPURequest != 0 || n.UnresolvedClaims != 0 {
				t.Errorf("%s: nic-claim = %+v", name, n)
			}
		} else {
			for _, p := range got {
				if p.GPURequest != 0 || p.UnresolvedClaims != 1 {
					t.Errorf("%s: %+v, want unresolved", name, p)
				}
			}
		}
	}
}

func TestGPUCountUsesGPUResourcesAndQuantities(t *testing.T) {
	mk := func(limits, requests map[string]string) container {
		var c container
		c.Resources.Limits, c.Resources.Requests = limits, requests
		return c
	}
	cases := []struct {
		name string
		c    container
		want int
	}{
		{"one GPU", mk(map[string]string{"nvidia.com/gpu": "1"}, nil), 1},
		{"zero is no GPU", mk(map[string]string{"nvidia.com/gpu": "0"}, nil), 0},
		{"hostdev is a NIC", mk(map[string]string{"nvidia.com/hostdev": "2"}, nil), 0},
		{"rdma is a NIC", mk(nil, map[string]string{"nvidia.com/rdma_shared_device_a": "1"}), 0},
		{"shared GPU", mk(map[string]string{"nvidia.com/gpu.shared": "2"}, nil), 2},
		{"mig slice", mk(map[string]string{"nvidia.com/mig-1g.5gb": "1"}, nil), 1},
		{"suffix quantity", mk(map[string]string{"nvidia.com/gpu": "1k"}, nil), 1000},
		{"unreadable", mk(map[string]string{"nvidia.com/gpu": "lots"}, nil), 0},
		{"limit and request count once", mk(map[string]string{"nvidia.com/gpu": "1"}, map[string]string{"nvidia.com/gpu": "1"}), 1},
	}
	for _, tc := range cases {
		if got := gpuCount(tc.c, func(_, n string) bool { return nodeCounts(nil, n) }); got != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, got, tc.want)
		}
	}
}
