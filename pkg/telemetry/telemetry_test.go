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
		if err := os.WriteFile(filepath.Join(root, fmt.Sprint(pid), "stat"), statLine("100"), 0o644); err != nil {
			t.Fatal(err)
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

// statLine is /proc/<pid>/stat with the given start time, of a process whose
// name holds what could be taken for the end of the name.
func statLine(start string) []byte {
	return []byte("7 (a) b) S" + strings.Repeat(" 0", 18) + " " + start + " 0 0\n")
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

func TestProcessOwner(t *testing.T) {
	gpu := []string{"/dev/nvidia0"}
	root := fakeProc(t, map[int][]string{1: gpu, 2: gpu, 3: gpu}, nil)
	write := func(pid, status, ns string) {
		if err := os.WriteFile(filepath.Join(root, pid, "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(root, pid, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ns, filepath.Join(root, pid, "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
	}
	// Real, effective, saved and file system ID: the real one counts.
	write("1", "Name:\tUid:\\nx\nUid:\t1000\t0\t0\t0\nGid:\t5\t5\t5\t5\n", "mnt:[4026531840]")
	write("2", "Name:\troot\nUid:\t0\t0\t0\t0\n", "mnt:[4026532999]")
	write("3", "Uid:\tnone\n", "net:[4026531840]")
	res, err := ScanProc(root)
	if err != nil || len(res.Hits) != 3 {
		t.Fatalf("scan = %+v, %v", res, err)
	}
	want := []struct {
		uid  string
		ns   uint64
		json string
	}{
		{"1000", 4026531840, `"uid":1000,"mountNs":4026531840`},
		{"0", 4026532999, `"uid":0,"mountNs":4026532999`},
		{"", 0, ""},
	}
	for i, w := range want {
		h := res.Hits[i]
		uid := ""
		if h.UID != nil {
			uid = fmt.Sprint(*h.UID)
		}
		if uid != w.uid || h.MountNS != w.ns {
			t.Errorf("pid %d: uid %q ns %d, want %q %d", h.PID, uid, h.MountNS, w.uid, w.ns)
		}
	}
	var out bytes.Buffer
	a := NewAgent(Config{ProcRoot: root, HostPID: true, Node: "n1", Out: &out})
	if err := a.Run(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadAll(&out)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, r := range recs {
		if r.Type != TypeGPUProcess {
			continue
		}
		raw, _ := json.Marshal(r)
		w := want[n].json
		if w != "" && !strings.Contains(string(raw), w) || w == "" && (strings.Contains(string(raw), `"uid"`) || strings.Contains(string(raw), `"mountNs"`)) {
			t.Errorf("record %d: %s", n, raw)
		}
		n++
	}
	if n != 3 {
		t.Errorf("%d process records", n)
	}
}

func TestHostMountNS(t *testing.T) {
	const host, own, mnt = "pid:[4026531836]", "pid:[4026532201]", "mnt:[4026531841]"
	for name, tc := range map[string]struct {
		pid, mnt string // the ns links of PID 1, "" for one that cannot be read
		blind    bool   // a process that cannot be read
		want     uint64
	}{
		"the node's init":              {host, mnt, false, 4026531841},
		"with unreadable processes":    {host, mnt, true, 4026531841},
		"a PID namespace of its own":   {own, mnt, false, 0},
		"own namespace, unreadable":    {own, mnt, true, 0},
		"PID namespace not readable":   {"", mnt, false, 0},
		"mount namespace not readable": {host, "", false, 0},
		"not a mount namespace":        {host, own, false, 0},
	} {
		root := fakeProc(t, map[int][]string{1: {"/dev/null"}, 2: {"/dev/nvidia0"}}, map[int]string{2: podCgroup("cri-containerd")})
		if err := os.MkdirAll(filepath.Join(root, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		for link, target := range map[string]string{"pid": tc.pid, "mnt": tc.mnt} {
			if target == "" {
				continue
			}
			if err := os.Symlink(target, filepath.Join(root, "1", "ns", link)); err != nil {
				t.Fatal(err)
			}
		}
		if tc.blind {
			// A file where the directory belongs: a mode does not stop root.
			if err := os.MkdirAll(filepath.Join(root, "3"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "3", "fd"), nil, 0o000); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "3", "cgroup"), []byte(podCgroup("cri-containerd")), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		recs, err := NewAgent(Config{ProcRoot: root, HostPID: true, Node: "n1"}).Collect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		states := 0
		for _, r := range recs {
			want := uint64(0)
			if r.Type == TypeSourceState && r.PodUID == "" {
				want = tc.want
				states++
			}
			if r.HostMountNS != want {
				t.Errorf("%s: %s record of pod %q has %d, want %d", name, r.Type, r.PodUID, r.HostMountNS, want)
			}
		}
		if states != 1 {
			t.Errorf("%s: %d records of the node", name, states)
		}
	}
}

func TestSystemdUnit(t *testing.T) {
	const node, own = "pid:[4026531836]", "pid:[4026532201]"
	const unit, name = "/system.slice/nvidia-persistenced.service", "nvidia-persistenced.service"
	v2 := func(path string) string { return "0::" + path + "\n" }
	v1 := func(path string) string { return "12:pids:/x\n1:name=systemd:" + path + "\n0::/\n" }
	for label, tc := range map[string]struct {
		pidNS, init, proc string
		want              string
	}{
		"cgroup v2":                     {node, v2("/init.scope"), v2(unit), name},
		"a name systemd escapes":        {node, v2("/init.scope"), v2("/system.slice/_memory.service"), "memory.service"},
		"a name that starts with _":     {node, v2("/init.scope"), v2("/system.slice/__x.service"), "_x.service"},
		"name=systemd":                  {node, v1("/init.scope"), v1(unit), name},
		"escaped template name":         {node, v2("/init.scope"), v2(`/system.slice/a\x2db@c.service`), `a\x2db@c.service`},
		"agent in its cgroup namespace": {node, v2("/../../../init.scope"), v2("/../../.." + unit), name},
		"the same on v1":                {node, v1("/../../init.scope"), v1("/../.." + unit), name},
		"fewer steps than PID 1":        {node, v2("/../../../init.scope"), v2("/../.." + unit), ""},
		"more steps than PID 1":         {node, v2("/init.scope"), v2("/.." + unit), ""},
		"below the unit, delegated":     {node, v2("/init.scope"), v2(unit + "/payload"), ""},
		"a unit made below a unit":      {node, v2("/init.scope"), v2("/system.slice/a.service" + unit), ""},
		"systemd of a container":        {node, v2("/init.scope"), v2("/system.slice/docker-ab.scope" + unit), ""},
		"the user's systemd":            {node, v2("/init.scope"), v2("/user.slice/user-1000.slice/user@1000.service/app.slice/x.service"), ""},
		"a slice below system.slice":    {node, v2("/init.scope"), v2("/system.slice/system-a.slice/a@1.service"), ""},
		"a scope":                       {node, v2("/init.scope"), v2("/system.slice/a.scope"), ""},
		"a pod":                         {node, v2("/init.scope"), podCgroup("cri-containerd"), ""},
		"an odd name":                   {node, v2("/init.scope"), v2("/system.slice/a b.service"), ""},
		"a cut line":                    {node, v2("/init.scope"), "0::" + unit, ""},
		"v1 decides over the v2 line":   {node, v1("/init.scope"), "1:name=systemd:/user.slice\n" + v2(unit), ""},
		"only another v1 hierarchy":     {node, v1("/init.scope"), "2:cpu:" + unit + "\n", ""},
		"no systemd":                    {node, v2("/"), v2(unit), ""},
		"PID 1 of a container":          {own, v2("/init.scope"), v2(unit), ""},
		"PID namespace not readable":    {"", v2("/init.scope"), v2(unit), ""},
	} {
		gpu := []string{"/dev/nvidia0"}
		root := fakeProc(t, map[int][]string{1: {"/dev/null"}, 2: gpu}, map[int]string{1: tc.init, 2: tc.proc})
		if tc.pidNS != "" {
			if err := os.MkdirAll(filepath.Join(root, "1", "ns"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(tc.pidNS, filepath.Join(root, "1", "ns", "pid")); err != nil {
				t.Fatal(err)
			}
		}
		recs, err := NewAgent(Config{ProcRoot: root, HostPID: true, Node: "n1"}).Collect(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range recs {
			if r.Type == TypeGPUProcess {
				n++
				if r.SystemdUnit != tc.want {
					t.Errorf("%s: unit %q, want %q", label, r.SystemdUnit, tc.want)
				}
			}
		}
		if n != 1 {
			t.Errorf("%s: %d process records", label, n)
		}
	}
}

// The cgroup is read again after the other fields: a process that moved in
// between must not keep the unit.
func TestSystemdUnitReadAgain(t *testing.T) {
	const unit = "0::/system.slice/nvidia-persistenced.service\n"
	for label, tc := range map[string]struct {
		again string // the second read, "" to fail it
		want  string
	}{
		"unchanged":        {unit, "nvidia-persistenced.service"},
		"another cgroup":   {"0::/user.slice/user-0.slice/session-1.scope\n", ""},
		"another service":  {"0::/system.slice/cron.service\n", ""},
		"the read failing": {"", ""},
	} {
		root := fakeProc(t, map[int][]string{1: {"/dev/null"}, 2: {"/dev/nvidia0"}}, map[int]string{1: "0::/init.scope\n", 2: unit})
		if err := os.MkdirAll(filepath.Join(root, "1", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("pid:[4026531836]", filepath.Join(root, "1", "ns", "pid")); err != nil {
			t.Fatal(err)
		}
		reads := 0
		res, err := ScanProcWith(root, ScanOptions{ReadFile: func(p string) ([]byte, error) {
			if p == filepath.Join(root, "2", "cgroup") {
				if reads++; reads > 1 {
					if tc.again == "" {
						return nil, os.ErrNotExist
					}
					return []byte(tc.again), nil
				}
			}
			return readSmall(p)
		}})
		if err != nil || len(res.Hits) != 1 || reads != 2 {
			t.Fatalf("%s: scan = %+v, %v, %d reads", label, res, err, reads)
		}
		if got := res.Hits[0].SystemdUnit; got != tc.want {
			t.Errorf("%s: unit %q, want %q", label, got, tc.want)
		}
	}
}

// A process whose PID was taken again keeps no unit, also when the new one
// sits in the same cgroup.
func TestSystemdUnitPIDTakenAgain(t *testing.T) {
	const unit = "0::/system.slice/nvidia-persistenced.service\n"
	root := fakeProc(t, map[int][]string{1: {"/dev/null"}, 2: {"/dev/nvidia0"}}, map[int]string{1: "0::/init.scope\n", 2: unit})
	if err := os.MkdirAll(filepath.Join(root, "1", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("pid:[4026531836]", filepath.Join(root, "1", "ns", "pid")); err != nil {
		t.Fatal(err)
	}
	reads := 0
	res, err := ScanProcWith(root, ScanOptions{ReadFile: func(p string) ([]byte, error) {
		if p == filepath.Join(root, "2", "stat") {
			if reads++; reads > 1 {
				return statLine("200"), nil
			}
		}
		return readSmall(p)
	}})
	if err != nil || len(res.Hits) != 1 || res.Hits[0].SystemdUnit != "" || reads != 2 {
		t.Errorf("scan = %+v, %v, %d reads", res, err, reads)
	}
}

// The fields read at the end of a round are kept only if the process is still
// the one that was read at its start, and the user ID only if it held.
func TestProcessChangesDuringTheRound(t *testing.T) {
	status := func(uid string) []byte { return []byte("Uid:\t" + uid + "\t0\t0\t0\n") }
	for label, tc := range map[string]struct {
		file       string // the file whose read number "read" is replaced
		read       int
		data       []byte // nil to fail that read
		uid, owner bool   // uid kept; comm and mountNs kept
	}{
		"nothing changes":              {"", 0, nil, true, true},
		"the PID is taken again":       {"stat", 2, statLine("200"), false, false},
		"the second start time fails":  {"stat", 2, nil, false, false},
		"the first start time fails":   {"stat", 1, nil, false, false},
		"a start time that is cut off": {"stat", 2, []byte("7 (a) S 0"), false, false},
		"an exec changes the user ID":  {"status", 2, status("0"), false, true},
		"the second status read fails": {"status", 2, nil, false, true},
	} {
		root := fakeProc(t, map[int][]string{2: {"/dev/nvidia0"}}, map[int]string{2: podCgroup("cri-containerd")})
		for file, data := range map[string][]byte{"status": status("1000"), "comm": []byte("python3\n")} {
			if err := os.WriteFile(filepath.Join(root, "2", file), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(root, "2", "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("mnt:[4026531841]", filepath.Join(root, "2", "ns", "mnt")); err != nil {
			t.Fatal(err)
		}
		reads := map[string]int{}
		res, err := ScanProcWith(root, ScanOptions{ReadFile: func(p string) ([]byte, error) {
			name := filepath.Base(p)
			reads[name]++
			if name == tc.file && reads[name] == tc.read {
				if tc.data == nil {
					return nil, os.ErrNotExist
				}
				return tc.data, nil
			}
			return readSmall(p)
		}})
		if err != nil || len(res.Hits) != 1 {
			t.Fatalf("%s: scan = %+v, %v", label, res, err)
		}
		h := res.Hits[0]
		if (h.UID != nil) != tc.uid || (h.Comm != "") != tc.owner || (h.MountNS != 0) != tc.owner {
			t.Errorf("%s: uid %v, comm %q, mountNs %d", label, h.UID != nil, h.Comm, h.MountNS)
		}
		// The holder and its pod stay, whatever happened.
		if h.PodUID != testUID || len(h.Devices) != 1 {
			t.Errorf("%s: hit = %+v", label, h)
		}
		if tc.file == "" && (reads["stat"] != 2 || reads["status"] != 2 || reads["comm"] != 1 || reads["cgroup"] != 1) {
			t.Errorf("%s: reads %v", label, reads)
		}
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
		PID: ip(1), Devices: []string{"d"}, Namespace: "n", Pod: "p", PodUID: "u", Container: "c", GPU: "0", GPUUUID: "g", ContainerID: "c", OwnerKind: "DaemonSet", UnresolvedClaims: 1, LostClaims: 1, PodListCut: true, PodNotRead: "too large", LargeClaims: []string{"n/c"}, UnreadClaims: []string{"n/c"}, Match: "device", Cgroup: "host", Comm: "c", Exe: "/x", ExeVerified: true, ExeMismatch: true, SlurmJob: "1", GPUMinors: []int{0}, CapMinors: []int{12}, State: StateError, UnreadableProcesses: 1, GPUInstance: "1", GPUComputeInstance: "0", Xid: ip(0), NoPod: true, MIG: true, SlurmStep: "0", SlurmReason: "conflict", ProcessStart: &time.Time{}, ReadTime: &time.Time{}, UnreadableJobsOmitted: 1, UID: ip(0), MountNS: 4026531840, HostMountNS: 4026531840, SystemdUnit: "a.service", Heartbeat: &events.Heartbeat{}}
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
