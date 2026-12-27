// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rdma

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

var at = time.Unix(2_000_000, 0).UTC()

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, data := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReadCounters(t *testing.T) {
	const port = "sys/devices/pci0/infiniband/mlx5_0/ports/1/"
	root := tree(t, map[string]string{
		port + "counters/symbol_error":                 "7\n",
		port + "counters/port_xmit_data":               "18446744073709551615\n",
		port + "counters/link_downed":                  "N/A (no PMA)\n",
		port + "counters/port_rcv_errors":              "-1\n",
		port + "counters/VL15_dropped":                 "",
		port + "hw_counters/resp_remote_access_errors": "3\n",
		port + "hw_counters/lifespan":                  "10\n",
	})
	// As in sysfs, the class entry is a relative link to the device.
	if err := os.MkdirAll(filepath.Join(root, "sys/class/infiniband"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../devices/pci0/infiniband/mlx5_0", filepath.Join(root, "sys/class/infiniband/mlx5_0")); err != nil {
		t.Fatal(err)
	}
	evs, err := ReadCounters(root, "node-1", at)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, e := range evs {
		c := e.RDMACounter
		if c.Device != "mlx5_0" || c.Port != 1 || e.Node != "node-1" {
			t.Errorf("unexpected record %+v", c)
		}
		got[c.Group+"/"+c.Name] = c.Value
	}
	// Missing and unreadable counters are left out, not written as 0.
	want := map[string]uint64{"counters/symbol_error": 7, "counters/port_xmit_data": math.MaxUint64, "hw_counters/resp_remote_access_errors": 3}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d", k, got[k], v)
		}
	}
}

func TestReadCountersNothing(t *testing.T) {
	if _, err := ReadCounters(t.TempDir(), "n", at); err == nil {
		t.Error("no sysfs folder must be an error")
	}
	root := tree(t, map[string]string{"sys/class/infiniband/mlx5_0/ports/1/state": "4: ACTIVE\n"})
	if _, err := ReadCounters(root, "n", at); err == nil {
		t.Error("a port without counters must be an error")
	}
}

// The layout of iproute2 `rdma resource show qp -j`, with a kernel resource,
// a process, one with no owner and a process name with a control character.
const qpOutput = `[{"ifindex":0,"ifname":"mlx5_0","port":1,"lqpn":1,"type":"GSI","state":"RTS","sq-psn":0,"comm":"ib_core"},
{"ifindex":0,"ifname":"mlx5_0","port":1,"lqpn":17,"rqpn":18,"type":"RC","state":"RTS","sq-psn":5,"pdn":3,"pid":4242,"comm":"a` + "\x01" + `\"b"},
{"ifindex":0,"ifname":"mlx5_0","port":1,"lqpn":19,"type":"UD","state":"RTS","sq-psn":0,"pdn":4}]
`

const cmOutput = `[{"ifindex":0,"ifname":"mlx5_0","cm-idn":1,"state":"LISTEN","ps":"TCP","comm":"rpcrdma","src-addr":"192.0.2.1:2049"},
{"ifindex":0,"ifname":"mlx5_0","cm-idn":1,"state":"LISTEN","ps":"TCP","comm":"rpcrdma","src-addr":"192.0.2.1:2049"}]`

func TestParseResources(t *testing.T) {
	evs, err := ParseResources([]byte(qpOutput), "qp", "node-1", at)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 3 {
		t.Fatalf("%d records", len(evs))
	}
	k, u, h := evs[0].RDMAResource, evs[1].RDMAResource, evs[2].RDMAResource
	if !k.Kernel || k.PID != nil || k.ID != "1" {
		t.Errorf("kernel resource: %+v", k)
	}
	if u.Kernel || u.PID == nil || *u.PID != 4242 || u.ID != "17" || u.Comm != `a?"b` {
		t.Errorf("process resource: %+v", u)
	}
	if h.Kernel || h.PID != nil {
		t.Errorf("a resource without owner is not the kernel's: %+v", h)
	}
	cm, err := ParseResources([]byte(cmOutput), "cm_id", "node-1", at)
	if err != nil || len(cm) != 1 || !cm[0].RDMAResource.Kernel {
		t.Errorf("cm_id: %d records, %v", len(cm), err)
	}
	if empty, err := ParseResources([]byte("[]\n"), "qp", "n", at); err != nil || len(empty) != 0 {
		t.Errorf("empty list: %v", err)
	}
	for name, bad := range map[string]string{
		"cut": qpOutput[:len(qpOutput)/2], "nothing": "", "null": "null", "text": "link mlx5_0/1 lqpn 1",
		"two arrays": "[][]", "cm_id as qp": cmOutput, "negative pid": `[{"ifname":"a","lqpn":1,"type":"RC","state":"RTS","pid":-1}]`,
		"device name": `[{"ifname":"a b","lqpn":1,"type":"RC","state":"RTS"}]`,
	} {
		if _, err := ParseResources([]byte(bad), "qp", "n", at); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func FuzzParseResources(f *testing.F) {
	f.Add([]byte(qpOutput), true)
	f.Add([]byte(cmOutput), false)
	f.Fuzz(func(t *testing.T, data []byte, qp bool) {
		kind := "cm_id"
		if qp {
			kind = "qp"
		}
		evs, err := ParseResources(data, kind, "n", at)
		if err != nil {
			return
		}
		for _, e := range evs {
			if err := e.Validate(); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A name made below another unit or pod does not move a process there.
func TestClassifyNested(t *testing.T) {
	const real, fake = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", "kubepods-pod11111111_2222_3333_4444_555555555555.slice"
	for path, want := range map[string][3]string{
		"/system.slice/slurmstepd.scope/job_5/step_0/user/task_0/" + fake:                                       {CgroupSlurm, "", "5"},
		"/system.slice/docker-abc.scope/" + fake:                                                                {CgroupUnjudged},
		"/machine.slice/libpod-abc.scope/" + fake:                                                               {CgroupUnjudged},
		"/system.slice/x.service/" + fake:                                                                       {CgroupUnjudged},
		"/system.slice/x.service/job_1":                                                                         {CgroupHost},
		"/kubepods.slice/kubepods-pod0123456789abcdef0123456789abcdef.slice/x.scope/" + fake:                    {},
		"/../../user.slice/" + fake:                                                                             {},
		"/kubepods.slice/kubepods-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice/cri-containerd-x.scope/" + fake: {CgroupPod, real},
	} {
		class, uid, job := Classify("0::" + path + "\n")
		if got := [3]string{class, uid, job}; got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// iproute2 before 6.1 writes a process named a'b as "a\'b".
func TestParseResourcesOldEscape(t *testing.T) {
	in := `[{"ifname":"mlx5_0","port":1,"lqpn":17,"type":"RC","state":"RTS","pid":4242,"comm":"y"},
{"ifname":"mlx5_0","port":1,"lqpn":18,"type":"RC","state":"RTS","pid":4243,"comm":"a\'b"},
{"ifname":"mlx5_0","port":1,"lqpn":19,"type":"RC","state":"RTS","pid":4244,"comm":"c\\\'d"}]`
	evs, err := ParseResources([]byte(in), "qp", "n", at)
	if err != nil {
		t.Fatal(err)
	}
	var comms []string
	for _, e := range evs {
		comms = append(comms, e.RDMAResource.Comm)
	}
	if got := strings.Join(comms, " "); got != `y a'b c\'d` {
		t.Errorf("comms %q", got)
	}
}

// A process in its own mount namespace can show the path of another program.
func TestAddOwnersChecksTheFile(t *testing.T) {
	root := tree(t, map[string]string{
		"proc/stat": "btime 1000000\n", "usr/sbin/opensm": "real", "tmp/own": "not opensm",
		"proc/7/stat":   "7 (x) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 0\n",
		"proc/7/cgroup": "0::/user.slice/user-1.slice/session-1.scope\n",
	})
	defer func() { readlink = os.Readlink }()
	readlink = func(string) (string, error) { return "/usr/sbin/opensm", nil }
	for target, want := range map[string]bool{"tmp/own": false, "usr/sbin/opensm": true} {
		link := filepath.Join(root, "proc/7/exe")
		_ = os.Remove(link)
		if err := os.Symlink(filepath.Join(root, target), link); err != nil {
			t.Fatal(err)
		}
		pid := 7
		evs := []events.Event{{Time: at, RDMAResource: &events.RDMAResource{PID: &pid}}}
		AddOwners(root, evs)
		if r := evs[0].RDMAResource; r.Exe != "/usr/sbin/opensm" || r.ExeVerified != want {
			t.Errorf("%s: %+v", target, r)
		}
	}
}

// A user names the units of a login session. No name there may make the
// owner unknown or a pod or job.
func TestClassifyUserSession(t *testing.T) {
	const base = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
	for _, unit := range []string{"slurmstepd-x.service", "kubepods.service", "job_1", "kubepods-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice"} {
		if class, _, _ := Classify(base + unit + "\n"); class != CgroupHost {
			t.Errorf("%s: class %q", unit, class)
		}
	}
	for _, unclear := range []string{"0::/\n", "0::/../x\n", "0::/kubepods/burstable\n", "0::/system.slice/x_slurmstepd.scope/job_1\n", ""} {
		if class, _, _ := Classify(unclear); class != "" {
			t.Errorf("%q: class %q", unclear, class)
		}
	}
}

func TestAddOwners(t *testing.T) {
	const boot = 1_000_000
	stat := func(startAfterBoot int) string {
		return "1 (a) b) S" + " 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 " + strconv.Itoa(startAfterBoot*100) + " 0\n"
	}
	const uid = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
	files := map[string]string{"proc/stat": "cpu 1\nbtime 1000000\n"}
	proc := func(pid int, start int, cgroup string) {
		files["proc/"+strconv.Itoa(pid)+"/stat"] = stat(start)
		files["proc/"+strconv.Itoa(pid)+"/cgroup"] = cgroup
	}
	proc(1, 10, "0::/kubepods.slice/kubepods-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice/cri-containerd-"+"ab"+".scope\n")
	proc(2, 10, "0::/system.slice/slurmstepd.scope/job_77/step_0/user/task_0\n")
	proc(3, 10, "0::/system.slice/opensm.service\n")
	proc(4, int(at.Unix())-boot+5, "0::/system.slice/opensm.service\n") // started after the list was saved
	proc(5, 10, "0::/\n")
	root := tree(t, files)
	if err := os.Symlink("/usr/sbin/opensm", filepath.Join(root, "proc/3/exe")); err != nil {
		t.Fatal(err)
	}
	var evs []events.Event
	for pid := 1; pid <= 6; pid++ {
		evs = append(evs, events.Event{Time: at, RDMAResource: &events.RDMAResource{PID: &pid}})
	}
	evs = append(evs, events.Event{Time: at, RDMAResource: &events.RDMAResource{}}, events.Event{Time: at, RDMAResource: &events.RDMAResource{Kernel: true}})
	// PID 4 was reused, 5 cannot be placed, 6 is gone, one has no PID.
	if n := AddOwners(root, evs); n != 4 {
		t.Errorf("unknown = %d, want 4", n)
	}
	if e := evs[0]; e.RDMAResource.Cgroup != CgroupPod || e.PodUID != uid {
		t.Errorf("pod: %q %q", e.RDMAResource.Cgroup, e.PodUID)
	}
	if e := evs[1]; e.RDMAResource.Cgroup != CgroupSlurm || e.JobID != "slurm:77" {
		t.Errorf("slurm: %q %q", e.RDMAResource.Cgroup, e.JobID)
	}
	if r := evs[2].RDMAResource; r.Cgroup != CgroupHost || r.Exe != "/usr/sbin/opensm" {
		t.Errorf("host: %+v", r)
	}
	for _, i := range []int{3, 4, 5, 6, 7} {
		if c := evs[i].RDMAResource.Cgroup; c != "" {
			t.Errorf("record %d has cgroup %q", i, c)
		}
	}
}

// The start time tells whether a PID was reused. A value that no kernel
// writes counts as not read.
func TestStartTicks(t *testing.T) {
	before := "1 (a ) b) S" + strings.Repeat(" 0", 18)
	for stat, want := range map[string]int64{before + " 250 0": 250, before + " -5 0": 0, before + " x": 0, before: 0, "": 0} {
		dir := tree(t, map[string]string{"stat": stat})
		if got := startTicks(dir); got != want {
			t.Errorf("%q: %d, want %d", stat, got, want)
		}
	}
}
