// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const devicesFile = `Character devices:
  1 mem
195 nvidia
195 nvidiactl
507 nvidia-uvm
508 nvidia-caps
240 something-else

Block devices:
259 blkext
600 nvidia-uvm
`

// statByTarget answers stat from the symlink target in the fake /proc tree,
// the way the kernel would answer from the real device node.
func statByTarget(nodes map[string]DevNode) func(string) (DevNode, error) {
	return func(link string) (DevNode, error) {
		target, err := os.Readlink(link)
		if err != nil {
			return DevNode{}, err
		}
		if n, ok := nodes[target]; ok {
			return n, nil
		}
		return DevNode{}, errors.New("stat failed")
	}
}

func scanWith(t *testing.T, fds map[int][]string, nodes map[string]DevNode) ProcScan {
	t.Helper()
	root := fakeProc(t, fds, map[int]string{})
	if err := os.WriteFile(filepath.Join(root, "devices"), []byte(devicesFile), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := ScanProcWith(root, ScanOptions{Stat: statByTarget(nodes)})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A device node created under another name is still found, because the
// decision comes from the device, not from the name.
func TestScanProcMatchesByDeviceNotName(t *testing.T) {
	res := scanWith(t, map[int][]string{
		10: {"/tmp/innocent"},         // mknod 195:0 under another name
		11: {"/mnt/x/uvm"},            // nvidia-uvm, dynamic major from /proc/devices
		12: {"/dev/nvidia-lookalike"}, // starts with /dev/nvidia but is a regular file
		13: {"/tmp/null"},             // char device, wrong major
		14: {"/tmp/blk"},              // major 600 is only a block device entry
		15: {"/dev/nvidiactl"},        // plain case
		16: {"/tmp/regular-195"},      // major 195 but not a char device
	}, map[string]DevNode{
		"/tmp/innocent":         {CharDev: true, Major: 195},
		"/mnt/x/uvm":            {CharDev: true, Major: 507},
		"/dev/nvidia-lookalike": {CharDev: false},
		"/tmp/null":             {CharDev: true, Major: 1},
		"/tmp/blk":              {CharDev: true, Major: 600},
		"/dev/nvidiactl":        {CharDev: true, Major: 195},
		"/tmp/regular-195":      {CharDev: false, Major: 195},
	})
	got := map[int]ProcHit{}
	for _, h := range res.Hits {
		got[h.PID] = h
	}
	for _, pid := range []int{10, 11, 15} {
		h, ok := got[pid]
		if !ok {
			t.Errorf("pid %d not reported", pid)
			continue
		}
		if h.Match != MatchDevice {
			t.Errorf("pid %d match = %q, want %q", pid, h.Match, MatchDevice)
		}
	}
	for _, pid := range []int{12, 13, 14, 16} {
		if h, ok := got[pid]; ok {
			t.Errorf("pid %d reported but it holds no NVIDIA device: %+v", pid, h)
		}
	}
	if h := got[10]; len(h.Devices) != 1 || h.Devices[0] != "/tmp/innocent" {
		t.Errorf("devices = %v", h.Devices)
	}
}

func TestScanProcFallsBackToPathWhenStatFails(t *testing.T) {
	res := scanWith(t, map[int][]string{
		20: {"/dev/nvidia0"},
		21: {"/tmp/other"},
	}, nil) // stat fails for everything
	if len(res.Hits) != 1 || res.Hits[0].PID != 20 || res.Hits[0].Match != MatchPath {
		t.Fatalf("hits = %+v", res.Hits)
	}
}

func TestNvidiaMajorsOnlyCharSection(t *testing.T) {
	m := nvidiaMajors([]byte(devicesFile))
	for _, want := range []uint32{195, 507, 508} {
		if !m[want] {
			t.Errorf("major %d missing", want)
		}
	}
	for _, not := range []uint32{1, 240, 600} {
		if m[not] {
			t.Errorf("major %d should not match", not)
		}
	}
	if !strings.Contains(devicesFile, "600 nvidia-uvm") {
		t.Fatal("fixture changed")
	}
}

func TestScanProcRecordsCgroupClassAndComm(t *testing.T) {
	root := fakeProc(t, map[int][]string{30: {"/dev/nvidia0"}, 31: {"/dev/nvidia0"}},
		map[int]string{30: "0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-x.scope\n", 31: "0::/system.slice/nvidia-persistenced.service\n"})
	for pid, comm := range map[int]string{30: "python\n", 31: "nvidia-persiste\n"} {
		if err := os.WriteFile(filepath.Join(root, map[int]string{30: "30", 31: "31"}[pid], "comm"), []byte(comm), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := ScanProc(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hits) != 2 {
		t.Fatalf("hits = %+v", res.Hits)
	}
	if res.Hits[0].Cgroup != CgroupKubepods || res.Hits[0].PodUID != "" {
		t.Errorf("kubepods hit without a parsable uid = %+v", res.Hits[0])
	}
	if res.Hits[1].Cgroup != CgroupHost || res.Hits[1].Comm != "nvidia-persiste" {
		t.Errorf("host hit = %+v", res.Hits[1])
	}
}

func TestParsePodListOwnerKind(t *testing.T) {
	body := `{"items":[
 {"metadata":{"uid":"a","name":"ds-x","namespace":"gpu-operator","ownerReferences":[{"kind":"DaemonSet","controller":true}]},"spec":{"containers":[]},"status":{"phase":"Running"}},
 {"metadata":{"uid":"b","name":"bare","namespace":"t","ownerReferences":[{"kind":"ConfigMap"}]},"spec":{"containers":[]},"status":{"phase":"Running"}}]}`
	pods, err := ParsePodList([]byte(body), "")
	if err != nil {
		t.Fatal(err)
	}
	if pods[0].OwnerKind != "DaemonSet" || pods[1].OwnerKind != "None" {
		t.Errorf("owner kinds = %q, %q", pods[0].OwnerKind, pods[1].OwnerKind)
	}
}
