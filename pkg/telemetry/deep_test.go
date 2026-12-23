// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// thread adds /proc/<pid>/task/<tid>/fd with links to targets, and the entry
// of the main thread.
func thread(t *testing.T, root string, pid, tid int, targets ...string) {
	t.Helper()
	for _, id := range []int{pid, tid} {
		dir := filepath.Join(root, fmt.Sprint(pid), "task", fmt.Sprint(id), "fd")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i, tg := range targets {
		if err := os.Symlink(tg, filepath.Join(root, fmt.Sprint(pid), "task", fmt.Sprint(tid), "fd", fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
}

func setMaps(t *testing.T, root, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, rel, "maps"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

const nvMap = "7a84d0a9d000-7a84d0a9e000 rw-s 00000000 00:ece 19                        /dev/nvidia0\n"

var nvStat = statByTarget(map[string]DevNode{"/dev/nvidia0": {CharDev: true, Major: 195}})

func only(t *testing.T, res ProcScan, pid int, match string) {
	t.Helper()
	if len(res.Hits) != 1 || res.Hits[0].PID != pid || !slices.Equal(res.Hits[0].Devices, []string{"/dev/nvidia0"}) ||
		res.Hits[0].Match != match || res.Hits[0].PodUID != blindUID || res.Unreadable != 0 {
		t.Errorf("scan = %+v", res)
	}
}

func TestScanProcSeesAThreadWithItsOwnFiles(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}}, map[int]string{100: podCgroup("cri-containerd")})
	thread(t, root, 100, 101, "/dev/nvidia0")
	res, err := ScanProcWith(root, ScanOptions{Stat: nvStat})
	if err != nil {
		t.Fatal(err)
	}
	only(t, res, 100, MatchDevice)
}

// The main thread has exited: its fd directory is empty or gone.
func TestScanProcSeesThreadsOfAnExitedMainThread(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
	thread(t, root, 100, 101, "/dev/nvidia0")
	for _, gone := range []ScanOptions{{Stat: nvStat}, {Stat: nvStat, ReadDir: func(p string) ([]os.DirEntry, error) {
		if p == filepath.Join(root, "100", "fd") {
			return nil, syscall.ENOENT
		}
		return os.ReadDir(p)
	}}} {
		res, err := ScanProcWith(root, gone)
		if err != nil {
			t.Fatal(err)
		}
		only(t, res, 100, MatchDevice)
	}
}

func TestScanProcSeesAMappedDevice(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}}, map[int]string{100: podCgroup("cri-containerd")})
	setMaps(t, root, "100", "00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/x\n7f00-7f01 rw-p 00000000 00:00 0\nshort\n"+nvMap+nvMap)
	res, err := ScanProcWith(root, ScanOptions{Stat: nvStat})
	if err != nil {
		t.Fatal(err)
	}
	only(t, res, 100, MatchPath)

	// The main thread has exited: a live thread has the mappings.
	setMaps(t, root, "100", "")
	thread(t, root, 100, 101)
	setMaps(t, root, "100/task/101", "7a-7b rw-s 00000000 00:ece 19 /dev/nvidia0 (deleted)\n")
	if res, err = ScanProcWith(root, ScanOptions{Stat: nvStat}); err != nil {
		t.Fatal(err)
	}
	only(t, res, 100, MatchPath)
}

// Only pods, told by the cgroup alone, get the closer look.
func TestScanProcLooksCloserOnlyAtPods(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: "0::/system.slice/x.service\n"})
	thread(t, root, 100, 101, "/dev/nvidia0")
	setMaps(t, root, "100", nvMap)
	res, err := ScanProcWith(root, ScanOptions{Stat: nvStat})
	if err != nil || len(res.Hits) != 0 || res.Unreadable != 0 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

func TestScanProcSharedTableIsReadOnce(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}}, map[int]string{100: podCgroup("cri-containerd")})
	for tid := 101; tid < 105; tid++ {
		thread(t, root, 100, tid, "/dev/nvidia0")
	}
	listed := 0
	res, err := ScanProcWith(root, ScanOptions{Stat: nvStat,
		SameFiles: func(a, b int) bool { return a == 100 },
		ReadDir:   func(p string) ([]os.DirEntry, error) { listed++; return os.ReadDir(p) }})
	if err != nil || len(res.Hits) != 0 || listed != 2 {
		t.Errorf("listed %d directories, scan = %+v, %v", listed, res, err)
	}
}

func TestScanProcRefusedThreadOrMaps(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
	thread(t, root, 100, 101)
	for name, opt := range map[string]ScanOptions{
		"thread": {ReadDir: func(p string) ([]os.DirEntry, error) {
			if filepath.Base(filepath.Dir(p)) == "101" {
				return nil, syscall.EACCES
			}
			return os.ReadDir(p)
		}},
		"maps": {ReadFile: func(p string) ([]byte, error) {
			if filepath.Base(p) == "maps" {
				return nil, syscall.EACCES
			}
			return os.ReadFile(p)
		}},
	} {
		res, err := ScanProcWith(root, opt)
		if err != nil || res.Unreadable != 1 || res.UnreadablePods[blindUID] != 1 || res.Skipped != 0 {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
	}
}

// What the budget leaves out is unread, and a pod with many threads cannot
// keep a smaller one from being looked at.
func TestScanProcBudget(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}, 200: {}}, map[int]string{100: podCgroup("cri-containerd"), 200: podCgroup("cri-containerd")})
	for tid := 101; tid < 140; tid++ {
		thread(t, root, 100, tid)
	}
	setMaps(t, root, "200", nvMap)
	clock := time.Unix(0, 0)
	res, err := ScanProcWith(root, ScanOptions{Budget: 10 * time.Second, Now: func() time.Time {
		clock = clock.Add(time.Second)
		return clock
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Skipped != 1 || res.Unreadable != 1 || res.UnreadablePods[blindUID] != 1 || len(res.Hits) != 1 || res.Hits[0].PID != 200 {
		t.Errorf("scan = %+v", res)
	}
}
