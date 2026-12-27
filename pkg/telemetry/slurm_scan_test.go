// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func jobCgroup(job, step string) string {
	return "0::/system.slice/slurmstepd.scope/job_" + job + "/step_" + step + "/user/task_0\n"
}

var gpuStat = statByTarget(map[string]DevNode{
	"/dev/nvidia0": {CharDev: true, Major: 195},
	"/dev/nvidia1": {CharDev: true, Major: 195, Minor: 1},
})

func slurmScan(t *testing.T, root string, opt ScanOptions) ProcScan {
	t.Helper()
	opt.Slurm = true
	if opt.Stat == nil {
		opt.Stat = gpuStat
	}
	res, err := ScanProcWith(root, opt)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A job holds a GPU in a thread with its own file table, only in a mapping,
// or in the threads of an exited main thread.
func TestScanProcLooksCloserAtSlurmJobs(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}, 200: {}, 300: {}, 400: {"/dev/nvidia0"}},
		map[int]string{100: jobCgroup("7", "0"), 200: jobCgroup("8", "batch"), 300: jobCgroup("9", "extern"), 400: jobCgroup("10", "1")})
	thread(t, root, 100, 101, "/dev/nvidia0")
	setMaps(t, root, "200", nvMap)
	thread(t, root, 300, 301)
	setMaps(t, root, "300", "")
	setMaps(t, root, "300/task/301", nvMap)
	// Holds GPU 0 itself, and GPU 1 in a thread.
	thread(t, root, 400, 401, "/dev/nvidia1")

	// nvMap is a mapping of the node's GPU 0.
	res := slurmScan(t, root, ScanOptions{Stat: nodeStat(root)})
	if res.Unreadable != 0 || len(res.Hits) != 4 {
		t.Fatalf("scan = %+v", res)
	}
	want := []struct {
		job, step, match string
		minors           []int
	}{
		{"7", "0", MatchDevice, []int{0}},
		{"8", "batch", MatchDevice, []int{0}},
		{"9", "extern", MatchDevice, []int{0}},
		{"10", "1", MatchDevice, []int{0, 1}},
	}
	for i, w := range want {
		h := res.Hits[i]
		if h.SlurmJob != w.job || h.SlurmStep != w.step || h.Match != w.match || !slices.Equal(h.GPUMinors, w.minors) || len(h.Devices) == 0 {
			t.Errorf("hit %d = %+v, want %+v", i, h, w)
		}
	}
}

// Of a job, a mapping gives the device number by the file it is of.
func TestScanProcSlurmMappedGPU(t *testing.T) {
	line := func(inode int, path string) string {
		return fmt.Sprintf("7f0000000000-7f0000001000 rw-s 00000000 00:06 %d %s\n", inode, path)
	}
	gpu := func(minor uint32, inode uint64) DevNode {
		return DevNode{CharDev: true, Major: 195, Minor: minor, DevMajor: 0, DevMinor: 6, Inode: inode}
	}
	for _, c := range []struct {
		name    string
		fds     []string
		maps    string
		minors  []int
		match   string
		unread  int
		devices int
	}{
		{"another GPU than the open one", []string{"/dev/nvidia0"}, line(900, "/dev/nvidia0") + line(901, "/dev/nvidia1"), []int{0, 1}, MatchDevice, 0, 2},
		{"the path is not believed", nil, line(901, "/dev/nvidia0"), []int{1}, MatchDevice, 0, 1},
		{"a node of its own, open before", []string{"/tmp/x/nvidia2"}, line(950, "/dev/nvidia2"), []int{2}, MatchDevice, 0, 2},
		{"a file that is no GPU node", []string{"/dev/nvidia0"}, line(777, "/dev/nvidia1"), []int{0}, MatchPath, 1, 2},
		{"the same name, another file", []string{"/dev/nvidia0"}, line(778, "/dev/nvidia0"), []int{0}, MatchPath, 1, 1},
		{"a line cut short", []string{"/dev/nvidia0"}, "7f00-7f01 rw-s 0 zz:06 901 /dev/nvidia1\n", []int{0}, MatchPath, 1, 2},
		{"mapped under another name", []string{"/dev/nvidia0"}, line(901, "/tmp/al"), []int{0, 1}, MatchDevice, 0, 2},
		{"mapped under another name, nothing open", nil, line(901, "/tmp/al"), []int{1}, MatchDevice, 0, 1},
		{"another file of the same file system", []string{"/dev/nvidia0"}, line(555, "/dev/zero"), []int{0}, MatchDevice, 0, 1},
		{"a node of another driver", []string{"/dev/nvidia0"}, line(903, "/dev/nvidia3"), []int{0}, MatchPath, 1, 2},
		{"control device beside a GPU", []string{"/dev/nvidia0"}, line(902, "/dev/nvidiactl"), []int{0}, MatchDevice, 0, 1},
	} {
		root := fakeProc(t, map[int][]string{100: c.fds}, map[int]string{100: jobCgroup("7", "0")})
		setMaps(t, root, "100", c.maps)
		byTarget := statByTarget(map[string]DevNode{"/dev/nvidia0": gpu(0, 900), "/tmp/x/nvidia2": gpu(2, 950)})
		stat := func(path string) (DevNode, error) {
			// The node's own /dev.
			switch strings.TrimPrefix(path, filepath.Join(root, "1", "root", "dev")+"/") {
			case "nvidia0":
				return gpu(0, 900), nil
			case "nvidia1":
				return gpu(1, 901), nil
			case "nvidia3":
				n := gpu(3, 903)
				n.Major = 1
				return n, nil
			}
			return byTarget(path)
		}
		res := slurmScan(t, root, ScanOptions{Stat: stat})
		if len(res.Hits) != 1 {
			t.Fatalf("%s: %+v", c.name, res)
		}
		h := res.Hits[0]
		if !slices.Equal(h.GPUMinors, c.minors) || h.Match != c.match || res.Unreadable != c.unread || len(h.Devices) != c.devices {
			t.Errorf("%s: %+v unread %d", c.name, h, res.Unreadable)
		}
	}
}

// nodeStat answers as gpuStat, and knows the file that nvMap names.
func nodeStat(root string) func(string) (DevNode, error) {
	return func(path string) (DevNode, error) {
		if path == filepath.Join(root, "1", "root", "dev", "nvidia0") {
			return DevNode{CharDev: true, Major: 195, DevMinor: 0xece, Inode: 19}, nil
		}
		return gpuStat(path)
	}
}

func TestScanProcSlurmNoBudgetIsUnread(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: jobCgroup("7", "0")})
	setMaps(t, root, "100", nvMap)
	res := slurmScan(t, root, ScanOptions{Budget: -1})
	if res.Unreadable != 1 || res.Skipped != 1 || res.UnreadableJobs["7"] != 1 {
		t.Errorf("scan = %+v", res)
	}
}

// A job with many processes must not take the time of another.
func TestScanProcSharesTimeBetweenJobs(t *testing.T) {
	fds, cgs := map[int][]string{}, map[int]string{}
	for pid := 1000; pid < 1200; pid++ {
		fds[pid], cgs[pid] = []string{}, jobCgroup("1", "0")
	}
	fds[2000], cgs[2000] = []string{}, jobCgroup("2", "0")
	root := fakeProc(t, fds, cgs)
	setMaps(t, root, "2000", nvMap)
	for pid := 1000; pid < 1200; pid++ {
		setMaps(t, root, fmt.Sprint(pid), "00400000-00401000 r-xp 00000000 08:01 1 /usr/bin/x\n")
	}
	now := time.Unix(0, 0)
	res := slurmScan(t, root, ScanOptions{
		Budget: 100 * time.Millisecond,
		Now:    func() time.Time { return now },
		Stat:   nodeStat(root),
		Open: func(p string) (io.ReadCloser, error) {
			now = now.Add(time.Millisecond)
			return os.Open(p)
		},
	})
	if res.UnreadableJobs["1"] == 0 || res.UnreadableJobs["2"] != 0 || len(res.Hits) != 1 || res.Hits[0].SlurmJob != "2" {
		t.Errorf("jobs %v, hits %+v", res.UnreadableJobs, res.Hits)
	}
}

// A name that is too long leaves the process unread, but what is known of it
// is still written.
func TestScanProcSlurmLongNameKeepsJobAndMinors(t *testing.T) {
	long := "/tmp/" + strings.Repeat("g", 300)
	root := fakeProc(t, map[int][]string{100: {long}}, map[int]string{100: jobCgroup("7", "0")})
	stat := statByTarget(map[string]DevNode{long: {CharDev: true, Major: 195, Minor: 1}})
	res := slurmScan(t, root, ScanOptions{Stat: stat})
	if res.Unreadable != 1 || res.UnreadableJobs["7"] != 1 || len(res.Hits) != 1 {
		t.Fatalf("scan = %+v", res)
	}
	if h := res.Hits[0]; h.SlurmJob != "7" || !slices.Equal(h.GPUMinors, []int{1}) || len(h.Devices) != 1 || len(h.Devices[0]) != maxDeviceLen {
		t.Errorf("hit = %+v", h)
	}
}

func TestScanProcSlurmStartTime(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/nvidia0"}}, map[int]string{100: jobCgroup("7", "0")})
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A name in stat may hold spaces and parentheses.
	write("100/stat", "100 (a ) b) S"+strings.Repeat(" 0", 18)+" 250 0\n")
	write("stat", "cpu 1 2 3\nintr "+strings.Repeat("0 ", 20000)+"\nbtime 1000\nprocesses 5\n")
	res := slurmScan(t, root, ScanOptions{})
	want := time.Unix(1002, 500e6)
	if len(res.Hits) != 1 || res.Hits[0].Start == nil || !res.Hits[0].Start.Equal(want) {
		t.Errorf("hits = %+v, want start %v", res.Hits, want)
	}
	for name, content := range map[string]string{
		"100/stat": "100 (x) S 0\n",
		"stat":     "btime 99999999999999999\n",
	} {
		write(name, content)
		if res := slurmScan(t, root, ScanOptions{}); len(res.Hits) != 1 || res.Hits[0].Start != nil {
			t.Errorf("bad %s: hits = %+v", name, res.Hits)
		}
	}
}

func TestParseSlurmStepAndReason(t *testing.T) {
	for _, c := range []struct{ cgroup, job, step, reason string }{
		{jobCgroup("7", "0"), "7", "0", ""},
		{"5:freezer:/slurm/uid_1000/job_7/step_batch\n", "7", "batch", ""},
		{"5:freezer:/slurm_n1/uid_1000/job_7/step_0/task_0\n", "7", "0", ""},
		{"5:freezer:/slurm/uid_1000/job_7\n", "7", "", ""},
		{"0::/system.slice/slurmstepd.scope/job_7/step_x\n", "7", "", ""},
		{"5:freezer:/slurm/uid_1/job_7/step_0\n4:memory:/slurm/uid_1/job_7/step_1\n", "7", "", ""},
		{"5:freezer:/slurm/uid_1/job_7\n4:memory:/slurm/uid_1/job_8\n", "", "", slurmConflict},
		{"0::/user.slice/x/slurmstepd.scope/job_7/step_0\n", "", "", slurmLayout},
		{"0::/system.slice/slurmd.service\n", "", "", ""},
		{"0::/system.slice/sshd.service\n", "", "", ""},
	} {
		job, step, reason := parseSlurm(c.cgroup)
		if job != c.job || step != c.step || reason != c.reason {
			t.Errorf("%q: got %q %q %q", c.cgroup, job, step, reason)
		}
	}
}

func slurmAgent(t *testing.T, root string, slurm bool, opt ScanOptions) []Record {
	t.Helper()
	var out bytes.Buffer
	a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root, Out: &out, SlurmNode: slurm,
		Now: func() time.Time { return time.Unix(1000, 0) }})
	a.scan = opt
	if err := a.Run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadAll(&out)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func TestAgentRecordsUnreadableSlurmJobs(t *testing.T) {
	fds, cgs := map[int][]string{}, map[int]string{}
	var refused []string
	for i := range maxJobStates + 3 {
		pid := 1000 + i
		fds[pid], cgs[pid] = []string{}, jobCgroup(fmt.Sprint(100+i), "0")
		refused = append(refused, fmt.Sprint(pid))
	}
	root := fakeProc(t, fds, cgs)
	opt := ScanOptions{OpenDir: denied(openDir, 1, syscall.EACCES, refused...)}

	st := states(slurmAgent(t, root, true, opt))
	if len(st) != 1+maxJobStates {
		t.Fatalf("%d state records", len(st))
	}
	if n := st[0]; n.SlurmJob != "" || n.UnreadableProcesses != maxJobStates+3 || n.UnreadableJobsOmitted != 3 {
		t.Errorf("node record = %+v", n)
	}
	if j := st[1]; j.SlurmJob != "100" || j.UnreadableProcesses != 1 || j.State != StateError || j.UnreadableJobsOmitted != 0 {
		t.Errorf("job record = %+v", j)
	}

	// Without the flag there is the record of the node only, as before.
	st = states(slurmAgent(t, root, false, opt))
	if len(st) != 1 || st[0].UnreadableJobsOmitted != 0 {
		t.Errorf("without the flag: %+v", st)
	}
}

func TestAgentSlurmFieldsOnlyWithTheFlag(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/nvidia0"}, 200: {}}, map[int]string{100: jobCgroup("7", "0"), 200: jobCgroup("8", "0")})
	setMaps(t, root, "200", nvMap)
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("btime 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "100", "stat"), []byte("100 (x) S"+strings.Repeat(" 0", 19)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	line := func(recs []Record) (out []string) {
		for _, r := range recs {
			if r.Type == TypeGPUProcess {
				b, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, string(b))
			}
		}
		return out
	}
	with := line(slurmAgent(t, root, true, ScanOptions{Stat: gpuStat}))
	if len(with) != 2 || !strings.Contains(with[0], `"slurmStep":"0"`) || !strings.Contains(with[0], `"processStartTime":"1970-01-01T00:00:01Z"`) || !strings.Contains(with[0], `"readTime":`) {
		t.Errorf("with the flag: %v", with)
	}
	// Job 8 holds its GPU in a mapping only, which was not looked at before.
	without := line(slurmAgent(t, root, false, ScanOptions{Stat: gpuStat}))
	if len(without) != 1 || strings.Contains(without[0], "slurmStep") || strings.Contains(without[0], "processStartTime") || strings.Contains(without[0], "readTime") {
		t.Errorf("without the flag: %v", without)
	}
}

// Only the processes of Slurm jobs have their maps matched against the node's
// device files. And the node's own /dev keeps a place among the file systems
// that are looked in, whatever containers open first.
func TestScanProcMappedByOtherNameBounds(t *testing.T) {
	line := "7f0000000000-7f0000001000 rw-s 00000000 00:06 901 /tmp/al\n"
	pods, cgroups := map[int][]string{}, map[int]string{}
	for i := range 2 * maxNodeSystems {
		pods[100+i] = []string{"/dev/nvidia0"}
		cgroups[100+i] = jobCgroup("7", "0")
	}
	pods[300], cgroups[300] = []string{"/dev/nvidia0"}, "0::/kubepods/pod11111111-2222-3333-4444-555555555555/x\n"
	// A pod that holds nothing open is not taken to hold a GPU for a file.
	pods[301], cgroups[301] = nil, cgroups[300]
	root := fakeProc(t, pods, cgroups)
	setMaps(t, root, "301", line)
	setMaps(t, root, "300", line)
	setMaps(t, root, strconv.Itoa(100+2*maxNodeSystems-1), line)
	stat := func(path string) (DevNode, error) {
		if path == filepath.Join(root, "1", "root", "dev", "nvidia1") {
			return DevNode{CharDev: true, Major: 195, Minor: 1, DevMinor: 6, Inode: 901}, nil
		}
		rest, ok := strings.CutPrefix(path, root+"/")
		pid, err := strconv.Atoi(strings.SplitN(rest, "/", 2)[0])
		if !ok || err != nil || pid == 1 {
			return DevNode{}, os.ErrNotExist
		}
		// A /dev of its own for each.
		return DevNode{CharDev: true, Major: 195, DevMinor: uint32(pid), Inode: 5}, nil
	}
	res := slurmScan(t, root, ScanOptions{Stat: stat})
	for _, h := range res.Hits {
		want, devices := []int{0}, 1
		switch h.PID {
		case 100 + 2*maxNodeSystems - 1:
			want, devices = []int{0, 1}, 2
		case 300:
			// A pod's record says what it holds open, as before.
			want = nil
		}
		if !slices.Equal(h.GPUMinors, want) || len(h.Devices) != devices {
			t.Error(h.PID, h.GPUMinors, h.Devices)
		}
	}
	if len(res.Hits) != 2*maxNodeSystems+1 {
		t.Error(len(res.Hits))
	}
}

// Only a program of the node under /usr/bin, outside every job, is asked
// whether it is the file its path says, and only with --slurm-node.
func TestAgentExeVerified(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/nvidia0"}, 200: {"/dev/nvidia0"}, 300: {"/dev/nvidia0"}, 400: {"/dev/nvidia0"}},
		map[int]string{100: "0::/system.slice/a.service\n", 200: "0::/system.slice/b.service\n", 300: jobCgroup("7", "0"), 400: "0::/system.slice/c.service\n"})
	for pid, exe := range map[string]string{"100": "/usr/bin/nv-hostengine", "200": "/usr/bin/dcgm-exporter", "300": "/usr/bin/nv-hostengine", "400": "/opt/nv-hostengine"} {
		link := filepath.Join(root, pid, "exe")
		if err := os.RemoveAll(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, link); err != nil {
			t.Fatal(err)
		}
	}
	var asked []string
	opt := ScanOptions{Stat: gpuStat, SameFile: func(running, onDisk string) (bool, bool) {
		asked = append(asked, strings.TrimPrefix(onDisk, root))
		return strings.HasSuffix(onDisk, "nv-hostengine"), true
	}}
	verified := func(recs []Record) (out []int) {
		for _, r := range recs {
			if r.Type == TypeGPUProcess && r.ExeVerified {
				out = append(out, *r.PID)
			}
		}
		return out
	}
	if got := verified(slurmAgent(t, root, true, opt)); !slices.Equal(got, []int{100}) {
		t.Errorf("verified %v, asked %v", got, asked)
	}
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"/1/root/usr/bin/dcgm-exporter", "/1/root/usr/bin/nv-hostengine"}) {
		t.Errorf("asked %v", asked)
	}
	asked = nil
	if got := verified(slurmAgent(t, root, false, opt)); len(got) != 0 || len(asked) != 0 {
		t.Errorf("without the flag: %v, asked %v", got, asked)
	}
}

// A file that was looked at and differs is recorded apart from one that could
// not be looked at. An agent in a cgroup namespace of its own still tells the
// daemon's service and user.
func TestAgentExeCheckAndService(t *testing.T) {
	root := fakeProc(t, map[int][]string{1: {"/dev/null"}, 2: {"/dev/nvidia0"}},
		map[int]string{1: "0::/../../init.scope\n", 2: "0::/../../system.slice/nvidia-dcgm.service\n"})
	if err := os.MkdirAll(filepath.Join(root, "1", "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(initPIDNS, filepath.Join(root, "1", "ns", "pid")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "2", "status"), []byte("Uid:\t999\t999\t999\t999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "2", "stat"), []byte("2 (x) S"+strings.Repeat(" 0", 19)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "2", "exe")
	if err := os.RemoveAll(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/nv-hostengine", link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ same, checked, verified, mismatch bool }{
		{true, true, true, false}, {false, true, false, true}, {false, false, false, false},
	} {
		var got []Record
		for _, r := range slurmAgent(t, root, true, ScanOptions{Stat: gpuStat, SameFile: func(string, string) (bool, bool) { return c.same, c.checked }}) {
			if r.Type == TypeGPUProcess && *r.PID == 2 {
				got = append(got, r)
			}
		}
		if len(got) != 1 {
			t.Fatalf("%+v", got)
		}
		if r := got[0]; r.ExeVerified != c.verified || r.ExeMismatch != c.mismatch || r.UID == nil || *r.UID != 999 || r.SystemdUnit != "nvidia-dcgm.service" {
			t.Errorf("%+v: %+v", c, r)
		}
	}
}
