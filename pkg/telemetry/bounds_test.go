// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const uidB = "aaaaaaaa-0000-4111-8222-333344445555"

func otherPod() string {
	return strings.ReplaceAll(podCgroup("cri-containerd"), "3f2a1b4c", "aaaaaaaa")
}

// clock moves only when a call that is wrapped by it is made.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func (c *clock) slow(d time.Duration) func(string) (string, error) {
	return func(p string) (string, error) {
		c.t = c.t.Add(d)
		return os.Readlink(p)
	}
}

func many(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "/dev/null"
	}
	return out
}

// The deadline is checked between the links of one process, and a pod that
// takes its whole share leaves the other pods theirs, whoever goes first.
func TestScanProcDeadlineInsideTheFiles(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: many(500), 200: append(many(20), "/dev/nvidia0")},
		map[int]string{100: podCgroup("cri-containerd"), 200: otherPod()})
	for turn := range 3 {
		c := &clock{time.Unix(0, 0)}
		reads := 0
		res, err := ScanProcWith(root, ScanOptions{Turn: turn, Now: c.now, FilesBudget: 100 * time.Millisecond,
			Readlink: func(p string) (string, error) { reads++; return c.slow(time.Millisecond)(p) }})
		if err != nil {
			t.Fatal(err)
		}
		if reads > 120 || res.Skipped != 1 || res.UnreadablePods[blindUID] != 1 || res.UnreadablePods[uidB] != 0 ||
			len(res.Hits) != 1 || res.Hits[0].PID != 200 {
			t.Errorf("turn %d: %d reads, %+v", turn, reads, res)
		}
	}
}

// A process cut off in its share is read again with what the others left.
func TestScanProcSharesWhatIsLeft(t *testing.T) {
	cg := map[int]string{100: podCgroup("cri-containerd")}
	fds := map[int][]string{100: many(60)}
	for i := range 9 {
		pid := 200 + i
		fds[pid] = []string{"/dev/null"}
		cg[pid] = strings.ReplaceAll(otherPod(), "aaaaaaaa", fmt.Sprintf("bbbbbbb%d", i))
	}
	c := &clock{time.Unix(0, 0)}
	res, err := ScanProcWith(fakeProc(t, fds, cg), ScanOptions{Now: c.now, FilesBudget: 200 * time.Millisecond,
		Readlink: c.slow(time.Millisecond)})
	if err != nil || res.Unreadable != 0 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

// endless is a maps file that, for a test, never ends.
type endless struct {
	line  string
	c     *clock
	lines *int
}

func (e endless) Read(p []byte) (int, error) {
	e.c.t = e.c.t.Add(time.Millisecond)
	*e.lines++
	if *e.lines > 1000 {
		return 0, io.EOF
	}
	return copy(p, e.line), nil
}
func (e endless) Close() error { return nil }

func TestScanProcDeadlineInsideMaps(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
	c, lines := &clock{time.Unix(0, 0)}, 0
	res, err := ScanProcWith(root, ScanOptions{Now: c.now, Budget: 50 * time.Millisecond,
		Open: func(string) (io.ReadCloser, error) {
			return endless{"7f00-7f01 rw-p 00000000 00:00 0\n", c, &lines}, nil
		}})
	if err != nil || res.Skipped != 1 || res.Unreadable != 1 || lines > 200 {
		t.Errorf("%d reads, %+v, %v", lines, res, err)
	}
}

// What is kept of one process is bounded, and a cut is said. The GPU's own
// name is not crowded out.
func TestScanProcBoundsWhatItKeeps(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
	const at = "7a-7b rw-s 00000000 00:ece 19 "
	for name, content := range map[string]string{
		"many names": func() string {
			var b strings.Builder
			for i := range 5000 {
				fmt.Fprintf(&b, "%s/dev/nvidia-junk%d\n", at, i)
			}
			return b.String() + at + "/dev/nvidia3\n"
		}(),
		"a long name": at + "/dev/nvidia-" + strings.Repeat("x", 4000) + "\n" + at + "/dev/nvidia3\n",
		"a long line": at + "/dev/nvidia-" + strings.Repeat("x", 70000) + "\n" + at + "/dev/nvidia3\n",
	} {
		setMaps(t, root, "100", content)
		res, err := ScanProc(root)
		if err != nil || len(res.Hits) != 1 || res.Unreadable != 1 || res.Skipped != 0 {
			t.Fatalf("%s: %+v, %v", name, res, err)
		}
		devs := res.Hits[0].Devices
		if len(devs) > 2*maxDevices || !slices.Contains(devs, "/dev/nvidia3") || len(strings.Join(devs, "")) > 2*maxDevices*maxDeviceLen {
			t.Errorf("%s: %d devices", name, len(devs))
		}
	}
	// A long line that names no device is nothing to miss.
	setMaps(t, root, "100", at+"/tmp/"+strings.Repeat("y", 70000)+"\n"+at+"/dev/nvidia3\n")
	res, err := ScanProc(root)
	if err != nil || res.Unreadable != 0 || len(res.Hits) != 1 {
		t.Errorf("long path: %+v, %v", res, err)
	}
}

func TestScanProcLooksCloserWithOnlyAControlDevice(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/nvidiactl"}}, map[int]string{100: podCgroup("cri-containerd")})
	thread(t, root, 100, 101, "/dev/nvidia0")
	res, err := ScanProcWith(root, ScanOptions{Stat: statByTarget(map[string]DevNode{
		"/dev/nvidiactl": {CharDev: true, Major: 195, Minor: 255}, "/dev/nvidia0": {CharDev: true, Major: 195}})})
	if err != nil || len(res.Hits) != 1 || !slices.Equal(res.Hits[0].Devices, []string{"/dev/nvidia0", "/dev/nvidiactl"}) {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

// A pod cgroup without a UID is still a pod's.
func TestScanProcLooksCloserAtAPodWithoutUID(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: "0::/kubepods/burstable/x\n"})
	setMaps(t, root, "100", nvMap)
	res, err := ScanProc(root)
	if err != nil || len(res.Hits) != 1 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

// The cgroupfs driver on cgroup v2: the agent's own cgroup namespace leaves
// the word kubepods out of the path of another pod.
func TestParseCgroupRelative(t *testing.T) {
	const own, victim = "3f2a1b4c-0000-4111-8222-333344445555", uidB
	id := strings.Repeat("cd", 32)
	for path, want := range map[string]string{
		"/../../pod" + own + "/" + id:                   own,
		"/../../../pod" + own + "/" + id:                own,
		"/../../../besteffort/pod" + own + "/" + id:     own,
		"/../../burstable/pod" + own:                    own,
		"/../../pod" + own + "/" + id + "/pod" + victim: own,
		// Not where the kubelet puts pods.
		"/pod" + victim:                        "",
		"/../../../../user.slice/pod" + victim: "",
		"/../x/pod" + victim:                   "",
		"/../pod" + victim + "-suffix":         "",
		"/../../podnot-a-uid":                  "",
		"/../" + id:                            "",
	} {
		uid, ctr := ParseCgroup("0::" + path + "\n")
		if uid != want || (want != "" && strings.Contains(path, id) && ctr != id) {
			t.Errorf("%s: uid %q, container %q", path, uid, ctr)
		}
	}
	root := fakeProc(t, map[int][]string{100: {"/dev/nvidia0"}}, map[int]string{100: "0::/../../pod" + own + "/" + id + "\n"})
	res, err := ScanProc(root)
	if err != nil || len(res.Hits) != 1 || res.Hits[0].Cgroup != CgroupKubepods || res.Hits[0].PodUID != own {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

// handOff is a task directory whose one busy thread exits before it can be
// read, and is followed by the next, for the first n listings.
func handOff(t *testing.T, root string, n int) func(string) (Dir, error) {
	listed := 0
	task := filepath.Join(root, "100", "task")
	return func(p string) (Dir, error) {
		if p == task && listed > 0 {
			old, next := 100+listed, 101+listed
			if listed <= n {
				thread(t, root, 100, next, "/dev/nvidia0")
				if err := os.RemoveAll(filepath.Join(task, fmt.Sprint(old))); err != nil {
					t.Fatal(err)
				}
			}
		}
		if p == task {
			listed++
		}
		return openDir(p)
	}
}

func TestScanProcThreadsThatHandOn(t *testing.T) {
	for name, tc := range map[string]struct{ handOffs, unread int }{
		"once, caught on the second listing": {1, 0},
		"faster than it can be read":         {50, 1},
	} {
		root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
		thread(t, root, 100, 101)
		// The thread listed first is gone when its files are read.
		gone := func(p string) (Dir, error) { return nil, &os.PathError{Op: "open", Path: p, Err: os.ErrNotExist} }
		inner := handOff(t, root, tc.handOffs)
		last := 0
		res, err := ScanProcWith(root, ScanOptions{Stat: nvStat, SameFiles: func(int, int) bool { return false },
			OpenDir: func(p string) (Dir, error) {
				var tid int
				if _, err := fmt.Sscanf(strings.TrimPrefix(p, root), "/100/task/%d/fd", &tid); err == nil && tid != 100 {
					last++
					if last <= tc.handOffs {
						return gone(p)
					}
				}
				return inner(p)
			}})
		if err != nil || res.Unreadable != tc.unread || res.Skipped != 0 {
			t.Errorf("%s: %+v, %v", name, res, err)
		}
		if tc.unread == 0 && len(res.Hits) != 1 {
			t.Errorf("%s: the successor was not seen: %+v", name, res)
		}
	}
}

// A thread with an empty table of its own that stays is not lost.
func TestScanProcThreadWithNoFiles(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}}, map[int]string{100: podCgroup("cri-containerd")})
	thread(t, root, 100, 101)
	res, err := ScanProcWith(root, ScanOptions{SameFiles: func(int, int) bool { return false }})
	if err != nil || res.Unreadable != 0 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

// A thread started while the others are read is read too, though none was
// lost.
func TestScanProcThreadStartedDuringTheReading(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
	thread(t, root, 100, 101, "/dev/null")
	listed := 0
	res, err := ScanProcWith(root, ScanOptions{Stat: nvStat, SameFiles: func(int, int) bool { return false },
		OpenDir: func(p string) (Dir, error) {
			if p == filepath.Join(root, "100", "task") {
				// The first listing only counts them.
				if listed++; listed == 3 {
					thread(t, root, 100, 102, "/dev/nvidia0")
				}
			}
			return openDir(p)
		}})
	if err != nil || len(res.Hits) != 1 || res.Unreadable != 0 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

// Another pod goes first each round.
func TestScanProcTurn(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}, 200: {"/dev/null"}},
		map[int]string{100: podCgroup("cri-containerd"), 200: otherPod()})
	for turn, want := range []string{"100", "200", "100"} {
		var first string
		_, err := ScanProcWith(root, ScanOptions{Turn: turn, Readlink: func(p string) (string, error) {
			if first == "" {
				first = strings.Split(strings.TrimPrefix(p, root+"/"), "/")[0]
			}
			return os.Readlink(p)
		}})
		if err != nil || first != want {
			t.Errorf("turn %d began with %s, %v", turn, first, err)
		}
	}
}

// A program that starts threads all the time shares one table, so it is read.
func TestScanProcNewThreadsOfAnOrdinaryProgram(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}}, map[int]string{100: podCgroup("cri-containerd")})
	next := 101
	res, err := ScanProcWith(root, ScanOptions{SameFiles: func(int, int) bool { return true },
		OpenDir: func(p string) (Dir, error) {
			if filepath.Base(p) == "task" {
				thread(t, root, 100, next)
				next++
			}
			return openDir(p)
		}})
	if err != nil || res.Unreadable != 0 {
		t.Errorf("scan = %+v, %v", res, err)
	}
}

func TestAgentNamesTheUnreadPod(t *testing.T) {
	root := fakeProc(t, map[int][]string{200: {}}, map[int]string{200: "0::/kubepods/besteffort/pod11111111-1111-4111-8111-111111111111/x\n"})
	pods := filepath.Join(t.TempDir(), "pods.json")
	list := `{"items":[{"metadata":{"uid":"11111111-1111-4111-8111-111111111111","name":"web","namespace":"team-a"},"spec":{"containers":[{}]},"status":{"phase":"Running"}}]}`
	if err := os.WriteFile(pods, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}
	a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root, Pods: FilePods(pods)})
	a.scan = ScanOptions{Budget: -1}
	recs, err := a.Collect(context.Background())
	st := states(recs)
	if err != nil || len(st) != 2 || st[1].Namespace != "team-a" || st[1].Pod != "web" {
		t.Errorf("state records = %+v, %v", st, err)
	}
}

// watched records how much each call for directory entries asked for.
type watched struct {
	Dir
	asked *[]int
}

func (w watched) ReadDir(n int) ([]os.DirEntry, error) {
	*w.asked = append(*w.asked, n)
	return w.Dir.ReadDir(n)
}

// A directory is read in batches. All at once, a process with very many
// descriptors would take the agent's memory.
func TestScanProcReadsDirectoriesInBatches(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: many(1000)}, map[int]string{100: podCgroup("cri-containerd")})
	for tid := 101; tid < 700; tid++ {
		thread(t, root, 100, tid)
	}
	asked := map[string]*[]int{}
	res, err := ScanProcWith(root, ScanOptions{SameFiles: func(int, int) bool { return true },
		OpenDir: func(p string) (Dir, error) {
			d, err := openDir(p)
			if err != nil {
				return nil, err
			}
			name := filepath.Base(p)
			if asked[name] == nil {
				asked[name] = new([]int)
			}
			return watched{d, asked[name]}, nil
		}})
	if err != nil || res.Unreadable != 0 {
		t.Fatalf("scan = %+v, %v", res, err)
	}
	for _, name := range []string{"fd", "task"} {
		calls := asked[name]
		if calls == nil || len(*calls) < 3 {
			t.Fatalf("%s was not read in batches: %v", name, calls)
		}
		for _, n := range *calls {
			if n <= 0 || n > 1024 {
				t.Fatalf("%s: asked for %d entries at once", name, n)
			}
		}
	}
}

// The agent gives another pod the first turn in each round.
func TestAgentTurnsBetweenRounds(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {"/dev/null"}, 200: {"/dev/null"}},
		map[int]string{100: podCgroup("cri-containerd"), 200: otherPod()})
	a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root})
	var first []string
	round := ""
	a.scan = ScanOptions{Readlink: func(p string) (string, error) {
		if round == "" {
			round = strings.Split(strings.TrimPrefix(p, root+"/"), "/")[0]
		}
		return os.Readlink(p)
	}}
	for range 3 {
		round = ""
		if _, err := a.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
		first = append(first, round)
	}
	if !slices.Equal(first, []string{"100", "200", "100"}) {
		t.Errorf("rounds began with %v", first)
	}
}

// The deadline is checked between the threads of one process.
func TestScanProcDeadlineInsideTheThreads(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: podCgroup("cri-containerd")})
	for tid := 101; tid < 600; tid++ {
		thread(t, root, 100, tid)
	}
	c, asked := &clock{time.Unix(0, 0)}, 0
	res, err := ScanProcWith(root, ScanOptions{Now: c.now, Budget: 50 * time.Millisecond,
		SameFiles: func(int, int) bool { asked++; c.t = c.t.Add(time.Millisecond); return true }})
	if err != nil || res.Skipped != 1 || res.Unreadable != 1 || asked > 120 {
		t.Errorf("%d threads compared, %+v, %v", asked, res, err)
	}
}

// The first device name of a process is kept when the room for names is used
// up, so that a holder never goes without one.
func TestKeepTheFirstName(t *testing.T) {
	s := &scanner{names: maxNames}
	p := &process{}
	s.keep(p, "/dev/nvidia0", true)
	s.keep(p, "/dev/nvidia1", true)
	if len(p.seen) != 1 || !p.seen["/dev/nvidia0"] || !p.blind {
		t.Errorf("kept %v, blind %v", p.seen, p.blind)
	}
}

// A kubepods name made below another unit is not a pod, and a name below a
// pod does not replace it.
func TestParseCgroupNested(t *testing.T) {
	const fake = "kubepods-pod11111111_2222_3333_4444_555555555555.slice"
	for _, path := range []string{
		"/system.slice/slurmstepd.scope/job_5/step_0/user/task_0/" + fake,
		"/system.slice/docker-abc.scope/" + fake,
		"/machine.slice/libpod-abc.scope/" + fake,
		"/system.slice/x.service/" + fake,
		"/user.slice/user-1.slice/" + fake,
		"/../../user.slice/" + fake,
		"/kubepods.slice/kubepods-pod0123456789abcdef0123456789abcdef.slice/cri-containerd-x.scope/" + fake,
	} {
		if uid, _ := ParseCgroup("0::" + path + "\n"); uid != "" {
			t.Errorf("%s: pod %s", path, uid)
		}
	}
	// Where kind puts its pods.
	kind := "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice/cri-containerd-x.scope"
	if uid, _ := ParseCgroup("0::" + kind + "\n"); uid != "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
		t.Errorf("kind pod: %s", uid)
	}
	real := "/kubepods.slice/kubepods-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice/cri-containerd-x.scope/" + fake
	if uid, _ := ParseCgroup("0::" + real + "\n"); uid != "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
		t.Errorf("real pod: %s", uid)
	}
	const id = "0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0"
	for _, unit := range []string{"k3s", "k3s-agent", "rke2-agent", "rke2-server"} {
		for _, rest := range []string{"kubepods-burstable-pod" + id + ".slice:cri-containerd:abc", "kubepods/burstable/pod0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/abc"} {
			path := "/system.slice/" + unit + ".service/" + rest
			if uid, _ := ParseCgroup("0::" + path + "\n"); uid != "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
				t.Errorf("%s: %q", path, uid)
			}
		}
	}
	real = "/system.slice/containerd.service/kubepods-pod0f1e2d3c_4b5a_6978_8796_a5b4c3d2e1f0.slice:cri-containerd:abc"
	if uid, _ := ParseCgroup("0::" + real + "\n"); uid != "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0" {
		t.Errorf("pod below containerd.service: %s", uid)
	}
}

// The scanner keeps a nested kubepods name as an unknown pod, and does not let
// one made inside a Slurm job take the job away.
func TestScanProcNestedKubepods(t *testing.T) {
	const fake = "kubepods-pod11111111_2222_3333_4444_555555555555.slice"
	for path, want := range map[string][2]string{
		"/system.slice/docker-abc.scope/kubelet.slice/kubelet-kubepods.slice/kubelet-" + fake + "/x": {CgroupUnjudged, ""},
		"/system.slice/slurmstepd.scope/job_5/step_0/user/task_0/" + fake:                            {CgroupHost, "5"},
	} {
		root := fakeProc(t, map[int][]string{100: {"/dev/nvidia0"}}, map[int]string{100: "0::" + path + "\n"})
		res, err := ScanProcWith(root, ScanOptions{Stat: statByTarget(map[string]DevNode{"/dev/nvidia0": {CharDev: true, Major: 195}})})
		if err != nil || len(res.Hits) != 1 {
			t.Fatalf("%s: %+v, %v", path, res, err)
		}
		if h := res.Hits[0]; h.PodUID != "" || [2]string{h.Cgroup, h.SlurmJob} != want {
			t.Errorf("%s: cgroup %q, job %q, pod %q", path, h.Cgroup, h.SlurmJob, h.PodUID)
		}
	}
}

// Every place that reads a cgroup agrees on a name outside a kubelet's place.
func TestPodCgroupKinds(t *testing.T) {
	const fake = "kubepods-pod11111111_2222_3333_4444_555555555555.slice"
	for path, want := range map[string]string{
		"/system.slice/docker-abc.scope/" + fake:   CgroupUnjudged,
		"/system.slice/containerd.service/" + fake: CgroupUnjudged,
		"/docker/abc/kubepods/besteffort/pod1":     CgroupUnjudged,
		"/user.slice/user-1.slice/x.scope/" + fake: "",
		"/../../user.slice/" + fake:                "",
		// A user.slice that a container made hides nothing.
		"/system.slice/docker-abc.scope/user.slice/" + fake: CgroupUnjudged,
		"/docker/abc/user.slice/" + fake:                    CgroupUnjudged,
		"/custom.slice/custom-kubepods.slice/x":             CgroupKubepods,
		"/kubelet.slice/kubelet-kubepods.slice/x":           CgroupKubepods,
		"/system.slice/k3s.service/kubepods/x":              CgroupKubepods,
		"/system.slice/sshd.service":                        "",
	} {
		if _, _, kind := PodCgroup("0::" + path + "\n"); kind != want {
			t.Errorf("%s: %q, want %q", path, kind, want)
		}
		root := fakeProc(t, map[int][]string{100: {"/dev/nvidia0"}}, map[int]string{100: "0::" + path + "\n"})
		res, err := ScanProcWith(root, ScanOptions{Stat: statByTarget(map[string]DevNode{"/dev/nvidia0": {CharDev: true, Major: 195}})})
		if err != nil || len(res.Hits) != 1 {
			t.Fatalf("%s: %+v, %v", path, res, err)
		}
		if want == "" {
			want = CgroupHost
		}
		if got := res.Hits[0].Cgroup; got != want {
			t.Errorf("%s: scanner says %q, want %q", path, got, want)
		}
	}
}

// A process whose cgroup is not judged may be a pod's, so it gets the closer
// look at threads and maps that a pod gets.
func TestScanProcLooksCloserAtAnUnjudgedCgroup(t *testing.T) {
	root := fakeProc(t, map[int][]string{100: {}}, map[int]string{100: "0::/system.slice/docker-abc.scope/kubepods/x\n"})
	setMaps(t, root, "100", nvMap)
	res, err := ScanProc(root)
	if err != nil || len(res.Hits) != 1 || res.Hits[0].Cgroup != CgroupUnjudged {
		t.Errorf("scan = %+v, %v", res, err)
	}
}
