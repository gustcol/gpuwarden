// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
)

// node is a fake root with /proc, /sys, /dev and /etc under a temp folder.
type node struct {
	t      *testing.T
	root   string
	owners map[string]uint32
	groups map[string]uint32
}

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{t: t, root: t.TempDir(), owners: map[string]uint32{}, groups: map[string]uint32{}}
	for _, d := range []string{"dev/shm", "proc/1/net", "sys/fs/cgroup", "proc/sysvipc"} {
		n.mkdir(d)
	}
	n.proc(1, 0, "systemd", "0::/init.scope")
	n.cpu("AuthenticAMD", "svm")
	n.mkdir("sys/module")
	n.file("proc/cmdline", "root=/dev/sda1\n", 0o444)
	n.file("proc/stat", "cpu 1\nbtime 1\n", 0o444)
	n.file("proc/1/net/tcp", tcpHeader, 0o444)
	n.file("proc/1/net/tcp6", tcpHeader, 0o444)
	n.file("proc/sysvipc/shm", "       key      shmid perms   size  cpid  lpid nattch   uid   gid\n", 0o444)
	return n
}

const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func (n *node) path(p string) string { return filepath.Join(n.root, p) }

func (n *node) mkdir(p string) {
	n.t.Helper()
	if err := os.MkdirAll(n.path(p), 0o755); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) file(p, content string, mode fs.FileMode) {
	n.t.Helper()
	n.mkdir(filepath.Dir(p))
	if err := os.Remove(n.path(p)); err != nil && !os.IsNotExist(err) {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(n.path(p), []byte(content), 0o600); err != nil {
		n.t.Fatal(err)
	}
	if err := os.Chmod(n.path(p), mode); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) link(p, target string) {
	n.t.Helper()
	n.mkdir(filepath.Dir(p))
	if err := os.Symlink(target, n.path(p)); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) proc(pid, uid int, comm, cgroup string, fds ...string) {
	n.t.Helper()
	dir := "proc/" + strconv.Itoa(pid)
	n.status(pid, uid, comm, "S (sleeping)", 1)
	n.file(dir+"/stat", strconv.Itoa(pid)+" ("+comm+") S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 500 0 0\n", 0o444)
	n.file(dir+"/comm", comm+"\n", 0o444)
	n.file(dir+"/cgroup", cgroup+"\n", 0o444)
	n.relink(dir+"/exe", "/usr/sbin/"+comm)
	n.relink(dir+"/ns/pid", "pid:[1]")
	n.relink(dir+"/ns/mnt", "mnt:[1]")
	n.file(dir+"/maps", "7f0000000000-7f0000001000 r-xp 00000000 08:01 9 /usr/lib/libc.so\n", 0o444)
	n.mkdir(dir + "/fd")
	for i, target := range fds {
		n.link(dir+"/fd/"+strconv.Itoa(i), target)
	}
}

func (n *node) status(pid, uid int, comm, state string, threads int) {
	n.t.Helper()
	u := strconv.Itoa(uid)
	n.file("proc/"+strconv.Itoa(pid)+"/status", "Name:\t"+comm+"\nState:\t"+state+"\nUid:\t"+u+"\t"+u+"\t"+u+"\t"+u+
		"\nThreads:\t"+strconv.Itoa(threads)+"\n", 0o444)
}

func (n *node) relink(p, target string) {
	n.t.Helper()
	if err := os.Remove(n.path(p)); err != nil && !os.IsNotExist(err) {
		n.t.Fatal(err)
	}
	n.link(p, target)
}

// slurm makes the tree a Slurm compute node with slurmd running.
func (n *node) slurm(cgroupConf, taskPlugin string) {
	n.proc(10, 0, "slurmd", "0::/system.slice/slurmd.service")
	n.file("etc/slurm/slurm.conf", "ClusterName=lab\nTaskPlugin="+taskPlugin+"\n", 0o644)
	n.file("etc/slurm/cgroup.conf", cgroupConf, 0o644)
}

// job adds a running job with one user process.
func (n *node) job(id, uid, pid int) {
	cg := "/system.slice/slurmstepd.scope/job_" + strconv.Itoa(id)
	n.mkdir("sys/fs/cgroup" + cg)
	n.proc(pid, 0, "slurmstepd", "0::"+cg+"/step_0/slurm")
	n.proc(pid+1, uid, "train", "0::"+cg+"/step_0/user/task_0")
}

func (n *node) shm(name string, uid uint32) {
	n.file("dev/shm/"+name, "x", 0o600)
	n.owners[n.path("dev/shm/"+name)] = uid
}

func (n *node) options() Options {
	return Options{Root: n.root, Timeout: 10 * time.Second, MinUID: 1000,
		statEntry: func(path string) (fileStat, error) {
			st, err := statPortable(path, false)
			st.uid, st.gid = n.owners[path], n.groups[path]
			return st, err
		},
		statOpen: func(f *os.File) (fileStat, error) {
			st, err := fromInfo(f.Stat())
			st.uid, st.gid = n.owners[f.Name()], n.groups[f.Name()]
			return st, err
		}}
}

func result(t *testing.T, rep Report, id string) Result {
	t.Helper()
	for _, r := range rep.Checks {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("no check %q in %+v", id, rep.Checks)
	return Result{}
}

func want(t *testing.T, rep Report, id string, state State) {
	t.Helper()
	if r := result(t, rep, id); r.State != state {
		t.Errorf("%s: state %s (%s), want %s", id, r.State, r.Message, state)
	}
}

func TestPlainHostIsOK(t *testing.T) {
	n := newNode(t)
	// A logged in user on a host without Slurm is not a leftover.
	n.proc(200, 1000, "bash", "0::/user.slice/user-1000.slice")
	n.shm("app", 1000)
	rep := Run(n.options())
	if rep.State != OK {
		t.Fatalf("state %s: %+v", rep.State, rep.Checks)
	}
	for _, r := range rep.Checks {
		if r.State != OK && r.State != NotApplicable {
			t.Errorf("%s: %s %s", r.ID, r.State, r.Message)
		}
	}
}

func TestMissingRootIsUnknown(t *testing.T) {
	rep := Run(Options{Root: filepath.Join(t.TempDir(), "nope")})
	if rep.State != Unknown {
		t.Fatalf("state %s", rep.State)
	}
	for _, r := range rep.Checks {
		if r.State == OK {
			t.Errorf("%s is ok with nothing to read", r.ID)
		}
	}
}

func TestDeviceModes(t *testing.T) {
	n := newNode(t)
	// Normal modes: the GPU and verbs files are open to all by design.
	n.file("dev/nvidia0", "", 0o666)
	n.file("dev/infiniband/uverbs0", "", 0o666)
	n.file("dev/infiniband/umad0", "", 0o600)
	n.file("dev/ipmi0", "", 0o600)
	n.file("dev/rshim0/boot", "", 0o600)
	rep := Run(n.options())
	want(t, rep, "bmc-device", OK)
	want(t, rep, "dpu-device", OK)
	want(t, rep, "ib-management-device", OK)

	n.file("dev/ipmi0", "", 0o666)
	n.file("dev/rshim0/boot", "", 0o606)
	n.file("dev/infiniband/issm0", "", 0o662)
	n.file("dev/nvidia-caps-imex-channels/channel0", "", 0o666)
	rep = Run(n.options())
	want(t, rep, "bmc-device", Critical)
	want(t, rep, "dpu-device", Critical)
	want(t, rep, "ib-management-device", Critical)
	want(t, rep, "imex-channel", Warning)
}

func TestSymlinkStaysInsideRoot(t *testing.T) {
	n := newNode(t)
	outside := filepath.Join(t.TempDir(), "params")
	if err := os.WriteFile(outside, []byte("RmProfilingAdminOnly: 1\nInitializeSystemMemoryAllocations: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	n.link("proc/driver/nvidia/params", outside)
	want(t, Run(n.options()), "driver-params", Unknown)
}

func TestDriverParams(t *testing.T) {
	for _, tc := range []struct {
		params string
		state  State
	}{
		{"RmProfilingAdminOnly: 1\nInitializeSystemMemoryAllocations: 1\n", OK},
		{"RmProfilingAdminOnly: 0\nInitializeSystemMemoryAllocations: 1\n", Warning},
		{"RmProfilingAdminOnly: 1\nInitializeSystemMemoryAllocations: 0\n", Warning},
		{"Mobile: 4294967295\n", Unknown},
	} {
		n := newNode(t)
		n.file("proc/driver/nvidia/params", tc.params, 0o444)
		want(t, Run(n.options()), "driver-params", tc.state)
	}
	n := newNode(t)
	want(t, Run(n.options()), "driver-params", NotApplicable)
	n.file("dev/nvidia0", "", 0o666)
	want(t, Run(n.options()), "driver-params", Unknown)
}

func TestMonitoringPorts(t *testing.T) {
	line := func(addr string, port int, st string) string {
		return "   0: " + addr + ":" + strings.ToUpper(strconv.FormatInt(int64(port)+0x10000, 16)[1:]) + " 00000000:0000 " + st + "\n"
	}
	n := newNode(t)
	n.file("proc/1/net/tcp", tcpHeader+line("0100007F", 5555, "0A")+line("00000000", 22, "0A")+line("00000000", 9400, "01"), 0o444)
	want(t, Run(n.options()), "monitoring-ports", OK)

	zero6 := strings.Repeat("0", 32)
	n.file("proc/1/net/tcp6", tcpHeader+line(zero6, 1778, "0A"), 0o444)
	rep := Run(n.options())
	want(t, rep, "monitoring-ports", Warning)
	if msg := result(t, rep, "monitoring-ports").Message; !strings.Contains(msg, "1778") {
		t.Errorf("message %q", msg)
	}

	if err := os.Remove(n.path("proc/1/net/tcp")); err != nil {
		t.Fatal(err)
	}
	n.file("proc/1/net/tcp6", tcpHeader, 0o444)
	want(t, Run(n.options()), "monitoring-ports", Unknown)
}

func TestFencing(t *testing.T) {
	for name, tc := range map[string]struct {
		cgroupConf, plugin string
		state              State
	}{
		"fenced":  {"ConstrainDevices=yes\n", "task/affinity,task/cgroup", OK},
		"case":    {"constraindevices = YES # on\n", "task/cgroup", OK},
		"off":     {"ConstrainDevices=no\n", "task/cgroup", Critical},
		"default": {"#ConstrainDevices=yes\n", "task/cgroup", Critical},
		"no task": {"ConstrainDevices=yes\n", "task/affinity", Critical},
		"short":   {"ConstrainDevices=yes\n", "affinity,cgroup", OK},
		"include": {"Include other.conf\n", "task/cgroup", Unknown},
		// The included file can change what is set before the line.
		"on, then include":  {"ConstrainDevices=yes\nInclude other.conf\n", "task/cgroup", Unknown},
		"off, then include": {"ConstrainDevices=no\nInclude other.conf\n", "task/cgroup", Unknown},
		"include, then on":  {"Include other.conf\nConstrainDevices=yes\n", "task/cgroup", OK},
		"include, then off": {"Include other.conf\nConstrainDevices=no\n", "task/cgroup", Critical},
	} {
		n := newNode(t)
		n.slurm(tc.cgroupConf, tc.plugin)
		n.file("dev/nvidia0", "", 0o666)
		if r := result(t, Run(n.options()), "gpu-fencing"); r.State != tc.state {
			t.Errorf("%s: %s %s, want %s", name, r.State, r.Message, tc.state)
		}
	}

	n := newNode(t)
	n.slurm("ConstrainDevices=no\n", "task/cgroup")
	want(t, Run(n.options()), "gpu-fencing", NotApplicable) // no GPU
	n.file("dev/nvidia0", "", 0o666)
	if err := os.Chmod(n.path("etc/slurm/cgroup.conf"), 0o666); err != nil {
		t.Fatal(err)
	}
	want(t, Run(n.options()), "gpu-fencing", Unknown) // any user can edit it
	if err := os.RemoveAll(n.path("etc/slurm")); err != nil {
		t.Fatal(err)
	}
	want(t, Run(n.options()), "gpu-fencing", Unknown)
}

// Included files that can be read and trusted are part of the configuration.
func TestFencingIncludes(t *testing.T) {
	const on, task = "ConstrainDevices=yes\n", "TaskPlugin=task/cgroup\n"
	for name, tc := range map[string]struct {
		slurm, cgroup string
		files         map[string]string
		state         State
	}{
		"nodes at the end of slurm.conf": {task + "Include nodes.conf\n", on, map[string]string{"etc/slurm/nodes.conf": "NodeName=a\n"}, OK},
		"absolute path":                  {task, "Include /opt/c.conf\n", map[string]string{"opt/c.conf": on}, OK},
		"the included file turns it off": {task, on + "Include c.conf\n", map[string]string{"etc/slurm/c.conf": "ConstrainDevices=no\n"}, Critical},
		"relative to slurm.conf":         {task, "Include sub/a.conf\n", map[string]string{"etc/slurm/sub/a.conf": "Include b.conf\n", "etc/slurm/b.conf": on}, OK},
		"cluster name":                   {"ClusterName=GPU\nInclude /opt/%c.conf\n", on, map[string]string{"opt/gpu.conf": task}, OK},
		"missing, before the setting":    {task, "Include gone.conf\n" + on, nil, OK},
		"missing, after the setting":     {task, on + "Include gone.conf\n", nil, Unknown},
		"loop":                           {task, on + "Include c.conf\n", map[string]string{"etc/slurm/c.conf": "Include c.conf\n"}, Unknown},
		"pattern":                        {task, on + "Include d/*.conf\n", nil, Unknown},
		"no cluster name":                {task, on + "Include %c.conf\n", nil, Unknown},
		"a folder":                       {task, on + "Include .\n", nil, Unknown},
		"tab after include":              {task, "Include\tc.conf\n", map[string]string{"etc/slurm/c.conf": on}, OK},
		"include with no name":           {task, on + "Include\n", nil, OK},
		// Slurm 26.11.1 refuses a file with one of these lines.
		"indented include":     {task, "  Include c.conf\n", map[string]string{"etc/slurm/c.conf": on}, Unknown},
		"words after the name": {task, on + "Include c.conf extra\n", map[string]string{"etc/slurm/c.conf": "#\n"}, Unknown},
		"two on one line":      {task, "Include c.conf Include d.conf\n" + on, nil, Unknown},
		"include with =":       {task, "Include=c.conf\n" + on, nil, Unknown},
		"indented, then more":  {"  Include c.conf\n" + task, on, map[string]string{"etc/slurm/c.conf": "#\n"}, Unknown},
	} {
		n := newNode(t)
		n.slurm(tc.cgroup, "task/cgroup")
		n.file("etc/slurm/slurm.conf", tc.slurm, 0o644)
		n.file("dev/nvidia0", "", 0o666)
		for p, data := range tc.files {
			n.file(p, data, 0o644)
		}
		if r := result(t, Run(n.options()), "gpu-fencing"); r.State != tc.state {
			t.Errorf("%s: %s %s, want %s", name, r.State, r.Message, tc.state)
		}
	}

	// A file that any user can change is not trusted.
	n := newNode(t)
	n.slurm(on+"Include c.conf\n", "task/cgroup")
	n.file("dev/nvidia0", "", 0o666)
	n.file("etc/slurm/c.conf", "#\n", 0o644)
	want(t, Run(n.options()), "gpu-fencing", OK)
	if err := os.Chmod(n.path("etc/slurm/c.conf"), 0o666); err != nil {
		t.Fatal(err)
	}
	want(t, Run(n.options()), "gpu-fencing", Unknown)
}

// Whoever can write a folder on the way to an included file can swap the file.
func TestFencingIncludeFolders(t *testing.T) {
	for name, mode := range map[string]os.FileMode{"writable": 0o777, "sticky": 0o777 | os.ModeSticky} {
		n := newNode(t)
		n.slurm("Include d/e/x.conf\n", "task/cgroup")
		n.file("dev/nvidia0", "", 0o666)
		n.file("etc/slurm/d/e/x.conf", "ConstrainDevices=yes\n", 0o644)
		want(t, Run(n.options()), "gpu-fencing", OK)
		if err := os.Chmod(n.path("etc/slurm/d"), mode); err != nil {
			t.Fatal(err)
		}
		if r := result(t, Run(n.options()), "gpu-fencing"); r.State != Unknown {
			t.Errorf("%s: %s %s", name, r.State, r.Message)
		}
	}
}

// A file for each partition is ordinary; Slurm has no limit on them.
func TestFencingManyIncludes(t *testing.T) {
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.file("dev/nvidia0", "", 0o666)
	conf := "TaskPlugin=task/cgroup\n"
	for i := range 200 {
		conf += fmt.Sprintf("Include p%d.conf\n", i)
		n.file(fmt.Sprintf("etc/slurm/p%d.conf", i), "PartitionName=p\n", 0o644)
	}
	n.file("etc/slurm/slurm.conf", conf, 0o644)
	want(t, Run(n.options()), "gpu-fencing", OK)

	// Files that include each other many times over end quickly.
	for level := range slurmIncludeDepth {
		n.file(fmt.Sprintf("etc/slurm/l%d.conf", level), strings.Repeat(fmt.Sprintf("Include l%d.conf\n", level+1), 50), 0o644)
	}
	n.file(fmt.Sprintf("etc/slurm/l%d.conf", slurmIncludeDepth), "#\n", 0o644)
	n.file("etc/slurm/slurm.conf", "TaskPlugin=task/cgroup\nInclude l0.conf\n", 0o644)
	want(t, Run(n.options()), "gpu-fencing", Unknown)
}

func TestLeftovers(t *testing.T) {
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.job(7, 2000, 100)
	n.shm("mine", 2000)
	n.shm("root", 0)
	rep := Run(n.options())
	want(t, rep, "leftover-processes", OK)
	want(t, rep, "leftover-gpu", OK)
	want(t, rep, "leftover-shm", OK)

	// Another user with no job. A cgroup they named themselves does not count.
	n.proc(300, 3000, "secretname", "0::/user.slice/system.slice/slurmstepd.scope/job_7", "/dev/nvidia0")
	n.shm("evil\nname", 3000)
	rep = Run(n.options())
	want(t, rep, "leftover-processes", Warning)
	want(t, rep, "leftover-gpu", Critical)
	want(t, rep, "leftover-shm", Warning)
	for _, r := range rep.Checks {
		if len(r.Details) != 0 || strings.Contains(r.Message, "3000") || strings.Contains(r.Message, "secretname") {
			t.Errorf("%s gives details without being asked: %q %v", r.ID, r.Message, r.Details)
		}
	}

	opt := n.options()
	opt.Details = true
	rep = Run(opt)
	all := strings.Join(result(t, rep, "leftover-shm").Details, " ")
	if !strings.Contains(all, "uid 3000") || strings.ContainsRune(all, '\n') {
		t.Errorf("shm details %q", all)
	}
	if d := strings.Join(result(t, rep, "leftover-processes").Details, " "); !strings.Contains(d, "pid 300") {
		t.Errorf("process details %q", d)
	}

	opt = n.options()
	opt.AllowUIDs = []uint32{3000}
	rep = Run(opt)
	want(t, rep, "leftover-processes", OK)
	want(t, rep, "leftover-shm", OK)
}

func TestEndingJobIsNotRunning(t *testing.T) {
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.job(7, 2000, 100)
	n.shm("mine", 2000)
	opt := n.options()
	opt.EndingJob = "7"
	rep := Run(opt)
	want(t, rep, "leftover-processes", Warning)
	want(t, rep, "leftover-shm", Warning)
}

func TestCgroupV1Jobs(t *testing.T) {
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.mkdir("sys/fs/cgroup/freezer/slurm/uid_2000/job_9")
	n.proc(100, 0, "slurmstepd", "7:freezer:/slurm/uid_2000/job_9")
	n.shm("mine", 2000)
	want(t, Run(n.options()), "leftover-shm", OK)
}

func TestUnknownWhenJobsCannotBeTold(t *testing.T) {
	// slurmstepd runs but there is no job cgroup (proctrack/linuxproc).
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.proc(100, 0, "slurmstepd", "0::/system.slice/slurmd.service")
	n.proc(101, 2000, "train", "0::/system.slice/slurmd.service")
	want(t, Run(n.options()), "leftover-processes", Unknown)

	// A job with only root processes: its user is not known.
	n = newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.mkdir("sys/fs/cgroup/system.slice/slurmstepd.scope/job_8")
	n.proc(100, 0, "slurmstepd", "0::/system.slice/slurmstepd.scope/job_8/step_extern/slurm")
	n.shm("whose", 2000)
	want(t, Run(n.options()), "leftover-shm", Unknown)

	// hidepid: process 1 cannot be seen, so the list is not complete.
	n = newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	if err := os.RemoveAll(n.path("proc/1/status")); err != nil {
		t.Fatal(err)
	}
	want(t, Run(n.options()), "leftover-processes", Unknown)
}

func TestSysVSharedMemory(t *testing.T) {
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.file("proc/sysvipc/shm", "key shmid perms size cpid lpid nattch uid gid\n 0 1 600 4096 5 5 0 3000 3000\n", 0o444)
	want(t, Run(n.options()), "leftover-shm", Warning)
}

// A container without the node's IPC namespace reads its own System V table,
// which says nothing about the node.
func TestSysVSharedMemoryFromAnotherIPCNamespace(t *testing.T) {
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	n.file("proc/sysvipc/shm", "key shmid perms size cpid lpid nattch uid gid\n", 0o444)
	n.link("proc/1/ns/ipc", "ipc:[1]")
	want(t, Run(n.options()), "leftover-shm", Unknown)
	n.shm("theirs", 3000) // what was found is still reported
	want(t, Run(n.options()), "leftover-shm", Warning)
}

func TestSkip(t *testing.T) {
	n := newNode(t)
	n.file("dev/ipmi0", "", 0o666)
	opt := n.options()
	opt.Skip = []string{"bmc-device"}
	rep := Run(opt)
	want(t, rep, "bmc-device", Skipped)
	if rep.State != OK {
		t.Errorf("state %s", rep.State)
	}
}

func TestDeadlineAndPanicAreUnknown(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	rep := runChecks([]check{
		{"hangs", func() Result { <-block; return Result{State: OK} }},
		{"panics", func() Result { panic("boom") }},
		{"fine", func() Result { return Result{State: OK} }},
	}, nil, 50*time.Millisecond)
	want(t, rep, "hangs", Unknown)
	want(t, rep, "panics", Unknown)
	want(t, rep, "fine", OK)
	if rep.State != Unknown {
		t.Errorf("state %s", rep.State)
	}
}

func report(states ...State) Report {
	var checks []check
	for i, s := range states {
		s := s
		checks = append(checks, check{"c" + strconv.Itoa(i), func() Result { return Result{State: s, Message: "m"} }})
	}
	return runChecks(checks, nil, time.Second)
}

func TestExitCodes(t *testing.T) {
	for _, tc := range []struct {
		states         []State
		format, failOn string
		code           int
	}{
		{[]State{OK, NotApplicable}, "nagios", "", 0},
		{[]State{OK, Warning}, "nagios", "", 1},
		{[]State{Warning, Critical, Unknown}, "nagios", "", 2},
		{[]State{OK, Unknown}, "json", "", 3},
		{[]State{Unknown, Warning}, "nagios", "", 1},
		{[]State{Critical}, "npd", "critical", 1},
		{[]State{Warning}, "npd", "critical", 0},
		{[]State{Warning, Unknown}, "npd", "critical", 3},
		{[]State{Warning}, "npd", "warning", 1},
		{[]State{Unknown}, "npd", "never", 3},
		{[]State{Critical}, "npd", "never", 0},
		{[]State{Unknown, Warning}, "nhc", "critical", 0},
		{[]State{Critical}, "nhc", "critical", 1},
		{[]State{Unknown}, "nhc", "unknown", 1},
		{[]State{Critical}, "nhc", "never", 0},
	} {
		if got := ExitCode(report(tc.states...), tc.format, tc.failOn); got != tc.code {
			t.Errorf("%v %s fail-on %q: %d, want %d", tc.states, tc.format, tc.failOn, got, tc.code)
		}
	}
}

func TestOutputIsOneBoundedLine(t *testing.T) {
	rep := Report{State: Critical, Checks: []Result{
		{ID: "a", State: Critical, Message: "bad\n|name\x1b" + strings.Repeat("é", 900)},
		{ID: "b", State: Warning, Message: "w"},
	}}
	for format, max := range map[string]int{"nagios": 480, "nhc": 480, "npd": 80} {
		line := Line(rep, format)
		if len(line) > max {
			t.Errorf("%s: %d bytes", format, len(line))
		}
		for _, r := range line {
			if unicode.IsControl(r) || r == '|' || r == '�' {
				t.Errorf("%s: bad rune %q in %q", format, r, line)
			}
		}
		if !strings.Contains(line, "CRITICAL") {
			t.Errorf("%s: %q", format, line)
		}
	}
	if got := Line(report(OK, NotApplicable), "nagios"); got != "GPUWARDEN OK - 1 ok, 1 not applicable" {
		t.Errorf("ok line %q", got)
	}
}

func TestJSON(t *testing.T) {
	data, err := JSON(Run(newNode(t).options()))
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		State  string `json:"state"`
		Checks []struct {
			ID, State, Message string
		} `json:"checks"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	if out.State != "ok" || len(out.Checks) != len(IDs()) {
		t.Errorf("%s", data)
	}
}

// deadJob adds what a job leaves behind when its slurmstepd is gone: the
// cgroup and a process still in it.
func (n *node) deadJob(id, uid, pid int) {
	cg := "/system.slice/slurmstepd.scope/job_" + strconv.Itoa(id)
	n.mkdir("sys/fs/cgroup" + cg)
	n.proc(pid, uid, "train", "0::"+cg+"/step_0/user/task_0", "/dev/nvidia0")
}

func fenced(t *testing.T) *node {
	t.Helper()
	n := newNode(t)
	n.slurm("ConstrainDevices=yes\n", "task/cgroup")
	return n
}

func TestProcessLeftInItsJobCgroup(t *testing.T) {
	n := fenced(t)
	n.job(8, 4000, 200) // another user's live job
	n.deadJob(7, 2000, 100)
	n.shm("old", 2000)
	rep := Run(n.options())
	want(t, rep, "leftover-processes", Warning)
	want(t, rep, "leftover-gpu", Critical)
	want(t, rep, "leftover-shm", Warning)

	// Only root can prove that a job lives. A process of the user that calls
	// itself slurmstepd does not.
	n.proc(101, 2000, "slurmstepd", "0::/system.slice/slurmstepd.scope/job_7/step_0/user/task_0")
	want(t, Run(n.options()), "leftover-processes", Warning)
}

func TestProcessLeftInItsJobCgroupV1(t *testing.T) {
	n := fenced(t)
	n.mkdir("sys/fs/cgroup/freezer/slurm/uid_2000/job_9")
	n.proc(100, 2000, "train", "7:freezer:/slurm/uid_2000/job_9/step_0")
	want(t, Run(n.options()), "leftover-processes", Warning)

	// With slurmstepd at the job level, where cgroup v1 puts it, the job lives.
	n.proc(99, 0, "slurmstepd", "7:freezer:/slurm/uid_2000/job_9")
	want(t, Run(n.options()), "leftover-processes", OK)
}

func TestJobStartingOrEnding(t *testing.T) {
	// Starting: slurmstepd made the cgroup and has not moved into it yet.
	n := fenced(t)
	n.mkdir("sys/fs/cgroup/system.slice/slurmstepd.scope/job_7")
	n.proc(100, 0, "slurmstepd", "0::/system.slice/slurmd.service")
	n.shm("early", 2000)
	want(t, Run(n.options()), "leftover-shm", Unknown)

	// Starting: slurmstepd is in place, the user's process is not there yet.
	n.proc(100, 0, "slurmstepd", "0::/system.slice/slurmstepd.scope/job_7/step_0/slurm")
	want(t, Run(n.options()), "leftover-shm", Unknown)

	// Ending: slurmstepd left the cgroup to remove it.
	n = fenced(t)
	n.deadJob(7, 2000, 101)
	n.proc(100, 0, "slurmstepd", "0::/")
	rep := Run(n.options())
	want(t, rep, "leftover-processes", Unknown)
	want(t, rep, "leftover-gpu", Unknown)

	// An empty cgroup that no slurmstepd stands behind is not a job.
	n = fenced(t)
	n.mkdir("sys/fs/cgroup/system.slice/slurmstepd.scope/job_7")
	n.shm("old", 2000)
	want(t, Run(n.options()), "leftover-shm", Warning)
}

func TestEpilogAfterStepdIsGone(t *testing.T) {
	n := fenced(t)
	n.job(8, 4000, 200)
	n.deadJob(7, 2000, 100)
	opt := n.options()
	opt.EndingJob = "7"
	rep := Run(opt)
	want(t, rep, "leftover-processes", Warning)
	want(t, rep, "leftover-gpu", Critical)
	if msg := result(t, rep, "leftover-processes").Message; !strings.HasPrefix(msg, "1 ") {
		t.Errorf("the other job's user must not be counted: %q", msg)
	}
}

func TestProcessThatExitsDuringTheScan(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	h := newHost(n.options())
	if _, err := h.procs(); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(n.path("proc/100")); err != nil {
		t.Fatal(err)
	}
	if r := h.leftoverProcesses(); r.State != OK {
		t.Errorf("%s %s", r.State, r.Message)
	}
}

func fdList(others int, last string) []string {
	var fds []string
	for range others {
		fds = append(fds, "/tmp/f")
	}
	if last != "" {
		fds = append(fds, last)
	}
	return fds
}

func TestTooManyOpenFiles(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice", fdList(maxFDs+5, "")...)
	rep := Run(n.options())
	want(t, rep, "leftover-gpu", Unknown)
	if msg := result(t, rep, "leftover-gpu").Message; !strings.Contains(msg, "open files") {
		t.Errorf("message %q", msg)
	}

	// Another stray that holds a GPU is still reported.
	n.proc(101, 2000, "train", "0::/user.slice", "/dev/nvidia0")
	want(t, Run(n.options()), "leftover-gpu", Critical)
}

func TestHolderIsKeptWhenTimeRunsOut(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "stuck", "0::/user.slice", "/mnt/hangs")
	n.proc(101, 2000, "train", "0::/user.slice", "/dev/nvidia0")
	block := make(chan struct{})
	defer close(block)
	opt := n.options()
	opt.Timeout = 500 * time.Millisecond
	opt.statFD = func(path string) (fileStat, error) {
		if strings.Contains(path, "/100/fd/") {
			<-block // a file system that never answers
		}
		return statPortable(path, true)
	}
	want(t, Run(opt), "leftover-gpu", Critical)
}

// With cgroup v2 under systemd, slurmd keeps a "slurmstepd infinity" in the
// system cgroup of the scope for as long as the node runs. New steps wait in
// the same cgroup for a moment before they have a job cgroup.
func TestPlaceholderSlurmstepd(t *testing.T) {
	const parked = "0::/system.slice/slurmstepd.scope/system"
	n := fenced(t)
	n.proc(90, 0, "slurmstepd", parked)
	n.file("proc/90/cmdline", "/usr/sbin/slurmstepd\x00infinity\x00", 0o444)
	n.deadJob(7, 2000, 100)
	rep := Run(n.options())
	want(t, rep, "leftover-processes", Warning)
	want(t, rep, "leftover-gpu", Critical)

	n.proc(91, 0, "slurmstepd", parked)
	n.file("proc/91/cmdline", "slurmstepd: [8.0]\x00", 0o444)
	want(t, Run(n.options()), "leftover-processes", Unknown)
}

// A tenant can give a setuid program that becomes root, such as passwd, the
// name slurmstepd through a link. Its place in the job is not Slurm's.
func TestRootProcessNamedSlurmstepdByATenant(t *testing.T) {
	for name, cgroup := range map[string]string{
		"v2 task":  "0::/system.slice/slurmstepd.scope/job_7/step_0/user/task_0",
		"v2 job":   "0::/system.slice/slurmstepd.scope/job_7",
		"v1 step":  "7:freezer:/slurm/uid_2000/job_7/step_0",
		"v1 other": "8:memory:/slurm/uid_2000/job_7",
		"session":  "0::/user.slice/user-2000.slice",
	} {
		n := fenced(t)
		n.deadJob(7, 2000, 100)
		n.proc(101, 0, "slurmstepd", cgroup)
		n.relink("proc/101/exe", "/usr/bin/passwd")
		if r := result(t, Run(n.options()), "leftover-processes"); r.State != Warning {
			t.Errorf("%s: %s %s", name, r.State, r.Message)
		}
	}
}

func TestSlurmdInAPodIsNotThisNodes(t *testing.T) {
	for name, change := range map[string]func(n *node){
		"pid namespace":   func(n *node) { n.relink("proc/50/ns/pid", "pid:[2]") },
		"another program": func(n *node) { n.relink("proc/50/exe", "/usr/bin/passwd") },
	} {
		for _, comm := range []string{"slurmd", "slurmstepd"} {
			n := newNode(t)
			n.proc(50, 0, comm, "0::/kubepods.slice/pod")
			change(n)
			n.proc(200, 2000, "train", "0::/user.slice", "/dev/nvidia0")
			if r := result(t, Run(n.options()), "leftover-gpu"); r.State != NotApplicable {
				t.Errorf("%s, %s: %s %s", comm, name, r.State, r.Message)
			}
		}
	}

	// When the namespaces cannot be read, nothing is claimed either way.
	n := newNode(t)
	n.proc(50, 0, "slurmd", "0::/system.slice/slurmd.service")
	if err := os.RemoveAll(n.path("proc/50/ns")); err != nil {
		t.Fatal(err)
	}
	n.proc(200, 2000, "train", "0::/user.slice")
	want(t, Run(n.options()), "leftover-processes", Unknown)
}

func TestThreadFilesAndMappings(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	n.link("proc/100/task/100/fd/0", "/tmp/f")
	want(t, Run(n.options()), "leftover-gpu", OK)
	n.link("proc/100/task/101/fd/5", "/dev/nvidia0") // a thread with its own files
	want(t, Run(n.options()), "leftover-gpu", Critical)

	n = fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	n.file("proc/100/maps", "7f0000000000-7f0000001000 r-xp 00000000 08:01 9 /usr/lib/libc.so\n", 0o444)
	want(t, Run(n.options()), "leftover-gpu", OK)
	n.file("proc/100/maps", "7f0000000000-7f0000001000 rw-s 00000000 00:05 123                /dev/nvidiactl\n", 0o444)
	want(t, Run(n.options()), "leftover-gpu", Critical) // mapped, then closed

	n.file("proc/100/maps", strings.Repeat("7f0000000000-7f0000001000 rw-p 00000000 00:00 0\n", maxMapLines+1), 0o444)
	want(t, Run(n.options()), "leftover-gpu", Unknown)

	n = fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	for i := range maxTasks + 1 {
		n.mkdir("proc/100/task/" + strconv.Itoa(100+i) + "/fd")
	}
	want(t, Run(n.options()), "leftover-gpu", Unknown)
}

func TestIdleJobDoesNotHideADeadJob(t *testing.T) {
	n := fenced(t)
	n.mkdir("sys/fs/cgroup/system.slice/slurmstepd.scope/job_8")
	n.proc(200, 0, "slurmstepd", "0::/system.slice/slurmstepd.scope/job_8/step_extern/slurm")
	n.deadJob(7, 2000, 100)
	rep := Run(n.options())
	want(t, rep, "leftover-processes", Warning)
	want(t, rep, "leftover-gpu", Critical)

	// A process outside every job may be the idle job's user.
	n.proc(300, 3000, "bash", "0::/user.slice")
	rep = Run(n.options())
	want(t, rep, "leftover-processes", Warning)
	if msg := result(t, rep, "leftover-processes").Message; !strings.HasPrefix(msg, "1 ") {
		t.Errorf("only the dead job's process is certain: %q", msg)
	}
}

func TestProcessInsideALiveJobIsNeverFlagged(t *testing.T) {
	n := fenced(t)
	n.proc(100, 0, "slurmstepd", "7:freezer:/slurm/uid_2000/job_9")
	// A rootless container runs as a subordinate user.
	n.proc(101, 100000, "train", "7:freezer:/slurm/uid_2000/job_9/step_0", "/dev/nvidia0")
	rep := Run(n.options())
	want(t, rep, "leftover-processes", OK)
	want(t, rep, "leftover-gpu", OK)
}

func TestSlurmConfSyntax(t *testing.T) {
	for name, tc := range map[string]struct {
		slurm, cgroup string
		state         State
	}{
		"several keys":  {"ClusterName=lab TaskPlugin=task/cgroup\n", "CgroupPlugin=autodetect ConstrainDevices=yes\n", OK},
		"quoted":        {"TaskPlugin=\"task/affinity,task/cgroup\"\n", "ConstrainDevices=\"yes\"\n", OK},
		"continued":     {"TaskPlugin=task/affinity,\\\ntask/cgroup\n", "ConstrainDevices=\\\nyes\n", OK},
		"spaces":        {"TaskPlugin = task/cgroup\n", "ConstrainDevices = yes\n", OK},
		"last one wins": {"TaskPlugin=task/cgroup\nTaskPlugin=task/affinity\n", "ConstrainDevices=yes\n", Critical},
		"comment":       {"TaskPlugin=task/affinity # task/cgroup \\\n#TaskPlugin=task/cgroup\n", "ConstrainDevices=yes\n", Critical},
	} {
		n := fenced(t)
		n.file("etc/slurm/slurm.conf", tc.slurm, 0o644)
		n.file("etc/slurm/cgroup.conf", tc.cgroup, 0o644)
		n.file("dev/nvidia0", "", 0o666)
		if r := result(t, Run(n.options()), "gpu-fencing"); r.State != tc.state {
			t.Errorf("%s: %s %s, want %s", name, r.State, r.Message, tc.state)
		}
	}
}

func TestLargePortTable(t *testing.T) {
	listen := "   0: 00000000:24B8 00000000:0000 0A\n"
	other := "   1: 0100007F:C000 0100007F:24B8 01 00000000:00000000 00:00000000 00000000  1000        0 1 1 0000000000000000 20 4 30 10 -1\n"
	n := newNode(t)
	n.file("proc/1/net/tcp", tcpHeader+listen+strings.Repeat(other, 12000), 0o444)
	want(t, Run(n.options()), "monitoring-ports", Warning)
	n.file("proc/1/net/tcp", tcpHeader+strings.Repeat(other, 12000), 0o444)
	want(t, Run(n.options()), "monitoring-ports", OK)

	// What one table shows is kept when the other cannot be read.
	n.file("proc/1/net/tcp6", tcpHeader+"   0: "+strings.Repeat("0", 32)+":06F2 x 0A\n", 0o444)
	if err := os.Remove(n.path("proc/1/net/tcp")); err != nil {
		t.Fatal(err)
	}
	want(t, Run(n.options()), "monitoring-ports", Warning)
}

func TestOneUnreadableEntryHidesNothing(t *testing.T) {
	n := fenced(t)
	n.shm("a", 2000)
	n.shm("z", 2000)
	opt := n.options()
	stat := opt.statEntry
	opt.statEntry = func(path string) (fileStat, error) {
		if strings.HasSuffix(path, "/a") {
			return fileStat{}, fs.ErrPermission
		}
		return stat(path)
	}
	want(t, Run(opt), "leftover-shm", Warning)
	if err := os.Remove(n.path("dev/shm/z")); err != nil {
		t.Fatal(err)
	}
	want(t, Run(opt), "leftover-shm", Unknown)

	n.shm("z", 2000)
	if err := os.Remove(n.path("proc/sysvipc/shm")); err != nil {
		t.Fatal(err)
	}
	n.mkdir("proc/sysvipc/shm") // cannot be read as a file
	want(t, Run(n.options()), "leftover-shm", Warning)
}

func TestReusedPIDAndZombies(t *testing.T) {
	for name, change := range map[string]func(n *node){
		"new start time": func(n *node) {
			n.file("proc/100/stat", "100 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 900 0 0\n", 0o444)
		},
	} {
		n := fenced(t)
		n.proc(100, 2000, "train", "0::/user.slice")
		h := newHost(n.options())
		if _, err := h.procs(); err != nil {
			t.Fatal(err)
		}
		change(n)
		if r := h.leftoverProcesses(); r.State != OK {
			t.Errorf("%s: %s %s", name, r.State, r.Message)
		}
	}

	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	n.status(100, 2000, "train", "Z (zombie)", 1)
	want(t, Run(n.options()), "leftover-processes", OK)
	n.status(100, 2000, "train", "Z (zombie)", 3) // the leader left, threads run on
	want(t, Run(n.options()), "leftover-processes", Warning)
}

func TestStatWithoutAskingTheFileSystem(t *testing.T) {
	dir := t.TempDir()
	file, link := filepath.Join(dir, "f"), filepath.Join(dir, "l")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path   string
		follow bool
	}{{file, true}, {link, true}, {link, false}, {"/dev/null", true}} {
		got, err := statNoSync(tc.path, tc.follow)
		wanted, werr := statPortable(tc.path, tc.follow)
		if err != nil || werr != nil || got != wanted {
			t.Errorf("%s follow=%v: %+v %v, want %+v %v", tc.path, tc.follow, got, err, wanted, werr)
		}
	}
	if _, err := statNoSync(filepath.Join(dir, "none"), true); !missing(err) {
		t.Errorf("missing file: %v", err)
	}
}

// A unit option such as PrivateTmp gives slurmd a mount namespace of its own.
// With cgroup v2 the scope of the slurmstepd processes still marks the node.
func TestSandboxedSlurmdOnAnIdleNode(t *testing.T) {
	n := newNode(t)
	n.mkdir("sys/fs/cgroup/system.slice/slurmstepd.scope/system")
	n.proc(50, 0, "slurmd", "0::/system.slice/slurmd.service")
	n.relink("proc/50/ns/mnt", "mnt:[2]")
	n.proc(200, 2000, "train", "0::/user.slice", "/dev/nvidia0")
	want(t, Run(n.options()), "leftover-gpu", Critical)
}

func TestMainThreadGone(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	n.status(100, 2000, "train", "Z (zombie)", 2)
	n.file("proc/100/maps", "", 0o444)
	n.file("proc/100/task/101/maps", "7f0000000000-7f0000001000 rw-s 00000000 00:05 9 /dev/nvidiactl\n", 0o444)
	n.mkdir("proc/100/task/101/fd")
	want(t, Run(n.options()), "leftover-gpu", Critical)

	n.file("proc/100/task/101/maps", "", 0o444)
	want(t, Run(n.options()), "leftover-gpu", Unknown)
}

func TestMappingUnderAnotherName(t *testing.T) {
	n := fenced(t)
	n.file("dev/nvidia0", "", 0o660)
	var st syscall.Stat_t
	if err := syscall.Stat(n.path("dev/nvidia0"), &st); err != nil {
		t.Fatal(err)
	}
	dev := uint64(st.Dev)
	n.proc(100, 2000, "train", "0::/user.slice")
	line := func(ino uint64) string {
		return fmt.Sprintf("7f0000000000-7f0000001000 rw-s 00000000 %02x:%02x %d /tmp/harmless\n",
			(dev>>8)&0xfff|(dev>>32)&^uint64(0xfff), dev&0xff|(dev>>12)&^uint64(0xff), ino)
	}
	n.file("proc/100/maps", line(st.Ino+1), 0o444)
	want(t, Run(n.options()), "leftover-gpu", OK)
	n.file("proc/100/maps", line(st.Ino), 0o444)
	want(t, Run(n.options()), "leftover-gpu", Critical)
}

func TestThreadsWithTheSameLinkText(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	n.link("proc/100/task/101/fd/5", "/tmp/same")
	n.link("proc/100/task/102/fd/5", "/tmp/same")
	opt := n.options()
	asked := 0
	opt.statFD = func(path string) (fileStat, error) {
		if strings.Contains(path, "/task/") {
			asked++
		}
		if asked == 2 { // whichever thread is read second
			return fileStat{mode: syscall.S_IFCHR, major: nvidiaMajor}, nil
		}
		return statPortable(path, true)
	}
	want(t, Run(opt), "leftover-gpu", Critical)
}

func TestThreadThatVanishes(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	n.mkdir("proc/100/task/101") // listed, and its files are gone
	want(t, Run(n.options()), "leftover-gpu", Unknown)
}

func TestProcessThatChangedItsUser(t *testing.T) {
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice")
	h := newHost(n.options())
	if _, err := h.procs(); err != nil {
		t.Fatal(err)
	}
	n.status(100, 0, "train", "S (sleeping)", 1)
	if r := h.leftoverProcesses(); r.State != Warning {
		t.Errorf("%s %s", r.State, r.Message)
	}
}

func TestZombieSlurmProcesses(t *testing.T) {
	n := fenced(t)
	n.deadJob(7, 2000, 100)
	n.proc(101, 0, "slurmstepd", "0::/system.slice/slurmstepd.scope/job_7/step_0/slurm")
	n.status(101, 0, "slurmstepd", "Z (zombie)", 1)
	want(t, Run(n.options()), "leftover-processes", Warning)

	n = newNode(t)
	n.proc(50, 0, "slurmd", "0::/kubepods.slice/pod")
	n.status(50, 0, "slurmd", "Z (zombie)", 1)
	n.proc(200, 2000, "train", "0::/user.slice", "/dev/nvidia0")
	want(t, Run(n.options()), "leftover-gpu", NotApplicable)
}

func TestSlurmInAnotherMountNamespace(t *testing.T) {
	// slurmd with a mount namespace of its own still marks the node, on
	// cgroup v1 too.
	n := newNode(t)
	n.proc(50, 0, "slurmd", "7:freezer:/")
	n.relink("proc/50/ns/mnt", "mnt:[2]")
	n.proc(200, 2000, "train", "7:freezer:/", "/dev/nvidia0")
	want(t, Run(n.options()), "leftover-gpu", Critical)

	// A slurmstepd inside its job's namespace and outside its place: the job
	// may be running, so nothing is certain.
	n = fenced(t)
	n.proc(100, 0, "slurmstepd", "7:freezer:/slurm/uid_2000/job_9/step_0")
	n.relink("proc/100/ns/mnt", "mnt:[2]")
	n.proc(101, 2000, "train", "7:freezer:/slurm/uid_2000/job_9/step_0", "/dev/nvidia0")
	rep := Run(n.options())
	want(t, rep, "leftover-gpu", Unknown)
	want(t, rep, "leftover-processes", Unknown)
}

// A process that keeps forking is never in the list of processes, but its
// cgroup says that somebody is there.
func TestDeadJobCgroupWithProcesses(t *testing.T) {
	const v2 = "sys/fs/cgroup/system.slice/slurmstepd.scope/job_7"
	n := fenced(t)
	n.file(v2+"/cgroup.events", "populated 0\nfrozen 0\n", 0o444)
	want(t, Run(n.options()), "leftover-processes", OK)
	n.file(v2+"/cgroup.events", "populated 1\nfrozen 0\n", 0o444)
	want(t, Run(n.options()), "leftover-processes", Warning)

	n.proc(200, 0, "slurmstepd", "0::/system.slice/slurmstepd.scope/job_7/step_extern/slurm")
	want(t, Run(n.options()), "leftover-processes", OK) // the job runs
	opt := n.options()
	opt.EndingJob = "7"
	want(t, Run(opt), "leftover-processes", OK) // its slurmstepd is still ending it

	n = fenced(t)
	n.file("sys/fs/cgroup/freezer/slurm/uid_2000/job_9/cgroup.procs", "", 0o644)
	n.file("sys/fs/cgroup/freezer/slurm/uid_2000/job_9/step_0/cgroup.procs", "", 0o644)
	want(t, Run(n.options()), "leftover-processes", OK)
	n.file("sys/fs/cgroup/freezer/slurm/uid_2000/job_9/step_0/cgroup.procs", "4321\n", 0o644)
	want(t, Run(n.options()), "leftover-processes", Warning)

	n.proc(300, 0, "slurmstepd", "0::/system.slice/slurmstepd.scope/system") // one is starting
	want(t, Run(n.options()), "leftover-processes", Unknown)
}

func TestJobThatStartsDuringTheScan(t *testing.T) {
	n := fenced(t)
	h := newHost(n.options())
	if _, err := h.node(); err != nil {
		t.Fatal(err)
	}
	n.job(5, 2000, 400)
	n.file("sys/fs/cgroup/system.slice/slurmstepd.scope/job_5/cgroup.events", "populated 1\n", 0o444)
	n.shm("fresh", 2000)
	if r := h.leftoverShm(); r.State != OK {
		t.Errorf("shm: %s %s", r.State, r.Message)
	}
	if r := h.leftoverProcesses(); r.State != OK {
		t.Errorf("processes: %s %s", r.State, r.Message)
	}
}

// With jobs starting all the time, each look can catch a different one between
// its cgroup and its slurmstepd.
func TestEndedJobCgroupMustBeSeenTwice(t *testing.T) {
	const scope = "sys/fs/cgroup/system.slice/slurmstepd.scope/"
	n := fenced(t)
	n.file(scope+"job_7/cgroup.events", "populated 1\n", 0o444)
	opt := n.options()
	opt.rereading = func() {
		if err := os.RemoveAll(n.path(scope + "job_7")); err != nil {
			t.Error(err)
		}
		n.file(scope+"job_8/cgroup.events", "populated 1\n", 0o444)
	}
	h := newHost(opt)
	if r := h.leftoverProcesses(); r.State != OK {
		t.Errorf("%s %s", r.State, r.Message)
	}
}

func TestSlurmInsideAContainerDoesNotMarkTheNode(t *testing.T) {
	for _, cgroup := range []string{
		"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1.slice/cri-containerd-ab.scope",
		"0::/system.slice/docker-0123abcd.scope",
		"0::/machine.slice/libpod-0123abcd.scope/container",
		"0::/system.slice/crio-0123abcd.scope",
		"11:memory:/kubepods/besteffort/pod1/0123\n7:freezer:/kubepods/besteffort/pod1/0123",
		"7:freezer:/docker/0123abcd",
		"0::/lxc.payload.c1/system.slice/slurmd.service",
	} {
		for _, comm := range []string{"slurmd", "slurmstepd"} {
			n := newNode(t)
			n.proc(50, 0, comm, cgroup)
			n.proc(200, 2000, "train", "0::/user.slice", "/dev/nvidia0")
			if r := result(t, Run(n.options()), "leftover-gpu"); r.State != NotApplicable {
				t.Errorf("%s in %s: %s %s", comm, cgroup, r.State, r.Message)
			}
		}
	}

	// The services of the node are not containers.
	n := newNode(t)
	n.proc(50, 0, "slurmd", "0::/system.slice/slurmd.service")
	n.proc(200, 2000, "train", "0::/user.slice", "/dev/nvidia0")
	want(t, Run(n.options()), "leftover-gpu", Critical)

	// With no slurmd of the node's own and a job on it, a slurmstepd in a
	// container may be its own, so nothing is certain.
	n = fenced(t)
	if err := os.RemoveAll(n.path("proc/10")); err != nil {
		t.Fatal(err)
	}
	n.proc(100, 0, "slurmstepd", "7:freezer:/docker/0123abcd")
	n.mkdir("sys/fs/cgroup/freezer/slurm/uid_2000/job_9")
	n.proc(101, 2000, "train", "7:freezer:/slurm/uid_2000/job_9/step_0", "/dev/nvidia0")
	want(t, Run(n.options()), "leftover-gpu", Unknown)
}

func TestFileThatVanishesWhileItIsRead(t *testing.T) {
	for name, tc := range map[string]struct {
		times int
		state State
	}{"once": {1, OK}, "every time": {100, Unknown}} {
		n := fenced(t)
		n.proc(100, 2000, "train", "0::/user.slice", "/tmp/f")
		opt := n.options()
		gone := 0
		opt.statFD = func(path string) (fileStat, error) {
			if gone < tc.times {
				gone++
				return n.reopen(path, gone)
			}
			return statPortable(path, true)
		}
		if r := result(t, Run(opt), "leftover-gpu"); r.State != tc.state {
			t.Errorf("%s: %s %s", name, r.State, r.Message)
		}
	}

	// The second look finds what the first one lost.
	n := fenced(t)
	n.proc(100, 2000, "train", "0::/user.slice", "/tmp/f")
	opt := n.options()
	calls := 0
	opt.statFD = func(path string) (fileStat, error) {
		if calls++; calls == 1 {
			return n.reopen(path, calls)
		}
		return fileStat{mode: syscall.S_IFCHR, major: nvidiaMajor}, nil
	}
	want(t, Run(opt), "leftover-gpu", Critical)
}

func TestNamesFromTheNodeAreEscaped(t *testing.T) {
	n := fenced(t)
	n.shm("plain", 2000)
	n.shm("##vso[task.complete]x", 2000)
	opt := n.options()
	opt.Details = true
	details := strings.Join(result(t, Run(opt), "leftover-shm").Details, "\n")
	if !strings.Contains(details, "/dev/shm/plain") || strings.Contains(details, "##") {
		t.Errorf("details: %q", details)
	}
}

// reopen closes the file of a link and opens it again under another number.
func (n *node) reopen(link string, number int) (fileStat, error) {
	if err := os.Remove(link); err != nil {
		n.t.Error(err)
	}
	if err := os.Symlink("/tmp/f", filepath.Join(filepath.Dir(link), strconv.Itoa(100+number))); err != nil {
		n.t.Error(err)
	}
	return fileStat{}, syscall.ENOENT
}

// A pod can name any program slurmstepd. That must not turn a finding into
// UNKNOWN.
func TestSlurmstepdInAPodCannotCastDoubt(t *testing.T) {
	const pod = "0::/kubepods.slice/kubepods-besteffort.slice/cri-containerd-ab.scope"
	for name, program := range map[string]string{"another program": "/usr/bin/sleep", "slurmstepd": "/usr/sbin/slurmstepd"} {
		n := fenced(t)
		n.proc(50, 0, "slurmstepd", pod)
		n.relink("proc/50/exe", program)
		n.proc(200, 2000, "train", "0::/user.slice", "/dev/nvidia0")
		if r := result(t, Run(n.options()), "leftover-gpu"); r.State != Critical {
			t.Errorf("%s next to the node's slurmd: %s %s", name, r.State, r.Message)
		}
	}

	// Without the node's slurmd, only Slurm's own program counts, and only
	// where there are job cgroups.
	for name, tc := range map[string]struct {
		program string
		state   State
	}{"another program": {"/usr/bin/sleep", Critical}, "slurmstepd": {"/usr/sbin/slurmstepd", Unknown}} {
		n := newNode(t)
		n.proc(50, 0, "slurmstepd", pod)
		n.relink("proc/50/exe", tc.program)
		n.mkdir("sys/fs/cgroup/freezer/slurm/uid_2000/job_9")
		n.proc(200, 3000, "train", "0::/user.slice", "/dev/nvidia0")
		if r := result(t, Run(n.options()), "leftover-gpu"); r.State != tc.state {
			t.Errorf("%s: %s %s", name, r.State, r.Message)
		}
	}
}

// Opening and closing files must not hide one that stays open.
func TestChurnDoesNotHideAnOpenDevice(t *testing.T) {
	for name, device := range map[string]bool{"holder": true, "no device": false} {
		state := map[bool]State{true: Critical, false: Unknown}[device]
		asDevice := func(opt *Options) {
			opt.statFD = func(path string) (fileStat, error) {
				if device && !strings.Contains(path, "/task/") {
					return fileStat{mode: syscall.S_IFCHR, major: nvidiaMajor}, nil
				}
				return fileStat{}, nil
			}
		}

		// A file of a thread is closed and opened again at every look.
		n := fenced(t)
		n.proc(100, 2000, "train", "0::/user.slice", "/tmp/other-name")
		n.link("proc/100/task/101/fd/0", "/tmp/f")
		opt := n.options()
		asDevice(&opt)
		looks := 0
		opt.readLink = func(path string) (string, error) {
			if !strings.Contains(path, "/task/") {
				return os.Readlink(path)
			}
			looks++
			_, err := n.reopen(path, looks)
			return "", err
		}
		if r := result(t, Run(opt), "leftover-gpu"); r.State != state {
			t.Errorf("%s, a link that goes: %s %s", name, r.State, r.Message)
		}

		// A thread ends while it is read.
		n = fenced(t)
		n.proc(100, 2000, "train", "0::/user.slice", "/tmp/other-name")
		n.mkdir("proc/100/task/101")
		opt = n.options()
		asDevice(&opt)
		if r := result(t, Run(opt), "leftover-gpu"); r.State != state {
			t.Errorf("%s, a thread that goes: %s %s", name, r.State, r.Message)
		}
	}
}
