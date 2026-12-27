// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

func list(items ...string) string {
	return `{"apiVersion":"v1","kind":"List","items":[` + strings.Join(items, ",") + `]}`
}

func jobObject(uid, ns, name, at string) string {
	return `{"kind":"Job","metadata":{"uid":"` + uid + `","name":"` + name + `","namespace":"` + ns + `","creationTimestamp":"` + at + `Z"},` +
		`"spec":{"template":{"spec":{"containers":[{}]}}}}`
}

func uri(q string) string {
	return `,"requestURI":"/apis/batch/v1/namespaces/tenant-a/jobs` + q + `"`
}

func byUser(evs []events.Event, user string) (n int) {
	for _, e := range evs {
		if e.User == user {
			n++
		}
	}
	return n
}

// The words dryRun in another part of the request URI do not make a dry run,
// and an encoded key does.
func TestDryRunIsReadFromTheQuery(t *testing.T) {
	const at = "2026-03-01T03:00:00"
	create := func(id, user, name, q string) string {
		return auditLine(id, user, "jobs", "batch", name, at, uri(q))
	}
	hidden := create("1", "eve", "miner", "?fieldManager=dryRun=")
	evs, _, err := Kube(readers(list()), readers(hidden))
	if err != nil || len(evs) != 1 || evs[0].User != "eve" {
		t.Error("hidden create:", evs, err)
	}
	log := create("1", "alice", "train", "") + create("2", "eve", "train", "?fieldManager=dryRun=")
	evs, st, err := Kube(readers(list(jobObject("u2", "tenant-a", "train", at))), readers(log))
	if err != nil || evs[0].User != "" || !st.Incomplete() {
		t.Error("eve's Job got a name:", evs[0].User, st.NotJudged, err)
	}
	evs, _, err = Kube(readers(list()), readers(create("1", "eve", "ghost", "?dry%52un=All")))
	if err != nil || len(evs) != 0 {
		t.Error("a dry run made a job:", evs, err)
	}
	log = create("1", "alice", "train", "") + create("2", "eve", "train", "?dry%52un=All")
	evs, st, err = Kube(readers(list(jobObject("u1", "tenant-a", "train", at))), readers(log))
	if err != nil || len(evs) != 1 || evs[0].User != "alice" || st.Incomplete() {
		t.Error("a dry run erased alice:", evs, st.NotJudged, err)
	}
	if _, st, _ = Kube(readers(list()), readers(create("1", "eve", "x", "%zz"))); !st.Incomplete() {
		t.Error("a URI that cannot be read is not counted")
	}
}

func TestReusedAuditIDHidesNothing(t *testing.T) {
	a := auditLine("same", "eve", "jobs", "batch", "harmless", "2026-03-01T03:00:00", "")
	b := auditLine("same", "eve", "jobs", "batch", "miner", "2026-03-01T05:00:00", "")
	evs, _, err := Kube(readers(list()), readers(a+b, a))
	if err != nil || len(evs) != 2 {
		t.Fatal(evs, err)
	}
}

func TestPodCannotClaimAJob(t *testing.T) {
	const at = "2026-03-01T03:00:00"
	const controller = "system:serviceaccount:kube-system:job-controller"
	pod := func(ns, api string) string {
		return `{"kind":"Pod","metadata":{"uid":"pod-e","name":"p","namespace":"` + ns + `","creationTimestamp":"` + at + `Z",` +
			`"ownerReferences":[{"apiVersion":"` + api + `","kind":"Job","uid":"job-a","controller":true}]},` +
			`"spec":{"containers":[{"resources":{"limits":{"nvidia.com/gpu":"8"}}}]},"status":{"phase":"Running"}}`
	}
	made := func(user, ns string) string {
		return strings.ReplaceAll(auditLine("1", user, "pods", "", "p", at, ""), "tenant-a", ns)
	}
	job := jobObject("job-a", "tenant-a", "train", "2026-03-01T02:00:00")
	for _, c := range []struct {
		name, ns, api, user, want string
		counted                   bool
	}{
		{"eve's pod", "tenant-a", "batch/v1", "eve", "k8s:pod-e", true},
		{"from another namespace", "tenant-e", "batch/v1", "eve", "k8s:pod-e", true},
		{"controller, another namespace", "tenant-e", "batch/v1", controller, "k8s:pod-e", true},
		{"another kind of Job", "tenant-a", "batch.volcano.sh/v1alpha1", "eve", "k8s:pod-e", false},
		{"the job controller", "tenant-a", "batch/v1", controller, "k8s:job-a", false},
	} {
		evs, st, err := Kube(readers(list(job, pod(c.ns, c.api))), readers(made(c.user, c.ns)))
		if err != nil {
			t.Fatal(err)
		}
		var got string
		for _, e := range evs {
			if e.PodUID == "pod-e" {
				got = e.JobID
			}
		}
		linkCounted := st.NotJudged["pods whose Job cannot be confirmed: their jobId is their own"] > 0
		if got != c.want || linkCounted != c.counted {
			t.Errorf("%s: %s, %v", c.name, got, st.NotJudged)
		}
	}
}

const psAt = " Sun Mar  1 12:00:00 2026 "

func TestForgedPodCgroup(t *testing.T) {
	in := "10 1 1000" + psAt + "0::/user.slice/user-1000.slice/user@1000.service/kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-" +
		strings.Repeat("a", 64) + ".scope\n"
	evs, _, err := PS("node-1", strings.NewReader(in), nil)
	if err != nil || len(evs) != 1 || evs[0].PodUID != "" || evs[0].Proc.Cgroup != "host" {
		t.Fatal(evs, err)
	}
	real := "10 1 0" + psAt + "0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-" +
		strings.Repeat("a", 64) + ".scope\n"
	if evs, _, _ = PS("node-1", strings.NewReader(real), nil); evs[0].Proc.Cgroup != "kubepods" || evs[0].PodUID == "" {
		t.Error("the kubelet's own cgroup:", evs[0])
	}
}

// Every reader counts a cut file and never reads the cut line.
func TestCutFiles(t *testing.T) {
	counted := func(name string, evs []events.Event, st Stats, err error, want int) {
		t.Helper()
		if err != nil || len(evs) != want || !st.Incomplete() {
			t.Errorf("%s: %d events, %v, %v", name, len(evs), st.NotJudged, err)
		}
	}
	for _, cg := range []string{"4:memory:/slurm/uid_1000/job_12", "0::/system.slice/slurmstepd.scope/job_12", "0::/system.sl"} {
		evs, st, err := PS("node-1", strings.NewReader("10 1 0"+psAt+cg), nil)
		counted("ps "+cg, evs, st, err, 0)
	}
	evs, st, err := PS("node-1", strings.NewReader("10 1 0"+psAt+"-\n"), strings.NewReader("PID JOBID STEPID LOCALID GLOBALID\n10 9"))
	counted("listpids", evs, st, err, 1)
	if evs[0].JobID != "" {
		t.Error("read a cut listpids line:", evs[0].JobID)
	}

	p := filepath.Join(t.TempDir(), "sacct.txt")
	cut := "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n" +
		"1|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|node-1|gres/gpu=1"
	if err := os.WriteFile(p, []byte(cut), 0o600); err != nil {
		t.Fatal(err)
	}
	evs, st, err = Sacct([]string{p}, time.UTC)
	counted("sacct", evs, st, err, 0)
	if len(st.NotJudged) != 1 {
		t.Error("a cut row is counted once:", st.NotJudged)
	}

	const head = "type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=59 success=yes ppid=1 pid=42 uid=0 exe=\"/a\"\n"
	for _, last := range []string{"type=SYSCALL msg=audit(17723", "type=SYSCALL msg=audit(1772366400.250:8): arch=c000003e syscall=59 succ"} {
		evs, st, err = Auditd("node-1", readers(head+last))
		counted("auditd "+last, evs, st, err, 1)
	}
	for _, line := range []string{
		"type=SYSCALL msg=audit(03/01/2026 12:00:00.250:8) : arch=x86_64 syscall=execve success=yes\n",
		"pe=SYSCALL msg=audit(1772366400.250:8): arch=c000003e syscall=59\n",
		"type=SYSCALL msg=audit(1772366400.250:8): arch=c000003e syscall=59\n",
	} {
		evs, st, err = Auditd("node-1", readers(head+line))
		counted("auditd "+line, evs, st, err, 1)
	}

	good1 := "Mar  1 12:00:00 node-1 sshd[1]: " + good + "\n"
	for _, c := range []string{
		good1 + "Mar  1 12:00:01 node-1 sshd[1]: Accepted publi",
		"ode-1 sshd[9]: " + good + "\n" + good1,
		good1 + "2026-03-01 12:00:00 node-1 sshd[1]: " + good + "\n",
		good1 + "Mar  1 12:00:02 node-1 sshd[1]: message repeated 2 times: [ " + good + "]\n",
	} {
		evs, st, err = SSHDLog(readers(c), 2026, time.UTC)
		counted("sshd-log "+c, evs, st, err, 1)
	}
}

func TestSyslogYears(t *testing.T) {
	line := func(stamp string) string { return stamp + " node-1 sshd[1]: " + good + "\n" }
	for _, c := range []struct {
		name  string
		files []string
		year  int
		want  string
	}{
		{"a new year", []string{line("Dec 30 12:00:00") + line("Jan  2 12:00:00")}, 2025, "2025-12-30 2026-01-02"},
		{"quiet host", []string{line("Jan  5 12:00:00") + line("Aug 10 12:00:00") + line("Sep 10 12:00:00")}, 2026, "2026-01-05 2026-08-10 2026-09-10"},
		{"June, then January", []string{line("Jun  5 12:00:00") + line("Jan 10 12:00:00")}, 2025, "2025-06-05"},
		{"no such day", []string{line("Feb 29 12:00:00")}, 2026, ""},
		{"wrong order", []string{line("Sep 10 12:00:00"), line("Jan  5 12:00:00")}, 2026, "2026-09-10"},
	} {
		evs, st, err := SSHDLog(readers(c.files...), c.year, time.UTC)
		var got []string
		for _, e := range evs {
			got = append(got, e.Time.Format(time.DateOnly))
		}
		full := len(evs) == strings.Count(strings.Join(c.files, ""), "\n")
		if err != nil || strings.Join(got, " ") != c.want || full == st.Incomplete() {
			t.Error(c.name, got, st.NotJudged, err)
		}
	}
}

func TestAuditdOfAnotherNode(t *testing.T) {
	const rec = "type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=59 success=yes ppid=1 pid=42 uid=0 exe=\"/a\"\n"
	evs, st, err := Auditd("gpu01", readers("node=gpu02 "+rec))
	if err != nil || len(evs) != 0 || !st.Incomplete() {
		t.Fatal(evs, st.NotJudged, err)
	}
	if evs, st, _ = Auditd("gpu01", readers("node=gpu01 "+rec)); len(evs) != 1 || st.Incomplete() {
		t.Error(evs, st.NotJudged)
	}
}

func TestCannotTellIsCounted(t *testing.T) {
	in := "10 1 1000" + psAt + "12:memory:/slurm/uid_1000/job_9/step_0,1:name=systemd:/x\n"
	evs, st, err := PS("node-1", strings.NewReader(in), nil)
	if err != nil || len(evs) != 1 || evs[0].JobID != "" || !st.Incomplete() {
		t.Error("v1 list:", evs, st, err)
	}
	evs, st, err = PS("node-1", strings.NewReader("10 1 1000"+psAt+"0::/system.slice/cron.service\n"),
		strings.NewReader("PID JOBID STEPID LOCALID GLOBALID\n10 99 0 0 0\n"))
	if err != nil || len(evs) != 1 || evs[0].JobID != "slurm:99" || !st.Incomplete() {
		t.Error("listpids against the cgroup:", evs, st, err)
	}
}

func TestSidecarGPUs(t *testing.T) {
	pod := `{"kind":"Pod","metadata":{"uid":"u","name":"p","namespace":"a","creationTimestamp":"2026-03-01T03:00:00Z"},"spec":{` +
		`"containers":[{"resources":{"limits":{"nvidia.com/gpu":"1"}}}],` +
		`"initContainers":[{"restartPolicy":"Always","resources":{"limits":{"nvidia.com/gpu":"4"}}}]}}`
	evs, _, err := Kube(readers(pod), nil)
	if err != nil || len(evs) != 1 || evs[0].Job.GPUs != 5 {
		t.Fatal(evs, err)
	}
}

func TestSameFileTwice(t *testing.T) {
	j := journal("0", "sshd", unit, good)
	evs, st, err := SSHDJournal(readers(j, j))
	if err != nil || len(evs) != 1 || len(st.Notes) == 0 {
		t.Error("journal:", len(evs), st, err)
	}
	log := "Jan  5 12:00:00 node-1 sshd[1]: " + good + "\nSep 10 12:00:00 node-1 sshd[2]: " + good + "\n"
	evs, st, err = SSHDLog(readers(log, log), 2026, time.UTC)
	if err != nil || len(evs) != 2 || st.Incomplete() {
		t.Error("syslog:", evs, st, err)
	}
	a := "type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=59 success=yes ppid=1 pid=42 uid=0 exe=\"/a\"\n"
	evs, st, err = Auditd("node-1", readers(a, a))
	if err != nil || len(evs) != 1 || len(st.Notes) == 0 {
		t.Error("auditd:", len(evs), st, err)
	}
}

func TestGenerateNameIsOneEvent(t *testing.T) {
	const at = "2026-03-01T03:00:00"
	pod := `{"kind":"Pod","metadata":{"uid":"u","name":"p-abcde","generateName":"p-","namespace":"tenant-a","creationTimestamp":"` + at + `Z"},"spec":{"containers":[{}]}}`
	rec := func(id, user string) string { return auditLine(id, user, "pods", "", "", at, "") }
	evs, st, err := Kube(readers(pod), readers(rec("1", "alice")))
	if err != nil || len(evs) != 1 || evs[0].User != "" || !st.Incomplete() {
		t.Error(evs, st, err)
	}
	// Two creators that fit: neither record is thrown away.
	evs, st, err = Kube(readers(pod), readers(rec("1", "alice")+rec("2", "eve")))
	if err != nil || len(evs) != 3 || byUser(evs, "eve") != 1 || !st.Incomplete() {
		t.Error(evs, st, err)
	}
}

func TestBadTimeCostsOneRecord(t *testing.T) {
	in := "0001-01-01T00:00:00Z node-1 sshd[1]: " + good + "\nMar  1 12:00:00 node-1 sshd[2]: " + good + "\n"
	evs, st, err := SSHDLog(readers(in), 2026, time.UTC)
	if err != nil || len(evs) != 1 || evs[0].Time.Year() != 2026 || !st.Incomplete() {
		t.Fatal(evs, st, err)
	}
	writes(t, evs)
	pod := `{"kind":"Pod","metadata":{"uid":"u","name":"p","namespace":"a","creationTimestamp":"0001-01-01T00:00:00Z"},"spec":{"containers":[{}]}}`
	if evs, st, err = Kube(readers(pod), nil); err != nil || len(evs) != 0 || !st.Incomplete() {
		t.Error("kube:", evs, st, err)
	}
}

func TestNothingLeftOutSilently(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sacct.txt")
	in := "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n" +
		"1|u|a|gpu|PENDING|Unknown|Unknown|None assigned|\n" +
		"2|u|a|big|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|node-1|gres/gpu=1\n"
	if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	evs, st, err := Sacct([]string{p}, time.UTC)
	if err != nil || len(evs) != 1 || evs[0].Job.Partition != "big" || len(st.Notes) != 1 {
		t.Error("sacct:", evs, st, err)
	}
	x32 := "type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=1073742344 success=yes ppid=1 pid=42 uid=0 exe=\"/a\"\n"
	if evs, st, err = Auditd("n", readers(x32)); err != nil || len(evs) != 1 {
		t.Error("x32:", evs, st, err)
	}
}

func TestObjectCountIsBounded(t *testing.T) {
	defer func(n int) { maxEvents = n }(maxEvents)
	maxEvents = 100
	in := `{"kind":"List","items":[` + strings.Repeat("{},", 100) + `{}]}`
	if _, _, err := Kube(readers(in), nil); err == nil || !strings.Contains(err.Error(), "objects") {
		t.Fatal(err)
	}
	// kubectl writes items before kind.
	in = `{"apiVersion":"v1","items":[` + jobObject("u", "a", "j", "2026-03-01T03:00:00") + `],"kind":"List","metadata":{"resourceVersion":""}}`
	if evs, _, err := Kube(readers(in), nil); err != nil || len(evs) != 1 {
		t.Error(evs, err)
	}
}

// A kubepods name below a container is neither a pod's nor the host's.
func TestPodCgroupBelowDocker(t *testing.T) {
	id := strings.Repeat("a", 64)
	in := "10 1 0" + psAt + "0::/system.slice/docker-" + id + ".scope/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-" + id + ".scope\n"
	evs, st, err := PS("node-1", strings.NewReader(in), nil)
	if err != nil || len(evs) != 1 || evs[0].Proc.Cgroup != "" || evs[0].PodUID != "" || !st.Incomplete() {
		t.Error(evs, st, err)
	}
}
