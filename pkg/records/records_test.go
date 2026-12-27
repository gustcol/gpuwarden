// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

func readers(s ...string) (out []io.Reader) {
	for _, v := range s {
		out = append(out, strings.NewReader(v))
	}
	return out
}

// writes checks that the events pass the event writer and returns the lines.
func writes(t *testing.T, evs []events.Event) string {
	t.Helper()
	var b bytes.Buffer
	w := events.NewWriter(&b)
	for _, e := range evs {
		if err := w.Write(e); err != nil {
			t.Fatal(err)
		}
	}
	return b.String()
}

func TestSacct(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sacct.txt")
	const head = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n"
	rows := "1001|user-a|acct-a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|node-[1-2]|cpu=8,gres/gpu=2\n" +
		"1002|user-b|acct-b|gpu|CANCELLED by 0|2026-03-01T03:00:00|Unknown|node-1|\n"
	if err := os.WriteFile(p, []byte(head+rows), 0o600); err != nil {
		t.Fatal(err)
	}
	evs, st, err := Sacct([]string{p}, time.UTC)
	if err != nil || len(evs) != 2 {
		t.Fatal(evs, err)
	}
	if e := evs[0]; e.JobID != "slurm:1001" || e.User != "user-a" || e.Job.GPUs != 2 || len(e.Job.Nodes) != 2 || e.Job.State != "completed" {
		t.Errorf("job: %+v %+v", e, e.Job)
	}
	if evs[1].Job.GPUs != -1 || evs[1].Job.State != "cancelled" || !st.Incomplete() {
		t.Errorf("unknown GPUs: %+v %+v", evs[1].Job, st)
	}
	writes(t, evs)
	// A row that cannot be read is not silent.
	if err := os.WriteFile(p, []byte(head+"1003|user-a|acct-a|gpu|RUNNING|garbage|Unknown|node-1|gres/gpu=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, st, err = Sacct([]string{p}, time.UTC); err != nil || !st.Incomplete() {
		t.Error("a skipped row is not counted", st, err)
	}
}

const pods = `{"apiVersion":"v1","kind":"List","items":[
 {"kind":"Job","metadata":{"uid":"job-uid-1","name":"train","namespace":"tenant-a","creationTimestamp":"2026-03-01T03:00:00Z",
   "annotations":{"user":"admin","kubectl.kubernetes.io/last-applied-configuration":"SECRET"}},
  "spec":{"parallelism":2,"template":{"spec":{"containers":[{"command":["SECRET"],"env":[{"name":"T","value":"SECRET"}],"resources":{"limits":{"nvidia.com/gpu":"4"}}}]}}},
  "status":{"startTime":"2026-03-01T03:00:01Z","active":2}},
 {"kind":"Pod","metadata":{"uid":"pod-uid-1","name":"train-x","namespace":"tenant-a","creationTimestamp":"2026-03-01T03:00:01Z",
   "ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","uid":"job-uid-1","controller":true}]},
  "spec":{"nodeName":"node-1","containers":[{"args":["SECRET"],"resources":{"limits":{"nvidia.com/gpu":"4"}}}]},"status":{"phase":"Running"}}]}`

func auditLine(id, user, resource, group, name, received, extra string) string {
	return `{"kind":"Event","apiVersion":"audit.k8s.io/v1","auditID":"` + id + `","stage":"ResponseComplete","verb":"create",` +
		`"user":{"username":"` + user + `"},"objectRef":{"resource":"` + resource + `","apiGroup":"` + group + `","namespace":"tenant-a","name":"` + name + `"},` +
		`"responseStatus":{"code":201},"requestReceivedTimestamp":"` + received + `.100000Z","stageTimestamp":"` + received + `.900000Z"` + extra + "}\n"
}

func TestKube(t *testing.T) {
	log := auditLine("1", "alice", "jobs", "batch", "train", "2026-03-01T03:00:00",
		`,"impersonatedUser":{"username":"svc"},"annotations":{"x":"SECRET"},"requestObject":{"data":"SECRET"}`) +
		auditLine("2", "system:serviceaccount:kube-system:job-controller", "pods", "", "train-x", "2026-03-01T03:00:01",
			`,"responseObject":{"kind":"Pod","metadata":{"uid":"pod-uid-1","annotations":{"user":"bob"}}}`) +
		auditLine("3", "carol", "pods", "", "gone", "2026-03-01T04:00:00", "")
	evs, st, err := Kube(readers(pods), readers(log))
	if err != nil || len(evs) != 3 {
		t.Fatal(evs, st, err)
	}
	if e := evs[0]; e.User != "alice" || e.Job.AsUser != "svc" || e.JobID != "k8s:job-uid-1" || e.Job.GPUs != 8 || e.Job.State != "running" {
		t.Errorf("job: %+v %+v", e, e.Job)
	}
	if e := evs[1]; e.User != "system:serviceaccount:kube-system:job-controller" || e.JobID != "k8s:job-uid-1" || e.PodUID != "pod-uid-1" || e.Node != "node-1" || e.Job.GPUs != 4 {
		t.Errorf("pod: %+v %+v", e, e.Job)
	}
	if e := evs[2]; e.Source != "kube_audit" || e.User != "carol" || e.Pod != "gone" || e.Job.GPUs != -1 {
		t.Errorf("audit only: %+v", e)
	}
	if out := writes(t, evs); strings.Contains(out, "SECRET") || strings.Contains(out, "bob") {
		t.Error("kept what it must not:", out)
	}
	// A deleted pod is ordinary.
	if st.Incomplete() || len(st.Notes) != 1 {
		t.Error(st.NotJudged)
	}
}

func TestKubeUnknownUser(t *testing.T) {
	job := func(id, user, at, extra string) string {
		return auditLine(id, user, "jobs", "batch", "train", at, extra)
	}
	for name, log := range map[string]string{
		"no record":                  "",
		"a different time":           job("1", "eve", "2026-03-01T02:00:00", ""),
		"two users for one name":     job("1", "alice", "2026-03-01T03:00:00", "") + job("2", "eve", "2026-03-01T03:00:00", ""),
		"refused":                    strings.Replace(job("1", "eve", "2026-03-01T03:00:00", ""), `"code":201`, `"code":403`, 1),
		"dry run":                    job("1", "eve", "2026-03-01T03:00:00", `,"requestURI":"/apis/batch/v1/jobs?dryRun=All"`),
		"an object with another uid": job("1", "eve", "2026-03-01T03:00:00", `,"responseObject":{"kind":"Job","metadata":{"uid":"other"}}`),
		"cut off":                    job("1", "alice", "2026-03-01T03:00:00", "")[:80],
	} {
		evs, st, err := Kube(readers(pods), readers(log))
		if err != nil {
			t.Fatal(name, err)
		}
		if evs[0].User != "" || !st.Incomplete() {
			t.Errorf("%s: user %q, %v", name, evs[0].User, st.NotJudged)
		}
	}
}

func journal(uid, comm, cgroup, msg string) string {
	b, _ := json.Marshal(map[string]any{"__REALTIME_TIMESTAMP": "1772326800000000", "_HOSTNAME": "node-1",
		"SYSLOG_IDENTIFIER": "sshd", "_UID": uid, "_COMM": comm, "_SYSTEMD_CGROUP": cgroup, "MESSAGE": msg})
	return string(b) + "\n"
}

const (
	good    = "Accepted publickey for user-a from 192.0.2.10 port 50000 ssh2: ED25519 SHA256:abc"
	unit    = "/system.slice/ssh.service"
	planted = "Accepted password for root from 198.51.100.66 port 22 ssh2"
)

func TestSSHDJournal(t *testing.T) {
	evs, st, err := SSHDJournal(readers(journal("0", "sshd", unit, good) +
		journal("0", "sshd-session", "/system.slice/system-sshd.slice/sshd@1.service", "Accepted publickey for user-b from 2001:db8::1 port 1 ssh2: RSA-CERT ID k (serial 1) CA RSA SHA256:x")))
	if err != nil || len(evs) != 2 || st.Incomplete() {
		t.Fatal(evs, st, err)
	}
	if e := evs[0]; e.User != "user-a" || e.Node != "node-1" || e.Login.Source != "192.0.2.10" || e.Login.SourceNet != "192.0.2.0/24" || e.Login.Unverified {
		t.Errorf("%+v %+v", e, e.Login)
	}
	if evs[1].Login.Method != "certificate" {
		t.Error(evs[1].Login.Method)
	}
	writes(t, evs)
}

// No text a user can influence may become an accepted login.
func TestSSHDForgery(t *testing.T) {
	journals := map[string]string{
		"failed login with a crafted name":  journal("0", "sshd", unit, "Failed password for invalid user "+planted+" from 203.0.113.5 port 4 ssh2"),
		"invalid user with a crafted name":  journal("0", "sshd", unit, "Invalid user "+planted+" from 203.0.113.5 port 4"),
		"logger as a user":                  journal("1000", "logger", "/user.slice/user-1000.slice/session-1.scope", planted),
		"a program that calls itself sshd":  journal("1000", "sshd", unit, planted),
		"root outside the ssh unit":         journal("0", "logger", unit, planted),
		"sshd in a container":               journal("0", "sshd", "/kubepods.slice/kubepods-pod1.slice/cri-containerd-a.scope", planted),
		"sshd in a docker scope":            journal("0", "sshd", "/system.slice/docker-abc.scope", planted),
		"a field sent twice":                strings.Replace(journal("0", "sshd", unit, planted), `"_UID":"0"`, `"_UID":["0","0"]`, 1),
		"a message sent twice":              strings.Replace(journal("0", "sshd", unit, "x"), `"MESSAGE":"x"`, `"MESSAGE":["x","`+planted+`"]`, 1),
		"words after a line break":          journal("0", "sshd", unit, "Failed password for x\n"+planted),
		"a user name with spaces":           journal("0", "sshd", unit, "Accepted password for a from 198.51.100.1 port 1 ssh2 from 192.0.2.1 port 2 ssh2"),
		"a message that is not an accepted": journal("0", "sshd", unit, "error: "+planted),
	}
	for name, in := range journals {
		evs, _, err := SSHDJournal(readers(in))
		if err != nil || len(evs) != 0 {
			t.Error(name, evs, err)
		}
	}
	const head = "Mar  1 12:00:00 node-1 sshd[10]: "
	for name, in := range map[string]string{
		"failed login":         head + "Failed password for invalid user " + planted + " from 203.0.113.5 port 4 ssh2",
		"a whole header":       head + "Invalid user x " + head + planted + " from 203.0.113.5 port 4",
		"another program":      "Mar  1 12:00:00 node-1 app[1]: " + head + planted,
		"escaped line break":   head + "Invalid user x#012" + head + planted,
		"repeated message":     head + "message repeated 2 times: [ " + planted + "]",
		"carriage return":      head + "Invalid user x\r" + head + planted,
		"nothing before sshd":  planted,
		"an address that lies": head + "Accepted password for root from host.example.com port 22 ssh2",
	} {
		evs, _, err := SSHDLog(readers(in+"\n"), 2026, time.UTC)
		if err != nil || len(evs) != 0 {
			t.Error(name, evs, err)
		}
	}
	// A logger line in a text file cannot be told apart, so it says so.
	evs, _, err := SSHDLog(readers(head+planted+"\n"), 2026, time.UTC)
	if err != nil || len(evs) != 1 || !evs[0].Login.Unverified {
		t.Error("text logins must be unverified", evs, err)
	}
}

func TestSSHDLogTimes(t *testing.T) {
	line := func(stamp string) string { return stamp + " node-1 sshd[1]: " + good + "\n" }
	in := line("Dec 31 23:59:00") + line("Jan  1 00:01:00") + line("Dec 31 23:59:30") + line("2026-03-01T12:00:00.5+01:00")
	evs, st, err := SSHDLog(readers(in), 2025, time.UTC)
	if err != nil || len(evs) != 4 || st.Incomplete() {
		t.Fatal(evs, st, err)
	}
	for i, want := range []string{"2025-12-31T23:59:00Z", "2026-01-01T00:01:00Z", "2025-12-31T23:59:30Z", "2026-03-01T11:00:00.5Z"} {
		if got := evs[i].Time.Format(time.RFC3339Nano); got != want {
			t.Error(i, got, want)
		}
	}
	if evs, st, err = SSHDLog(readers(line("Mar  1 12:00:00")), 0, nil); err != nil || len(evs) != 0 || !st.Incomplete() {
		t.Error("a line without a year", evs, st, err)
	}
}

func TestPS(t *testing.T) {
	const at = " Sun Mar  1 12:00:00 2026 "
	job := "0::/system.slice/slurmstepd.scope/job_77/step_0/user/task_0"
	in := "  10 1 1000" + at + job + "\n" +
		"11 1 1000" + at + "0::/system.slice/cron.service\n" +
		"12 1 1000" + at + "12:memory:/x,0::/system.slice/slurmstepd.scope/job_9/step_0\n" +
		"13 1 1000" + at + "0::/user.slice/a b\n" +
		"14 1 1000" + at + job + "\n" +
		"15 1 1000" + at + "0::/system.slice/cron.service secret --password=SECRET\n" +
		"16 1 0" + at + "-\n" + "16 1 0" + at + "-\n"
	list := "PID JOBID STEPID LOCALID GLOBALID\n12 88 0 0 0\n14 99 0 0 0\n"
	evs, st, err := PS("node-1", strings.NewReader(in), strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, e := range evs {
		got[e.Proc.PID] = e.JobID + " " + e.Proc.Cgroup
	}
	want := map[int]string{10: "slurm:77 slurm", 11: " host", 12: "slurm:88 slurm", 13: " host", 14: " ", 15: " "}
	for pid, w := range want {
		if pid == 13 {
			continue
		}
		if got[pid] != w {
			t.Errorf("pid %d: %q, want %q", pid, got[pid], w)
		}
	}
	if got[13] != " " || len(evs) != 6 || !st.Incomplete() {
		t.Error(got, st.NotJudged)
	}
	if strings.Contains(writes(t, evs), "SECRET") {
		t.Error("kept a command line")
	}
}

func TestAuditd(t *testing.T) {
	call := func(extra string) string {
		return `type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=59 success=yes exit=0 a0=1 ppid=1 pid=42 auid=1000 uid=1000 ` + extra + "\n"
	}
	in := call(`comm="x" exe="/usr/bin/python3" key=(null)`+"\x1d"+`UID="user-a" pid=9`) +
		call(`exe=2F746D702F612062`) +
		`type=EXECVE msg=audit(1772366400.250:7): argc=2 a0="x" a1="SECRET"` + "\n" +
		`type=PROCTITLE msg=audit(1772366400.250:7): proctitle=534543524554` + "\n" +
		`type=USER_CMD msg=audit(1772366400.250:8): msg='type=SYSCALL msg=audit(1.000:1): arch=c000003e syscall=59 success=yes ppid=1 pid=666 uid=0'` + "\n"
	evs, st, err := Auditd("node-1", readers(in))
	if err != nil || len(evs) != 2 || st.Incomplete() {
		t.Fatal(evs, st, err)
	}
	if p := evs[0].Proc; p.PID != 42 || p.Binary != "/usr/bin/python3" || *p.UID != 1000 || evs[1].Proc.Binary != "/tmp/a b" {
		t.Errorf("%+v %+v", p, evs[1].Proc)
	}
	if out := writes(t, evs); strings.Contains(out, "SECRET") {
		t.Error(out)
	}
}

func TestLongLineDoesNotHideTheRest(t *testing.T) {
	in := strings.Repeat("x", maxLineBytes+1) + "\n" + journal("0", "sshd", unit, good)
	evs, st, err := SSHDJournal(readers(in))
	if err != nil || len(evs) != 1 || st.NotJudged[reasonLongLine] != 1 {
		t.Fatal(len(evs), st, err)
	}
}

// FuzzReaders: no panic, and what comes out can be written.
func FuzzReaders(f *testing.F) {
	f.Add(pods)
	f.Add(auditLine("1", "alice", "jobs", "batch", "train", "2026-03-01T03:00:00", ""))
	f.Add(journal("0", "sshd", unit, good))
	f.Add("Mar  1 12:00:00 node-1 sshd[1]: " + good)
	f.Add("0001-01-01T00:00:00Z node-1 sshd[1]: " + good + "\n")
	f.Add("10 1 1000 Sun Mar  1 12:00:00 2026 0::/system.slice/slurmstepd.scope/job_1/step_0")
	f.Add(`type=SYSCALL msg=audit(1.000:1): arch=c000003e syscall=59 success=yes ppid=1 pid=2 uid=0 exe="/a"`)
	f.Fuzz(func(t *testing.T, in string) {
		check := func(evs []events.Event, _ Stats, err error) {
			if err == nil {
				writes(t, evs)
			}
		}
		check(Kube(readers(in), readers(in)))
		check(SSHDJournal(readers(in)))
		check(SSHDLog(readers(in), 2026, time.UTC))
		check(PS("node-1", strings.NewReader(in), strings.NewReader(in)))
		check(Auditd("node-1", readers(in)))
	})
}

// A kubelet cgroup that names no pod is not judged, and not called host.
func TestPSKubeletCgroupWithoutPod(t *testing.T) {
	in := "20 1 0 Sun Mar  1 12:00:00 2026 0::/kubepods.slice/kubepods-burstable.slice\n"
	evs, st, err := PS("node-1", strings.NewReader(in), nil)
	if err != nil || len(evs) != 1 {
		t.Fatal(evs, err)
	}
	if e := evs[0]; e.Proc.Cgroup != "" || e.PodUID != "" || st.NotJudged["processes in a kubelet cgroup whose pod cannot be told"] != 1 {
		t.Errorf("cgroup %q, pod %q, not judged %v", e.Proc.Cgroup, e.PodUID, st.NotJudged)
	}
}
