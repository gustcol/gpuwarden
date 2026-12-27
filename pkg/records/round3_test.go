// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

const controllerUser = "system:serviceaccount:kube-system:job-controller"

func savedPod(uid, name, at, owner string) string {
	if owner != "" {
		owner = `,"ownerReferences":[{"apiVersion":"batch/v1","kind":"Job","uid":"` + owner + `","controller":true}]`
	}
	return `{"kind":"Pod","metadata":{"uid":"` + uid + `","name":"` + name + `","namespace":"tenant-a","creationTimestamp":"` + at + `Z"` + owner + `},` +
		`"spec":{"containers":[{}]},"status":{"phase":"Running"}}`
}

func healthy(t *testing.T, name string, want int, evs []events.Event, st Stats, err error) {
	t.Helper()
	if err != nil || len(evs) != want || st.Incomplete() {
		t.Errorf("%s: %d events, want %d, %v, %v", name, len(evs), want, st.NotJudged, err)
	}
}

// An ordinary cluster: objects older than the audit log, a pod that was
// deleted, a Job's pod, and no final line break in the log.
func TestHealthyClusterDump(t *testing.T) {
	old := savedPod("u-old", "etcd", "2026-02-01T00:00:00", "")
	oldJob := jobObject("u-oj", "tenant-a", "oldjob", "2026-02-01T00:00:00")
	oldJobPod := savedPod("u-ojp", "oldjob-x", "2026-02-01T00:00:01", "u-oj")
	job := jobObject("u-j", "tenant-a", "train", "2026-03-01T03:00:00")
	jobPod := savedPod("u-jp", "train-x", "2026-03-01T03:00:01", "u-j")
	objects := list(old, oldJob, oldJobPod, job, jobPod)
	log := auditLine("1", "alice", "jobs", "batch", "train", "2026-03-01T03:00:00", "") +
		auditLine("2", controllerUser, "pods", "", "train-x", "2026-03-01T03:00:01", "") +
		auditLine("3", "carol", "pods", "", "rolled", "2026-03-01T04:00:00", "")
	evs, st, err := Kube(readers(objects), readers(strings.TrimSuffix(log, "\n")))
	healthy(t, "kube with audit", 6, evs, st, err)
	for _, e := range evs {
		if strings.HasPrefix(e.PodUID, "u-o") && e.User != "" {
			t.Error("an old object got a user:", e)
		}
	}
	evs, st, err = Kube(readers(objects), nil)
	healthy(t, "kube without audit", 5, evs, st, err)
}

func TestHealthyHostRecords(t *testing.T) {
	const head = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES"
	const row = "1|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|node-1|gres/gpu=1"
	for name, text := range map[string]string{
		"whole":               head + "\n" + row + "\n",
		"parsable, no break":  head + "|\n" + row + "|",
		"spare, no break":     head + "|Comment\n" + row + "|x",
		"pending and running": head + "\n" + row + "\n2|u|a|gpu|PENDING|Unknown|Unknown|None assigned|\n",
	} {
		evs, st, err := Sacct(sacctFiles(t, text), time.UTC)
		healthy(t, "sacct "+name, 1, evs, st, err)
	}

	id := strings.Repeat("a", 64)
	ps := "1 0 0" + psAt + "0::/init.scope\n" +
		"2 1 0" + psAt + "11:memory:/slurm,0::/system.slice/slurmd.service\n" +
		"7 1 0" + psAt + "11:memory:/system.slice/slurm-exporter.service,0::/system.slice/slurm-exporter.service\n" +
		"3 1 0" + psAt + "0::/custom.slice/custom-kubepods.slice/custom-kubepods-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-" + id + ".scope\n" +
		"4 1 0" + psAt + "0::/system.slice/gone.service (deleted)\n" +
		"5 1 0" + psAt + "11:memory:/kubepods/besteffort/pod11111111-2222-3333-4444-555555555555/" + id + ",1:cpu:/\n" +
		"6 1 0" + psAt + "12:memory:/slurm/uid_1/job_98/step_0,1:cpu:/\n"
	evs, st, err := PS("node-1", strings.NewReader(ps), strings.NewReader("PID JOBID STEPID LOCALID GLOBALID\n6 98 0 0 0"))
	healthy(t, "ps and listpids", 7, evs, st, err)
	if err == nil && len(evs) == 7 && (evs[3].PodUID == "" || evs[6].JobID != "slurm:98") {
		t.Error(evs[3], evs[6])
	}
	// The same job process with a listpids that does not name it.
	_, st, err = PS("node-1", strings.NewReader("6 1 0"+psAt+"12:memory:/slurm/uid_1/job_98/step_0,1:cpu:/\n"), nil)
	if err != nil || !st.Incomplete() {
		t.Error("v1 job without listpids:", st, err)
	}

	audit := "type=SYSCALL msg=audit(1772366400.250:7): arch=c000003e syscall=59 success=yes ppid=1 pid=42 uid=0 exe=\"/a\"\n" +
		"type=SYSCALL msg=audit(1772366400.250:8): arch=40000003 syscall=4 success=yes ppid=1 pid=43 uid=0 exe=\"/b\"\n" +
		"type=SYSCALL msg=audit(1772366400.250:9): arch=40000003 syscall=11 success=yes ppid=1 pid=44 uid=0 exe=\"/c\"\n"
	evs, st, err = Auditd("node-1", readers(audit))
	healthy(t, "auditd", 2, evs, st, err)

	syslog := "Mar  1 12:00:00 node-1 sshd[1]: " + good + "\n" +
		"Mar  1 12:00:01 node-1 sudo:  root : COMMAND=/usr/bin/grep sshd: Accepted /var/log/auth.log\n"
	evs, st, err = SSHDLog(readers(syslog), 2026, time.UTC)
	healthy(t, "sshd-log", 1, evs, st, err)

	evs, st, err = SSHDJournal(readers(strings.TrimSuffix(journal("0", "sshd", unit, good), "\n")))
	healthy(t, "journal", 1, evs, st, err)
}
