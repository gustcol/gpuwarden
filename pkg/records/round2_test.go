// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func sacctFiles(t *testing.T, texts ...string) []string {
	t.Helper()
	var paths []string
	for i, text := range texts {
		p := filepath.Join(t.TempDir(), fmt.Sprintf("sacct%d.txt", i))
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

// A step back that is too short to be a new year, and too long to be a late
// line, leaves the year unknown and the clock where it was.
func TestSyslogStepBack(t *testing.T) {
	line := func(stamp string) string { return stamp + " node-1 sshd[1]: " + good + "\n" }
	for _, c := range []struct {
		name  string
		files []string
		want  string
	}{
		{"clock set back", []string{line("Mar 10 10:00:00") + line("Mar  7 10:00:00") + line("Mar 11 10:00:00")}, "2023-03-10 2023-03-11"},
		{"newest first", []string{line("Feb  5 10:00:00"), line("Jan  5 10:00:00")}, "2023-02-05"},
	} {
		evs, st, err := SSHDLog(readers(c.files...), 2023, time.UTC)
		var got []string
		for _, e := range evs {
			got = append(got, e.Time.Format(time.DateOnly))
		}
		if err != nil || strings.Join(got, " ") != c.want || !st.Incomplete() {
			t.Error(c.name, got, st.NotJudged, err)
		}
	}
}

func TestEmptySacctFile(t *testing.T) {
	const head = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES\n"
	row := head + "1|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|node-1|gres/gpu=1\n"
	if _, _, err := Sacct(sacctFiles(t, row, ""), time.UTC); err == nil {
		t.Error("an empty file was accepted")
	}
	if evs, st, err := Sacct(sacctFiles(t, row, head), time.UTC); err != nil || len(evs) != 1 || st.Incomplete() {
		t.Error("a header only:", evs, st, err)
	}
}

func TestV1ProcessThatListpidsDoesNotName(t *testing.T) {
	in := "11 1 1000" + psAt + "12:memory:/slurm/uid_1/job_98/step_0,1:cpu:/\n"
	evs, st, err := PS("node-1", strings.NewReader(in), strings.NewReader("PID JOBID STEPID LOCALID GLOBALID\n10 99 0 0 0\n"))
	if err != nil || len(evs) != 1 || evs[0].JobID != "" || !st.Incomplete() {
		t.Error(evs, st, err)
	}
}

// A valid export counts its pending jobs, and a job that ran and has no start
// or node list is not "never started".
func TestJobsWithoutStartOrNodes(t *testing.T) {
	const head = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES|Cluster|Restarts\n"
	pending := "2|u|a|gpu|PENDING|Unknown|Unknown|None assigned||c|0\n"
	body := "#gpuwarden-sacct-export version=1 start=2026-03-01T00:00:00Z end=2026-03-02T00:00:00Z saved=2026-03-02T00:05:00Z flags=-a,-D,-X,-P,--local queue=empty\n" +
		head + "1|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T02:00:00|node-1|gres/gpu=1|c|0\n" + pending
	export := body + fmt.Sprintf("#gpuwarden-sacct-end rows=2 sha256=%x\n", sha256.Sum256([]byte(body)))
	evs, st, err := Sacct(sacctFiles(t, export), time.UTC)
	if err != nil || len(evs) != 1 || len(st.Notes) != 1 || st.Incomplete() {
		t.Error("export:", evs, st, err)
	}
	for _, row := range []string{
		"3|u|a|gpu|RUNNING|Unknown|Unknown|node-2|gres/gpu=8|c|0\n",
		"3|u|a|gpu|RUNNING|2026-03-01T01:00:00|Unknown||gres/gpu=8|c|0\n",
	} {
		_, st, err = Sacct(sacctFiles(t, head+row), time.UTC)
		if err != nil || !st.Incomplete() || len(st.Notes) != 0 {
			t.Error("running:", st, err)
		}
	}
}

func TestStaticPodCannotShowAnotherUID(t *testing.T) {
	ctr := "cri-containerd-" + strings.Repeat("a", 64) + ".scope"
	in := "10 1 0" + psAt + "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + strings.Repeat("b", 32) + ".slice/" + ctr +
		"/kubepods-pod11111111_2222_3333_4444_555555555555.slice\n"
	evs, _, err := PS("node-1", strings.NewReader(in), nil)
	if err != nil || len(evs) != 1 || evs[0].PodUID != "" || evs[0].Proc.Cgroup != "kubepods" {
		t.Error(evs, err)
	}
}

// A kubepods name in a place that is not a kubelet's stays not judged, never a
// plain "host".
func TestNestedClusterPodIsNotJudged(t *testing.T) {
	in := "10 1 0" + psAt + "0::/system.slice/docker-" + strings.Repeat("c", 64) + ".scope/kubepods.slice/kubepods-besteffort.slice/" +
		"kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice/cri-containerd-" + strings.Repeat("a", 64) + ".scope\n"
	evs, st, err := PS("node-1", strings.NewReader(in), nil)
	if err != nil || len(evs) != 1 || evs[0].PodUID != "" || evs[0].Proc.Cgroup != "" || !st.Incomplete() {
		t.Error(evs, st, err)
	}
}

func TestLoginCutInsideTheHeader(t *testing.T) {
	_, st, err := SSHDLog(readers(good+"\n"), 2026, time.UTC)
	if err != nil || !st.Incomplete() {
		t.Error(st, err)
	}
}
