// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const blindUID = "3f2a1b4c-0000-4111-8222-333344445555"

// denied makes a call fail for the processes in pids with err.
func denied[T any](call func(string) (T, error), depth int, err error, pids ...string) func(string) (T, error) {
	return func(path string) (T, error) {
		p := path
		for range depth {
			p = filepath.Dir(p)
		}
		if slices.Contains(pids, filepath.Base(p)) {
			var zero T
			return zero, &fs.PathError{Op: "open", Path: path, Err: err}
		}
		return call(path)
	}
}

func blindRoot(t *testing.T) string {
	return fakeProc(t, map[int][]string{
		100: {"/dev/nvidia0"},
		200: {"/dev/nvidia0", "/dev/null"},
		300: {"/dev/null"},
	}, map[int]string{200: podCgroup("cri-containerd"), 300: podCgroup("cri-containerd")})
}

func TestScanProcCountsWhatItCannotRead(t *testing.T) {
	for name, tc := range map[string]struct {
		opt        ScanOptions
		unreadable int
		pods       int
		hits       int
	}{
		"list refused":     {ScanOptions{OpenDir: denied(openDir, 1, syscall.EACCES, "200", "300")}, 2, 2, 1},
		"readlink refused": {ScanOptions{Readlink: denied(os.Readlink, 2, syscall.EPERM, "200", "300")}, 2, 2, 1},
		"process is gone":  {ScanOptions{OpenDir: denied(openDir, 1, syscall.ENOENT, "200", "300")}, 0, 0, 1},
		"process exits":    {ScanOptions{OpenDir: denied(openDir, 1, syscall.ESRCH, "200")}, 0, 0, 1},
		"fd just closed":   {ScanOptions{Readlink: denied(os.Readlink, 2, syscall.ENOENT, "200")}, 0, 0, 1},
		"other list error": {ScanOptions{OpenDir: denied(openDir, 1, syscall.EIO, "300")}, 1, 1, 2},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ScanProcWith(blindRoot(t), tc.opt)
			if err != nil {
				t.Fatal(err)
			}
			if res.Unreadable != tc.unreadable || res.UnreadablePods[blindUID] != tc.pods || len(res.Hits) != tc.hits {
				t.Errorf("scan = %+v", res)
			}
		})
	}
}

// The cgroup of a process stays readable, and it can be hostile or missing.
func TestScanProcUnreadableWithoutUsableCgroup(t *testing.T) {
	root := fakeProc(t, map[int][]string{1: {}, 2: {}}, map[int]string{2: "0::/kubepods/podnot-a-uid/x\n"})
	res, err := ScanProcWith(root, ScanOptions{OpenDir: denied(openDir, 1, syscall.EACCES, "1", "2")})
	if err != nil || res.Unreadable != 2 || len(res.UnreadablePods) != 0 {
		t.Fatalf("scan = %+v, %v", res, err)
	}
}

func blindAgent(t *testing.T, root string, status string, logs *[]string) (*Agent, *bytes.Buffer) {
	t.Helper()
	if status != "" {
		if err := os.MkdirAll(filepath.Join(root, "self"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "self", "status"), []byte(status), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pods := filepath.Join(t.TempDir(), "pods.json")
	if err := os.WriteFile(pods, []byte(podListJSON()), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: root, Pods: FilePods(pods), Out: &out,
		Now:  func() time.Time { return time.Unix(1000, 0) },
		Logf: func(f string, v ...any) { *logs = append(*logs, f) }})
	a.scan = ScanOptions{OpenDir: denied(openDir, 1, syscall.EACCES, "200", "300")}
	return a, &out
}

func states(recs []Record) (out []Record) {
	for _, r := range recs {
		if r.Type == TypeSourceState {
			out = append(out, r)
		}
	}
	return out
}

func TestAgentRecordsUnreadableProcesses(t *testing.T) {
	var logs []string
	a, out := blindAgent(t, blindRoot(t), "", &logs)
	if err := a.Run(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadAll(out)
	if err != nil {
		t.Fatal(err)
	}
	if h := recs[len(recs)-1].Heartbeat; h == nil || h.Sources[SourceProc] != StatePartial {
		t.Errorf("heartbeat %+v, want proc read in part", h)
	}
	st := states(recs)
	if len(st) != 2 {
		t.Fatalf("state records = %+v", st)
	}
	node, pod := st[0], st[1]
	if node.Source != SourceProc || node.State != StateError || node.UnreadableProcesses != 2 || node.PodUID != "" {
		t.Errorf("node record = %+v", node)
	}
	if pod.PodUID != blindUID || pod.UnreadableProcesses != 2 || pod.State != StateError {
		t.Errorf("pod record = %+v", pod)
	}
}

func TestAgentNamesTheMissingCapability(t *testing.T) {
	for status, want := range map[string]string{
		"CapEff:\t0000000000080000\n": "missing CAP_DAC_READ_SEARCH",
		"CapEff:\t0000000000000004\n": "missing CAP_SYS_PTRACE",
		"CapEff:\t0000000000000000\n": "missing CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE",
		"CapEff:\t0000000000080004\n": "AppArmor",
		"CapEff:\tnonsense\n":         "CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE",
		"":                            "CAP_DAC_READ_SEARCH and CAP_SYS_PTRACE",
	} {
		var logs []string
		root := blindRoot(t)
		a, _ := blindAgent(t, root, status, &logs)
		for range 3 {
			if _, err := a.Collect(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		if len(logs) != 1 || !strings.Contains(a.blindReason(), want) {
			t.Errorf("status %q: %d lines, reason %q", status, len(logs), a.blindReason())
		}
	}
}

func TestAgentRecordsAFailedScan(t *testing.T) {
	var logs []string
	a, _ := blindAgent(t, filepath.Join(t.TempDir(), "absent"), "", &logs)
	recs, _ := a.Collect(context.Background())
	st := states(recs)
	if len(st) != 1 || st[0].State != StateError || st[0].UnreadableProcesses != 0 {
		t.Fatalf("state records = %+v", st)
	}
}

func TestProcGaps(t *testing.T) {
	at := func(s int) time.Time { return time.Unix(int64(s), 0) }
	rec := func(s int, node, state string, n int, pod string) Record {
		return Record{Type: TypeSourceState, Source: SourceProc, Time: at(s), Node: node, State: state, UnreadableProcesses: n, Namespace: "ns", Pod: pod}
	}
	if g := ProcGaps(nil); g.Rounds != 0 {
		t.Errorf("empty: %+v", g)
	}
	g := ProcGaps([]Record{
		rec(1, "b", StateError, 3, ""), rec(1, "b", StateError, 1, "p"), rec(2, "b", StateError, 2, ""),
		rec(1, "a", "", 0, ""), // an unknown state is not ok
		rec(3, "a", StateOK, 0, ""),
		{Type: TypeSourceState, Source: SourceDCGM, Time: at(9), Node: "a", State: StateError},
	})
	if g.Rounds != 3 || !slices.Equal(g.Nodes, []string{"a", "b"}) || g.MaxUnreadable != 3 || !slices.Equal(g.Pods, []string{"ns/p"}) {
		t.Errorf("gaps = %+v", g)
	}
}

// An ok state tells a reader that the node was checked. It goes with other
// records only: alone it would make an empty round look like one.
func TestAgentStatesPerRound(t *testing.T) {
	var logs []string
	a, _ := blindAgent(t, blindRoot(t), "", &logs)
	a.scan = ScanOptions{}
	recs, err := a.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st := states(recs); len(st) != 1 || st[0].State != StateOK || st[0].UnreadableProcesses != 0 {
		t.Errorf("state records = %+v", st)
	}
	empty := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: t.TempDir()})
	if recs, err = empty.Collect(context.Background()); err != nil || len(recs) != 0 {
		t.Errorf("nothing to say: %+v, %v", recs, err)
	}
	// A gap is written even alone, since leaving it out would hide it.
	alone := NewAgent(Config{Node: "n", HostPID: true, ProcRoot: blindRoot(t)})
	alone.scan = ScanOptions{OpenDir: denied(openDir, 1, syscall.EACCES, "100", "200", "300")}
	if recs, err = alone.Collect(context.Background()); err != nil || len(states(recs)) != 2 || len(recs) != 2 {
		t.Errorf("gap alone: %+v, %v", recs, err)
	}
}

func TestAgentBudgetIsNoMissingCapability(t *testing.T) {
	var logs []string
	root := blindRoot(t)
	a, _ := blindAgent(t, root, "", &logs)
	a.scan = ScanOptions{Budget: -1}
	for range 3 {
		if _, err := a.Collect(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "time budget") {
		t.Errorf("logs = %q", logs)
	}
}

// CAP_DAC_OVERRIDE also opens the fd directory, so it is not reported missing.
func TestDACOverrideCountsForListing(t *testing.T) {
	var logs []string
	a, _ := blindAgent(t, blindRoot(t), "CapEff:\t0000000000080002\n", &logs)
	if got := a.blindReason(); strings.Contains(got, "CAP_DAC") {
		t.Errorf("reason = %q", got)
	}
}

func TestProcGapsTenantPodsFirst(t *testing.T) {
	var recs []Record
	for _, p := range [][2]string{{"kube-system", "a"}, {"tenant-z", "b"}, {"openshift-x", "c"}, {"gpu-operator", "d"}, {"tenant-a", "e"}, {"", ""}} {
		recs = append(recs, Record{Type: TypeSourceState, Source: SourceProc, Time: time.Unix(1, 0), Node: "n", State: StateError,
			Namespace: p[0], Pod: p[1], UnreadableProcesses: 1})
	}
	g := ProcGaps(recs)
	want := []string{"tenant-a/e", "tenant-z/b", "gpu-operator/d", "kube-system/a", "openshift-x/c"}
	if !slices.Equal(g.Pods, want) || !strings.Contains(g.String(), "5 pod(s) (tenant-a/e, tenant-z/b, gpu-operator/d, ...)") {
		t.Errorf("pods = %v, text %q", g.Pods, g.String())
	}
}

func TestNodesWithoutState(t *testing.T) {
	recs := []Record{
		{Type: TypeGPUProcess, Node: "old"}, {Type: TypeGPUProcess, Node: "new"}, {Type: TypeGPUProcess, Node: "new"},
		{Type: TypeSourceState, Source: SourceProc, Node: "new", State: StateOK}, {Type: TypePod, Node: "no-host-view"},
	}
	if got := NodesWithoutState(recs); !slices.Equal(got, []string{"old"}) || NoStateNote(recs) == "" || NoStateNote(recs[1:]) != "" {
		t.Errorf("got %v", got)
	}
}
