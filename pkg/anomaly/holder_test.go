// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

var t0 = time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)

func base() telemetry.Record {
	return telemetry.Record{SchemaVersion: "1", Time: t0, Node: "n1"}
}

func podRec(ns, name string, req int, owner string) telemetry.Record {
	r := base()
	r.Type, r.Source, r.Namespace, r.Pod = telemetry.TypePod, telemetry.SourceKube, ns, name
	r.GPURequest, r.OwnerKind = &req, owner
	return r
}

func usage(ns, pod string) telemetry.Record {
	r := base()
	fb, util := 4096.0, 30.0
	r.Type, r.Source, r.Namespace, r.Pod, r.GPU = telemetry.TypeGPUUsage, telemetry.SourceDCGM, ns, pod, "0"
	r.FBUsedMiB, r.GPUUtilPercent = &fb, &util
	return r
}

func proc(mod func(*telemetry.Record)) telemetry.Record {
	r := base()
	pid := 4242
	r.Type, r.Source, r.PID = telemetry.TypeGPUProcess, telemetry.SourceProc, &pid
	r.Devices = []string{"/dev/nvidia0"}
	mod(&r)
	return r
}

func ids(fs []Finding) string {
	var s []string
	for _, f := range fs {
		s = append(s, f.ID+"/"+string(f.Severity))
	}
	return strings.Join(s, ",")
}

func TestUnknownPodHolderIsMedium(t *testing.T) {
	inv := podRec("team-a", "web", 0, "Deployment")
	cases := map[string]telemetry.Record{
		"uid without inventory": proc(func(r *telemetry.Record) { r.PodUID = "6f1c-uid"; r.Cgroup = "kubepods" }),
		"kubepods cgroup only":  proc(func(r *telemetry.Record) { r.Cgroup = "kubepods" }),
		"container id only":     proc(func(r *telemetry.Record) { r.ContainerID = strings.Repeat("ab", 32) }),
	}
	for name, p := range cases {
		fs := Analyze([]telemetry.Record{inv, p}, DefaultConfig())
		if len(fs) != 1 || fs[0].ID != IDUnknownHolder || fs[0].Severity != Medium {
			t.Errorf("%s: findings = %s", name, ids(fs))
			continue
		}
		if !strings.Contains(fs[0].Reason, "GPU device held by a process in an unknown pod (uid ") {
			t.Errorf("%s: reason = %q", name, fs[0].Reason)
		}
	}
	fs := Analyze([]telemetry.Record{inv, cases["uid without inventory"]}, DefaultConfig())
	if !strings.Contains(fs[0].Reason, "uid 6f1c-uid") {
		t.Errorf("reason lacks the uid: %q", fs[0].Reason)
	}
}

func TestHostHolderIsLowUnlessAllowed(t *testing.T) {
	p := proc(func(r *telemetry.Record) { r.Cgroup = "host"; r.Comm = "miner"; r.Exe = "/tmp/miner" })
	fs := Analyze([]telemetry.Record{p}, DefaultConfig())
	if len(fs) != 1 || fs[0].ID != IDUnknownHolder || fs[0].Severity != Low {
		t.Fatalf("findings = %s", ids(fs))
	}
	for _, allow := range []string{"miner", "/tmp/miner"} {
		cfg := DefaultConfig()
		cfg.HostAllow = []string{allow}
		if fs := Analyze([]telemetry.Record{p}, cfg); len(fs) != 0 {
			t.Errorf("allowlist %q: findings = %s", allow, ids(fs))
		}
	}
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"nvidia-persistenced"}
	if fs := Analyze([]telemetry.Record{p}, cfg); len(fs) != 1 {
		t.Errorf("unrelated allowlist entry suppressed the finding: %s", ids(fs))
	}
}

func TestDefaultsIgnoreNoNamespace(t *testing.T) {
	if n := DefaultConfig().IgnoreNamespaces; len(n) != 0 {
		t.Fatalf("default ignore list = %v", n)
	}
	// a tenant that created namespace kube-system and runs a CPU pod using the GPU
	recs := []telemetry.Record{podRec("kube-system", "miner", 0, "Deployment"), usage("kube-system", "miner")}
	fs := Analyze(recs, DefaultConfig())
	if find(fs, IDUsageNoRequest, "kube-system") == nil {
		t.Errorf("ANM-001 skipped for a tenant-made kube-system: %s", ids(fs))
	}
}

func TestPlatformExemptionIsNarrow(t *testing.T) {
	cases := []struct {
		name       string
		ns, pod    string
		owner      string
		wantANM001 bool
	}{
		{"real exporter", "gpu-operator", "nvidia-dcgm-exporter-x7k2p", "DaemonSet", false},
		{"older agent without owner", "gpu-operator", "nvidia-device-plugin-abc", "", false},
		{"right name, wrong owner", "gpu-operator", "nvidia-dcgm-exporter-x7k2p", "Deployment", true},
		{"right name, no controller", "gpu-operator", "nvidia-dcgm-exporter-x7k2p", "None", true},
		{"right name, other namespace", "team-a", "nvidia-dcgm-exporter-x7k2p", "DaemonSet", true},
		{"other name, platform namespace", "gpu-operator", "miner", "DaemonSet", true},
	}
	for _, c := range cases {
		recs := []telemetry.Record{podRec(c.ns, c.pod, 0, c.owner), usage(c.ns, c.pod)}
		got := find(Analyze(recs, DefaultConfig()), IDUsageNoRequest, c.ns) != nil
		if got != c.wantANM001 {
			t.Errorf("%s: ANM-001 = %v, want %v", c.name, got, c.wantANM001)
		}
	}
}

// The exemption must not hide a process (ANM-002) or usage on a node without a
// matching pod (ANM-005).
func TestExemptionDoesNotCoverOtherRules(t *testing.T) {
	pod := podRec("gpu-operator", "nvidia-dcgm-exporter-x7k2p", 0, "DaemonSet")
	p := proc(func(r *telemetry.Record) { r.Namespace, r.Pod = "gpu-operator", "nvidia-dcgm-exporter-x7k2p" })
	if find(Analyze([]telemetry.Record{pod, p}, DefaultConfig()), IDProcessNoRequest, "gpu-operator") == nil {
		t.Error("ANM-002 suppressed for an exempt pod")
	}
	// usage attributed to a pod that is not in the inventory, in a namespace with no GPU pod
	other := podRec("gpu-operator", "nvidia-device-plugin-a", 0, "DaemonSet")
	ghost := usage("gpu-operator", "nvidia-dcgm-exporter-ghost")
	if find(Analyze([]telemetry.Record{other, ghost}, DefaultConfig()), IDOtherNode, "gpu-operator") == nil {
		t.Error("ANM-005 suppressed for an exempt name prefix")
	}
}

func TestExplicitIgnoreNamespaceStillWorks(t *testing.T) {
	recs := []telemetry.Record{podRec("ops", "tool", 0, "Deployment"), usage("ops", "tool")}
	cfg := DefaultConfig()
	cfg.IgnoreNamespaces = []string{"ops"}
	if fs := Analyze(recs, cfg); find(fs, IDUsageNoRequest, "ops") != nil {
		t.Errorf("explicitly ignored namespace flagged: %s", ids(fs))
	}
}

// A name outside a kubelet's place is neither a pod nor a host process, and
// the allowlist does not cover it.
func TestUnjudgedHolder(t *testing.T) {
	cfg := DefaultConfig()
	cfg.HostAllow = []string{"/tmp/miner"}
	fs := Analyze([]telemetry.Record{proc(func(r *telemetry.Record) { r.Cgroup = "unjudged"; r.Comm = "miner"; r.Exe = "/tmp/miner" })}, cfg)
	if len(fs) != 1 || fs[0].ID != IDUnknownHolder || fs[0].Severity != Medium || !strings.Contains(fs[0].Reason, "not judged") {
		t.Errorf("findings = %+v", fs)
	}
}

// An unjudged record raises its finding without any pod inventory. In the
// coverage it counts as a host process does: it is not the reason that the
// rule for processes in pods (ANM-002) is called partial.
func TestUnjudgedHolderWithoutInventory(t *testing.T) {
	record := func(cgroup string) telemetry.Record {
		return proc(func(r *telemetry.Record) { r.Node, r.Cgroup, r.Comm = "bare-node", cgroup, "miner" })
	}
	fs := Analyze([]telemetry.Record{record(telemetry.CgroupUnjudged)}, DefaultConfig())
	if len(fs) != 1 || fs[0].ID != IDUnknownHolder || fs[0].Severity != Medium {
		t.Fatalf("findings = %s", ids(fs))
	}
	// Another node has an inventory, so ANM-002 has something to judge.
	inv := podRec("team-a", "web", 0, "Deployment")
	assess := func(cgroup string) Coverage {
		return Assess([]telemetry.Record{inv, record(cgroup)}, DefaultConfig())
	}
	got, host, pod := assess(telemetry.CgroupUnjudged), assess(telemetry.CgroupHost), assess(telemetry.CgroupKubepods)
	if !reflect.DeepEqual(got, host) || !slices.Contains(got.Evaluated, IDUnknownHolder) || slices.Contains(got.Partial, IDProcessNoRequest) {
		t.Errorf("coverage = %+v, for a host process %+v", got, host)
	}
	// The test would see the difference: a pod's process there is one.
	if !slices.Contains(pod.Partial, IDProcessNoRequest) {
		t.Errorf("kubepods coverage = %+v", pod)
	}
}
