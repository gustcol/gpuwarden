// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

const pluginPod = "nvidia-device-plugin-daemonset-x7k2p"

func holding(ns, pod, owner string) []telemetry.Record {
	return []telemetry.Record{
		podRec(ns, pod, 0, owner),
		proc(func(r *telemetry.Record) { r.Namespace, r.Pod = ns, pod }),
	}
}

func declaring(ns ...string) Config {
	cfg := DefaultConfig()
	cfg.PlatformNamespaces = ns
	return cfg
}

func TestDeclaredPlatformHolderIsListedNotReported(t *testing.T) {
	recs := holding("gpu-operator", pluginPod, "DaemonSet")
	recs = append(recs, recs[1]) // a second sighting is listed once
	fs, declared := AnalyzeDeclared(recs, declaring("gpu-operator"))
	if len(fs) != 0 {
		t.Errorf("findings: %s", ids(fs))
	}
	want := PlatformPod{Node: "n1", Namespace: "gpu-operator", Pod: pluginPod}
	if len(declared) != 1 || declared[0] != want {
		t.Errorf("declared = %+v", declared)
	}
}

func TestNothingIsRecognizedWithoutADeclaration(t *testing.T) {
	for _, cfg := range []Config{DefaultConfig(), declaring(), declaring("monitoring"), declaring("gpu"), declaring("")} {
		fs, declared := AnalyzeDeclared(holding("gpu-operator", pluginPod, "DaemonSet"), cfg)
		if ids(fs) != "ANM-002/high" || len(declared) != 0 {
			t.Errorf("%q: findings %s, declared %+v", cfg.PlatformNamespaces, ids(fs), declared)
		}
	}
}

func TestOnlyDaemonSetPodsAreDeclaredPlatformPods(t *testing.T) {
	for _, owner := range []string{"", "None", "Deployment", "Job", "daemonset"} {
		fs, declared := AnalyzeDeclared(holding("gpu-operator", pluginPod, owner), declaring("gpu-operator"))
		if ids(fs) != "ANM-002/high" || len(declared) != 0 {
			t.Errorf("owner %q: findings %s, declared %+v", owner, ids(fs), declared)
			continue
		}
		if !strings.Contains(fs[0].Reason, "not every record of this pod") {
			t.Errorf("owner %q: reason %q", owner, fs[0].Reason)
		}
	}
}

func TestDeclarationKeepsEveryOtherRule(t *testing.T) {
	cfg := declaring("plat")
	cases := map[string]struct {
		recs []telemetry.Record
		want string
	}{
		"usage without request": {append(holding("plat", "plugin", "DaemonSet"), usage("plat", "plugin")), "ANM-001/high"},
		"usage of a ghost pod":  {[]telemetry.Record{podRec("plat", "plugin", 0, "DaemonSet"), usage("plat", "ghost")}, "ANM-005/high"},
		"unknown pod uid": {[]telemetry.Record{podRec("plat", "plugin", 0, "DaemonSet"),
			proc(func(r *telemetry.Record) { r.PodUID = "u" })}, "ANM-006/medium"},
		"pod not in the inventory": {[]telemetry.Record{podRec("plat", "other", 0, "DaemonSet"),
			proc(func(r *telemetry.Record) { r.Namespace, r.Pod = "plat", "ghost" })}, ""},
		"tenant beside it": {append(holding("plat", "plugin", "DaemonSet"),
			holding("team-a", pluginPod, "DaemonSet")...), "ANM-002/high"},
	}
	unresolved := holding("plat", "plugin", "DaemonSet")
	unresolved[0].UnresolvedClaims = 1
	cases["unresolved claims"] = struct {
		recs []telemetry.Record
		want string
	}{unresolved, "ANM-007/medium"}
	for name, c := range cases {
		if fs, _ := AnalyzeDeclared(c.recs, cfg); ids(fs) != c.want {
			t.Errorf("%s: %s, want %s", name, ids(fs), c.want)
		}
	}
}

func TestIgnoreNamespacesWinsOverDeclaration(t *testing.T) {
	cfg := declaring("plat")
	cfg.IgnoreNamespaces = []string{"plat"}
	fs, declared := AnalyzeDeclared(holding("plat", "plugin", "DaemonSet"), cfg)
	if len(fs) != 0 || len(declared) != 0 {
		t.Errorf("findings %s, declared %+v", ids(fs), declared)
	}
	if fs, declared := AnalyzeDeclared(nil, declaring("plat")); len(fs) != 0 || len(declared) != 0 {
		t.Error("empty input")
	}
}

func TestPlatformLookingHolderNamesTheOption(t *testing.T) {
	cases := []struct {
		pod, owner string
		want       bool
	}{
		{pluginPod, "DaemonSet", true},
		{"nvidia-dcgm-exporter-abcde", "DaemonSet", true},
		{"nvidia-dcgm-exporter-abcde", "", true}, // it says what is missing
		{"nvidia-dcgm-exporter-abcde", "Deployment", false},
		{"miner", "DaemonSet", false},
		{"x-nvidia-device-plugin-a", "DaemonSet", false},
	}
	for _, c := range cases {
		fs := Analyze(holding("kube-system", c.pod, c.owner), DefaultConfig())
		if ids(fs) != "ANM-002/high" {
			t.Fatalf("%s: %s", c.pod, ids(fs))
		}
		if got := strings.Contains(fs[0].Reason, "--platform-namespaces"); got != c.want {
			t.Errorf("%s owner %q: hint = %v, reason %q", c.pod, c.owner, got, fs[0].Reason)
		}
	}
}

func TestHintSaysWhenOwnerIsMissing(t *testing.T) {
	fs := Analyze(holding("kube-system", pluginPod, ""), DefaultConfig())
	if ids(fs) != "ANM-002/high" || !strings.Contains(fs[0].Reason, "no ownerKind") || strings.Contains(fs[0].Reason, "declare it with") {
		t.Errorf("%s: %+v", ids(fs), fs)
	}
}

// Two records of one pod in one round: the DaemonSet one does not win.
func TestEveryRecordOfARoundMustSayDaemonSet(t *testing.T) {
	recs := holding("plat", "plugin", "None")
	recs = append(recs, podRec("plat", "plugin", 0, "DaemonSet"))
	fs, declared := AnalyzeDeclared(recs, declaring("plat"))
	if ids(fs) != "ANM-002/high" || len(declared) != 0 {
		t.Errorf("%s, declared %+v", ids(fs), declared)
	}
}
