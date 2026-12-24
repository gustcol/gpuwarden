// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const platformHolder = `{"schemaVersion":"1","type":"pod","time":"2026-01-05T00:00:00Z","node":"n1","namespace":"gpu-operator","pod":"nvidia-dcgm-exporter-x7k2p","gpuRequest":0,"ownerKind":"DaemonSet","source":"kube"}
{"schemaVersion":"1","type":"gpu_process","time":"2026-01-05T00:00:00Z","node":"n1","namespace":"gpu-operator","pod":"nvidia-dcgm-exporter-x7k2p","pid":7,"devices":["/dev/nvidia0"],"source":"proc"}
`

func TestAnomalyPlatformNamespaces(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "t.jsonl", platformHolder)
	in := dir + "/t.jsonl"

	code, out, _ := capture(t, func() int { return runAnomaly([]string{"--in", in, "--fail-on", "high"}) })
	if code != 1 || !strings.Contains(out, "ANM-002") || !strings.Contains(out, "--platform-namespaces") {
		t.Errorf("without the option: code %d\n%s", code, out)
	}
	code, out, _ = capture(t, func() int {
		return runAnomaly([]string{"--in", in, "--fail-on", "low", "--platform-namespaces", "x,gpu-operator"})
	})
	if code != 0 || strings.Contains(out, "ANM-002 score") || !strings.Contains(out, "note: ") || !strings.Contains(out, "gpu-operator/nvidia-dcgm-exporter-x7k2p") {
		t.Errorf("declared: code %d\n%s", code, out)
	}
	_, out, _ = capture(t, func() int {
		return runAnomaly([]string{"--in", in, "--format", "json", "--platform-namespaces", "x", "--platform-namespaces", "gpu-operator"})
	})
	var doc struct {
		Findings []any               `json:"findings"`
		Pods     []map[string]string `json:"declaredPlatformPods"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Findings) != 0 || len(doc.Pods) != 1 || doc.Pods[0]["namespace"] != "gpu-operator" {
		t.Errorf("json: %v\n%s", err, out)
	}
}

func TestCorrelatePlatformNamespaces(t *testing.T) {
	dir := t.TempDir()
	// Three rounds, as XLR-001 asks.
	var all string
	for _, at := range []string{"00:00", "00:15", "00:30"} {
		all += strings.ReplaceAll(strings.ReplaceAll(platformHolder, "00:00:00Z", "00:"+at+"Z"), "gpu-operator", "kube-system")
	}
	writeFile(t, dir, "t.jsonl", all)
	args := []string{"--telemetry", dir + "/t.jsonl", "--fail-on", "low", "--allow-skipped"}
	code, out, _ := correlateCode(t, args...)
	if code != 1 || !strings.Contains(out, "--platform-namespaces") {
		t.Errorf("without the option: code %d\n%s", code, out)
	}
	code, out, _ = correlateCode(t, append(args, "--platform-namespaces", "kube-system")...)
	if code != 0 || !strings.Contains(out, "declared") || !strings.Contains(out, "kube-system/nvidia-dcgm-exporter-x7k2p") {
		t.Errorf("declared: code %d\n%s", code, out)
	}
	_, out, _ = correlateCode(t, append(args, "--format", "json", "--platform-namespaces", "kube-system")...)
	if !strings.Contains(out, `"declaredPlatformPods"`) || !strings.Contains(out, `"pod": "nvidia-dcgm-exporter-x7k2p"`) {
		t.Errorf("json: %s", out)
	}
}
