// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"strings"
	"testing"
	"time"
)

func TestSharersNote(t *testing.T) {
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	s := NewSharers()
	add := func(typ, pod, gpu string, request int, devices ...string) {
		r := Record{Type: typ, Time: at, Node: "n1", Namespace: "t", Pod: pod, GPU: gpu, Devices: devices}
		if typ == TypePod {
			r.GPURequest = &request
		}
		s.Add(&r)
	}
	for _, p := range []string{"named", "busy", "elsewhere"} {
		add(TypePod, p, "", 1)
	}
	add(TypePod, "exporter", "", 0)
	add(TypeGPUUsage, "named", "0", 0)
	add(TypeGPUUsage, "elsewhere", "1", 0)
	add(TypeGPUProcess, "named", "", 0, "/dev/nvidia0", "/dev/nvidiactl")
	add(TypeGPUProcess, "busy", "", 0, "/dev/nvidia0")
	add(TypeGPUProcess, "elsewhere", "", 0, "/dev/nvidia1")
	add(TypeGPUProcess, "exporter", "", 0, "/dev/nvidia0", "/dev/nvidia1")

	got := s.Note("n1", "t", "named", at, at)
	if !strings.Contains(got, "held the same GPU in that time: t/busy.") || strings.Contains(got, "exporter,") || strings.Contains(got, "elsewhere") {
		t.Errorf("named: %q", got)
	}
	for name, got := range map[string]string{
		"a GPU of its own": s.Note("n1", "t", "elsewhere", at, at),
		"no usage":         s.Note("n1", "t", "busy", at, at),
		"another time":     s.Note("n1", "t", "named", at.Add(time.Hour), at.Add(2*time.Hour)),
		"another node":     s.Note("n2", "t", "named", at, at),
	} {
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}
