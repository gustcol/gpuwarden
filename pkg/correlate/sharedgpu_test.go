// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// sharedWorld is one node on which team-a/a and team-b/b both asked for a GPU.
func sharedWorld() *world {
	w := &world{}
	w.pod(0, 30, "n1", "team-a", "a", 1)
	w.pod(0, 30, "n1", "team-b", "b", 1)
	return w
}

func sharedNotes(rep Report) string { return strings.Join(status(rep, IDTelemetry).Notes, "\n") }

func pods(rep Report) string {
	var out []string
	for _, f := range findings(rep, IDTelemetry) {
		out = append(out, f.Entities.Pod)
	}
	return strings.Join(out, ",")
}

func wantShared(t *testing.T, rep Report, names ...string) {
	t.Helper()
	none(t, rep, IDTelemetry)
	note := sharedNotes(rep)
	for _, n := range append(names, "shared GPU", "KUBERNETES_VIRTUAL_GPUS", "DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID") {
		if !strings.Contains(note, n) {
			t.Errorf("note lacks %q: %q", n, note)
		}
	}
}

func TestTelemetrySharedGPU(t *testing.T) {
	// Both hold the GPU, the exporter names b.
	w := sharedWorld()
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	w.proc(0, 30, "n1", "team-a", "a", "python3")
	w.proc(0, 30, "n1", "team-b", "b", "python3")
	rep := run(t, w.ds(t))
	wantShared(t, rep, "1 pod(s)", "team-a/a")
	// The note does not make the run incomplete.
	before := sharedWorld()
	before.usage(0, 30, "n1", "team-b", "b", flat(90))
	before.usage(0, 30, "n1", "team-a", "a", flat(90))
	before.proc(0, 30, "n1", "team-a", "a", "python3")
	before.proc(0, 30, "n1", "team-b", "b", "python3")
	control := run(t, before.ds(t))
	none(t, control, IDTelemetry)
	if got, want := status(rep, IDTelemetry).Status, status(control, IDTelemetry).Status; got != want {
		t.Errorf("status %s, with usage for both %s", got, want)
	}
	if note := sharedNotes(control); strings.Contains(note, "shared GPU") {
		t.Errorf("control has a note: %q", note)
	}

	// b is named and has no process yet; a computes.
	w = sharedWorld()
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	w.proc(0, 30, "n1", "team-a", "a", "python3")
	wantShared(t, run(t, w.ds(t)), "2 pod(s)", "team-a/a", "team-b/b")
}

func TestTelemetrySharedGPUHolderWithoutRequest(t *testing.T) {
	// c opens the GPU without asking for one. The rule stays on for the others.
	w := sharedWorld()
	w.pod(0, 30, "n1", "team-c", "c", 0)
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	for _, p := range [][2]string{{"team-a", "a"}, {"team-b", "b"}, {"team-c", "c"}} {
		w.proc(0, 30, "n1", p[0], p[1], "python3")
	}
	rep := run(t, w.ds(t))
	if got := pods(rep); got != "a" {
		t.Errorf("findings for %q, want a", got)
	}
	for _, f := range findings(rep, IDTelemetry) {
		if !strings.Contains(strings.Join(f.Notes, "\n"), "shared GPU") {
			t.Errorf("the finding does not mention sharing: %q", f.Notes)
		}
	}
	if f := findings(rep, IDOutsideJob); len(f) != 1 || f[0].Entities.Pod != "c" {
		t.Errorf("XLR-001: %+v", f)
	}

	// A platform pod of the GPU Operator holds every GPU and asks for none.
	w = sharedWorld()
	w.pod(0, 30, "n1", "gpu-operator", "nvidia-dcgm-exporter-x", 0)
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	w.proc(0, 30, "n1", "team-a", "a", "python3")
	w.proc(0, 30, "n1", "team-b", "b", "python3")
	w.proc(0, 30, "n1", "gpu-operator", "nvidia-dcgm-exporter-x", "dcgm-exporter")
	wantShared(t, run(t, w.ds(t)), "team-a/a")
}

func TestTelemetrySharedGPUUnknownRequest(t *testing.T) {
	w := sharedWorld()
	from := len(w.recs)
	w.pod(0, 30, "n1", "team-c", "c", 0)
	for i := from; i < len(w.recs); i++ {
		w.recs[i].UnresolvedClaims = 1
	}
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	for _, p := range [][2]string{{"team-a", "a"}, {"team-b", "b"}, {"team-c", "c"}} {
		w.proc(0, 30, "n1", p[0], p[1], "python3")
	}
	rep := run(t, w.ds(t))
	none(t, rep, IDTelemetry)
	s := status(rep, IDTelemetry)
	if s.Status == StatusEvaluated || !strings.Contains(s.Reason, "team-a/a") {
		t.Errorf("status %s %q", s.Status, s.Reason)
	}
}

func TestTelemetrySharedGPUNamedForEveryPod(t *testing.T) {
	// The exporter names two pods for the GPU, so it names all of them: c,
	// which holds the device and has no usage, is reported.
	w := sharedWorld()
	w.pod(0, 30, "n1", "team-c", "c", 1)
	w.usage(0, 30, "n1", "team-a", "a", flat(40))
	w.usage(0, 30, "n1", "team-b", "b", flat(40))
	for _, p := range [][2]string{{"team-a", "a"}, {"team-b", "b"}, {"team-c", "c"}} {
		w.proc(0, 30, "n1", p[0], p[1], "python3")
	}
	if got := pods(run(t, w.ds(t))); got != "c" {
		t.Errorf("findings for %q, want c", got)
	}
}

func TestTelemetryGPUNotShared(t *testing.T) {
	// One GPU each: a pod whose usage is missing is reported, as before.
	w := sharedWorld()
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	w.proc(0, 30, "n1", "team-a", "a", "python3")
	w.proc(0, 30, "n1", "team-b", "b", "python3")
	for i := range w.recs {
		if w.recs[i].Type == telemetry.TypeGPUProcess && w.recs[i].Pod == "b" {
			w.recs[i].Devices = []string{"/dev/nvidia1"}
		}
	}
	if got := pods(run(t, w.ds(t))); got != "a" {
		t.Errorf("two GPUs: findings for %q, want a", got)
	}

	// One pod on the GPU.
	w = &world{}
	w.pod(0, 30, "n1", "team-a", "a", 1)
	w.usage(0, 30, "n1", "team-a", "other", flat(90))
	w.proc(0, 30, "n1", "team-a", "a", "python3")
	if got := pods(run(t, w.ds(t))); got != "a,other" {
		t.Errorf("one pod: findings for %q, want a,other", got)
	}

	// MIG slices of one GPU: seven requests on one GPU are not sharing.
	w = sharedWorld()
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	for i := range w.recs {
		if w.recs[i].Type == telemetry.TypeGPUUsage {
			w.recs[i].GPUInstance = "1"
		}
	}
	w.proc(0, 30, "n1", "team-a", "a", "python3")
	w.proc(0, 30, "n1", "team-b", "b", "python3")
	if got := pods(run(t, w.ds(t))); got != "a" {
		t.Errorf("MIG: findings for %q, want a", got)
	}
}

func TestSharedNoteNamesTenPods(t *testing.T) {
	w := &world{}
	w.pod(0, 30, "n1", "team-b", "b", 1)
	w.usage(0, 30, "n1", "team-b", "b", flat(90))
	w.proc(0, 30, "n1", "team-b", "b", "python3")
	for i := range 12 {
		name := fmt.Sprintf("a%02d", i)
		w.pod(0, 30, "n1", "team-a", name, 1)
		w.proc(0, 30, "n1", "team-a", name, "python3")
	}
	wantShared(t, run(t, w.ds(t)), "12 pod(s)", "team-a/a09 and 2 more")
}

// The node's pods ask for more GPUs than are seen, but a's GPU is its own: the
// count alone must not excuse it.
func TestTelemetryOwnGPUOnASharedNode(t *testing.T) {
	// b is named for GPU 0 and holds it. a has GPU 1.
	start := func(extra int) *world {
		w := sharedWorld()
		w.pod(0, 30, "n1", "team-c", "c", extra)
		w.usage(0, 30, "n1", "team-b", "b", flat(90))
		w.proc(0, 30, "n1", "team-b", "b", "python3")
		return w
	}
	holdBoth := func(w *world) {
		for i := range w.recs {
			if w.recs[i].Type == telemetry.TypeGPUProcess && w.recs[i].Pod == "a" {
				w.recs[i].Devices = []string{"/dev/nvidia0", "/dev/nvidia1"}
			}
		}
	}
	cases := map[string]func() *world{
		"an idle pod with its own GPU, its usage lost too": func() *world {
			w := start(1)
			w.proc(0, 30, "n1", "team-a", "a", "python3")
			w.onGPU("a", 1)
			return w
		},
		"GPU 0 is shared, a is alone on GPU 1": func() *world {
			w := start(1)
			w.proc(0, 30, "n1", "team-c", "c", "python3")
			w.proc(0, 30, "n1", "team-a", "a", "python3")
			w.onGPU("a", 1)
			return w
		},
		"a is named on GPU 1 and its process is not seen": func() *world {
			w := start(8)
			w.usage(0, 30, "n1", "team-a", "a", flat(90))
			w.onGPU("a", 1)
			return w
		},
		"a also opens the GPU of b": func() *world {
			w := start(8)
			w.proc(0, 30, "n1", "team-a", "a", "python3")
			holdBoth(w)
			return w
		},
		"the device of a has no number": func() *world {
			w := start(8)
			w.proc(0, 30, "n1", "team-a", "a", "python3")
			for i := range w.recs {
				if w.recs[i].Pod == "a" && w.recs[i].Type == telemetry.TypeGPUProcess {
					w.recs[i].Devices = []string{"/x/nvidia0"}
				}
			}
			return w
		},
	}
	for name, build := range cases {
		if got := pods(run(t, build().ds(t))); got != "a" {
			t.Errorf("%s: findings for %q, want a", name, got)
		}
	}
}
