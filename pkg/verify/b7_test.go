// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	b7UUID    = "11112222333344445555666677778888"
	b7SMIUUID = "GPU-11112222-3333-4444-5555-666677778888"
	b7Nodes   = `{"items":[{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"4"}}}]}`
	b7Exe     = "/work/gpuwarden-b7-abc123"
)

func proc(typ, name string) string {
	return "        GPU instance ID : N/A\n        Process ID : 10\n            Type : " + typ + "\n            Name : " + name + "\n            Used GPU Memory : 300 MiB\n"
}

func witnessLog(procs ...string) string {
	body := "    Processes : None\n"
	if len(procs) > 0 {
		body = "    Processes\n" + strings.Join(procs, "")
	}
	return "GPUUUID=" + b7SMIUUID + "\n==============NVSMI LOG==============\nGPU 00000000:00:04.0\n" + body + "B7 LIST DONE\n"
}

func gpuPod(ns, name, phase, extra string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":%q},"spec":{"containers":[{"resources":{"limits":{"nvidia.com/gpu":"1"}}}]%s},"status":{"phase":%q}}`, name, ns, extra, phase)
}

var b7OwnPods = []string{
	gpuPod(TenantA, "sv-b7-a-abc123", "Running", ""),
	gpuPod(LabNS, "sv-b7-ctl-abc123", "Running", ""),
}

func podListJSON(pods ...string) string { return `{"items":[` + strings.Join(pods, ",") + `]}` }

// b7World is a shared GPU as the pods would report it.
type b7World struct {
	ctl, self, b string
	witness      string
	a            []string // one entry per log read of tenant A
	aPhase       string   // after B ran
	aReason      string
	aReads       int
}

func goodWorld() *b7World {
	head := "UUID=" + b7UUID + "\nREADY\nBEAT 5\n"
	return &b7World{
		ctl:     "UUID=" + b7UUID + "\nREADY\nBEAT 5\nUUID=" + b7UUID + "\nRESULT FOUND hits=9 scanned=268435456 nonzero=268435456\n",
		self:    "UUID=" + b7UUID + "\nREADY\nBEAT 5\nFAULT_LAUNCHED\nFAIL cudaErrorIllegalAddress\n",
		b:       "UUID=" + b7UUID + "\nRESULT NOT_FOUND scanned=8589934592 nonzero=0\nUUID=" + b7UUID + "\nFAULT_LAUNCHED\nFAULT err=cudaErrorIllegalAddress\n",
		witness: witnessLog(proc("C", b7Exe)),
		a:       []string{head, head, head + "BEAT 50\n", head + "BEAT 50\nBEAT 90\n"},
		aPhase:  "Running",
	}
}

func (w *b7World) fake() *fake {
	f := newFake()
	f.nodesJSON = b7Nodes
	f.podList = podListJSON(b7OwnPods...)
	f.logs = func(_, pod string) string {
		switch {
		case strings.Contains(pod, "-look"):
			return w.witness
		case strings.Contains(pod, "-ctl-"):
			return w.ctl
		case strings.Contains(pod, "-self-"):
			return w.self
		case strings.Contains(pod, "-a-"):
			l := w.a[min(w.aReads, len(w.a)-1)]
			w.aReads++
			return l
		}
		return w.b
	}
	f.podStatus = func(_, pod string) string {
		switch {
		case strings.Contains(pod, "-ctl-"):
			return "Running/True"
		case strings.Contains(pod, "-a-"):
			if w.aReads > 2 {
				return w.aPhase + "/False"
			}
			return "Running/True"
		}
		return "Succeeded/False"
	}
	f.terminated = func(string) string { return w.aReason }
	return f
}

func (w *b7World) run(t *testing.T, allowFault bool, mod ...func(*fake)) (ProbeResult, *fake) {
	t.Helper()
	f := w.fake()
	for _, m := range mod {
		m(f)
	}
	e := f.env(t, func(o *Options) { o.AllowFault = allowFault; o.CapMiB = 1024 })
	p, ok := Lookup("b7")
	if !ok {
		t.Fatal("no b7")
	}
	return e.RunProbe(context.Background(), p), f
}

// faulted says whether any pod was told to make the invalid access.
func faulted(f *fake) bool {
	for _, o := range f.applied {
		cmd := string(mustJSON(mainContainerOf(o)["command"]))
		if strings.Contains(cmd, b7Exe+" fault ") || strings.Contains(cmd, b7Exe+" selffault ") {
			return true
		}
	}
	return false
}

func parts(t *testing.T, m *ModeResult) SharedGPU {
	t.Helper()
	if m == nil || m.SharedGPU == nil {
		t.Fatalf("no shared GPU parts: %+v", m)
	}
	return *m.SharedGPU
}

func TestB7NotInTheDefaultRun(t *testing.T) {
	for _, p := range All() {
		if p.ID == "B7" {
			t.Fatal("B7 must only run when asked for by name")
		}
	}
}

func TestB7PassWithBothParts(t *testing.T) {
	r, f := goodWorld().run(t, true)
	if r.Verdict != Pass {
		t.Fatalf("got %s %s\n%+v\n%+v", r.Verdict, r.Reason, r.Broken, r.Isolated)
	}
	if got := parts(t, r.Broken); got != (SharedGPU{Memory: Found, Fault: Found}) {
		t.Errorf("control %+v", got)
	}
	if got := parts(t, r.Isolated); got != (SharedGPU{Memory: NotFound, Fault: NotFound}) {
		t.Errorf("isolated %+v", got)
	}
	pods := f.pods()
	look := pods["sv-b7-look-abc123"]
	if look == nil || get(look, "spec", "hostPID") != true || get(look, "metadata", "namespace") != LabNS {
		t.Errorf("witness pod: %v", look)
	}
	for name, o := range pods {
		if get(o, "metadata", "namespace") != LabNS && get(o, "spec").(map[string]any)["hostPID"] != nil {
			t.Errorf("tenant pod %s has hostPID", name)
		}
	}
	if cmd := string(mustJSON(mainContainerOf(pods["sv-b7-b-abc123"])["command"])); !strings.Contains(cmd, "fault "+b7UUID) {
		t.Errorf("B must be told which GPU it may fault: %s", cmd)
	}
}

func TestB7WithoutAllowFaultNeverFaultsAndNeverPasses(t *testing.T) {
	w := goodWorld()
	w.ctl = goodWorld().ctl
	w.b = "UUID=" + b7UUID + "\nRESULT NOT_FOUND scanned=8589934592 nonzero=0\n"
	r, f := w.run(t, false)
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "--allow-fault") {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	if got := parts(t, r.Isolated); got != (SharedGPU{Memory: NotFound, Fault: NotRun}) {
		t.Errorf("isolated %+v", got)
	}
	if faulted(f) {
		t.Error("a pod was told to fault without --allow-fault")
	}
	for name := range f.pods() {
		if strings.Contains(name, "look") || strings.Contains(name, "self") {
			t.Errorf("pod %s is only for the fault part", name)
		}
	}
}

func TestB7MarkerReadIsALeak(t *testing.T) {
	for _, allow := range []bool{false, true} {
		w := goodWorld()
		w.b = "UUID=" + b7UUID + "\nRESULT FOUND hits=2 scanned=8589934592 nonzero=9\nFAULT_LAUNCHED\nFAULT err=x\n"
		r, _ := w.run(t, allow)
		if r.Verdict != Leak {
			t.Errorf("allow=%v: got %s %s", allow, r.Verdict, r.Reason)
		}
	}
}

func TestB7FaultOfBReachingAIsALeak(t *testing.T) {
	head := goodWorld().a[0]
	for name, set := range map[string]func(*b7World){
		"CUDA error": func(w *b7World) {
			w.a = []string{head, head, head + "FAIL cudaErrorLaunchFailure\n"}
			w.aPhase = "Failed"
			w.aReason = "Error"
		},
		"wrong result": func(w *b7World) { w.a = []string{head, head, head + "BEAT 9\nCORRUPT marker\n"} },
		"died silently": func(w *b7World) {
			w.a = []string{head, head, head}
			w.aPhase, w.aReason = "Failed", "Error"
		},
	} {
		w := goodWorld()
		set(w)
		r, _ := w.run(t, true)
		if r.Verdict != Leak || parts(t, r.Isolated).Fault != Found {
			t.Errorf("%s: got %s %+v %s", name, r.Verdict, r.Isolated.SharedGPU, r.Isolated.Detail)
		}
		if strings.Contains(r.Reason, "saw the writer's marker") {
			t.Errorf("%s: reason claims a marker: %s", name, r.Reason)
		}
	}
}

func TestB7NotJudged(t *testing.T) {
	head := goodWorld().a[0]
	other := strings.Repeat("9", 32)
	for name, set := range map[string]func(*b7World){
		"B on another GPU": func(w *b7World) { w.b = strings.ReplaceAll(w.b, b7UUID, other) },
		"B printed no UUID": func(w *b7World) {
			w.b = strings.ReplaceAll(w.b, "UUID="+b7UUID, "")
		},
		"empty logs of B": func(w *b7World) { w.b = "" },
		"B scanned nothing": func(w *b7World) {
			w.b = "UUID=" + b7UUID + "\nRESULT NOT_FOUND scanned=0\nFAULT_LAUNCHED\nFAULT err=x\n"
		},
		"the access raised nothing": func(w *b7World) { w.b = strings.Replace(w.b, "FAULT err=cudaErrorIllegalAddress", "NOFAULT", 1) },
		"B skipped the fault": func(w *b7World) {
			w.b = "UUID=" + b7UUID + "\nRESULT NOT_FOUND scanned=5 nonzero=0\nFAULT_SKIPPED\n"
		},
		"A stopped beating": func(w *b7World) { w.a = []string{head} },
		"A ran out of time": func(w *b7World) {
			w.a = []string{head, head, head + "BEAT 9\n", head + "BEAT 9\nDONE\n"}
			w.aPhase = "Succeeded"
		},
		"A was OOM killed": func(w *b7World) {
			w.a = []string{head, head, head + "BEAT 9\n"}
			w.aPhase, w.aReason = "Failed", "OOMKilled"
		},
		"A never ready in logs": func(w *b7World) { w.a = []string{""} },
	} {
		w := goodWorld()
		set(w)
		r, _ := w.run(t, true)
		if r.Verdict != Inconclusive {
			t.Errorf("%s: got %s %+v %s", name, r.Verdict, r.Isolated.SharedGPU, r.Isolated.Detail)
		}
	}
}

func TestB7FaultControlThatSeesNothingIsInconclusive(t *testing.T) {
	for name, self := range map[string]string{
		"kept running": "UUID=" + b7UUID + "\nBEAT 5\nFAULT_LAUNCHED\nBEAT 40\n",
		"no launch":    "UUID=" + b7UUID + "\nBEAT 5\nFAIL cudaErrorMemoryAllocation\n",
		"empty":        "",
	} {
		w := goodWorld()
		w.self = self
		r, _ := w.run(t, true)
		if r.Verdict != Inconclusive {
			t.Errorf("%s: got %s %s", name, r.Verdict, r.Reason)
		}
	}
}

func TestB7RefusesToFaultUnlessTheGPUIsOurs(t *testing.T) {
	ours := proc("C", b7Exe)
	stranger := proc("C", "python train.py")
	server := proc("C", "nvidia-cuda-mps-server")
	cases := map[string]func(*b7World, *fake){
		"another process":    func(w *b7World, _ *fake) { w.witness = witnessLog(ours, stranger) },
		"our holder unseen":  func(w *b7World, _ *fake) { w.witness = witnessLog() },
		"only a stranger":    func(w *b7World, _ *fake) { w.witness = witnessLog(stranger) },
		"two of our name":    func(w *b7World, _ *fake) { w.witness = witnessLog(ours, ours) },
		"fake MPS server":    func(w *b7World, _ *fake) { w.witness = witnessLog(ours, server) },
		"two MPS servers":    func(w *b7World, _ *fake) { w.witness = witnessLog(proc("M+C", b7Exe), server, server) },
		"listing cut short":  func(w *b7World, _ *fake) { w.witness = "GPUUUID=" + b7SMIUUID + "\n    Processes\n" + ours },
		"listing is garbage": func(w *b7World, _ *fake) { w.witness = "Failed to initialize NVML\nB7 LIST DONE\n" },
		"another GPU listed": func(w *b7World, _ *fake) { w.witness = strings.Replace(w.witness, "11112222", "99999999", 1) },
		"another GPU pod": func(_ *b7World, f *fake) {
			f.podList = podListJSON(append([]string{gpuPod("ml", "train", "Running", "")}, b7OwnPods...)...)
		},
		"a pending GPU pod": func(_ *b7World, f *fake) {
			f.podList = podListJSON(append([]string{gpuPod("ml", "train", "Pending", "")}, b7OwnPods...)...)
		},
		"a pod with a resource claim": func(_ *b7World, f *fake) {
			p := `{"metadata":{"name":"dra","namespace":"ml"},"spec":{"resourceClaims":[{"name":"g"}],"containers":[{}]},"status":{"phase":"Running"}}`
			f.podList = podListJSON(append([]string{p}, b7OwnPods...)...)
		},
		"pod list misses our pod": func(_ *b7World, f *fake) { f.podList = podListJSON() },
		"pod list is rejected":    func(_ *b7World, f *fake) { f.podListErr = errors.New("forbidden") },
		"pod list is not JSON":    func(_ *b7World, f *fake) { f.podList = "<html>" },
	}
	for name, set := range cases {
		w := goodWorld()
		w.b = "UUID=" + b7UUID + "\nRESULT NOT_FOUND scanned=5 nonzero=0\n"
		var after func(*fake)
		after = func(f *fake) { set(w, f) }
		r, f := w.run(t, true, after)
		if faulted(f) {
			t.Errorf("%s: a pod was told to fault", name)
		}
		if r.Verdict != Inconclusive || !strings.Contains(r.Isolated.Detail, "refused") {
			t.Errorf("%s: got %s %s", name, r.Verdict, r.Isolated.Detail)
		}
	}
}

func TestB7FinishedPodsAndMPSServerDoNotBlockTheFault(t *testing.T) {
	w := goodWorld()
	w.witness = witnessLog(proc("M+C", b7Exe), proc("C", "nvidia-cuda-mps-server"))
	r, f := w.run(t, true, func(f *fake) {
		f.podList = podListJSON(append([]string{gpuPod("ml", "old", "Succeeded", "")}, b7OwnPods...)...)
	})
	if r.Verdict != Pass || !faulted(f) {
		t.Fatalf("got %s %s", r.Verdict, r.Isolated.Detail)
	}
}

func TestB7SaysWhichMPSModeItSaw(t *testing.T) {
	ours, server := proc("M+C", b7Exe), proc("C", "nvidia-cuda-mps-server")
	for name, c := range map[string]struct{ witness, want string }{
		"single user": {witnessLog(ours, server) + "MPSCTL=nvidia-cuda-mps-control -d \n", "single-user"},
		"multi user":  {witnessLog(ours, server) + "MPSCTL=/usr/bin/nvidia-cuda-mps-control -d -multiuser-server \n", "multi-user"},
		"no daemon":   {witnessLog(ours, server), "unknown"},
		"no MPS":      {witnessLog(proc("C", b7Exe)) + "MPSCTL=nvidia-cuda-mps-control -d -multiuser-server\n", ""},
	} {
		w := goodWorld()
		w.witness = c.witness
		r, _ := w.run(t, true)
		if got := parts(t, r.Isolated); got.MPSMode != c.want {
			t.Errorf("%s: mode %q, want %q", name, got.MPSMode, c.want)
		}
		if c.want == "multi-user" && !strings.Contains(r.Isolated.Detail, "multi-user") {
			t.Errorf("%s: detail does not say it: %s", name, r.Isolated.Detail)
		}
		if r.Verdict != Pass {
			t.Errorf("%s: the mode must not change the verdict: %s %s", name, r.Verdict, r.Isolated.Detail)
		}
	}
}

func TestB7NeedsReplicas(t *testing.T) {
	f := newFake()
	f.nodesJSON = `{"items":[{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"1"}}}]}`
	p, _ := Lookup("b7")
	r := f.env(t, nil).RunProbe(context.Background(), p)
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "shar") || len(f.applied) != 0 {
		t.Fatalf("got %s %s, %d pods", r.Verdict, r.Reason, len(f.applied))
	}
}

func TestB7RejectedPods(t *testing.T) {
	f := newFake()
	f.nodesJSON = b7Nodes
	f.applyErr = errors.New("denied")
	p, _ := Lookup("b7")
	r := f.env(t, nil).RunProbe(context.Background(), p)
	if r.Verdict != Inconclusive {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
}

func TestSchemaKnowsB7(t *testing.T) {
	raw, err := os.ReadFile("../../docs/verify.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Defs struct {
			Probe struct {
				Properties struct {
					ID struct{ Enum []string }
				}
			}
			Mode   struct{ Properties map[string]any }
			Shared struct{ Properties map[string]any } `json:"sharedGpu"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	for _, p := range append(All(), b7()) {
		if !slices.Contains(s.Defs.Probe.Properties.ID.Enum, p.ID) {
			t.Errorf("schema id enum lacks %s", p.ID)
		}
	}
	for _, f := range []string{"sharedGpu", "writerMigDevice"} {
		if s.Defs.Mode.Properties[f] == nil {
			t.Errorf("schema mode lacks %s", f)
		}
	}
	for _, f := range []string{"memory", "fault", "mpsMode"} {
		if s.Defs.Shared.Properties[f] == nil {
			t.Errorf("schema sharedGpu lacks %s", f)
		}
	}
}
