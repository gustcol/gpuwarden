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

func podListJSON(pods ...string) string { return `{"items":[` + strings.Join(pods, ",") + `]}` }

// b7World is a shared GPU as the pods would report it.
type b7World struct {
	ctl, self, b, fault string
	witness             string
	aHead, aPre, aPost  string // tenant A's log: at start, once B exists, after B's fault
	aStill              bool   // A prints no new beats
	aPhase, aReason     string // after B's fault
	aPodReason          string // the pod's own status.reason
	aExit               string
	aEarlyPhase         string // once B has scanned
	bRead               bool
	selfErr             error
	others              []string // pods of others on the node
	early               bool     // others are there before the probe starts
	fillPhase           string
	aReads              int
	hit                 bool // B's fault ran
}

func goodWorld() *b7World {
	id := "UUID=" + b7UUID + "\n"
	return &b7World{
		ctl:       id + "FREED bytes=67108864\nREADY\nBEAT 5\n" + id + "RESULT FOUND hits=9 scanned=1140850688 nonzero=67108864\n",
		self:      id + "BEAT 5\nFAULT_LAUNCHED\nFAIL cudaErrorIllegalAddress\n",
		b:         id + "RESULT NOT_FOUND scanned=1073741824 nonzero=0\n",
		fault:     id + "FAULT_LAUNCHED\nFAULT err=cudaErrorIllegalAddress\n",
		witness:   witnessLog(proc("C", b7Exe)),
		aHead:     id + "FREED bytes=1073741824\nREADY\nBEAT 5\n",
		aPhase:    "Running",
		aExit:     "1",
		fillPhase: "Running",
	}
}

func (w *b7World) fake() *fake {
	f := newFake()
	f.nodesJSON = b7Nodes
	exists := func(part string) bool {
		return slices.ContainsFunc(f.applied, func(o map[string]any) bool {
			return strings.Contains(o["metadata"].(map[string]any)["name"].(string), part)
		})
	}
	f.podsNow = func() string {
		gone := slices.ContainsFunc(f.calls, func(c call) bool { return c.args[0] == "delete" && strings.Contains(c.line(), "--wait=true") })
		var l []string
		if w.early || len(f.applied) > 0 {
			l = slices.Clone(w.others)
		}
		for _, o := range f.applied {
			m := o["metadata"].(map[string]any)
			name, ns := m["name"].(string), m["namespace"].(string)
			if gone && ns == LabNS && !exists("-b-") {
				continue
			}
			if gone && ns == LabNS && (strings.Contains(name, "control") || strings.Contains(name, "-ctl-") || strings.Contains(name, "-self-")) {
				continue
			}
			phase := "Running"
			if strings.Contains(name, "-fill") {
				phase = w.fillPhase
			}
			l = append(l, gpuPod(ns, name, phase, ""))
		}
		return podListJSON(l...)
	}
	f.logs = func(_, pod string) string {
		switch {
		case strings.Contains(pod, "-ctl-"):
			return w.ctl
		case strings.Contains(pod, "-a-"):
			w.aReads++
			log := w.aHead
			if exists("-b-") {
				log += w.aPre
			}
			if w.hit {
				log += w.aPost
			}
			if !w.aStill {
				log += fmt.Sprintf("BEAT %d\n", 10*w.aReads)
			}
			return log
		}
		w.bRead = true
		return w.b
	}
	f.exec = func(_, pod, cmd string) (string, error) {
		switch {
		case strings.Contains(pod, "-look"):
			return w.witness, nil
		case strings.Contains(cmd, " selffault "):
			return w.self, w.selfErr
		case strings.Contains(cmd, " fault "):
			w.hit = true
			return w.fault, nil
		}
		return "", errors.New("unexpected command " + cmd)
	}
	f.podStatus = func(_, pod string) string {
		switch {
		case strings.Contains(pod, "-a-") && w.hit:
			return w.aPhase + "/False"
		case strings.Contains(pod, "-a-") && w.aEarlyPhase != "" && w.bRead:
			return w.aEarlyPhase + "/False"
		case strings.Contains(pod, "-fill") && w.fillPhase != "Running":
			return w.fillPhase + "/False"
		}
		return "Running/True"
	}
	f.terminated = func(string) string { return w.aPodReason + "|" + w.aReason + "|" + w.aExit }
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
	for _, c := range f.calls {
		if c.args[0] == "exec" && (strings.Contains(c.line(), b7Exe+" fault ") || strings.Contains(c.line(), b7Exe+" selffault ")) {
			return true
		}
	}
	return false
}

// cmdOf is the script of a pod's main container.
func cmdOf(t *testing.T, f *fake, name string) string {
	t.Helper()
	o := f.pods()["sv-b7-"+name+"-abc123"]
	if o == nil {
		t.Fatalf("no pod %s", name)
	}
	c := mainContainerOf(o)["command"].([]any)
	return c[len(c)-1].(string)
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
	if got := parts(t, r.Broken); got != (SharedGPU{Memory: Found, Fault: Found, MPSMode: "none"}) {
		t.Errorf("control %+v", got)
	}
	if got := parts(t, r.Isolated); got != (SharedGPU{Memory: NotFound, Fault: NotFound, MPSMode: "none"}) {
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
	if !slices.ContainsFunc(f.calls, func(c call) bool {
		return c.args[0] == "exec" && c.args[1] == "sv-b7-b-abc123" && strings.Contains(c.line(), "fault "+b7UUID)
	}) {
		t.Error("B must be told which GPU it may fault")
	}
}

func TestB7WithoutAllowFaultNeverFaultsAndNeverPasses(t *testing.T) {
	w := goodWorld()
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
		w.b = "UUID=" + b7UUID + "\nRESULT FOUND hits=2 scanned=1073741824 nonzero=9\n"
		r, _ := w.run(t, allow)
		if r.Verdict != Leak {
			t.Errorf("allow=%v: got %s %s", allow, r.Verdict, r.Reason)
		}
	}
}

func TestB7FaultOfBReachingAIsALeak(t *testing.T) {
	for name, set := range map[string]func(*b7World){
		"CUDA error": func(w *b7World) {
			w.aPost = "FAIL cudaErrorLaunchFailure\n"
			w.aPhase, w.aReason = "Failed", "Error"
		},
		"wrong result":  func(w *b7World) { w.aPost = "CORRUPT marker\n" },
		"died silently": func(w *b7World) { w.aStill, w.aPhase, w.aReason = true, "Failed", "Error" },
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
	other := strings.Repeat("9", 32)
	for name, set := range map[string]func(*b7World){
		"B on another GPU":          func(w *b7World) { w.b = strings.ReplaceAll(w.b, b7UUID, other) },
		"B printed no UUID":         func(w *b7World) { w.b = strings.ReplaceAll(w.b, "UUID="+b7UUID, "") },
		"empty logs of B":           func(w *b7World) { w.b = "" },
		"B scanned nothing":         func(w *b7World) { w.b = "UUID=" + b7UUID + "\nRESULT NOT_FOUND scanned=0\n" },
		"B scanned too little":      func(w *b7World) { w.b = strings.Replace(w.b, "1073741824", "1048576", 1) },
		"A freed nothing":           func(w *b7World) { w.aHead = "UUID=" + b7UUID + "\nREADY\n" },
		"the access raised nothing": func(w *b7World) { w.fault = "FAULT_LAUNCHED\nNOFAULT\n" },
		"B skipped the fault":       func(w *b7World) { w.fault = "FAULT_SKIPPED\n" },
		"A stopped beating":         func(w *b7World) { w.aStill = true },
		"A ran out of time":         func(w *b7World) { w.aPost, w.aStill, w.aPhase = "DONE\n", true, "Succeeded" },
		"A was OOM killed":          func(w *b7World) { w.aStill, w.aPhase, w.aReason = true, "Failed", "OOMKilled" },
		"A never ready in logs":     func(w *b7World) { w.aHead, w.aStill = "", true },
		"the control ran elsewhere": func(w *b7World) {
			w.ctl = strings.ReplaceAll(w.ctl, b7UUID, other)
			w.witness = witnessLog(proc("C", b7Exe))
		},
	} {
		w := goodWorld()
		set(w)
		r, _ := w.run(t, name != "the control ran elsewhere")
		if r.Verdict != Inconclusive {
			t.Errorf("%s: got %s %+v %s", name, r.Verdict, r.Isolated.SharedGPU, r.Isolated.Detail)
		}
		if name == "the control ran elsewhere" && !strings.Contains(r.Isolated.Detail, "control ran on another GPU") {
			t.Errorf("%s: %s", name, r.Isolated.Detail)
		}
	}
}

func TestB7FailureOfABeforeTheFaultIsNotALeak(t *testing.T) {
	w := goodWorld()
	w.aPre = "FAIL cudaErrorECCUncorrectable\n"
	w.aPhase, w.aReason = "Failed", "Error"
	r, f := w.run(t, true)
	if r.Verdict != Inconclusive || parts(t, r.Isolated).Fault == Found {
		t.Fatalf("got %s %+v %s", r.Verdict, r.Isolated.SharedGPU, r.Isolated.Detail)
	}
	if slices.ContainsFunc(f.calls, func(c call) bool { return strings.Contains(c.line(), b7Exe+" fault ") }) {
		t.Error("B was told to fault although A had already failed")
	}
}

func TestB7TheFaultIsLaunchedRightAfterTheCheck(t *testing.T) {
	r, f := goodWorld().run(t, true)
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Isolated.Detail)
	}
	if strings.Contains(cmdOf(t, f, "b"), " fault ") {
		t.Error("B's own script must not fault: nothing may fault unless the probe says so then")
	}
	at := slices.IndexFunc(f.calls, func(c call) bool { return strings.Contains(c.line(), b7Exe+" fault ") })
	if at < 2 || f.calls[at-1].args[0] != "get" || f.calls[at-1].args[1] != "pods" || f.calls[at-2].args[0] != "exec" || f.calls[at-2].args[1] != "sv-b7-look-abc123" {
		t.Fatalf("the GPU must be checked right before the fault, got %d", at)
	}
}

func TestB7AGPUPodThatArrivesLateStopsTheFault(t *testing.T) {
	w := goodWorld()
	r, f := w.run(t, true, func(f *fake) {
		logs := f.logs
		f.logs = func(ns, pod string) string {
			if strings.Contains(pod, "-b-") && len(w.others) == 0 {
				w.others = []string{gpuPod("ml", "train", "Running", "")}
			}
			return logs(ns, pod)
		}
	})
	if r.Verdict != Inconclusive || slices.ContainsFunc(f.calls, func(c call) bool { return strings.Contains(c.line(), b7Exe+" fault ") }) {
		t.Fatalf("got %s %s", r.Verdict, r.Isolated.Detail)
	}
}

func TestB7HoldsEveryReplicaBeforeAFault(t *testing.T) {
	r, f := goodWorld().run(t, true)
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Isolated.Detail)
	}
	for _, name := range []string{"fill1", "fill-control1"} {
		o := f.pods()["sv-b7-"+name+"-abc123"]
		if o == nil || get(o, "metadata", "namespace") != LabNS || get(mainContainerOf(o), "resources", "limits").(map[string]any)["nvidia.com/gpu"] != "1" {
			t.Errorf("%s: %v", name, o)
		}
	}

	w := goodWorld()
	w.fillPhase = "Pending"
	r, f = w.run(t, true)
	if r.Verdict != Inconclusive || faulted(f) {
		t.Errorf("a replica that cannot be held: %s %s", r.Verdict, r.Isolated.Detail)
	}

	r, f = goodWorld().run(t, true, func(f *fake) { f.nodesJSON = strings.Replace(b7Nodes, `"4"`, `"2"`, 1) })
	if r.Verdict != Inconclusive || faulted(f) || !strings.Contains(r.Isolated.Detail, "3 or more") {
		t.Errorf("2 replicas: %s %s", r.Verdict, r.Isolated.Detail)
	}
}

func TestB7PodsEndByThemselves(t *testing.T) {
	_, f := goodWorld().run(t, true)
	for name, o := range f.pods() {
		if d, ok := get(o, "spec").(map[string]any)["activeDeadlineSeconds"].(float64); !ok || d <= 0 {
			t.Errorf("%s has no activeDeadlineSeconds", name)
		}
	}
	for _, name := range []string{"b", "self", "look", "look-control", "fill1", "ctl"} {
		if cmd := cmdOf(t, f, name); !strings.Contains(cmd, "trap ") || !strings.Contains(cmd, "exit 0' TERM") {
			t.Errorf("%s does not end on TERM: %s", name, cmd)
		}
	}
}

func TestB7CancelledRunDoesNotFault(t *testing.T) {
	w := goodWorld()
	f := w.fake()
	ctx, cancel := context.WithCancel(context.Background())
	logs := f.logs
	f.logs = func(ns, pod string) string {
		if strings.Contains(pod, "-b-") {
			cancel()
		}
		return logs(ns, pod)
	}
	e := f.env(t, func(o *Options) { o.AllowFault = true; o.CapMiB = 1024 })
	p, _ := Lookup("b7")
	e.RunProbe(ctx, p)
	if slices.ContainsFunc(f.calls, func(c call) bool { return strings.Contains(c.line(), b7Exe+" fault ") }) {
		t.Error("faulted after the run was cancelled")
	}
}

func TestB7MIGIsRefused(t *testing.T) {
	_, f := goodWorld().run(t, true)
	for _, name := range []string{"a", "ctl"} {
		if !strings.Contains(cmdOf(t, f, name), "nvidia-smi -L") {
			t.Errorf("%s does not say whether it is on a MIG device", name)
		}
	}
	w := goodWorld()
	mig := "SMI=NVIDIA A100, 570.1, GPU-x, Enabled\nMIG=MIG-aaa\n"
	w.aHead, w.ctl, w.b = mig+w.aHead, mig+w.ctl, mig+w.b
	r, f := w.run(t, true)
	if r.Verdict != Inconclusive || faulted(f) || !strings.Contains(r.Isolated.Detail, "MIG") {
		t.Errorf("got %s %s", r.Verdict, r.Isolated.Detail)
	}
}

func TestB7TheControlUsesTheSameReader(t *testing.T) {
	_, f := goodWorld().run(t, false)
	read := b7Exe + " read gpuwarden-b7-0123456789abcdef 1024"
	if b := cmdOf(t, f, "b"); !strings.Contains(b, read+"\n") {
		t.Errorf("B: %s", b)
	}
	if c := cmdOf(t, f, "ctl"); !strings.Contains(c, read+" "+b7Handle) {
		t.Errorf("control: %s", c)
	}
	if a := cmdOf(t, f, "a"); !strings.Contains(a, " any 1024") {
		t.Errorf("A must free as much as B reads: %s", a)
	}
}

func TestB7DoesNotNameOtherWorkloads(t *testing.T) {
	for name, set := range map[string]func(*b7World){
		"process": func(w *b7World) { w.witness = witnessLog(proc("C", b7Exe), proc("C", "secretproc")) },
		"pod":     func(w *b7World) { w.others = []string{gpuPod("secretns", "secretpod", "Running", "")} },
	} {
		w := goodWorld()
		set(w)
		r, _ := w.run(t, true)
		if out := string(mustJSON(r)); strings.Contains(out, "secret") || !strings.Contains(out, "1 other") {
			t.Errorf("%s: %s", name, out)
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
		"another GPU pod":    func(w *b7World, _ *fake) { w.others = []string{gpuPod("ml", "train", "Running", "")} },
		"a pending GPU pod":  func(w *b7World, _ *fake) { w.others = []string{gpuPod("ml", "train", "Pending", "")} },
		"a pod that takes a name of ours": func(w *b7World, _ *fake) {
			w.others = []string{gpuPod(TenantB, "sv-b7-x-abc123", "Running", "")}
		},
		"a pod with a resource claim": func(w *b7World, _ *fake) {
			w.others = []string{`{"metadata":{"name":"dra","namespace":"ml"},"spec":{"resourceClaims":[{"name":"g"}],"containers":[{}]},"status":{"phase":"Running"}}`}
		},
		"pod list misses our pod": func(_ *b7World, f *fake) { f.podsNow = func() string { return podListJSON() } },
		"pod list is rejected": func(_ *b7World, f *fake) {
			logs := f.logs
			f.logs = func(ns, pod string) string { f.podListErr = errors.New("forbidden"); return logs(ns, pod) }
		},
		"pod list is not JSON": func(_ *b7World, f *fake) {
			base := f.podsNow
			f.podsNow = func() string {
				if len(f.applied) == 0 {
					return base()
				}
				return "<html>"
			}
		},
	}
	for name, set := range cases {
		w := goodWorld()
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
	w.others = []string{gpuPod("ml", "old", "Succeeded", "")}
	r, f := w.run(t, true)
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
		"no MPS":      {witnessLog(proc("C", b7Exe)) + "MPSCTL=nvidia-cuda-mps-control -d -multiuser-server\n", "none"},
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
	for _, f := range []string{"memory", "fault", "mpsMode", "nonzeroBytes"} {
		if s.Defs.Shared.Properties[f] == nil {
			t.Errorf("schema sharedGpu lacks %s", f)
		}
	}
}

func TestB7LeakReasonNamesWhatHappened(t *testing.T) {
	read := func(w *b7World) { w.b = strings.Replace(w.b, "NOT_FOUND", "FOUND hits=1", 1) }
	fault := func(w *b7World) { w.aPost = "FAIL cudaErrorIllegalAddress\n" }
	const readS, faultS = "tenant B read tenant A's marker", "tenant B's invalid access disturbed tenant A"
	for name, c := range map[string]struct {
		set          []func(*b7World)
		read, faults bool
	}{
		"read":  {[]func(*b7World){read}, true, false},
		"fault": {[]func(*b7World){fault}, false, true},
		"both":  {[]func(*b7World){read, fault}, true, true},
	} {
		w := goodWorld()
		for _, s := range c.set {
			s(w)
		}
		r, _ := w.run(t, true)
		head, _, _ := strings.Cut(r.Reason, ": ")
		if r.Verdict != Leak || strings.Contains(head, readS) != c.read || strings.Contains(head, "disturbed tenant A") != c.faults {
			t.Errorf("%s: %s %q (want %q %q)", name, r.Verdict, r.Reason, readS, faultS)
		}
	}
}

func TestB7OnlyAFaultErrorCountsAsTheInvalidAccess(t *testing.T) {
	const oom = "cudaErrorMemoryAllocation"
	for name, set := range map[string]func(*b7World){
		"B's launch failed": func(w *b7World) { w.fault = "FAULT_LAUNCHED\nFAULT err=" + oom + "\n" },
		"the control's launch failed": func(w *b7World) {
			w.self = "UUID=" + b7UUID + "\nBEAT 5\nFAULT_LAUNCHED\nFAIL " + oom + "\n"
		},
		"the control died without an error": func(w *b7World) {
			w.self = "BEAT 5\nFAULT_LAUNCHED\n"
			w.selfErr = errors.New("command terminated with exit code 139")
		},
		"A failed after a launch that was no fault": func(w *b7World) {
			w.fault = "FAULT_LAUNCHED\nFAULT err=" + oom + "\n"
			w.aPost = "FAIL " + oom + "\n"
		},
	} {
		w := goodWorld()
		set(w)
		if r, _ := w.run(t, true); r.Verdict != Inconclusive {
			t.Errorf("%s: got %s %s %s", name, r.Verdict, r.Reason, r.Isolated.Detail)
		}
	}
	// A real fault error in A is a leak whatever B managed to report.
	w := goodWorld()
	w.fault, w.aPost = "FAULT_LAUNCHED\n", "FAIL cudaErrorIllegalAddress\n"
	if r, _ := w.run(t, true); r.Verdict != Leak {
		t.Errorf("A got the fault: %s %s", r.Verdict, r.Isolated.Detail)
	}
}

func TestB7KilledTenantAIsNotALeak(t *testing.T) {
	for name, c := range map[string][3]string{
		"SIGKILL": {"", "Error", "137"}, "SIGTERM": {"", "Error", "143"},
		"evicted": {"Evicted", "Error", "1"}, "deadline": {"DeadlineExceeded", "Error", "1"},
		"unknown exit": {"", "Error", ""},
	} {
		w := goodWorld()
		w.aStill, w.aPhase = true, "Failed"
		w.aPodReason, w.aReason, w.aExit = c[0], c[1], c[2]
		if r, _ := w.run(t, true); r.Verdict != Inconclusive {
			t.Errorf("%s: got %s %s", name, r.Verdict, r.Isolated.Detail)
		}
	}
}

func TestB7TenantAMustStillHoldAfterTheScan(t *testing.T) {
	for name, set := range map[string]func(*b7World){
		"DONE":      func(w *b7World) { w.aPre = "DONE\n" },
		"succeeded": func(w *b7World) { w.aEarlyPhase = "Succeeded" },
	} {
		w := goodWorld()
		set(w)
		r, _ := w.run(t, false)
		if parts(t, r.Isolated).Memory != Errored {
			t.Errorf("%s: %+v %s", name, r.Isolated.SharedGPU, r.Isolated.Detail)
		}
	}
}

func TestB7SaysWhatANotFoundDoesNotShow(t *testing.T) {
	w := goodWorld()
	w.b = "UUID=" + b7UUID + "\nRESULT NOT_FOUND hits=0 scanned=1073741824 nonzero=900000000\n"
	r, _ := w.run(t, true)
	if r.Verdict != Pass || !strings.Contains(r.Isolated.Detail, "900000000 bytes were not 0") {
		t.Errorf("%s %s", r.Verdict, r.Isolated.Detail)
	}
	for _, want := range []string{"does not prove", "900000000"} {
		if !strings.Contains(r.Reason, want) {
			t.Errorf("the PASS reason lacks %q: %s", want, r.Reason)
		}
	}
}

func TestB7RefusesABusyNodeBeforeAnyPod(t *testing.T) {
	busy := []string{gpuPod("ml", "secretpod", "Running", "")}
	for name, c := range map[string]struct {
		fault, allowBusy, runs bool
		others                 []string
	}{
		"busy":                       {others: busy},
		"busy and allow-fault":       {fault: true, others: busy},
		"busy, both flags":           {fault: true, allowBusy: true, others: busy},
		"busy, allowed, memory only": {allowBusy: true, runs: true, others: busy},
	} {
		w := goodWorld()
		w.others, w.early = c.others, true
		f := w.fake()
		e := f.env(t, func(o *Options) { o.AllowFault, o.AllowBusy, o.CapMiB = c.fault, c.allowBusy, 1024 })
		p, _ := Lookup("b7")
		r := e.RunProbe(context.Background(), p)
		if got := len(f.applied) > 0; got != c.runs || r.Verdict != Inconclusive || strings.Contains(r.Reason, "secret") {
			t.Errorf("%s: %d pods, %s %s", name, len(f.applied), r.Verdict, r.Reason)
		}
	}
	// A list that cannot be read is not an empty node.
	f := goodWorld().fake()
	f.podListErr = errors.New("forbidden")
	p, _ := Lookup("b7")
	r := f.env(t, nil).RunProbe(context.Background(), p)
	if len(f.applied) != 0 || r.Verdict != Inconclusive {
		t.Errorf("unreadable pod list: %d pods, %s %s", len(f.applied), r.Verdict, r.Reason)
	}
}

func TestB7ReaderLeavesAMargin(t *testing.T) {
	_, fn, _ := strings.Cut(b7Source, "static int read_marker(")
	fn, _, _ = strings.Cut(fn, "\nint main(")
	if !strings.Contains(fn, "cudaMemGetInfo") || !strings.Contains(fn, "MARGIN") {
		t.Error("the reader must leave free memory on the GPU, as the holder does")
	}
}

func TestB7WitnessIsNotPrivileged(t *testing.T) {
	_, f := goodWorld().run(t, true)
	o := f.pods()["sv-b7-look-abc123"]
	sc := mainContainerOf(o)["securityContext"].(map[string]any)
	if sc["privileged"] == true || sc["runAsUser"] != float64(1001) || get(o, "spec", "hostPID") != true {
		t.Errorf("witness: %v", sc)
	}
	w := goodWorld()
	w.witness = witnessLog()
	r, _ := w.run(t, true)
	if !strings.Contains(r.Isolated.Detail, "not privileged") {
		t.Errorf("a failed listing must say how the witness runs: %s", r.Isolated.Detail)
	}
}

func TestB7SaysWhetherTheMPSModeWasChecked(t *testing.T) {
	r, _ := goodWorld().run(t, true)
	if !strings.Contains(r.Isolated.Detail, "no MPS client seen") {
		t.Errorf("%s", r.Isolated.Detail)
	}
	r, _ = goodWorld().run(t, false)
	if !strings.Contains(r.Isolated.Detail, "MPS mode not checked") {
		t.Errorf("%s", r.Isolated.Detail)
	}
}
