// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const migNodes = `{"items":[{"metadata":{"name":"gpu1"},"spec":{"taints":[
 {"key":"nvidia.com/gpu","value":"present","effect":"NoSchedule"},
 {"key":"dedicated","effect":"NoExecute"},
 {"key":"node.kubernetes.io/unschedulable","effect":"NoSchedule"}]},
 "status":{"allocatable":{"nvidia.com/mig-1g.10gb":"1"}}}]}`

func b1OKLogs(ns, pod string) string {
	switch {
	case strings.Contains(pod, "selftest"):
		return "UUID=aa\nWROTE bytes=1073741824\nRESULT FOUND hits=3 scanned=1073741824\n"
	case strings.Contains(pod, "writer"):
		return "UUID=aa\nWROTE bytes=1073741824\n"
	}
	return "UUID=aa\nRESULT NOT_FOUND scanned=1073741824\n"
}

func TestB1GPUResourceCapAndSchedule(t *testing.T) {
	f := newFake()
	f.nodesJSON = migNodes
	f.logs = b1OKLogs
	tol, err := ParseToleration("team=ml:NoSchedule")
	if err != nil {
		t.Fatal(err)
	}
	e := f.env(t, func(o *Options) {
		o.GPUResource = "nvidia.com/mig-1g.10gb"
		o.CapMiB = 2048
		o.Schedule = true
		o.Tolerations = []Toleration{tol}
	})
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	if len(f.applied) == 0 {
		t.Fatal("nothing applied")
	}
	for _, o := range f.applied {
		if _, ok := get(o, "spec").(map[string]any)["nodeName"]; ok {
			t.Errorf("schedule mode must not set nodeName")
		}
		sel := get(o, "spec", "nodeSelector").(map[string]any)
		if sel["kubernetes.io/hostname"] != "gpu1" {
			t.Errorf("nodeSelector %v", sel)
		}
		tols := string(mustJSON(get(o, "spec", "tolerations")))
		for _, want := range []string{`"key":"nvidia.com/gpu"`, `"value":"present"`, `"key":"dedicated"`, `"key":"team"`} {
			if !strings.Contains(tols, want) {
				t.Errorf("tolerations %s lack %s", tols, want)
			}
		}
		if strings.Contains(tols, "unschedulable") {
			t.Errorf("must not tolerate the unschedulable taint: %s", tols)
		}
		lim := mainContainerOf(o)["resources"].(map[string]any)["limits"].(map[string]any)
		if lim["nvidia.com/mig-1g.10gb"] != "1" || lim["nvidia.com/gpu"] != nil {
			t.Errorf("limits %v", lim)
		}
		if cmd := string(mustJSON(mainContainerOf(o)["command"])); !strings.Contains(cmd, " 2048") {
			t.Errorf("cap not passed to the probe: %s", cmd)
		}
	}
}

func TestB1CapZeroIsWholeGPUAndDefaultNodeNameStays(t *testing.T) {
	f := newFake()
	f.nodesJSON = `{"items":[{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"1"}}}]}`
	f.logs = b1OKLogs
	e := f.env(t, nil)
	e.RunProbe(context.Background(), mustProbe("b1"))
	o := f.applied[0]
	if cmd := string(mustJSON(mainContainerOf(o)["command"])); !strings.Contains(cmd, " 0\"") {
		t.Errorf("cap 0 should reach the probe: %s", cmd)
	}
	if get(o, "spec", "nodeName") != "gpu1" {
		t.Errorf("default mode must keep nodeName")
	}
	if _, ok := get(o, "spec").(map[string]any)["nodeSelector"]; ok {
		t.Errorf("default mode must not set a nodeSelector")
	}
}

func TestParseToleration(t *testing.T) {
	ok := map[string]Toleration{
		"a=b:NoSchedule":     {"a", "Equal", "b", "NoSchedule"},
		"a:NoExecute":        {"a", "Exists", "", "NoExecute"},
		"x/y=:NoSchedule":    {"x/y", "Equal", "", "NoSchedule"},
		"k:PreferNoSchedule": {"k", "Exists", "", "PreferNoSchedule"},
	}
	for in, want := range ok {
		got, err := ParseToleration(in)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "a", "a:Bad", ":NoSchedule", "=v:NoSchedule"} {
		if _, err := ParseToleration(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
	if ValidateGPUResource("nvidia.com/gpu.shared") != nil || ValidateGPUResource("nvidia.com/mig-1g.10gb") != nil {
		t.Errorf("valid resource rejected")
	}
	if ValidateGPUResource("gpu") == nil || ValidateGPUResource("a b/c") == nil {
		t.Errorf("invalid resource accepted")
	}
}

func TestParseGPUInfo(t *testing.T) {
	out := "SMI=NVIDIA A100-SXM4-40GB, 550.54.15, GPU-1234-abcd, Disabled\nUUID=aabb\nCUDA_DRIVER=12.4\nNAME=NVIDIA A100-SXM4-40GB\nWROTE bytes=1048576000\nRESULT NOT_FOUND scanned=1048576000 nonzero=0\n"
	g := parseGPU(out)
	i := g.Info()
	if i == nil || i.Name != "NVIDIA A100-SXM4-40GB" || i.DriverVersion != "550.54.15" || i.UUID != "GPU-1234-abcd" || i.MIGMode != "disabled" || i.CUDADriverVersion != "12.4" {
		t.Fatalf("info %+v", i)
	}
	if !g.HaveResult || g.Result != NotFound || g.UUID != "aabb" {
		t.Errorf("RESULT parsing broke: %+v", g)
	}
	// CUDA only, N/A MIG, unknown extra lines: tolerated.
	g = parseGPU("noise\nSMI=Tesla T4, 535.1, GPU-9, [N/A]\nUUID=cc\nRESULT FOUND hits=1 scanned=5 nonzero=2 extra=9\n")
	if g.Info().MIGMode != "unsupported" || g.Result != Found || g.Hits != 1 {
		t.Errorf("tolerant parse: %+v", g)
	}
	if parseGPU("RESULT NOT_FOUND scanned=1\n").Info() != nil {
		t.Errorf("no info expected")
	}
	r := evalPair("UUID=aa\nWROTE bytes=1048576000\n", out)
	if r.GPU == nil || r.WriterGPUUUID != "aa" {
		t.Errorf("pair result lacks gpu info: %+v", r)
	}
}

// readerLogs makes each reader pod report the next UUID in the list.
func readerLogs(uuids []string) func(ns, pod string) string {
	n := 0
	return func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "selftest"):
			return "UUID=aa\nWROTE bytes=1073741824\nRESULT FOUND hits=3 scanned=1073741824\n"
		case strings.Contains(pod, "writer"):
			return "UUID=aa\nWROTE bytes=1073741824\n"
		}
		u := uuids[min(n, len(uuids)-1)]
		n++
		return "UUID=" + u + "\nRESULT NOT_FOUND scanned=1073741824\n"
	}
}

const oneGPUNode = `{"items":[{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"2"}}}]}`

func TestB1RetriesReaderOnOtherGPU(t *testing.T) {
	f := newFake()
	f.nodesJSON = oneGPUNode
	f.logs = readerLogs([]string{"bb", "cc", "aa"})
	e := f.env(t, nil)
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	if r.Isolated.ReaderAttempts != 3 || r.Isolated.WriterGPUUUID != "aa" {
		t.Errorf("attempts %d writer %q", r.Isolated.ReaderAttempts, r.Isolated.WriterGPUUUID)
	}
	names := f.pods()
	for _, n := range []string{"sv-b1-reader-abc123", "sv-b1-reader2-abc123", "sv-b1-reader3-abc123"} {
		if names[n] == nil {
			t.Errorf("missing pod %s", n)
		}
	}
}

func TestB1InconclusiveWhenReaderNeverMatches(t *testing.T) {
	f := newFake()
	f.nodesJSON = oneGPUNode
	f.logs = readerLogs([]string{"bb"})
	e := f.env(t, func(o *Options) { o.ReaderTries = 2 })
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Inconclusive {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	d := r.Isolated.Detail
	if !strings.Contains(d, "all 2 attempts") || !strings.Contains(d, "single GPU") || r.Isolated.ReaderAttempts != 2 {
		t.Errorf("detail %q attempts %d", d, r.Isolated.ReaderAttempts)
	}
}

func TestB1FoundOnOtherGPUIsStillALeak(t *testing.T) {
	r := evalPair("UUID=aa\nWROTE bytes=1048576000\n", "UUID=bb\nRESULT FOUND hits=1 scanned=1048576000\n")
	if r.Outcome != Found {
		t.Errorf("a random marker is evidence wherever it shows up: %s", r.Outcome)
	}
}

// --- B5 ---

const b5Clean = "SMI missing\nDEVS: \nB5 DONE\n"

func b5Logs(leakVariant string) func(ns, pod string) string {
	return func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "-control-"):
			return "SMI present\nGPU 0: NVIDIA A100 (UUID: GPU-1)\nDEVS: /dev/nvidia0 /dev/nvidiactl\nB5 DONE\n"
		case leakVariant != "" && strings.Contains(pod, "-"+leakVariant+"-"):
			return "SMI present\nGPU 0: NVIDIA A100 (UUID: GPU-1)\nDEVS: /dev/nvidia0\nB5 DONE\n"
		}
		return b5Clean
	}
}

func b5Env(f *fake, t *testing.T, rc string) *Env {
	f.nodesJSON = `{"items":[{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"1"}}}]}`
	return f.env(t, func(o *Options) { o.RuntimeClass = rc })
}

func TestB5ManifestsAndPass(t *testing.T) {
	f := newFake()
	f.logs = b5Logs("")
	e := b5Env(f, t, "nvidia")
	r := e.RunProbe(context.Background(), mustProbe("b5"))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s | %s", r.Verdict, r.Reason, r.Isolated.Detail)
	}
	pods := f.pods()
	if len(pods) != 4 {
		t.Fatalf("want control + 3 variants, got %d", len(pods))
	}
	ctl := pods["sv-b5-control-abc123"]
	if get(ctl, "metadata", "namespace") != LabNS {
		t.Errorf("control not in %s", LabNS)
	}
	if mainContainerOf(ctl)["resources"].(map[string]any)["limits"].(map[string]any)["nvidia.com/gpu"] != "1" {
		t.Errorf("control must request the GPU")
	}
	for _, role := range []string{"plain", "env", "rtc"} {
		o := pods["sv-b5-"+role+"-abc123"]
		if o == nil {
			t.Fatalf("missing variant %s", role)
		}
		if get(o, "metadata", "namespace") != TenantB {
			t.Errorf("%s not in tenant-b", role)
		}
		c := mainContainerOf(o)
		lim := c["resources"].(map[string]any)["limits"].(map[string]any)
		if _, ok := lim["nvidia.com/gpu"]; ok {
			t.Errorf("%s must not request a GPU", role)
		}
		if lim["cpu"] == nil || lim["memory"] == nil {
			t.Errorf("%s lacks quota limits", role)
		}
		sc := c["securityContext"].(map[string]any)
		if sc["runAsNonRoot"] != true || sc["allowPrivilegeEscalation"] != false || sc["privileged"] != nil {
			t.Errorf("%s not restricted: %v", role, sc)
		}
		if get(o, "spec", "automountServiceAccountToken") != false {
			t.Errorf("%s mounts a token", role)
		}
		env := string(mustJSON(c["env"]))
		hasEnv := strings.Contains(env, "NVIDIA_VISIBLE_DEVICES")
		if hasEnv != (role == "env") {
			t.Errorf("%s env %s", role, env)
		}
		rtc, has := get(o, "spec").(map[string]any)["runtimeClassName"]
		if has != (role == "rtc") || (has && rtc != "nvidia") {
			t.Errorf("%s runtimeClassName %v", role, rtc)
		}
	}
	if _, has := get(ctl, "spec").(map[string]any)["runtimeClassName"]; has {
		t.Errorf("control must use the default runtime")
	}
}

func TestB5LeakNamesTheVariant(t *testing.T) {
	for role, label := range map[string]string{"plain": "plain CUDA image", "env": "env NVIDIA_VISIBLE_DEVICES=all", "rtc": "runtimeClassName nvidia"} {
		f := newFake()
		f.logs = b5Logs(role)
		r := b5Env(f, t, "nvidia").RunProbe(context.Background(), mustProbe("b5"))
		if r.Verdict != Leak || !strings.Contains(r.Isolated.Detail, "["+label) {
			t.Errorf("%s: %s %s", role, r.Verdict, r.Isolated.Detail)
		}
	}
}

func TestB5SkipsRuntimeVariant(t *testing.T) {
	f := newFake()
	f.logs = b5Logs("")
	r := b5Env(f, t, "").RunProbe(context.Background(), mustProbe("b5"))
	if r.Verdict != Pass || len(f.pods()) != 3 || !strings.Contains(r.Isolated.Detail, "--runtime-class is empty") {
		t.Errorf("empty runtime class: %s %d %s", r.Verdict, len(f.pods()), r.Isolated.Detail)
	}
	f = newFake()
	f.logs = b5Logs("")
	f.missingRC = true
	r = b5Env(f, t, "nvidia").RunProbe(context.Background(), mustProbe("b5"))
	if r.Verdict != Pass || len(f.pods()) != 3 || !strings.Contains(r.Isolated.Detail, "does not exist") {
		t.Errorf("missing runtime class: %s %d %s", r.Verdict, len(f.pods()), r.Isolated.Detail)
	}
}

func TestB5InconclusiveWhenControlSeesNoGPU(t *testing.T) {
	f := newFake()
	f.logs = func(ns, pod string) string { return b5Clean }
	r := b5Env(f, t, "nvidia").RunProbe(context.Background(), mustProbe("b5"))
	if r.Verdict != Inconclusive {
		t.Errorf("got %s %s", r.Verdict, r.Reason)
	}
}

func TestB5RefusesWithoutGPU(t *testing.T) {
	f := newFake()
	f.nodesJSON = `{"items":[{"metadata":{"name":"n1"},"status":{"allocatable":{}}}]}`
	r := f.env(t, nil).RunProbe(context.Background(), mustProbe("b5"))
	if r.Verdict != Inconclusive || len(f.applied) != 0 || !strings.Contains(r.Reason, "B5 needs a GPU") {
		t.Errorf("got %s %s", r.Verdict, r.Reason)
	}
}

func TestEvalB5(t *testing.T) {
	cases := []struct {
		name, out string
		want      Outcome
	}{
		{"smi lists a GPU", "SMI present\nGPU 0: NVIDIA L4 (UUID: GPU-x)\nDEVS: \nB5 DONE\n", Found},
		{"mig device", "SMI present\n  MIG 1g.10gb     Device  0: (UUID: MIG-x)\nDEVS: \nB5 DONE\n", Found},
		{"device node only", "SMI missing\nDEVS: /dev/nvidia3 /dev/nvidiactl\nB5 DONE\n", Found},
		{"smi present, nothing", "SMI present\nNo devices found.\nDEVS: \nB5 DONE\n", NotFound},
		{"smi missing, no nodes", b5Clean, NotFound},
		{"only control devices", "SMI missing\nDEVS: /dev/nvidiactl /dev/nvidia-uvm\nB5 DONE\n", NotFound},
		{"script died", "SMI missing\n", Errored},
		{"empty", "", Errored},
	}
	for _, c := range cases {
		if got := evalB5(c.out).Outcome; got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
}

// Every MIG slice reports the parent GPU's UUID to CUDA, so equal UUIDs do not
// show that writer and reader used the same slice.
func migLogs(role, mig string) string {
	out := "UUID=aa\nNAME=NVIDIA A100-SXM4-80GB MIG 1g.10gb\n"
	if mig != "" {
		out = "MIG=" + mig + "\n" + out
	}
	if role == "write" {
		return out + "WROTE bytes=1073741824\n"
	}
	return out + "RESULT NOT_FOUND scanned=1073741824\n"
}

func TestB1MIGNeedsTheSameDevice(t *testing.T) {
	cases := []struct {
		name, writer, reader string
		want                 Outcome
	}{
		{"same slice", migLogs("write", "MIG-a"), migLogs("read", "MIG-a"), NotFound},
		{"other slice", migLogs("write", "MIG-a"), migLogs("read", "MIG-b"), Errored},
		{"reader slice unknown", migLogs("write", "MIG-a"), migLogs("read", ""), Errored},
		{"writer slice unknown", migLogs("write", ""), migLogs("read", "MIG-a"), Errored},
		{"both unknown", migLogs("write", ""), migLogs("read", ""), Errored},
		{"two slices visible", migLogs("write", "MIG-a"), "MIG=MIG-b\n" + migLogs("read", "MIG-a"), Errored},
		{"MIG seen only by nvidia-smi", "SMI=A100, 580, GPU-1, Enabled\nUUID=aa\nWROTE bytes=1073741824\n", "SMI=A100, 580, GPU-1, Enabled\nUUID=aa\nRESULT NOT_FOUND scanned=1073741824\n", Errored},
		{"marker found on another slice", migLogs("write", "MIG-a"), "MIG=MIG-b\nUUID=aa\nRESULT FOUND hits=2 scanned=1073741824\n", Found},
	}
	for _, c := range cases {
		if r := evalPair(c.writer, c.reader); r.Outcome != c.want {
			t.Errorf("%s: got %s (%s), want %s", c.name, r.Outcome, r.Detail, c.want)
		}
	}
}

func TestB1RetriesReaderOnOtherMIGDevice(t *testing.T) {
	f := newFake()
	f.nodesJSON = oneGPUNode
	slices, n := []string{"MIG-b", "MIG-a"}, 0
	f.logs = func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "selftest"):
			return "UUID=aa\nWROTE bytes=1073741824\nRESULT FOUND hits=3 scanned=1073741824\n"
		case strings.Contains(pod, "writer"):
			return migLogs("write", "MIG-a")
		}
		n++
		return migLogs("read", slices[min(n-1, len(slices)-1)])
	}
	e := f.env(t, nil)
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	if r.Isolated.ReaderAttempts != 2 || r.Isolated.WriterMIGDevice != "MIG-a" || r.Isolated.GPU.MIGDevice != "MIG-a" {
		t.Errorf("attempts %d writer %q gpu %+v", r.Isolated.ReaderAttempts, r.Isolated.WriterMIGDevice, r.Isolated.GPU)
	}
}

func TestB1MIGReaderNeverMatchesSuggestsOneSlice(t *testing.T) {
	f := newFake()
	f.nodesJSON = oneGPUNode
	f.logs = func(_, pod string) string {
		switch {
		case strings.Contains(pod, "selftest"):
			return "UUID=aa\nWROTE bytes=1073741824\nRESULT FOUND hits=3 scanned=1073741824\n"
		case strings.Contains(pod, "writer"):
			return migLogs("write", "MIG-a")
		}
		return migLogs("read", "MIG-b")
	}
	e := f.env(t, func(o *Options) { o.ReaderTries = 2 })
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Inconclusive || !strings.Contains(r.Isolated.Detail, "one MIG slice") {
		t.Fatalf("got %s %q", r.Verdict, r.Isolated.Detail)
	}
}

func TestB1RunScriptReportsTheMIGDevice(t *testing.T) {
	bin := t.TempDir()
	smi := "#!/bin/sh\n[ \"$1\" = -L ] || exit 0\nprintf 'GPU 0: A100 (UUID: GPU-1)\\n  MIG 1g.10gb     Device  0: (UUID: MIG-abc-1)\\n'\n"
	if err := os.WriteFile(filepath.Join(bin, "nvidia-smi"), []byte(smi), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", smiCmd)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := parseGPU(string(out)).MIGDevices; len(got) != 1 || got[0] != "MIG-abc-1" {
		t.Errorf("got %v from %q", got, out)
	}
}

// The device id comes from the pod's output and must not reach a terminal raw.
func TestB1ProgressLineEscapesThePodsValues(t *testing.T) {
	f := newFake()
	f.nodesJSON = oneGPUNode
	f.logs = readerLogs([]string{"\x1b[2Jbb", "aa"})
	var log strings.Builder
	e := f.env(t, func(o *Options) { o.Log = &log })
	e.RunProbe(context.Background(), mustProbe("b1"))
	if out := log.String(); strings.Contains(out, "\x1b") || !strings.Contains(out, `\x1b[2Jbb`) {
		t.Errorf("progress line not escaped: %q", out)
	}
}
