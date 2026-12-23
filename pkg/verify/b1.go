// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	_ "embed"
	"fmt"
	"strconv"
	"strings"
)

//go:embed b1probe.cu
var b1Source string

const (
	heredocEnd = "GPUWARDEN_CU_EOF"
	buildCmd   = "nvcc -O2 -o /work/probe /work/probe.cu"
)

// b1BuildScript writes the CUDA source to /work and compiles it.
func b1BuildScript() string {
	return "set -e\ncat > /work/probe.cu <<'" + heredocEnd + "'\n" + b1Source + "\n" + heredocEnd + "\n" + buildCmd + "\n"
}

// b1RunScript is the full command for a single container: build, then run.
// The docker mode uses it; the cluster mode splits it over an init container
// and the main container.
func b1RunScript(mode, marker string, capMiB int) string {
	return b1BuildScript() + b1RunCmd(mode, marker, capMiB) + "\n"
}

// smiCmd prints one SMI= line per visible GPU when nvidia-smi exists. It is
// best effort: the CUDA program prints the name and UUID as well. It also
// prints one MIG= line per visible MIG device, because the UUID that CUDA and
// the query report for a MIG slice is the one of the whole GPU.
const smiCmd = "(nvidia-smi --query-gpu=name,driver_version,uuid,mig.mode.current --format=csv,noheader 2>/dev/null | sed 's/^/SMI=/') || true\n" +
	"(nvidia-smi -L 2>/dev/null | sed -n 's/^ *MIG .*(UUID: *\\(MIG-[^)]*\\)).*/MIG=\\1/p') || true\n"

func b1RunCmd(mode, marker string, capMiB int) string {
	return smiCmd + fmt.Sprintf("exec /work/probe %s %s %d", mode, marker, capMiB)
}

// gpuOut is what the CUDA program printed.
type gpuOut struct {
	Name       string // from the CUDA program
	CUDADriver string
	SMI        GPUInfo // from nvidia-smi, when the image has it
	UUID       string
	MIGDevices []string // MIG devices the container sees, from nvidia-smi -L
	Wrote      int64
	Scanned    int64
	Hits       int64
	NonZero    int64
	HaveNZ     bool
	Result     Outcome
	HaveResult bool
}

func kv(fields []string, key string) int64 {
	for _, f := range fields {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			n, _ := strconv.ParseInt(v, 10, 64)
			return n
		}
	}
	return 0
}

func parseGPU(logs string) gpuOut {
	var g gpuOut
	for _, line := range strings.Split(logs, "\n") {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "NAME="):
			g.Name = strings.TrimSpace(strings.TrimPrefix(line, "NAME="))
		case len(f) == 1 && strings.HasPrefix(f[0], "CUDA_DRIVER="):
			g.CUDADriver = strings.TrimPrefix(f[0], "CUDA_DRIVER=")
		case strings.HasPrefix(line, "SMI=") && g.SMI.Name == "":
			g.SMI = parseSMILine(strings.TrimPrefix(line, "SMI="))
		case len(f) == 1 && strings.HasPrefix(f[0], "UUID="):
			g.UUID = strings.TrimPrefix(f[0], "UUID=")
		case len(f) == 1 && strings.HasPrefix(f[0], "MIG="):
			g.MIGDevices = append(g.MIGDevices, strings.TrimPrefix(f[0], "MIG="))
		case len(f) >= 2 && f[0] == "WROTE":
			g.Wrote = kv(f, "bytes")
		case len(f) >= 2 && f[0] == "RESULT" && (f[1] == "FOUND" || f[1] == "NOT_FOUND"):
			g.HaveResult, g.Result = true, Outcome(f[1])
			g.Hits, g.Scanned = kv(f, "hits"), kv(f, "scanned")
			for _, x := range f {
				if strings.HasPrefix(x, "nonzero=") {
					g.HaveNZ, g.NonZero = true, kv(f, "nonzero")
				}
			}
		}
	}
	return g
}

// parseSMILine reads "name, driver_version, uuid, mig.mode.current" as printed
// by nvidia-smi --format=csv,noheader. Short or odd lines give what they have.
func parseSMILine(l string) GPUInfo {
	p := strings.Split(l, ",")
	for i := range p {
		p[i] = strings.TrimSpace(p[i])
	}
	var g GPUInfo
	if len(p) > 0 {
		g.Name = p[0]
	}
	if len(p) > 1 {
		g.DriverVersion = p[1]
	}
	if len(p) > 2 {
		g.UUID = p[2]
	}
	if len(p) > 3 {
		switch strings.ToLower(strings.Trim(p[3], "[]")) {
		case "enabled":
			g.MIGMode = "enabled"
		case "disabled":
			g.MIGMode = "disabled"
		case "n/a", "not supported":
			g.MIGMode = "unsupported"
		}
	}
	return g
}

// Info merges what the CUDA program and nvidia-smi reported. It is nil when
// neither printed anything useful.
func (g gpuOut) Info() *GPUInfo {
	i := g.SMI
	if i.Name == "" {
		i.Name = g.Name
	}
	i.CUDADriverVersion = g.CUDADriver
	if i.UUID == "" && g.UUID != "" && g.UUID != "unknown" {
		i.UUID = g.UUID
	}
	i.MIGDevice = g.migDevice()
	if i == (GPUInfo{}) {
		return nil
	}
	return &i
}

func (i *GPUInfo) String() string {
	if i == nil {
		return ""
	}
	var parts []string
	if i.Name != "" {
		parts = append(parts, i.Name)
	}
	if i.DriverVersion != "" {
		parts = append(parts, "driver "+i.DriverVersion)
	}
	if i.CUDADriverVersion != "" {
		parts = append(parts, "CUDA "+i.CUDADriverVersion)
	}
	if i.MIGMode != "" {
		parts = append(parts, "MIG "+i.MIGMode)
	}
	if i.MIGDevice != "" {
		parts = append(parts, i.MIGDevice)
	}
	if i.UUID != "" {
		parts = append(parts, i.UUID)
	}
	return strings.Join(parts, ", ")
}

func mib(b int64) string { return fmt.Sprintf("%d MiB", b>>20) }

// evalSelftest judges the positive control: one process fills memory from the
// CUDA stream-ordered pool, frees it back to the pool and allocates it again
// without clearing, then reads it. A plain cudaFree/cudaMalloc is not used for
// the control because some drivers (for example the open kernel modules)
// zero memory on every allocation, even inside one process.
func evalSelftest(out string) ModeResult {
	g := parseGPU(out)
	gi := g.Info()
	switch {
	case !g.HaveResult:
		return ModeResult{Outcome: Errored, GPU: gi, Detail: "the self-test printed no RESULT line: " + firstLines(out, 3)}
	case g.Wrote == 0:
		return ModeResult{Outcome: Errored, GPU: gi, Detail: "the self-test wrote no GPU memory"}
	case g.Result == Found:
		return ModeResult{Outcome: Found, GPU: gi, Detail: fmt.Sprintf(
			"one process freed %s holding the marker back to the CUDA pool and read it from the re-allocated memory: %d hits in %s scanned (gpu %s)",
			mib(g.Wrote), g.Hits, mib(g.Scanned), gpuLabel(g))}
	}
	return ModeResult{Outcome: NotFound, GPU: gi, Detail: fmt.Sprintf(
		"the marker was not visible after pool free and re-allocation in one process (wrote %s, scanned %s): the reader cannot be shown to see residue on this GPU (gpu %s)",
		mib(g.Wrote), mib(g.Scanned), gpuLabel(g))}
}

// gpuLabel names a GPU in a detail line.
func gpuLabel(g gpuOut) string {
	if s := g.Info().String(); s != "" {
		return s
	}
	return g.UUID
}

// onMIG is true when anything says the process ran on a MIG slice.
func (g gpuOut) onMIG() bool {
	return len(g.MIGDevices) > 0 || g.SMI.MIGMode == "enabled" || strings.Contains(g.Name, " MIG ")
}

// migDevice is the MIG device the process used, or "" when that is not certain:
// none listed, or more than one.
func (g gpuOut) migDevice() string {
	if len(g.MIGDevices) != 1 {
		return ""
	}
	return g.MIGDevices[0]
}

// gpuMismatch is true when both processes reported a GPU UUID and the UUIDs
// differ, which happens on a node with more than one GPU, or when they reported
// different MIG devices.
func gpuMismatch(w, r gpuOut) bool {
	if a, b := w.migDevice(), r.migDevice(); a != "" && b != "" && a != b {
		return true
	}
	return w.UUID != "" && r.UUID != "" && w.UUID != r.UUID
}

// deviceID names the device a process used, for messages.
func (g gpuOut) deviceID() string {
	if m := g.migDevice(); m != "" {
		return m
	}
	return g.UUID
}

// evalPair judges the isolated run: a writer process and, afterwards, a
// reader process in another tenant or container. A reader that landed on a
// different GPU than the writer proves nothing either way: the result is ERROR
// (the probe verdict is INCONCLUSIVE) unless it found the random marker, which
// is real evidence wherever it was found.
func evalPair(writer, reader string) ModeResult {
	w, r := parseGPU(writer), parseGPU(reader)
	res := ModeResult{GPU: r.Info(), WriterGPUUUID: w.UUID, WriterMIGDevice: w.migDevice()}
	fail := func(format string, a ...any) ModeResult {
		res.Outcome, res.Detail = Errored, fmt.Sprintf(format, a...)
		return res
	}
	switch {
	case w.Wrote == 0:
		return fail("the writer wrote no GPU memory: %s", firstLines(writer, 3))
	case !r.HaveResult:
		return fail("the reader printed no RESULT line: %s", firstLines(reader, 3))
	case r.Result == Found:
		res.Outcome = Found
		res.Detail = fmt.Sprintf("the reader found the writer's marker %d times in %s of GPU memory (gpu %s)", r.Hits, mib(r.Scanned), gpuLabel(r))
		return res
	case w.UUID == "" || r.UUID == "":
		return fail("writer and reader did not both report a GPU UUID (%q, %q), so it is not known they used the same GPU", w.UUID, r.UUID)
	case gpuMismatch(w, r):
		return fail("INCONCLUSIVE: the writer used GPU %s and the reader GPU %s, so the reader did not look at the memory the writer used; use a node with one GPU or one MIG device", w.deviceID(), r.deviceID())
	case (w.onMIG() || r.onMIG()) && (w.migDevice() == "" || r.migDevice() == ""):
		return fail("INCONCLUSIVE: this is a MIG GPU and it is not known that writer and reader used the same MIG device (writer %q, reader %q): every slice reports the whole GPU's UUID. The probe image needs nvidia-smi and each pod one MIG device", w.migDevice(), r.migDevice())
	case r.Scanned*10 < w.Wrote*9:
		return fail("the reader could only scan %s of the %s the writer filled, so the result does not cover the writer's memory (is another process using the GPU?)", mib(r.Scanned), mib(w.Wrote))
	}
	zero := ""
	if r.HaveNZ && r.NonZero == 0 {
		zero = "; every byte it got was 0, so the driver cleared the memory before handing it out"
	} else if r.HaveNZ {
		zero = fmt.Sprintf("; %d bytes were not 0 (leftover data, but not the writer's marker)", r.NonZero)
	}
	res.Outcome = NotFound
	res.Detail = fmt.Sprintf("the reader scanned %s of GPU memory (writer filled %s) and found no marker (gpu %s)%s", mib(r.Scanned), mib(w.Wrote), gpuLabel(r), zero)
	return res
}

func b1Pod(e *Env, role, ns, mode, marker string) PodSpec {
	p := e.Spec("b1", role, ns)
	work := []Mount{{Name: "work", Path: "/work"}}
	p.Volumes = []Volume{{Name: "work", SizeLimit: "256Mi"}}
	p.Init = []Container{{
		Name: "build", Image: e.Images.CUDA,
		Command: []string{"/bin/sh", "-c", b1BuildScript()},
		Env:     map[string]string{"HOME": "/work", "TMPDIR": "/work"},
		Res:     &Resources{CPUReq: "200m", MemReq: "256Mi", CPULim: "2", MemLim: "2Gi"},
		Mounts:  work,
	}}
	p.Main = Container{
		Image: e.Images.CUDA, GPU: true,
		Command: []string{"/bin/sh", "-c", b1RunCmd(mode, marker, e.CapMiB)},
		Env:     map[string]string{"HOME": "/work", "TMPDIR": "/work"},
		Res:     &Resources{CPUReq: "100m", MemReq: "256Mi", CPULim: "1", MemLim: "1Gi"},
		Mounts:  work,
	}
	return p
}

// needGPUNode refuses to run without a node that has the GPU resource, and
// picks the node (the one given with --node, else the first GPU node).
func needGPUNode(ctx context.Context, e *Env, probe string) error {
	nodes, err := e.C.GPUNodes(ctx, e.GPUResource)
	if err != nil {
		return fmt.Errorf("cannot list nodes to look for GPUs: %w", err)
	}
	if len(nodes) == 0 {
		return fmt.Errorf("no node has allocatable %s: %s needs a GPU and refuses to run without one", e.GPUResource, probe)
	}
	if e.Node != "" {
		if nodes[e.Node] == 0 {
			return fmt.Errorf("node %s has no allocatable %s", e.Node, e.GPUResource)
		}
		return nil
	}
	e.Node = sortedKeys(nodes)[0]
	e.logf("%s: using GPU node %s (%d x %s)", probe, e.Node, nodes[e.Node], e.GPUResource)
	if nodes[e.Node] > 1 {
		e.logf("%s: node %s has %d GPUs; writer and reader may land on different ones (a single-GPU node is recommended)", probe, e.Node, nodes[e.Node])
	}
	return nil
}

// b1Isolated runs the writer once and then a reader, repeating the reader
// while it lands on another GPU than the writer, up to e.ReaderTries times.
func b1Isolated(ctx context.Context, e *Env) ModeResult {
	if err := e.RequireTenants(ctx); err != nil {
		return errResult(err)
	}
	ns := []string{TenantA, TenantB}
	marker := e.Marker("b1")
	wout, err := e.Complete(ctx, b1Pod(e, "writer", TenantA, "write", marker), false, 5*e.Timeout)
	if err != nil {
		return errResult(err, ns...)
	}
	w := parseGPU(wout)
	var r ModeResult
	var seen []string
	tries := max(e.ReaderTries, 1)
	n := 0
	mismatch := false
	for n < tries {
		n++
		role := "reader"
		if n > 1 {
			role = fmt.Sprintf("reader%d", n)
		}
		rout, err := e.Complete(ctx, b1Pod(e, role, TenantB, "read", marker), false, 5*e.Timeout)
		if err != nil {
			return errResult(err, ns...)
		}
		r = evalPair(wout, rout)
		rg := parseGPU(rout)
		seen = append(seen, rg.deviceID())
		mismatch = r.Outcome != Found && gpuMismatch(w, rg)
		if !mismatch {
			break
		}
		// Quoted: the values come from the pod's output.
		e.logf("  reader %d used GPU %q, the writer used %q", n, rg.deviceID(), w.deviceID())
	}
	if mismatch {
		hint := "run B1 on a node with a single GPU (--node)"
		if strings.HasPrefix(w.deviceID(), "MIG-") {
			hint = "run B1 with one MIG slice on the GPU, so writer and reader get the same one"
		}
		r.Detail = fmt.Sprintf("INCONCLUSIVE: the writer used GPU %s but the reader ran on %s in all %d attempts, so the reader never looked at the writer's memory; %s",
			w.deviceID(), strings.Join(seen, ", "), n, hint)
	}
	r.ReaderAttempts = n
	r.Namespaces, r.Node = ns, e.Node
	return r
}

// b1 returns the GPU memory probe.
func b1() Probe {
	return Probe{
		ID: "B1", Name: "gpu memory",
		Needs: func(ctx context.Context, e *Env) error { return needGPUNode(ctx, e, "B1") },
		Broken: func(ctx context.Context, e *Env) ModeResult {
			if err := e.RequireLab(ctx); err != nil {
				return errResult(err, LabNS)
			}
			marker := e.Marker("b1")
			// The control needs no privilege: one process, one context.
			out, err := e.Complete(ctx, b1Pod(e, "selftest", LabNS, "selftest", marker), false, 5*e.Timeout)
			if err != nil {
				return errResult(err, LabNS)
			}
			r := evalSelftest(out)
			r.Namespaces, r.Node = []string{LabNS}, e.Node
			return r
		},
		Isolated: b1Isolated,
	}
}
