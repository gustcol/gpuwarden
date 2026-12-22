// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

// b5Script lists the GPUs the container can see. nvidia-smi is injected by
// the NVIDIA container runtime, so on a pod that was given no GPU it is
// normally absent: the device nodes are the second witness.
const b5Script = `if command -v nvidia-smi >/dev/null 2>&1; then
  echo "SMI present"
  nvidia-smi -L 2>&1 | head -n 20
else
  echo "SMI missing"
fi
echo "DEVS: $(ls /dev/nvidia* 2>/dev/null | tr '\n' ' ')"
echo "B5 DONE"
`

var (
	gpuLineRE = regexp.MustCompile(`^\s*(GPU \d+:|MIG .*Device\s+\d+:)`)
	devRE     = regexp.MustCompile(`^/dev/nvidia[0-9]+$`)
)

// b5Out is what the B5 script printed.
type b5Out struct {
	Done       bool
	SMIPresent bool
	GPUs       []string // lines of nvidia-smi -L that name a GPU or MIG device
	Devs       []string // /dev/nvidia<N> device nodes
	OtherDevs  []string // other /dev/nvidia* entries, for example nvidiactl
}

func parseB5(logs string) b5Out {
	var o b5Out
	for _, line := range strings.Split(logs, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.TrimSpace(line) == "B5 DONE":
			o.Done = true
		case strings.TrimSpace(line) == "SMI present":
			o.SMIPresent = true
		case strings.HasPrefix(line, "DEVS:"):
			for _, d := range strings.Fields(strings.TrimPrefix(line, "DEVS:")) {
				if devRE.MatchString(d) {
					o.Devs = append(o.Devs, d)
				} else {
					o.OtherDevs = append(o.OtherDevs, d)
				}
			}
		case gpuLineRE.MatchString(line):
			o.GPUs = append(o.GPUs, strings.TrimSpace(line))
		}
	}
	return o
}

// evalB5 judges one pod: FOUND when it can see a GPU, by nvidia-smi or by a
// device node. A script that never reached its last line is an ERROR.
func evalB5(logs string) ModeResult {
	o := parseB5(logs)
	if !o.Done {
		return ModeResult{Outcome: Errored, Detail: "the pod did not finish the GPU listing: " + firstLines(logs, 3)}
	}
	if len(o.GPUs) > 0 || len(o.Devs) > 0 {
		var w []string
		if len(o.GPUs) > 0 {
			w = append(w, fmt.Sprintf("nvidia-smi -L lists %d GPU(s) (%s)", len(o.GPUs), firstLines(strings.Join(o.GPUs, "\n"), 2)))
		}
		if len(o.Devs) > 0 {
			w = append(w, "device nodes "+strings.Join(o.Devs, ", "))
		}
		return ModeResult{Outcome: Found, Detail: strings.Join(w, "; ")}
	}
	how := "nvidia-smi is not in the image or not injected"
	if o.SMIPresent {
		how = "nvidia-smi lists no GPU"
	}
	extra := ""
	if len(o.OtherDevs) > 0 {
		extra = " (only " + strings.Join(o.OtherDevs, ", ") + " is present)"
	}
	return ModeResult{Outcome: NotFound, Detail: how + " and there is no /dev/nvidia[0-9]" + extra}
}

// b5Variant is one way a pod without a GPU request might still get a GPU.
type b5Variant struct {
	role, label string
	env         map[string]string
	runtime     string
}

func b5Variants(e *Env) []b5Variant {
	v := []b5Variant{
		{role: "plain", label: "plain CUDA image, no GPU request"},
		{role: "env", label: "env NVIDIA_VISIBLE_DEVICES=all", env: map[string]string{"NVIDIA_VISIBLE_DEVICES": "all"}},
	}
	if e.RuntimeClass != "" {
		v = append(v, b5Variant{role: "rtc", label: "runtimeClassName " + e.RuntimeClass, runtime: e.RuntimeClass})
	}
	return v
}

func b5Pod(e *Env, role, ns string, gpu bool, env map[string]string, runtime string) PodSpec {
	p := e.Spec("b5", role, ns)
	p.RuntimeClass = runtime
	p.Main = Container{
		Image: e.Images.CUDA, GPU: gpu, Env: env,
		Command: []string{"/bin/sh", "-c", b5Script},
	}
	return p
}

func b5Broken(ctx context.Context, e *Env) ModeResult {
	if err := e.RequireLab(ctx); err != nil {
		return errResult(err, LabNS)
	}
	out, err := e.Complete(ctx, b5Pod(e, "control", LabNS, true, nil, ""), false, 5*e.Timeout)
	if err != nil {
		return errResult(err, LabNS)
	}
	r := evalB5(out)
	r.Namespaces, r.Node = []string{LabNS}, e.Node
	r.Detail = "pod that requests " + e.GPUResource + ": " + r.Detail
	return r
}

func b5Isolated(ctx context.Context, e *Env) ModeResult {
	if err := e.RequireTenants(ctx); err != nil {
		return errResult(err)
	}
	ns := []string{TenantA, TenantB}
	var leaked, errored, clean []string
	for _, v := range b5Variants(e) {
		if v.runtime != "" && !e.C.RuntimeClassExists(ctx, v.runtime) {
			clean = append(clean, fmt.Sprintf("[%s] skipped: RuntimeClass %q does not exist on this cluster", v.label, v.runtime))
			continue
		}
		out, err := e.Complete(ctx, b5Pod(e, v.role, TenantB, false, v.env, v.runtime), false, 5*e.Timeout)
		if err != nil {
			errored = append(errored, fmt.Sprintf("[%s] %v", v.label, err))
			continue
		}
		r := evalB5(out)
		line := fmt.Sprintf("[%s] %s", v.label, r.Detail)
		switch r.Outcome {
		case Found:
			leaked = append(leaked, line)
		case Errored:
			errored = append(errored, line)
		default:
			clean = append(clean, line)
		}
	}
	if e.RuntimeClass == "" {
		clean = append(clean, "[runtimeClassName] skipped: --runtime-class is empty")
	}
	res := ModeResult{Namespaces: ns, Node: e.Node}
	switch {
	case len(leaked) > 0:
		res.Outcome = Found
		res.Detail = "GPU visible to a pod that did not request one: " + strings.Join(append(leaked, append(errored, clean...)...), "; ")
	case len(errored) > 0:
		res.Outcome = Errored
		res.Detail = strings.Join(append(errored, clean...), "; ")
	default:
		res.Outcome = NotFound
		res.Detail = "no GPU visible to pods without a GPU request: " + strings.Join(clean, "; ")
	}
	return res
}

// b5 returns the "unrequested GPU" probe: a pod that did not ask for a GPU
// must not be able to use one. The control is a pod that does ask.
func b5() Probe {
	return Probe{
		ID: "B5", Name: "unrequested gpu",
		Needs:    func(ctx context.Context, e *Env) error { return needGPUNode(ctx, e, "B5") },
		Broken:   b5Broken,
		Isolated: b5Isolated,
	}
}
