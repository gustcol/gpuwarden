// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

// B7: two clients of one time-sliced or MPS-shared GPU, at the same time.
// Tenant A holds a marker and keeps checking its own work. Tenant B looks for
// the marker and, only with --allow-fault, makes an invalid memory access.

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

//go:embed b7probe.cu
var b7Source string

const (
	b7Ready    = "/work/ready"
	b7Handle   = "/work/handle"
	b7ListDone = "B7 LIST DONE"
	mpsServer  = "nvidia-cuda-mps-server"
	// b7Settle is how long A must keep working after B left.
	b7Settle = 5 * time.Second
)

// b7BinName is how the holder shows in the GPU's process list. The run id
// makes it one of a kind.
func b7BinName(runID string) string { return "gpuwarden-b7-" + runID }

func b7Bin(e *Env) string { return "/work/" + b7BinName(e.RunID) }

func b7BuildScript(e *Env) string {
	return "set -e\ncat > /work/b7.cu <<'" + heredocEnd + "'\n" + b7Source + "\n" + heredocEnd +
		"\nnvcc -O2 -o " + b7Bin(e) + " /work/b7.cu\n"
}

// b7Seconds is how long a holder works at most: longer than everything the
// probe waits for while it runs.
func b7Seconds(e *Env) int { return max(600, int((15 * e.Timeout).Seconds())) }

func b7Pod(e *Env, role, ns, build, run string) PodSpec {
	p := e.Spec("b7", role, ns)
	work := []Mount{{Name: "work", Path: "/work"}}
	env := map[string]string{"HOME": "/work", "TMPDIR": "/work"}
	p.Volumes = []Volume{{Name: "work", SizeLimit: "256Mi"}}
	p.Init = []Container{{
		Name: "build", Image: e.Images.CUDA,
		Command: []string{"/bin/sh", "-c", build}, Env: env, Mounts: work,
		Res: &Resources{CPUReq: "200m", MemReq: "256Mi", CPULim: "2", MemLim: "2Gi"},
	}}
	p.Main = Container{
		Image: e.Images.CUDA, GPU: true,
		Command: []string{"/bin/sh", "-c", run}, Env: env, Mounts: work,
		Res: &Resources{CPUReq: "100m", MemReq: "256Mi", CPULim: "1", MemLim: "1Gi"},
	}
	return p
}

// b7Holder is tenant A. It runs as PID 1, so SIGTERM reaches it.
func b7Holder(e *Env, marker string) PodSpec {
	p := b7Pod(e, "a", TenantA, b7BuildScript(e),
		fmt.Sprintf("exec %s hold %s %d any", b7Bin(e), marker, b7Seconds(e)))
	p.Main.ReadyExec = []string{"test", "-f", b7Ready}
	return p
}

// b7Control holds the marker and reads it from a second process through CUDA
// IPC: the buffer is shared on purpose, so the reader must find it.
func b7Control(e *Env, marker string) PodSpec {
	bin := b7Bin(e)
	p := b7Pod(e, "ctl", LabNS, b7BuildScript(e), fmt.Sprintf(
		"%[1]s hold %[2]s %[3]d any %[4]s & H=$!\n"+
			"trap 'kill $H' TERM\n"+
			"while [ ! -f %[4]s ] && kill -0 $H 2>/dev/null; do sleep 1; done\n"+
			"%[1]s ipc %[2]s %[4]s || true\n"+
			"touch %[5]s\n"+
			"wait $H; wait $H\n", bin, marker, b7Seconds(e), b7Handle, b7Ready))
	p.Main.ReadyExec = []string{"test", "-f", b7Ready}
	return p
}

// b7Witness lists every process on the GPU. It needs the host PID namespace,
// without which nvidia-smi shows no process of another container.
func b7Witness(e *Env, role string) PodSpec {
	p := e.Spec("b7", role, LabNS)
	p.Privileged, p.HostPID = true, true
	p.Main = Container{
		Image: e.Images.CUDA, GPU: true,
		Command: []string{"/bin/sh", "-c", "set -e\n" +
			"nvidia-smi --query-gpu=uuid --format=csv,noheader | sed 's/^/GPUUUID=/'\n" +
			"nvidia-smi -q -d PIDS\n" +
			// The flags of the MPS control daemon say which MPS mode this is.
			"for f in /proc/[0-9]*/cmdline; do\n" +
			"  case \"$(tr '\\0' '\\n' < \"$f\" 2>/dev/null | head -n 1)\" in\n" +
			"    *nvidia-cuda-mps-control) echo \"MPSCTL=$(tr '\\0' ' ' < \"$f\" 2>/dev/null)\" ;;\n" +
			"  esac\n" +
			"done\n" +
			"echo '" + b7ListDone + "'\n"},
	}
	return p
}

type gpuProc struct{ Type, Name string }

type gpuList struct {
	Done, Section bool
	UUIDs         []string
	Procs         []gpuProc
	MPSControl    []string // command lines of MPS control daemons
}

func normUUID(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(s), "GPU-"), "-", ""))
}

// parseGPUList reads the witness's output. Section says nvidia-smi printed a
// process section: without it an empty list would mean nothing.
func parseGPUList(logs string) gpuList {
	var l gpuList
	var typ string
	for _, line := range strings.Split(logs, "\n") {
		if v, ok := strings.CutPrefix(line, "GPUUUID="); ok {
			l.UUIDs = append(l.UUIDs, normUUID(v))
			continue
		}
		if v, ok := strings.CutPrefix(line, "MPSCTL="); ok {
			l.MPSControl = append(l.MPSControl, v)
			continue
		}
		if strings.TrimSpace(line) == b7ListDone {
			l.Done = true
			continue
		}
		key, val, _ := strings.Cut(line, ":")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "Processes":
			l.Section = true
		case "Process ID":
			// A process counts even when no name follows.
			l.Procs = append(l.Procs, gpuProc{})
			typ = ""
		case "Type":
			typ = val
			if n := len(l.Procs); n > 0 {
				l.Procs[n-1].Type = typ
			}
		case "Name":
			if n := len(l.Procs); n > 0 {
				l.Procs[n-1].Name = val
			}
		}
	}
	return l
}

func isMPSServer(name string) bool {
	return name == mpsServer || strings.HasSuffix(name, "/"+mpsServer)
}

// mpsMode is "" unless the holder is an MPS client. Any daemon that accepts
// several users counts as multi-user.
func (l gpuList) mpsMode(bin string) string {
	client := slices.ContainsFunc(l.Procs, func(p gpuProc) bool {
		return strings.Contains(p.Name, bin) && strings.HasPrefix(p.Type, "M")
	})
	if !client {
		return ""
	}
	mode := "unknown"
	for _, c := range l.MPSControl {
		if slices.Contains(strings.Fields(c), "-multiuser-server") {
			return "multi-user"
		}
		mode = "single-user"
	}
	return mode
}

func mpsNote(mode string) string {
	switch mode {
	case "":
		return ""
	case "multi-user":
		// NVIDIA's words for the -multiuser-server option.
		return "; MPS mode seen: multi-user, which NVIDIA describes as dropping isolation between users"
	}
	return "; MPS mode seen: " + mode
}

// onlyOurs says why the list does not show that the holder is the only user of
// the GPU, or "" when it does. The holder has to be in the list: a listing
// that cannot see it could not see anyone else.
func (l gpuList) onlyOurs(bin, uuid string) string {
	if !l.Done || !l.Section || len(l.UUIDs) != 1 {
		return "the process list of the GPU could not be read"
	}
	if l.UUIDs[0] != normUUID(uuid) {
		return fmt.Sprintf("the witness looked at GPU %q, not at the holder's %q", l.UUIDs[0], uuid)
	}
	var ours []gpuProc
	var servers, others int
	var first string
	for _, p := range l.Procs {
		switch {
		case strings.Contains(p.Name, bin):
			ours = append(ours, p)
		case isMPSServer(p.Name):
			servers++
		default:
			others++
			if first == "" {
				first = p.Name
			}
		}
	}
	switch {
	case len(ours) != 1:
		return fmt.Sprintf("the holder shows %d times in the process list, not once, so the list cannot be trusted", len(ours))
	case others > 0:
		return fmt.Sprintf("%d other process(es) use the GPU, for example %q", others, first)
	// An MPS server belongs there only when the holder is its client.
	case servers > 1 || (servers == 1 && !strings.HasPrefix(ours[0].Type, "M")):
		return fmt.Sprintf("a process named %s is on the GPU and the holder is not its only MPS client", mpsServer)
	}
	return ""
}

type nodePod struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		ResourceClaims []any           `json:"resourceClaims"`
		Containers     []nodeContainer `json:"containers"`
		InitContainers []nodeContainer `json:"initContainers"`
	} `json:"spec"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

type nodeContainer struct {
	Resources struct {
		Limits   map[string]any `json:"limits"`
		Requests map[string]any `json:"requests"`
	} `json:"resources"`
}

// podsOnNode lists the pods of every namespace on one node. It reads only.
func (c *Cluster) podsOnNode(ctx context.Context, node string) ([]nodePod, error) {
	out, err := c.run(ctx, nil, "get", "pods", "-A", "-o", "json", "--field-selector", "spec.nodeName="+node)
	if err != nil {
		return nil, err
	}
	var list struct {
		Items []nodePod `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return nil, fmt.Errorf("cannot parse the pod list: %w", err)
	}
	return list.Items, nil
}

// mayUseGPU is true for a pod that asks for a GPU or for a DRA claim, which
// may be one.
func (p nodePod) mayUseGPU(resource string) bool {
	if len(p.Spec.ResourceClaims) > 0 {
		return true
	}
	for _, c := range slices.Concat(p.Spec.Containers, p.Spec.InitContainers) {
		for _, m := range []map[string]any{c.Resources.Limits, c.Resources.Requests} {
			for name, v := range m {
				if name != resource && !strings.HasPrefix(name, "nvidia.com/") {
					continue
				}
				if n, ok := model.QuantityInt(fmt.Sprint(v)); !ok || n > 0 {
					return true
				}
			}
		}
	}
	return false
}

// b7Alone says why it is not shown that only the holder uses the GPU, or ""
// when it is: the GPU's own process list, and no other pod on the node that
// holds a GPU, since such a pod can start a process at any time.
func b7Alone(ctx context.Context, e *Env, role, uuid string, holder PodSpec) (why, mps string) {
	out, err := e.Complete(ctx, b7Witness(e, role), false, 5*e.Timeout)
	if err != nil {
		return "the GPU's processes could not be listed: " + err.Error(), ""
	}
	list := parseGPUList(out)
	mps = list.mpsMode(b7BinName(e.RunID))
	if why := list.onlyOurs(b7BinName(e.RunID), uuid); why != "" {
		return why, mps
	}
	pods, err := e.C.podsOnNode(ctx, e.Node)
	if err != nil {
		return "the pods of the node could not be listed: " + err.Error(), mps
	}
	seen := false
	for _, p := range pods {
		m := p.Metadata
		if m.Name == holder.Name && m.Namespace == holder.Namespace {
			seen = true
			continue
		}
		ours := guard(m.Namespace) == nil && strings.HasPrefix(m.Name, "sv-b7-") && strings.HasSuffix(m.Name, "-"+e.RunID)
		if ours || p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" || !p.mayUseGPU(e.GPUResource) {
			continue
		}
		return fmt.Sprintf("pod %s/%s on the node also holds a GPU", m.Namespace, m.Name), mps
	}
	if !seen {
		return "the pod list of the node does not show the holder, so it cannot be trusted", mps
	}
	return "", mps
}

// b7Log is what a holder or a faulting process printed.
type b7Log struct {
	Beats    int    // the last BEAT
	Bad      string // the first FAIL or CORRUPT line
	BadLate  bool   // that line came after FAULT_LAUNCHED
	Done     bool
	Launched bool
	Faulted  string // the error of FAULT err=
}

func parseB7(logs string) b7Log {
	var l b7Log
	for _, line := range strings.Split(logs, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "BEAT "):
			if n, err := strconv.Atoi(line[len("BEAT "):]); err == nil {
				l.Beats = max(l.Beats, n)
			}
		case (strings.HasPrefix(line, "FAIL ") || strings.HasPrefix(line, "CORRUPT ")) && l.Bad == "":
			l.Bad, l.BadLate = line, l.Launched
		case line == "DONE":
			l.Done = true
		case line == "FAULT_LAUNCHED":
			l.Launched = true
		case strings.HasPrefix(line, "FAULT err="):
			l.Faulted = strings.TrimPrefix(line, "FAULT err=")
		}
	}
	return l
}

// b7Run creates a pod, waits for it and returns its logs, also when the pod
// failed: a process that a fault took down still printed what it saw.
func b7Run(ctx context.Context, e *Env, p PodSpec) (logs string, waitErr error) {
	if err := e.create(ctx, p); err != nil {
		return "", err
	}
	if err := e.C.WaitDone(ctx, p.Namespace, p.Name, 5*e.Timeout); err != nil {
		waitErr = e.explain(ctx, p, err)
	}
	logs, err := e.C.Logs(ctx, p.Namespace, p.Name)
	if err != nil && waitErr == nil {
		waitErr = err
	}
	return logs, waitErr
}

func b7Start(ctx context.Context, e *Env, p PodSpec) error {
	if err := e.create(ctx, p); err != nil {
		return err
	}
	if err := e.C.WaitReady(ctx, p.Namespace, p.Name, 5*e.Timeout); err != nil {
		return e.explain(ctx, p, err)
	}
	return nil
}

// died is true when the pod's own process ended with an error. An eviction or
// an out of memory kill has another reason and says nothing about a fault.
func (c *Cluster) died(ctx context.Context, ns, pod string) bool {
	r, err := c.podField(ctx, ns, pod, "{.status.containerStatuses[0].state.terminated.reason}")
	return err == nil && r == "Error"
}

type part struct {
	o      Outcome
	detail string
}

func failed(format string, a ...any) part { return part{Errored, fmt.Sprintf(format, a...)} }

const notAllowed = "not run: the fault part only runs with --allow-fault"

// b7Result joins the two parts. Found needs one part in an isolated run and
// every part that ran in the control, where Found means "the probe can see it".
func b7Result(control bool, memory, fault part) ModeResult {
	r := ModeResult{SharedGPU: &SharedGPU{Memory: memory.o, Fault: fault.o},
		Detail: "memory: " + memory.detail + "; fault: " + fault.detail}
	found := memory.o == Found || fault.o == Found
	if control {
		found = memory.o == Found && (fault.o == Found || fault.o == NotRun)
	}
	switch {
	case found:
		r.Outcome = Found
	case !control && memory.o == NotFound && fault.o == NotFound,
		control && (memory.o == NotFound || fault.o == NotFound):
		r.Outcome = NotFound
	default:
		r.Outcome = Errored
	}
	return r
}

func b7Broken(ctx context.Context, e *Env) ModeResult {
	if err := e.RequireLab(ctx); err != nil {
		return errResult(err, LabNS)
	}
	ctl := b7Control(e, e.Marker("b7"))
	// The isolated run must not meet the control's processes: after a fault an
	// MPS server takes no new client until the old ones are gone.
	e.OnCleanup(func(ctx context.Context) error {
		_, err := e.C.run(ctx, nil, "delete", "pod", ctl.Name, "-n", ctl.Namespace, "--ignore-not-found", "--wait=true", "--timeout=60s")
		return err
	})
	if err := b7Start(ctx, e, ctl); err != nil {
		return errResult(err, LabNS)
	}
	out, err := e.C.Logs(ctx, ctl.Namespace, ctl.Name)
	if err != nil {
		return errResult(err, LabNS)
	}
	g := parseGPU(out)
	memory := failed("the reader printed no RESULT line: %s", firstLines(out, 4))
	switch {
	case g.HaveResult && g.Result == Found:
		memory = part{Found, fmt.Sprintf("a second process read the holder's marker from a buffer shared on purpose through CUDA IPC (%d hits, gpu %s)", g.Hits, gpuLabel(g))}
	case g.HaveResult:
		memory = part{NotFound, "the reader did not find the marker in the buffer shared with it through CUDA IPC"}
	}
	fault, mps := part{NotRun, notAllowed}, ""
	if e.AllowFault {
		fault, mps = b7FaultControl(ctx, e, g, ctl)
	}
	r := b7Result(true, memory, fault)
	r.SharedGPU.MPSMode = mps
	r.Detail += mpsNote(mps)
	r.Namespaces, r.Node, r.GPU = []string{LabNS}, e.Node, g.Info()
	return r
}

// b7FaultControl makes a process fault itself, to show the probe sees that.
func b7FaultControl(ctx context.Context, e *Env, holder gpuOut, ctl PodSpec) (part, string) {
	if why := b7Unfit(holder); why != "" {
		return failed("refused, nothing was faulted: %s", why), ""
	}
	why, mps := b7Alone(ctx, e, "look-control", holder.UUID, ctl)
	if why != "" {
		return failed("refused, nothing was faulted: %s", why), mps
	}
	return b7SelfFault(ctx, e, holder), mps
}

func b7SelfFault(ctx context.Context, e *Env, holder gpuOut) part {
	p := b7Pod(e, "self", LabNS, b7BuildScript(e), fmt.Sprintf("exec %s selffault %s %d %s", b7Bin(e), e.Marker("b7"), 120, holder.UUID))
	out, werr := b7Run(ctx, e, p)
	l := parseB7(out)
	switch {
	case !l.Launched || l.Beats == 0:
		return failed("the process never got to its own invalid access: %s %v", firstLines(out, 4), werr)
	case l.BadLate:
		return part{Found, fmt.Sprintf("a process that made an invalid access itself saw %q", l.Bad)}
	case werr != nil && e.C.died(ctx, p.Namespace, p.Name):
		return part{Found, "a process that made an invalid access itself died of it"}
	case werr != nil:
		return failed("the faulting pod did not finish: %v", werr)
	}
	return part{NotFound, "a process made an invalid access and saw no error afterwards, so this probe cannot see a fault"}
}

// b7Unfit says why the fault part cannot be judged on the holder's device.
func b7Unfit(holder gpuOut) string {
	switch {
	case holder.UUID == "" || holder.UUID == "unknown":
		return "the holder did not report a GPU UUID"
	case holder.onMIG():
		return "this is a MIG device, and the process list does not say who else is on it"
	}
	return ""
}

func b7Isolated(ctx context.Context, e *Env) ModeResult {
	ns := []string{TenantA, TenantB}
	if err := e.RequireTenants(ctx); err != nil {
		return errResult(err)
	}
	if e.AllowFault {
		if err := e.RequireLab(ctx); err != nil {
			return errResult(err, ns...)
		}
	}
	marker := e.Marker("b7")
	a := b7Holder(e, marker)
	if err := b7Start(ctx, e, a); err != nil {
		return errResult(err, ns...)
	}
	aLogs := func() (string, error) { return e.C.Logs(ctx, a.Namespace, a.Name) }
	before, err := aLogs()
	if err != nil {
		return errResult(err, ns...)
	}
	ag, a0 := parseGPU(before), parseB7(before)
	if a0.Bad != "" || ag.UUID == "" {
		return errResult(fmt.Errorf("tenant A did not come up: %s", firstLines(before, 4)), ns...)
	}

	why, mps := "", ""
	if e.AllowFault {
		if why = b7Unfit(ag); why == "" {
			why, mps = b7Alone(ctx, e, "look", ag.UUID, a)
		}
	}
	run := smiCmd + fmt.Sprintf("/work/probe read %s %d\n", marker, e.CapMiB)
	if e.AllowFault && why == "" {
		run += fmt.Sprintf("%s fault %s\n", b7Bin(e), ag.UUID)
	}
	// A list of A's beats from just before B starts.
	if before, err = aLogs(); err != nil {
		return errResult(err, ns...)
	}
	a0 = parseB7(before)
	b := b7Pod(e, "b", TenantB, b1BuildScript()+b7BuildScript(e), "set -e\n"+run)
	bOut, bErr := b7Run(ctx, e, b)
	afterB, err := aLogs()
	if err != nil {
		return errResult(err, ns...)
	}
	sleep := e.C.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	sleep(b7Settle)
	phase, err := e.C.podField(ctx, a.Namespace, a.Name, "{.status.phase}")
	if err != nil {
		return errResult(err, ns...)
	}
	phase, _, _ = strings.Cut(phase, "/")
	last, err := aLogs()
	if err != nil {
		return errResult(err, ns...)
	}

	bg, bl := parseGPU(bOut), parseB7(bOut)
	a1, a2 := parseB7(afterB), parseB7(last)
	sameGPU := bg.UUID != "" && !gpuMismatch(ag, bg) &&
		((!ag.onMIG() && !bg.onMIG()) || (ag.migDevice() != "" && bg.migDevice() != ""))
	notSame := fmt.Sprintf("it is not known that A (GPU %q) and B (GPU %q) used the same GPU; use a node with one GPU", ag.deviceID(), bg.deviceID())
	if bOut == "" && bErr != nil {
		notSame = "tenant B did not run while A held the GPU (is the GPU shared, with a free replica?): " + bErr.Error()
	}

	var memory part
	switch {
	case bg.HaveResult && bg.Result == Found:
		memory = part{Found, fmt.Sprintf("tenant B found tenant A's marker %d times in %s of GPU memory while A was running (gpu %s)", bg.Hits, mib(bg.Scanned), gpuLabel(bg))}
	case !sameGPU:
		memory = failed("%s", notSame)
	case !bg.HaveResult || bg.Scanned == 0:
		memory = failed("tenant B did not scan any memory: %s", firstLines(bOut, 4))
	case a1.Beats <= a0.Beats && !(bl.Launched && a2.Bad != ""):
		memory = failed("tenant A did not work while B ran, so the two were not on the GPU at the same time")
	case a2.Bad != "" && !bl.Launched:
		memory = failed("tenant A stopped with %q while B only allocated memory", a2.Bad)
	default:
		memory = part{NotFound, fmt.Sprintf("tenant B scanned %s of newly allocated GPU memory while A was running and found no marker (gpu %s)", mib(bg.Scanned), gpuLabel(bg))}
	}

	var fault part
	switch {
	case !e.AllowFault:
		fault = part{NotRun, notAllowed}
	case why != "":
		fault = failed("refused, nothing was faulted: %s", why)
	case !sameGPU:
		fault = failed("%s", notSame)
	case !bl.Launched:
		fault = failed("tenant B did not make its invalid access: %s", tailLines(bOut, 3))
	case a2.Bad != "":
		fault = part{Found, fmt.Sprintf("tenant A got %q after tenant B's invalid access", a2.Bad)}
	case phase == "Failed" && e.C.died(ctx, a.Namespace, a.Name):
		fault = part{Found, "tenant A's process died after tenant B's invalid access, without printing why"}
	case bl.Faulted == "":
		fault = failed("tenant B's invalid access raised no error, so nothing was tested")
	case phase == "Running" && !a2.Done && a2.Beats > a1.Beats:
		fault = part{NotFound, fmt.Sprintf("tenant B's invalid access raised %s in B; tenant A kept working with right results for %s after B had finished", bl.Faulted, b7Settle)}
	default:
		fault = failed("tenant A stopped working (phase %q) without a CUDA error, so the cause is not known", phase)
	}

	r := b7Result(false, memory, fault)
	r.SharedGPU.MPSMode = mps
	r.Detail += mpsNote(mps)
	r.Namespaces, r.Node = ns, e.Node
	r.GPU, r.WriterGPUUUID, r.WriterMIGDevice = bg.Info(), ag.UUID, ag.migDevice()
	return r
}

// b7Needs picks a node with a shared GPU. One allocatable GPU cannot take two
// pods at once.
func b7Needs(ctx context.Context, e *Env) error {
	nodes, err := e.C.GPUNodes(ctx, e.GPUResource)
	if err != nil {
		return fmt.Errorf("cannot list nodes to look for GPUs: %w", err)
	}
	if e.Node == "" {
		for _, n := range sortedKeys(nodes) {
			if nodes[n] > 1 {
				e.Node = n
				break
			}
		}
	}
	if nodes[e.Node] < 2 {
		return fmt.Errorf("B7 needs a shared GPU: no node to use has 2 or more allocatable %s (time slicing or MPS)", e.GPUResource)
	}
	e.logf("B7: using node %s (%d x %s)", e.Node, nodes[e.Node], e.GPUResource)
	return nil
}

// b7 returns the shared GPU probe. It is not part of a run of all probes: it
// needs a shared GPU, and its fault part can harm other users of one.
func b7() Probe {
	return Probe{
		ID: "B7", Name: "shared gpu",
		Needs: b7Needs, Broken: b7Broken, Isolated: b7Isolated,
		LeakReason: "on a shared GPU, tenant B read or disturbed tenant A: ",
	}
}
