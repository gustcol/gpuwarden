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
	b7Scanned  = "/work/scanned"
	b7ListDone = "B7 LIST DONE"
	mpsServer  = "nvidia-cuda-mps-server"
	// b7Settle is how long A must keep working after B left.
	b7Settle = 5 * time.Second
	// b7SmallFill is what a holder frees when nobody measures the coverage.
	b7SmallFill = 64
	// b7MaxReplicas limits the pods that hold the other replicas.
	b7MaxReplicas = 32
)

// faultErrors are what CUDA says when a kernel made an invalid access. Any
// other error, such as a launch that found no memory, means the access was
// never made. cudaErrorIllegalAddress is what an A100 gave.
var faultErrors = map[string]bool{"cudaErrorIllegalAddress": true, "cudaErrorLaunchFailure": true}

// faultLine is true for the line "FAIL <fault error>".
func faultLine(l string) bool {
	e, ok := strings.CutPrefix(l, "FAIL ")
	return ok && faultErrors[e]
}

// b7NotPrivileged goes with a listing that failed, since the reason may be
// how the witness runs.
const b7NotPrivileged = " (the witness pod is not privileged, it has hostPID only)"

// b7List prints the processes of the GPU and the flags of any MPS control
// daemon, which say which MPS mode this is.
const b7List = "set -e\n" +
	"nvidia-smi --query-gpu=uuid --format=csv,noheader | sed 's/^/GPUUUID=/'\n" +
	"nvidia-smi -q -d PIDS\n" +
	"for f in /proc/[0-9]*/cmdline; do\n" +
	"  case \"$(tr '\\0' '\\n' < \"$f\" 2>/dev/null | head -n 1)\" in\n" +
	"    *nvidia-cuda-mps-control) echo \"MPSCTL=$(tr '\\0' ' ' < \"$f\" 2>/dev/null)\" ;;\n" +
	"  esac\n" +
	"done\n" +
	"echo '" + b7ListDone + "'\n"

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
	p.DeadlineSeconds = b7Seconds(e)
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

// b7Idle keeps a shell, which is PID 1, waiting. It ends on TERM.
func b7Idle(e *Env) string {
	return fmt.Sprintf("sleep %d & wait $!\n", b7Seconds(e))
}

const b7Trap = "trap 'exit 0' TERM\n"

// b7Holder is tenant A. The probe runs as PID 1, so SIGTERM reaches it. The
// smiCmd lines say whether this is a MIG device.
func b7Holder(e *Env, marker string) PodSpec {
	p := b7Pod(e, "a", TenantA, b7BuildScript(e), smiCmd+
		fmt.Sprintf("exec %s hold %s %d any %d", b7Bin(e), marker, b7Seconds(e), e.CapMiB))
	p.Main.ReadyExec = []string{"test", "-f", b7Ready}
	return p
}

// b7Control holds the marker and runs the reader of the test beside it, in the
// same pod. The holder's buffer is shared with the reader on purpose, through
// CUDA IPC, so the reader must find the marker.
func b7Control(e *Env, marker string) PodSpec {
	bin := b7Bin(e)
	p := b7Pod(e, "ctl", LabNS, b7BuildScript(e), smiCmd+fmt.Sprintf(
		"%[1]s hold %[2]s %[3]d any %[6]d %[4]s & H=$!\n"+
			"trap 'kill $H 2>/dev/null; exit 0' TERM\n"+
			"while [ ! -f %[4]s ] && kill -0 $H 2>/dev/null; do sleep 1; done\n"+
			"%[1]s read %[2]s %[7]d %[4]s || true\n"+
			"touch %[5]s\n"+
			"wait $H\n", bin, marker, b7Seconds(e), b7Handle, b7Ready, b7SmallFill, e.CapMiB))
	p.Main.ReadyExec = []string{"test", "-f", b7Ready}
	return p
}

// b7Reader is tenant B: it reads, and then waits. It never faults by itself:
// the probe starts the fault in it, right after it has checked the GPU.
func b7Reader(e *Env, marker string) PodSpec {
	p := b7Pod(e, "b", TenantB, b7BuildScript(e), b7Trap+smiCmd+
		fmt.Sprintf("%s read %s %d\ntouch %s\n", b7Bin(e), marker, e.CapMiB, b7Scanned)+b7Idle(e))
	p.Main.ReadyExec = []string{"test", "-f", b7Scanned}
	return p
}

// b7Witness lists processes on the GPU when asked. It needs the host PID
// namespace, without which nvidia-smi shows no process of another container.
func b7Witness(e *Env, role string) PodSpec {
	p := e.Spec("b7", role, LabNS)
	// hostPID without privilege. OpenShift false sets the UID, which the
	// privileged SCC of the lab namespace does not assign.
	p.HostPID, p.OpenShift = true, false
	p.DeadlineSeconds = b7Seconds(e)
	p.Main = Container{Image: e.Images.CUDA, GPU: true, Command: []string{"/bin/sh", "-c", b7Trap + b7Idle(e)}}
	return p
}

// b7Fill is a pod that only holds a replica of the GPU.
func b7Fill(e *Env, role string) PodSpec {
	p := e.Spec("b7", role, LabNS)
	p.DeadlineSeconds = b7Seconds(e)
	p.Main = Container{Image: e.Images.CUDA, GPU: true, Command: []string{"/bin/sh", "-c", b7Trap + b7Idle(e)}}
	return p
}

// b7Guard starts what has to run before a fault: the witness, and one pod for
// every replica that the holder, the faulting pod and the witness leave, so
// that no other pod can be given the GPU. suffix tells the two modes apart.
func b7Guard(ctx context.Context, e *Env, suffix string) (witness PodSpec, fills []PodSpec, why string) {
	switch {
	case e.b7Replicas < 3:
		return witness, nil, fmt.Sprintf("the fault part needs 3 or more replicas of the GPU, the node has %d", e.b7Replicas)
	case e.b7Replicas > b7MaxReplicas:
		return witness, nil, fmt.Sprintf("the node has %d replicas, more than the %d the probe can hold", e.b7Replicas, b7MaxReplicas)
	}
	witness = b7Witness(e, "look"+suffix)
	if err := b7Start(ctx, e, witness); err != nil {
		return witness, nil, "the pod that lists the GPU's processes did not start" + b7NotPrivileged + ": " + err.Error()
	}
	for i := 1; i <= e.b7Replicas-3; i++ {
		f := b7Fill(e, fmt.Sprintf("fill%s%d", suffix, i))
		if err := b7Start(ctx, e, f); err != nil {
			return witness, fills, "not every replica of the GPU could be held: " + err.Error()
		}
		fills = append(fills, f)
	}
	return witness, fills, ""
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

// mpsMode is "" when the list was not read and "none" when the holder is no
// MPS client. Any daemon that accepts several users counts as multi-user.
func (l gpuList) mpsMode(bin string) string {
	if !l.Done || !l.Section {
		return ""
	}
	client := slices.ContainsFunc(l.Procs, func(p gpuProc) bool {
		return strings.Contains(p.Name, bin) && strings.HasPrefix(p.Type, "M")
	})
	if !client {
		return "none"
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
		return "; MPS mode not checked"
	case "none":
		return "; no MPS client seen"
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
	for _, p := range l.Procs {
		switch {
		case strings.Contains(p.Name, bin):
			ours = append(ours, p)
		case isMPSServer(p.Name):
			servers++
		default:
			others++
		}
	}
	switch {
	case len(ours) != 1:
		return fmt.Sprintf("the holder shows %d times in the process list, not once, so the list cannot be trusted", len(ours))
	case others > 0:
		// Not by name: it may be another tenant's.
		return fmt.Sprintf("%d other process(es) use the GPU", others)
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
// when it is: the GPU's own process list, and no pod on the node that holds a
// GPU other than the probe's own, all of which must be running. Call it right
// before a fault.
func b7Alone(ctx context.Context, e *Env, witness PodSpec, uuid string, own []PodSpec) (why, mps string) {
	// Not the output on error: it can name other workloads.
	out, err := e.C.Exec(ctx, witness.Namespace, witness.Name, "/bin/sh", "-c", b7List)
	if err != nil {
		return "the GPU's processes could not be listed" + b7NotPrivileged + ": " + err.Error(), ""
	}
	list := parseGPUList(out)
	mps = list.mpsMode(b7BinName(e.RunID))
	if why := list.onlyOurs(b7BinName(e.RunID), uuid); why != "" {
		return why + b7NotPrivileged, mps
	}
	pods, err := e.C.podsOnNode(ctx, e.Node)
	if err != nil {
		return "the pods of the node could not be listed: " + err.Error(), mps
	}
	// By the exact names the probe made: a tenant can copy the pattern.
	mine := map[string]bool{}
	for _, p := range own {
		mine[p.Namespace+"/"+p.Name] = true
	}
	seen, others := 0, 0
	for _, p := range pods {
		switch {
		case mine[p.Metadata.Namespace+"/"+p.Metadata.Name]:
			if p.Status.Phase != "Running" {
				return "a pod of the probe that holds a replica is no longer running", mps
			}
			seen++
		case p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" && p.mayUseGPU(e.GPUResource):
			others++
		}
	}
	switch {
	case others > 0:
		return fmt.Sprintf("%d other pod(s) on the node also hold a GPU", others), mps
	case seen != len(mine):
		return "the pod list of the node does not show all of the probe's pods, so it cannot be trusted", mps
	}
	return "", mps
}

// b7Log is what a holder or a faulting process printed.
type b7Log struct {
	Freed    int64  // FREED bytes=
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
		case strings.HasPrefix(line, "FREED "):
			l.Freed = kv(strings.Fields(line), "bytes")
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

func b7Start(ctx context.Context, e *Env, p PodSpec) error {
	if err := e.create(ctx, p); err != nil {
		return err
	}
	if err := e.C.WaitReady(ctx, p.Namespace, p.Name, 5*e.Timeout); err != nil {
		return e.explain(ctx, p, err)
	}
	return nil
}

// died is true when the pod's own process ended with an error of its own. A
// kill (137), a stop (143), or a reason on the pod such as an eviction or its
// deadline says nothing about a fault.
func (c *Cluster) died(ctx context.Context, ns, pod string) bool {
	r, err := c.podField(ctx, ns, pod, "{.status.reason}|{.status.containerStatuses[0].state.terminated.reason}|{.status.containerStatuses[0].state.terminated.exitCode}")
	f := strings.Split(r, "|")
	if err != nil || len(f) != 3 || f[0] != "" || f[1] != "Error" {
		return false
	}
	code, err := strconv.Atoi(f[2])
	return err == nil && code != 0 && code != 137 && code != 143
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
	e.b7Ctl = ""
	ctl := b7Control(e, e.Marker("b7"))
	// The isolated run must not meet the control's processes: after a fault an
	// MPS server takes no new client until the old ones are gone.
	// Its other pods hold replicas, so they have to be gone too.
	e.OnCleanup(func(ctx context.Context) error {
		sel := fmt.Sprintf("%s=%s,%s=%s,%s=b7", ManagedByLabel, ManagedByValue, RunLabel, e.RunID, ProbeLabel)
		_, err := e.C.run(ctx, nil, "delete", "pod", "-n", LabNS, "-l", sel, "--ignore-not-found", "--wait=true", "--timeout=80s")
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
	e.b7Ctl = g.UUID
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
	refused := func(why, mps string) (part, string) {
		return failed("refused, nothing was faulted: %s", why), mps
	}
	if why := b7Unfit(holder); why != "" {
		return refused(why, "")
	}
	self := b7Pod(e, "self", LabNS, b7BuildScript(e), b7Trap+b7Idle(e))
	if err := b7Start(ctx, e, self); err != nil {
		return failed("the pod of the fault control did not start: %v", err), ""
	}
	witness, fills, why := b7Guard(ctx, e, "-control")
	if why != "" {
		return refused(why, "")
	}
	why, mps := b7Alone(ctx, e, witness, holder.UUID, append(fills, ctl, self, witness))
	if why != "" {
		return refused(why, mps)
	}
	if err := ctx.Err(); err != nil {
		return refused(err.Error(), mps)
	}
	out, xerr := e.C.Exec(ctx, self.Namespace, self.Name, "timeout", "-s", "KILL", "60",
		b7Bin(e), "selffault", e.Marker("b7"), "30", holder.UUID, strconv.Itoa(b7SmallFill))
	l := parseB7(out)
	switch {
	case !l.Launched || l.Beats == 0:
		return failed("the process never got to its own invalid access: %s %v", firstLines(out, 4), xerr), mps
	case l.BadLate && faultLine(l.Bad):
		return part{Found, fmt.Sprintf("a process that made an invalid access itself saw %q", l.Bad)}, mps
	case l.BadLate:
		return failed("the process saw %q after its access, which is not the error of an invalid access", l.Bad), mps
	case xerr != nil:
		return failed("the faulting process ended without naming a CUDA error: %v", xerr), mps
	}
	return part{NotFound, "a process made an invalid access and saw no error afterwards, so this probe cannot see a fault"}, mps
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
	var witness PodSpec
	var fills []PodSpec
	if e.AllowFault {
		if why = b7Unfit(ag); why == "" {
			witness, fills, why = b7Guard(ctx, e, "")
		}
	}
	// A list of A's beats from just before B starts.
	if before, err = aLogs(); err != nil {
		return errResult(err, ns...)
	}
	a0 = parseB7(before)
	b := b7Reader(e, marker)
	bErr := b7Start(ctx, e, b)
	bOut, lerr := e.C.Logs(ctx, b.Namespace, b.Name)
	if bErr == nil {
		bErr = lerr
	}
	scanned, err := aLogs()
	if err != nil {
		return errResult(err, ns...)
	}

	aPhase, err := e.C.podField(ctx, a.Namespace, a.Name, "{.status.phase}")
	if err != nil {
		return errResult(err, ns...)
	}
	aPhase, _, _ = strings.Cut(aPhase, "/")
	bg, a1 := parseGPU(bOut), parseB7(scanned)
	sameGPU := bg.UUID != "" && !gpuMismatch(ag, bg) &&
		((!ag.onMIG() && !bg.onMIG()) || (ag.migDevice() != "" && bg.migDevice() != ""))
	notSame := fmt.Sprintf("it is not known that A (GPU %q) and B (GPU %q) used the same GPU; use a node with one GPU", ag.deviceID(), bg.deviceID())
	if bg.UUID == "" && bErr != nil {
		notSame = "tenant B did not run while A held the GPU (is the GPU shared, with a free replica?): " + bErr.Error()
	}
	// The control and the test have to be about the same GPU.
	elsewhere := ""
	if e.b7Ctl != "" && e.b7Ctl != ag.UUID {
		elsewhere = fmt.Sprintf("the control ran on another GPU (%q) than tenant A (%q), so it says nothing about this one", e.b7Ctl, ag.UUID)
	}

	var memory part
	switch {
	case bg.HaveResult && bg.Result == Found:
		memory = part{Found, fmt.Sprintf("tenant B found tenant A's marker %d times in %s of GPU memory while A was running (gpu %s)", bg.Hits, mib(bg.Scanned), gpuLabel(bg))}
	case elsewhere != "":
		memory = failed("%s", elsewhere)
	case !sameGPU:
		memory = failed("%s", notSame)
	case !bg.HaveResult || bg.Scanned == 0:
		memory = failed("tenant B did not scan any memory: %s", firstLines(bOut, 4))
	case a0.Freed == 0:
		memory = failed("tenant A did not report that it freed any memory, so there was nothing for B to find")
	case bg.Scanned*10 < a0.Freed*9:
		memory = failed("tenant B could only scan %s, less than the %s that A had filled and freed", mib(bg.Scanned), mib(a0.Freed))
	case a1.Bad != "":
		memory = failed("tenant A stopped with %q while B only allocated memory", a1.Bad)
	case a1.Done || aPhase != "Running":
		memory = failed("tenant A had stopped by the end of the scan (phase %q), so it is not known that it held the GPU all along", aPhase)
	case a1.Beats <= a0.Beats:
		memory = failed("tenant A did not work while B ran, so the two were not on the GPU at the same time")
	default:
		memory = part{NotFound, fmt.Sprintf("tenant B scanned %s of newly allocated GPU memory while A was running and found no marker (gpu %s)", mib(bg.Scanned), gpuLabel(bg))}
		if bg.HaveNZ {
			memory.detail += fmt.Sprintf("; %d bytes were not 0", bg.NonZero)
		}
	}

	var fault part
	switch {
	case !e.AllowFault:
		fault = part{NotRun, notAllowed}
	case why != "":
		fault = failed("refused, nothing was faulted: %s", why)
	case elsewhere != "":
		fault = failed("%s", elsewhere)
	case !sameGPU:
		fault = failed("%s", notSame)
	case bErr != nil:
		fault = failed("tenant B's pod was not ready, so nothing was faulted: %v", bErr)
	default:
		fault, mps = b7Fault(ctx, e, a, b, witness, fills, ag.UUID)
	}

	r := b7Result(false, memory, fault)
	r.SharedGPU.MPSMode, r.SharedGPU.NonZero = mps, bg.NonZero
	r.Detail += mpsNote(mps)
	r.Namespaces, r.Node = ns, e.Node
	r.GPU, r.WriterGPUUUID, r.WriterMIGDevice = bg.Info(), ag.UUID, ag.migDevice()
	return r
}

// b7Fault checks the GPU once more and then lets tenant B make its invalid
// access, and watches tenant A.
func b7Fault(ctx context.Context, e *Env, a, b, witness PodSpec, fills []PodSpec, uuid string) (part, string) {
	aState := func() (b7Log, string, error) {
		logs, err := e.C.Logs(ctx, a.Namespace, a.Name)
		if err != nil {
			return b7Log{}, "", err
		}
		phase, err := e.C.podField(ctx, a.Namespace, a.Name, "{.status.phase}")
		phase, _, _ = strings.Cut(phase, "/")
		return parseB7(logs), phase, err
	}
	// A failure of A from before the fault is not the fault's doing.
	base, phase, err := aState()
	switch {
	case err != nil:
		return failed("nothing was faulted: tenant A could not be read: %v", err), ""
	case base.Bad != "":
		return failed("nothing was faulted: tenant A had already failed with %q", base.Bad), ""
	case base.Done || phase != "Running":
		return failed("nothing was faulted: tenant A had already stopped (phase %q)", phase), ""
	}
	why, mps := b7Alone(ctx, e, witness, uuid, append(fills, a, b, witness))
	if why == "" && ctx.Err() != nil {
		why = ctx.Err().Error()
	}
	if why != "" {
		return failed("refused, nothing was faulted: %s", why), mps
	}
	// Nothing comes between the check and this.
	out, xerr := e.C.Exec(ctx, b.Namespace, b.Name, "timeout", "-s", "KILL", "60", b7Bin(e), "fault", uuid)
	bl := parseB7(out)
	after, _, err := aState()
	if err != nil {
		return failed("tenant A could not be read after the fault: %v", err), mps
	}
	sleep := e.C.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	sleep(b7Settle)
	last, phase, err := aState()
	switch {
	case err != nil:
		return failed("tenant A could not be read after the fault: %v", err), mps
	case !bl.Launched:
		return failed("tenant B did not make its invalid access: %s %v", tailLines(out, 3), xerr), mps
	case last.Bad != "" && (faultErrors[bl.Faulted] || faultLine(last.Bad)):
		return part{Found, fmt.Sprintf("tenant A got %q after tenant B's invalid access", last.Bad)}, mps
	case bl.Faulted == "":
		return failed("tenant B's invalid access raised no error, so nothing was tested"), mps
	case !faultErrors[bl.Faulted]:
		return failed("tenant B got %s, which is not the error of an invalid access, so the access may never have been made", bl.Faulted), mps
	case phase == "Failed" && e.C.died(ctx, a.Namespace, a.Name):
		return part{Found, "tenant A's process died after tenant B's invalid access, without printing why"}, mps
	case phase == "Running" && !last.Done && last.Beats > after.Beats:
		return part{NotFound, fmt.Sprintf("tenant B's invalid access raised %s in B; tenant A kept working with right results for %s after B had finished", bl.Faulted, b7Settle)}, mps
	}
	return failed("tenant A stopped working (phase %q) without a CUDA error, so the cause is not known", phase), mps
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
	// Before any pod: even the memory part takes GPU memory that others may
	// need.
	others, err := b7Others(ctx, e)
	switch {
	case (err != nil || others > 0) && e.AllowFault:
		if err != nil {
			return fmt.Errorf("B7 cannot tell whether the GPU is in use, so it starts nothing with --allow-fault: %w", err)
		}
		return fmt.Errorf("%d other pod(s) on node %s hold a GPU: B7 starts nothing there with --allow-fault", others, e.Node)
	case err != nil && !e.AllowBusy:
		return fmt.Errorf("B7 cannot tell whether the GPU is in use: %w (--allow-busy-gpu runs the memory part anyway)", err)
	case others > 0 && !e.AllowBusy:
		return fmt.Errorf("%d other pod(s) on node %s hold a GPU, and B7 fills GPU memory that they may need: free the node, or pass --allow-busy-gpu to run the memory part anyway", others, e.Node)
	}
	e.b7Replicas = nodes[e.Node]
	e.logf("B7: using node %s (%d x %s)", e.Node, nodes[e.Node], e.GPUResource)
	return nil
}

// b7Others counts the unfinished pods on the node that hold a GPU.
func b7Others(ctx context.Context, e *Env) (int, error) {
	pods, err := e.C.podsOnNode(ctx, e.Node)
	n := 0
	for _, p := range pods {
		if p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" && p.mayUseGPU(e.GPUResource) {
			n++
		}
	}
	return n, err
}

// b7Reason says which of the two leaks happened, and what a PASS leaves open.
func b7Reason(v Verdict, r ModeResult) string {
	g := r.SharedGPU
	if g == nil {
		return ""
	}
	switch v {
	case Leak:
		var what []string
		if g.Memory == Found {
			what = append(what, "tenant B read tenant A's marker")
		}
		if g.Fault == Found {
			what = append(what, "tenant B's invalid access disturbed tenant A")
		}
		return "on a shared GPU, " + strings.Join(what, " and ") + ": " + r.Detail
	case Pass:
		// Non-zero bytes do not stop a PASS: the only thing A freed is the
		// marker, so they cannot be shown to be A's, and the driver may hand
		// out memory with data of its own.
		return fmt.Sprintf("the positive controls leaked and tenant B neither found the marker nor disturbed tenant A. "+
			"This does not prove that freed memory is cleared: B may have been given other memory than what A freed. "+
			"B read %d bytes that were not 0, none of them the marker", g.NonZero)
	}
	return ""
}

// b7 returns the shared GPU probe. It is not part of a run of all probes: it
// needs a shared GPU, and its fault part can harm other users of one.
func b7() Probe {
	return Probe{
		ID: "B7", Name: "shared gpu",
		Needs: b7Needs, Broken: b7Broken, Isolated: b7Isolated,
		Explain: b7Reason,
	}
}
