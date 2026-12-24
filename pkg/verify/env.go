// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Images are the pinned images the probes use. None may use :latest.
type Images struct {
	Base string // B2, B3: a shell and cat
	Net  string // B4: busybox httpd and wget
	CUDA string // B1: nvcc and a CUDA runtime
}

// DefaultImages returns the pinned defaults. The CUDA tag is the one thing
// here that was not pulled during development: check it exists in your
// registry, or pass --image-cuda.
func DefaultImages() Images {
	return Images{
		Base: "registry.access.redhat.com/ubi9/ubi-minimal:9.5",
		Net:  "docker.io/library/busybox:1.37.0",
		CUDA: "docker.io/nvidia/cuda:12.6.3-devel-ubuntu22.04",
	}
}

// CheckImage rejects images without an explicit, non-latest tag or digest.
func CheckImage(img string) error {
	if strings.Contains(img, "@sha256:") {
		return nil
	}
	i := strings.LastIndex(img, ":")
	if i < 0 || strings.Contains(img[i:], "/") || i == len(img)-1 || img[i+1:] == "latest" {
		return fmt.Errorf("image %q must carry an explicit tag that is not latest", img)
	}
	return nil
}

// Options configure an Env.
type Options struct {
	Node    string // pin pods to this node
	Keep    bool   // skip cleanup
	Timeout time.Duration
	// FixedTimeout says the user chose Timeout. Without it B6 may wait longer
	// when it has many targets.
	FixedTimeout bool
	Images       Images
	Log          io.Writer
	RunID        string
	// GPUResource is the extended resource that requests a GPU (default
	// nvidia.com/gpu). MIG and renamed resources work the same way.
	GPUResource string
	// CapMiB limits the GPU memory B1 touches in cluster mode. 0 is the whole
	// GPU. The gpuwarden command defaults it to DefaultClusterCapMiB.
	CapMiB int
	// ReaderTries is how often B1 reruns the reader when it lands on another
	// GPU than the writer (default 3).
	ReaderTries int
	// Schedule places pods with a nodeSelector and tolerations instead of
	// nodeName. Tolerations are added to the node's own taints.
	Schedule    bool
	Tolerations []Toleration
	// RuntimeClass is the runtimeClassName of the B5 variant that tests it.
	// Empty skips that variant.
	RuntimeClass string
	// MetricsTarget is the exporter B6 fetches, as host:port. Empty looks for
	// dcgm-exporter pods.
	MetricsTarget string
	// AllowFault lets B7 make invalid memory accesses on the GPU.
	AllowFault bool
	// AllowBusy lets the memory part of B7 run while other pods hold a GPU.
	AllowBusy bool
	// Token returns random hex. Tests replace it to get fixed markers.
	Token func() string
}

// Env holds the state of one verify run.
type Env struct {
	C         *Cluster
	RunID     string
	Node      string
	Keep      bool
	OpenShift bool
	Images    Images
	Timeout   time.Duration
	// FixedTimeout mirrors Options.FixedTimeout.
	FixedTimeout bool
	Log          io.Writer
	Token        func() string

	GPUResource  string
	CapMiB       int
	ReaderTries  int
	Schedule     bool
	Tolerations  []Toleration
	RuntimeClass string

	MetricsTarget string
	AllowFault    bool
	AllowBusy     bool

	b7Replicas int    // GPU replicas of the node B7 uses
	b7Ctl      string // GPU UUID of B7's memory control

	nodes      []NodeInfo
	nodesTried bool
	probeNode  string // node chosen by the first pod of a mode, for same-node probes
	used       map[string]bool
	cleanups   []func(context.Context) error
	labReady   bool
}

// RandomHex returns n random bytes as hex.
func RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the OS has no randomness: nothing sensible to do
	}
	return hex.EncodeToString(b)
}

// NewEnv detects the platform and returns an Env.
func NewEnv(ctx context.Context, c *Cluster, o Options) (*Env, error) {
	for _, img := range []string{o.Images.Base, o.Images.Net, o.Images.CUDA} {
		if err := CheckImage(img); err != nil {
			return nil, err
		}
	}
	if o.GPUResource == "" {
		o.GPUResource = gpuKey
	}
	if err := ValidateGPUResource(o.GPUResource); err != nil {
		return nil, err
	}
	if o.CapMiB < 0 {
		return nil, fmt.Errorf("cap must not be negative (0 is the whole GPU)")
	}
	if o.ReaderTries <= 0 {
		o.ReaderTries = DefaultReaderTries
	}
	e := &Env{
		GPUResource: o.GPUResource, CapMiB: o.CapMiB, ReaderTries: o.ReaderTries,
		Schedule: o.Schedule, Tolerations: o.Tolerations, RuntimeClass: o.RuntimeClass,
		MetricsTarget: o.MetricsTarget, AllowFault: o.AllowFault, AllowBusy: o.AllowBusy,
		C: c, RunID: o.RunID, Node: o.Node, Keep: o.Keep, Images: o.Images,
		Timeout: o.Timeout, FixedTimeout: o.FixedTimeout, Log: o.Log, Token: o.Token, used: map[string]bool{},
	}
	if e.RunID == "" {
		e.RunID = RandomHex(3)
	}
	if e.Timeout == 0 {
		e.Timeout = 180 * time.Second
	}
	if e.Log == nil {
		e.Log = os.Stderr
	}
	if e.Token == nil {
		e.Token = func() string { return RandomHex(8) }
	}
	e.OpenShift = c.IsOpenShift(ctx)
	return e, nil
}

func (e *Env) logf(format string, a ...any) { fmt.Fprintf(e.Log, format+"\n", a...) }

// Marker returns a fresh random marker such as gpuwarden-b2-<hex>.
func (e *Env) Marker(probe string) string { return "gpuwarden-" + probe + "-" + e.Token() }

func (e *Env) resetPin() { e.probeNode = "" }

// Spec starts a pod spec in a namespace, with the run's labels, platform and
// pinned node filled in.
func (e *Env) Spec(probe, role, ns string) PodSpec {
	node := e.Node
	if node == "" {
		node = e.probeNode
	}
	return PodSpec{
		Name: fmt.Sprintf("sv-%s-%s-%s", probe, role, e.RunID), Namespace: ns,
		Probe: probe, RunID: e.RunID, Node: node, OpenShift: e.OpenShift,
		Schedule: e.Schedule, GPUResource: e.GPUResource,
	}
}

// Defaults for the GPU options.
const (
	DefaultClusterCapMiB = 8192
	DefaultReaderTries   = 3
	DefaultRuntimeClass  = "nvidia"
)

var resourceRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?/[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// ValidateGPUResource checks the form of an extended resource name such as
// nvidia.com/gpu or nvidia.com/mig-1g.10gb.
func ValidateGPUResource(r string) error {
	if len(r) > 253 || !resourceRE.MatchString(r) {
		return fmt.Errorf("invalid GPU resource %q: expected a name like nvidia.com/gpu", r)
	}
	return nil
}

// ParseToleration parses key[=value]:effect, for example
// nvidia.com/gpu=present:NoSchedule or dedicated:NoExecute. A key without a
// value tolerates any value (operator Exists).
func ParseToleration(s string) (Toleration, error) {
	kv, effect, ok := strings.Cut(s, ":")
	if !ok || kv == "" {
		return Toleration{}, fmt.Errorf("invalid toleration %q: expected key[=value]:effect", s)
	}
	switch effect {
	case "NoSchedule", "PreferNoSchedule", "NoExecute":
	default:
		return Toleration{}, fmt.Errorf("invalid toleration %q: effect must be NoSchedule, PreferNoSchedule or NoExecute", s)
	}
	key, val, hasVal := strings.Cut(kv, "=")
	if key == "" {
		return Toleration{}, fmt.Errorf("invalid toleration %q: empty key", s)
	}
	if hasVal {
		return Toleration{Key: key, Operator: "Equal", Value: val, Effect: effect}, nil
	}
	return Toleration{Key: key, Operator: "Exists", Effect: effect}, nil
}

// tolerationsFor returns the tolerations for a pod pinned to a node: the
// ones given with --toleration plus one per taint on the node. Taints in the
// node.kubernetes.io/ family (unschedulable, not-ready, pressure) are not
// tolerated, so a cordoned or sick node is not used by accident.
func (e *Env) tolerationsFor(ctx context.Context, node string) []Toleration {
	if !e.nodesTried {
		e.nodesTried = true
		nodes, err := e.C.Nodes(ctx)
		if err != nil {
			e.logf("  cannot read node taints (%v): using only --toleration", err)
		}
		e.nodes = nodes
	}
	seen := map[Toleration]bool{}
	var out []Toleration
	add := func(t Toleration) {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, t := range e.Tolerations {
		add(t)
	}
	for _, n := range e.nodes {
		if n.Name != node {
			continue
		}
		for _, t := range n.Taints {
			if strings.HasPrefix(t.Key, "node.kubernetes.io/") || t.Key == "" {
				continue
			}
			if t.Value == "" {
				add(Toleration{Key: t.Key, Operator: "Exists", Effect: t.Effect})
			} else {
				add(Toleration{Key: t.Key, Operator: "Equal", Value: t.Value, Effect: t.Effect})
			}
		}
	}
	return out
}

// RequireTenants checks that tenant-a and tenant-b exist.
func (e *Env) RequireTenants(ctx context.Context) error {
	for _, ns := range []string{TenantA, TenantB} {
		if !e.C.NamespaceExists(ctx, ns) {
			return fmt.Errorf("namespace %s not found: apply lab/e2-tenants.yaml first", ns)
		}
	}
	return nil
}

// RequireLab prepares gpuwarden-e4 once.
func (e *Env) RequireLab(ctx context.Context) error {
	if e.labReady {
		return nil
	}
	if err := e.C.PrepareLab(ctx, e.OpenShift); err != nil {
		return fmt.Errorf("cannot prepare %s: %w", LabNS, err)
	}
	e.labReady = true
	return nil
}

// OnCleanup registers a step that runs before the pods are deleted, for
// example removing a marker from the node. It does not run with --keep.
func (e *Env) OnCleanup(f func(context.Context) error) { e.cleanups = append(e.cleanups, f) }

func (e *Env) explain(ctx context.Context, p PodSpec, err error) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%v", err)
	if d := e.C.Describe(ctx, p.Namespace, p.Name); d != "" {
		fmt.Fprintf(&b, "\n--- describe %s (tail) ---\n%s", p.Name, d)
	}
	if l, lerr := e.C.Logs(ctx, p.Namespace, p.Name); lerr == nil && strings.TrimSpace(l) != "" {
		fmt.Fprintf(&b, "\n--- logs %s (tail) ---\n%s", p.Name, tailLines(l, 15))
	}
	return fmt.Errorf("%s", b.String())
}

func (e *Env) create(ctx context.Context, p PodSpec) error {
	if err := guard(p.Namespace); err != nil {
		return err
	}
	e.used[p.Namespace] = true
	if p.Schedule && p.Node != "" && p.Tolerations == nil {
		p.Tolerations = e.tolerationsFor(ctx, p.Node)
	}
	e.logf("  creating %s/%s", p.Namespace, p.Name)
	return e.C.Apply(ctx, p)
}

// Complete runs a pod to completion and returns its logs. With pin, the node
// the pod landed on is used for the rest of the mode.
func (e *Env) Complete(ctx context.Context, p PodSpec, pin bool, timeout time.Duration) (string, error) {
	if timeout == 0 {
		timeout = e.Timeout
	}
	if err := e.create(ctx, p); err != nil {
		return "", err
	}
	if err := e.C.WaitDone(ctx, p.Namespace, p.Name, timeout); err != nil {
		return "", e.explain(ctx, p, err)
	}
	if pin && e.probeNode == "" {
		if n, err := e.C.PodNode(ctx, p.Namespace, p.Name); err == nil {
			e.probeNode = n
		}
	}
	return e.C.Logs(ctx, p.Namespace, p.Name)
}

// Start creates a long running pod and waits until it is Ready.
func (e *Env) Start(ctx context.Context, p PodSpec) error {
	if err := e.create(ctx, p); err != nil {
		return err
	}
	if err := e.C.WaitReady(ctx, p.Namespace, p.Name, e.Timeout); err != nil {
		return e.explain(ctx, p, err)
	}
	return nil
}

// NodeOf returns the node a pod runs on.
func (e *Env) NodeOf(ctx context.Context, p PodSpec) string {
	n, _ := e.C.PodNode(ctx, p.Namespace, p.Name)
	return n
}

// Cleanup removes what this run created: first the registered steps, then
// the run's pods selected by label, in the namespaces it used. With Keep it
// only says what is left behind.
func (e *Env) Cleanup() []error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if e.Keep {
		if len(e.used) > 0 {
			e.logf("keeping pods of run %s in %s (delete with: %s delete pod -n <ns> -l %s=%s,%s=%s)",
				e.RunID, strings.Join(e.usedList(), ", "), e.C.CLI, ManagedByLabel, ManagedByValue, RunLabel, e.RunID)
		}
		e.cleanups = nil
		return nil
	}
	var errs []error
	for i := len(e.cleanups) - 1; i >= 0; i-- {
		if err := e.cleanups[i](ctx); err != nil {
			errs = append(errs, err)
		}
	}
	e.cleanups = nil
	for _, ns := range e.usedList() {
		if err := e.C.DeleteRun(ctx, ns, e.RunID); err != nil {
			errs = append(errs, err)
		}
	}
	e.used = map[string]bool{}
	return errs
}

func (e *Env) usedList() []string {
	var l []string
	for ns := range e.used {
		l = append(l, ns)
	}
	sort.Strings(l)
	return l
}

// Probe is one isolation check. Broken and Isolated each return what the
// reader saw. Needs, when set, can refuse to run: its error makes the probe
// INCONCLUSIVE.
type Probe struct {
	ID, Name string
	Needs    func(ctx context.Context, e *Env) error
	Broken   func(ctx context.Context, e *Env) ModeResult
	Isolated func(ctx context.Context, e *Env) ModeResult
	// LeakReason replaces the reason of a LEAK for a probe with no marker.
	LeakReason string
	// Explain, when set, may give the reason of a verdict from the isolated
	// run. "" keeps the usual one.
	Explain func(Verdict, ModeResult) string
}

// RunProbe runs the broken mode and then the isolated mode, cleans up, and
// combines the two. Both always run, so a real leak is reported even when
// the control failed.
func (e *Env) RunProbe(ctx context.Context, p Probe) ProbeResult {
	res := ProbeResult{ID: p.ID, Name: p.Name}
	if p.Needs != nil {
		if err := p.Needs(ctx, e); err != nil {
			res.Verdict, res.Reason = Inconclusive, err.Error()
			return res
		}
	}
	e.logf("%s %s: broken mode (positive control)", p.ID, p.Name)
	e.resetPin()
	b := p.Broken(ctx, e)
	e.reportCleanup(e.Cleanup())
	e.logf("%s %s: isolated mode", p.ID, p.Name)
	e.resetPin()
	i := p.Isolated(ctx, e)
	e.reportCleanup(e.Cleanup())
	res.Broken, res.Isolated = &b, &i
	res.Verdict, res.Reason = Decide(res.Broken, res.Isolated)
	if res.Verdict == Leak && p.LeakReason != "" {
		res.Reason = p.LeakReason + i.Detail
	}
	if p.Explain != nil {
		if why := p.Explain(res.Verdict, i); why != "" {
			res.Reason = why
		}
	}
	return res
}

func (e *Env) reportCleanup(errs []error) {
	for _, err := range errs {
		e.logf("  cleanup warning: %v", err)
	}
}

func errResult(err error, ns ...string) ModeResult {
	return ModeResult{Outcome: Errored, Detail: err.Error(), Namespaces: nsOrEmpty(ns)}
}

func nsOrEmpty(ns []string) []string {
	if ns == nil {
		return []string{}
	}
	return ns
}

// parseOutcome reads the last RESULT line: FOUND, NOT_FOUND or ERROR.
func parseOutcome(logs string) (Outcome, string) {
	lines := strings.Split(strings.TrimSpace(logs), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		f := strings.Fields(lines[i])
		if len(f) >= 2 && f[0] == "RESULT" {
			switch f[1] {
			case "FOUND":
				return Found, strings.Join(f[2:], " ")
			case "NOT_FOUND":
				return NotFound, strings.Join(f[2:], " ")
			case "ERROR":
				return Errored, strings.Join(f[2:], " ")
			}
		}
	}
	return Errored, "no RESULT line in the reader's output: " + firstLines(logs, 3)
}
