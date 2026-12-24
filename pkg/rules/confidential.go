// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"context"
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// The confidential computing checks (GPW-300 to GPW-309 and GPW-323) compare
// what a cluster claims with what its configuration and its nodes show. They
// read settings and node labels. They do not check attestation, so no result
// of theirs proves anything about the hardware.

// Evidence levels a rule can state.
const (
	EvidenceConfigured = "configured"    // a setting somebody wrote
	EvidenceNode       = "node-reported" // something a component on the node wrote
)

func evidenceSuffix(level string) string {
	switch level {
	case EvidenceConfigured:
		return " (evidence: configured)"
	case EvidenceNode:
		return " (evidence: reported by the node)"
	}
	return ""
}

const (
	// SkipNoClaim marks a rule that needs a claim of confidential computing
	// where the input makes none. It is not a gap: the scan stays complete.
	SkipNoClaim = "no-claim"
	// SkipNotCovered marks a note on what a passing setting does not cover.
	SkipNotCovered = "not-covered"
)

// scanCheck is a check that looks at the whole scan once, instead of at one
// object at a time.
type scanCheck struct {
	// claimed checks run only where confidential computing is claimed.
	claimed bool
	run     func(c *scanInput) []hit
}

// scanChecks is filled by init, like checks.
var scanChecks = map[string]scanCheck{}

type scanInput struct {
	all     []model.Resource
	targets []model.Resource // all without the skipped system namespaces
	sc      *scope
	// owners caches podOwners.
	owners map[owner]map[string]bool
}

// hit is one result of a scan check. Empty severity means the rule's own.
type hit struct {
	res               model.Resource
	message, severity string
	affected          string
	clusterWide       bool
	// key and noObject go to Finding.Key and Finding.NoObject. Every hit has a
	// key: messages end with the evidence level.
	key      string
	noObject bool
	// absent goes to Finding.Absent.
	absent []string
}

// note is something a scan check could not judge or does not cover.
type note struct{ reason, detail string }

// unknown records that something was not judged.
func (s *scope) unknown(format string, args ...any) {
	s.notes = append(s.notes, note{SkipNotJudged, fmt.Sprintf(format, args...)})
}

// wrongType records a value that the API server would refuse. The rules cannot
// see what was meant, so unlike an unknown value it makes the scan incomplete.
func (s *scope) wrongType(format string, args ...any) {
	s.notes = append(s.notes, note{SkipSetting, fmt.Sprintf(format, args...)})
}

// uncovered records what a passing setting leaves open.
func (s *scope) uncovered(format string, args ...any) {
	s.notes = append(s.notes, note{SkipNotCovered, fmt.Sprintf(format, args...)})
}

func (s *scope) runScan(check scanCheck, all, targets []model.Resource) []hit {
	if check.claimed && !s.claims(all).any() {
		return nil
	}
	return check.run(&scanInput{all: all, targets: targets, sc: s})
}

// Handlers of RuntimeClasses, from the sources below. A handler that is in no
// list is unknown and is not judged.
//
// Kata Containers 4.5.0:
// https://github.com/kata-containers/kata-containers/blob/4.5.0/tools/packaging/kata-deploy/helm-chart/kata-deploy/templates/runtimeclasses.yaml
// OpenShift sandboxed containers operator:
// https://github.com/openshift/sandboxed-containers-operator/blob/9347c658c8d114a3ede5a178b253fe9fbda8005b/controllers/confidential_handler.go
// AKS confidential containers (handler kata-cc, class kata-cc-isolation):
// https://github.com/Azure/AgentBaker/blob/main/pkg/agent/baker.go
var confidentialHandlers = []string{
	"kata-qemu-snp", "kata-qemu-snp-runtime-rs",
	"kata-qemu-tdx", "kata-qemu-tdx-runtime-rs",
	"kata-qemu-se", "kata-qemu-se-runtime-rs",
	"kata-qemu-nvidia-gpu-snp", "kata-qemu-nvidia-gpu-snp-runtime-rs",
	"kata-qemu-nvidia-gpu-tdx", "kata-qemu-nvidia-gpu-tdx-runtime-rs",
	"kata-snp", "kata-tdx", "kata-se", "kata-snp-nvidia-gpu", "kata-tdx-nvidia-gpu",
	"kata-cc",
}

// The coco-dev classes run without a trusted execution environment:
// https://confidentialcontainers.org/docs/getting-started/securing-workloads/
var devHandlers = []string{"kata-qemu-coco-dev", "kata-qemu-coco-dev-runtime-rs"}

var plainHandlers = []string{"runc", "crun", "youki", "runsc", "nvidia",
	"kata", "kata-nvidia-gpu", "kata-clh", "kata-clh-azure", "kata-clh-runtime-rs",
	"kata-qemu", "kata-qemu-runtime-rs", "kata-qemu-nvidia-cpu", "kata-qemu-nvidia-gpu",
	"kata-openvmm-azure-runtime-rs", "kata-dragonball", "kata-fc", "kata-stratovirt",
	// Names used by gVisor and GKE Sandbox, the NVIDIA runtime, Sysbox,
	// WebAssembly shims and Windows.
	"gvisor", "nvidia-cdi", "nvidia-legacy", "sysbox-runc", "spin", "wasmtime", "wasmedge", "crun-wasm",
	"runhcs-wcow-process"}

type handlerClass int

const (
	handlerPlain handlerClass = iota
	handlerUnknown
	handlerConfidential
	handlerDev
)

func (s *scope) classify(handler string) handlerClass {
	tee := func(h string) bool {
		return slices.Contains(confidentialHandlers, h) || slices.Contains(s.confidentialHandlers, h)
	}
	switch {
	case slices.Contains(devHandlers, handler):
		return handlerDev
	case tee(handler):
		return handlerConfidential
	}
	for _, suffix := range []string{"-debug", "-devkit"} {
		base, found := strings.CutSuffix(handler, suffix)
		switch {
		case !found:
		case tee(base) || slices.Contains(devHandlers, base):
			return handlerDev
		case slices.Contains(plainHandlers, base):
			return handlerPlain
		}
	}
	if slices.Contains(plainHandlers, handler) || slices.Contains(s.ordinaryHandlers, handler) {
		return handlerPlain
	}
	return handlerUnknown
}

// ConfidentialByName reports whether a handler is a built-in confidential or
// development one, which the config cannot declare ordinary.
func ConfidentialByName(handler string) bool {
	c := (&scope{}).classify(handler)
	return c == handlerConfidential || c == handlerDev
}

// workload is one pod spec: a Pod or the template of a workload.
type workload struct {
	res         model.Resource
	spec        map[string]any
	annotations map[string]any
	// class is spec.runtimeClassName, handlers the handler of every collected
	// RuntimeClass of that name.
	class    string
	handlers []string
}

// podAnnotations are the annotations the pods of a workload get.
func podAnnotations(r model.Resource) map[string]any {
	switch r.Kind() {
	case "Pod":
		return model.Map(r, "metadata", "annotations")
	case "CronJob":
		return model.Map(r, "spec", "jobTemplate", "spec", "template", "metadata", "annotations")
	}
	return model.Map(r, "spec", "template", "metadata", "annotations")
}

func (s *scope) workloadOf(all []model.Resource, r model.Resource) (workload, bool) {
	spec, ok := model.PodSpec(r)
	if !ok {
		return workload{}, false
	}
	w := workload{res: r, spec: spec, annotations: podAnnotations(r), class: model.Str(spec, "runtimeClassName")}
	if w.class != "" {
		w.handlers = s.handlersOf(all, w.class)
	}
	return w, true
}

// handlersOf returns the handlers of every definition of a RuntimeClass name,
// sorted and without repeats. Input from files can define a name twice.
func (s *scope) handlersOf(all []model.Resource, class string) []string {
	if h, ok := s.handlers[class]; ok {
		return h
	}
	var out []string
	for _, rc := range s.index(all).byKindName["RuntimeClass"][class] {
		if strings.HasPrefix(rc.APIVersion(), "node.k8s.io/") {
			out = append(out, model.Str(rc, "handler"))
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if s.handlers == nil {
		s.handlers = map[string][]string{}
	}
	s.handlers[class] = out
	return out
}

// tee reports whether any definition of the pod's runtime class is a
// confidential or a development handler.
func (w workload) tee(s *scope) bool {
	return slices.ContainsFunc(w.handlers, func(h string) bool {
		c := s.classify(h)
		return c == handlerConfidential || c == handlerDev
	})
}

// confidentialNamespace reports whether the operator declared ns.
func (s *scope) confidentialNamespace(ns string) bool {
	if ns == "" {
		return false
	}
	for _, p := range s.confidentialPatterns {
		if ok, _ := path.Match(p, ns); ok {
			return true
		}
	}
	return false
}

// leftOut reports whether the objects of a namespace are not judged: one the
// scan does not check (see systemFilter), unless it is declared confidential.
// In a file scan that is only what --system-namespaces names.
func (s *scope) leftOut(ns string) bool {
	return !s.includeSystem && s.unchecked(ns) && !s.confidentialNamespace(ns)
}

// outside reports whether the objects of a namespace are not part of the scan:
// left out as a system namespace, or another one than --namespace names.
func (s *scope) outside(ns string) bool {
	return s.leftOut(ns) || len(s.namespaces) > 0 && !slices.Contains(s.namespaces, ns)
}

// workloads returns the pod specs the confidential checks judge: the ones in
// scope, and those of declared namespaces even if those are system ones.
func (c *scanInput) workloads() []workload {
	var out []workload
	for _, r := range c.all {
		if c.sc.outside(r.Namespace()) {
			continue
		}
		if w, ok := c.sc.workloadOf(c.all, r); ok {
			out = append(out, w)
		}
	}
	return out
}

// claim is what the input says about confidential computing.
type claim struct {
	declared, pods, operator, nodes bool
}

func (c claim) any() bool { return c.declared || c.pods || c.operator || c.nodes }

// claimKinds hold the claims. When one could not be read, "no claim" is not a
// possible answer.
var claimKinds = append(slices.Clone(workloadKinds), "RuntimeClass", "ClusterPolicy", "Node")

// kataPolicy reports whether the GPU Operator is set to run Kata sandbox
// workloads (spec.sandboxWorkloads of ClusterPolicy, GPU Operator v26.7.3:
// https://github.com/NVIDIA/gpu-operator/blob/v26.7.3/api/nvidia/v1/clusterpolicy_types.go).
func kataPolicy(r model.Resource) bool {
	return r.Kind() == "ClusterPolicy" && model.Bool(r, "spec", "sandboxWorkloads", "enabled") &&
		model.Str(r, "spec", "sandboxWorkloads", "mode") == "kata"
}

// ccPolicy reports whether the ClusterPolicy asks for confidential computing.
// Kata mode alone does not: it also runs ordinary Kata GPU workloads. The CC
// manager has to be enabled with a default mode other than off.
func ccPolicy(r model.Resource) bool {
	return kataPolicy(r) && model.Bool(r, "spec", "ccManager", "enabled") &&
		model.Str(r, "spec", "ccManager", "defaultMode") != "off"
}

// undetermined lists the runtime classes of pods that may or may not be
// confidential: no definition was read, or a handler is not a known one.
func (s *scope) undetermined(all []model.Resource, skip func(ns string) bool) []string {
	var out []string
	for _, r := range all {
		w, ok := s.workloadOf(all, r)
		if !ok || w.class == "" || w.tee(s) || skip != nil && skip(r.Namespace()) {
			continue
		}
		if len(w.handlers) == 0 || slices.ContainsFunc(w.handlers, func(h string) bool { return s.classify(h) == handlerUnknown }) {
			out = append(out, strconv.Quote(w.class))
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *scope) claims(all []model.Resource) claim {
	if s.claim != nil {
		return *s.claim
	}
	c := claim{declared: len(s.confidentialPatterns) > 0}
	for _, r := range all {
		if w, ok := s.workloadOf(all, r); ok && w.tee(s) {
			c.pods = true
		}
		c.operator = c.operator || ccPolicy(r)
		if r.Kind() == "Node" {
			mode := nodeLabel(r, labelCCMode)
			c.nodes = c.nodes || ccOn(mode) || mode == "devtools"
		}
	}
	s.claim = &c
	return c
}

// WithSettingNotes adds to skips what the confidential computing and
// encryption rules could not judge or do not cover, and turns the rules that
// need a claim into "no claim" where the input makes none.
func WithSettingNotes(skips []Skip, rs []Rule, resources []model.Resource, o Options) []Skip {
	return withSettingNotes(context.Background(), skips, rs, resources, o)
}

func withSettingNotes(ctx context.Context, skips []Skip, rs []Rule, resources []model.Resource, o Options) []Skip {
	sc := newScope(resources, o)
	sc.ctx = ctx
	// A note must compare the same tenants as the findings do.
	sc.grouped, _ = sc.groupTenants(resources, o)
	claimed := sc.claims(resources).any()
	var unread []string
	for _, kind := range claimKinds {
		if o.NotCollected[kind] || o.PartlyRead[kind] {
			unread = append(unread, kind)
		}
	}
	incomplete := ""
	switch {
	case len(unread) > 0:
		incomplete = "could not read " + strings.Join(unread, ", ")
	case o.Unread:
		incomplete = "some manifest files were not read"
	}
	// describe says which classes leave a doubt, "" when none does. Where
	// nothing is claimed every pod counts. Under a claim only the pods the
	// scan is about do, or an unrelated system pod would fail every scan.
	describe := func(skip func(string) bool) string {
		classes := sc.undetermined(resources, skip)
		if len(classes) == 0 || o.NotCollected["RuntimeClass"] {
			return ""
		}
		return "pods use runtime classes that were not read or have an unknown handler (" + shortList(classes) + ")"
	}
	unsure, unsureInScope := describe(nil), describe(sc.outside)
	targets := inScope(resources, o)
	for _, r := range rs {
		check, ok := scanChecks[r.Check]
		if !ok || !r.AppliesTo(o.Platform) {
			continue
		}
		if check.claimed && !claimed {
			skips = slices.DeleteFunc(skips, func(s Skip) bool { return s.RuleID == r.ID })
			s := Skip{RuleID: r.ID, Reason: SkipNoClaim, Detail: "no confidential computing is claimed in this input"}
			switch {
			case incomplete != "":
				s = Skip{RuleID: r.ID, Reason: SkipNotCollected, Detail: incomplete +
					", so it is not known whether confidential computing is claimed"}
			case unsure != "":
				s = Skip{RuleID: r.ID, Reason: SkipNotJudged, Partial: true, Detail: unsure +
					", so it is not known whether confidential computing is claimed" + evidenceSuffix(r.Evidence)}
			}
			skips = append(skips, s)
			continue
		}
		if s, skipped := o.skip(r); skipped && !s.Partial {
			continue
		}
		sc.notes = nil
		sc.runScan(check, resources, targets)
		if unsureInScope != "" && podRules[r.Check] {
			sc.unknown("%s, so those pods were not judged", unsureInScope)
		}
		seen := map[note]bool{}
		for _, n := range sc.notes {
			if !seen[n] {
				seen[n] = true
				reason := n.reason
				// A claim that could not be judged must not pass as clean.
				if check.claimed && reason == SkipNotJudged {
					reason = SkipSetting
				}
				skips = append(skips, Skip{RuleID: r.ID, Reason: reason, Partial: true, Detail: n.detail + evidenceSuffix(r.Evidence)})
			}
		}
	}
	return skips
}

// podRules judge only the pods of confidential runtime classes, so a class that
// cannot be told apart leaves pods out. GPW-300 has its own note.
var podRules = map[string]bool{"cc-dev-class": true, "cc-annotations": true, "cc-agent-policy": true,
	"cc-pod-on-node": true, "cc-unprotected-nets": true}

func init() {
	// What each check reads. A claim can come from any claim kind, so all of
	// the claim based checks read those too.
	for check, c := range map[string]struct {
		run          func(*scanInput) []hit
		needs, reads []string
	}{
		"cc-runtime-class":    {checkRuntimeClass, nil, nil},
		"cc-dev-class":        {checkDevClass, []string{"RuntimeClass"}, nil},
		"cc-annotations":      {checkKataAnnotations, []string{"RuntimeClass"}, nil},
		"cc-agent-policy":     {checkAgentPolicy, []string{"RuntimeClass"}, nil},
		"cc-node-mode":        {checkNodeCCMode, []string{"Node"}, []string{"Pod"}},
		"cc-pod-on-node":      {checkConfidentialGPUPod, []string{"Node", "Pod", "RuntimeClass"}, nil},
		"cc-operator-mode":    {checkOperatorCCMode, []string{"ClusterPolicy"}, []string{"Node"}},
		"cc-gpu-sharing":      {checkCCSharing, []string{"Node"}, nil},
		"cc-broker-inside":    {checkBrokerInCluster, nil, []string{"KbsConfig", "TrusteeConfig", "Deployment"}},
		"cc-two-gpu-plugins":  {checkTwoGPUResources, []string{"Node"}, nil},
		"cc-unprotected-nets": {checkUnprotectedNetworks, nil, nil},
	} {
		scanChecks[check] = scanCheck{claimed: true, run: c.run}
		checkNeeds[check] = c.needs
		for _, kind := range append(c.reads, claimKinds...) {
			if !slices.Contains(c.needs, kind) && !slices.Contains(checkPartial[check], kind) {
				checkPartial[check] = append(checkPartial[check], kind)
			}
		}
	}
}

// GPW-300.
func checkRuntimeClass(c *scanInput) []hit {
	var out []hit
	found := false
	for _, r := range c.all {
		if c.sc.fromCluster {
			found = found || c.sc.confidentialNamespace(r.Namespace()) ||
				isNamespaceKind(r) && c.sc.confidentialNamespace(r.Name())
		} else if _, ok := model.PodSpec(r); ok {
			// Only a pod spec counts in files: any other object is easy to add.
			found = found || c.sc.confidentialNamespace(r.Namespace())
		}
	}
	// A --namespace scan of another namespace does not look at the declared ones.
	other := len(c.sc.namespaces) > 0 && !slices.ContainsFunc(c.sc.namespaces, c.sc.confidentialNamespace)
	if other && len(c.sc.confidentialPatterns) > 0 {
		c.sc.uncovered("the namespaces declared confidential were not checked, since --namespace names another one")
	}
	if !found && !other && len(c.sc.confidentialPatterns) > 0 {
		what := "nothing that was read"
		if !c.sc.fromCluster {
			what = "no workload in the files"
		}
		c.sc.unknown("%s is in a namespace that matches confidentialNamespaces", what)
	}
	for _, w := range c.workloads() {
		if !c.sc.confidentialNamespace(w.res.Namespace()) {
			continue
		}
		switch {
		case w.class == "":
			out = append(out, hit{res: w.res, affected: w.res.Namespace(),
				key:     "no runtime class",
				message: "has no runtime class in a namespace declared confidential, so it runs as an ordinary container"})
		case len(w.handlers) == 0:
			if !c.sc.notCollected["RuntimeClass"] {
				c.sc.unknown("no RuntimeClass %q was read, so pods that use it were not judged", w.class)
			}
		default:
			for _, h := range w.handlers {
				switch c.sc.classify(h) {
				case handlerPlain:
					out = append(out, hit{res: w.res, affected: w.res.Namespace(), key: fmt.Sprintf("runtime class %q", w.class), message: fmt.Sprintf(
						"runtime class %q in a namespace declared confidential uses handler %q, which is not a confidential one", w.class, h)})
				case handlerUnknown:
					c.sc.unknown("runtime class %q uses handler %q, which is not a known one (confidentialHandlers adds it)", w.class, h)
					continue
				default:
					continue
				}
				break
			}
		}
	}
	return out
}

// GPW-301.
func checkDevClass(c *scanInput) []hit {
	var out []hit
	for _, w := range c.workloads() {
		for _, h := range w.handlers {
			if c.sc.classify(h) != handlerDev {
				continue
			}
			what := "a debug or development variant that is not meant for production"
			if slices.Contains(devHandlers, h) {
				what = "a development class that runs without a trusted execution environment"
			}
			x := hit{res: w.res, key: fmt.Sprintf("runtime class %q, handler %q", w.class, h),
				message: fmt.Sprintf("runtime class %q uses handler %q, %s", w.class, h, what)}
			if c.sc.confidentialNamespace(w.res.Namespace()) {
				x.severity, x.affected = "high", w.res.Namespace()
			}
			out = append(out, x)
			break
		}
	}
	return out
}

// Kata annotation keys:
// https://github.com/kata-containers/kata-containers/blob/4.5.0/src/runtime/virtcontainers/pkg/annotations/annotations.go
const (
	kataConfig     = "io.katacontainers.config."
	kataHypervisor = kataConfig + "hypervisor."
	kataRuntime    = kataConfig + "runtime."
	kataSeccompOff = kataRuntime + "disable_guest_seccomp"
	kataPolicyAnn  = kataConfig + "agent.policy"
	kataInitData   = kataHypervisor + "cc_init_data"
)

// Every Kata configuration annotation is reported but these: the agent policy
// and the size of the guest.
var kataHarmless = []string{kataInitData, kataPolicyAnn,
	kataHypervisor + "default_vcpus", kataHypervisor + "default_max_vcpus", kataHypervisor + "default_memory",
	kataHypervisor + "memory_slots", kataHypervisor + "default_gpus", kataHypervisor + "default_gpu_model"}

// The ones that swap a part of what the guest is built from or run by.
var kataTrustedBase = []string{"path", "kernel", "image", "initrd", "firmware", "firmware_volume", "jailer_path",
	"virtio_fs_daemon", "guest_hook_path"}

// confidentialWorkloads are the pod specs with a confidential runtime class.
func (c *scanInput) confidentialWorkloads() []workload {
	return slices.DeleteFunc(c.workloads(), func(w workload) bool { return !w.tee(c.sc) })
}

// highFirst lists every high name and then as many of the others as fit, so no
// number of them pushes a high one out of the message.
func highFirst(high, rest []string) string {
	shown := max(0, min(len(rest), maxPlaces-len(high)))
	list := strings.Join(append(slices.Clone(high), rest[:shown]...), ", ")
	if n := len(rest) - shown; n > 0 {
		list += fmt.Sprintf(" and %d more", n)
	}
	return list
}

// GPW-302. Only the annotation names are reported, never their values:
// kernel parameters can hold tokens.
func checkKataAnnotations(c *scanInput) []hit {
	var out []hit
	for _, w := range c.confidentialWorkloads() {
		var high, rest []string
		for _, key := range slices.Sorted(maps.Keys(w.annotations)) {
			if !strings.HasPrefix(key, kataConfig) || slices.Contains(kataHarmless, key) {
				continue
			}
			// Two values that ask for what is safe anyway.
			value := fmt.Sprint(w.annotations[key])
			if off, err := strconv.ParseBool(value); key == kataSeccompOff && err == nil && !off {
				continue
			}
			if key == kataHypervisor+"shared_fs" && value == "none" {
				continue
			}
			name := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(key, kataHypervisor), kataRuntime), kataConfig)
			if base, hypervisor := strings.CutPrefix(key, kataHypervisor); hypervisor && slices.Contains(kataTrustedBase, base) {
				high = append(high, printable(name))
			} else {
				rest = append(rest, printable(name))
			}
		}
		if len(high)+len(rest) == 0 {
			continue
		}
		// The names are the problem, so one more of them is another problem. The
		// message can cut its list short and the key must not.
		names := slices.Sorted(slices.Values(slices.Concat(high, rest)))
		x := hit{res: w.res, key: "Kata options " + strings.Join(names, ", "), message: "confidential pod sets these Kata options by annotation: " + highFirst(high, rest) +
			"; whether the node accepts them depends on its Kata configuration, which was not read"}
		if len(high) > 0 {
			x.severity = "high"
		}
		out = append(out, x)
	}
	return out
}

// GPW-303. The default agent policy allows every request:
// https://github.com/kata-containers/kata-containers/blob/4.5.0/docs/how-to/how-to-use-the-kata-agent-policy.md
// The annotations are only tested for presence, their content is not read.
func checkAgentPolicy(c *scanInput) []hit {
	var out []hit
	for _, w := range c.confidentialWorkloads() {
		if model.Str(w.annotations, kataInitData) != "" || model.Str(w.annotations, kataPolicyAnn) != "" {
			continue
		}
		x := hit{res: w.res, key: "no agent policy", message: "confidential pod has neither a cc_init_data nor an agent policy annotation; " +
			"a policy built into the guest image would not be visible here"}
		if c.sc.platform == PlatformOpenShift {
			x.severity = "low"
		}
		out = append(out, x)
	}
	return out
}

// Node labels of NVIDIA's CC manager:
// https://docs.nvidia.com/confidential-computing/containers/configure-cc-mode
// https://github.com/NVIDIA/k8s-cc-manager/blob/v0.4.3/main.py
const (
	labelCCMode  = "nvidia.com/cc.mode"
	labelCCState = "nvidia.com/cc.mode.state"
	labelCCReady = "nvidia.com/cc.ready.state"
	resourcePGPU = "nvidia.com/pgpu"
)

func ccOn(state string) bool { return state == "on" || state == "ppcie" }

func (c *scanInput) nodes() []model.Resource { return c.sc.ofKind(c.all, "Node") }

// GPW-304.
func checkNodeCCMode(c *scanInput) []hit {
	confidential := map[string]bool{} // nodes that run a confidential pod
	for _, p := range c.sc.ofKind(c.all, "Pod") {
		if w, ok := c.sc.workloadOf(c.all, p); ok && w.tee(c.sc) {
			confidential[model.Str(w.spec, "nodeName")] = true
		}
	}
	var out []hit
	operator := c.sc.claims(c.all).operator
	passthrough := 0
	for _, n := range c.nodes() {
		if operator && model.QuantityPositive(model.Map(n, "status", "allocatable")[resourcePGPU]) {
			passthrough++
			if nodeLabel(n, labelCCState) == "" {
				c.sc.unknown("node %q offers nvidia.com/pgpu and reports no confidential computing state", n.Name())
			}
		}
		mode, state, ready := nodeLabel(n, labelCCMode), nodeLabel(n, labelCCState), nodeLabel(n, labelCCReady)
		var wrong, keys []string
		severe := false
		switch state {
		case "failed":
			wrong, severe = append(wrong, "a failed confidential computing mode change"), true
			keys = append(keys, "mode change failed")
		case "devtools":
			wrong, severe = append(wrong, "devtools mode, which is for debugging and leaves the GPU open to inspection"), true
			keys = append(keys, "devtools mode")
		case "on", "off", "ppcie":
			if mode != "" && mode != state {
				wrong = append(wrong, fmt.Sprintf("mode %q while %q was asked for, a change in progress or one that did not finish", state, mode))
				keys = append(keys, fmt.Sprintf("mode %q, asked for %q", state, mode))
			}
		case "":
			if mode != "" && !(operator && model.QuantityPositive(model.Map(n, "status", "allocatable")[resourcePGPU])) {
				c.sc.unknown("node %q has %s but no state label", n.Name(), labelCCMode)
			}
		default:
			c.sc.unknown("node %q reports the confidential computing state %q, which is not a known one", n.Name(), state)
		}
		if ready == "true" && (state == "off" || state == "devtools") {
			wrong = append(wrong, fmt.Sprintf("ready while the mode is %q", state))
			keys = append(keys, "ready while "+state)
		}
		if len(wrong) == 0 {
			continue
		}
		x := hit{res: n, key: strings.Join(keys, "; "), message: "GPU node reports " + strings.Join(wrong, "; and ")}
		if severe && confidential[n.Name()] {
			x.severity = "high"
		}
		out = append(out, x)
	}
	switch {
	case !operator || passthrough > 0 || c.sc.notCollected["Node"]:
	case !c.sc.fromCluster && len(c.nodes()) == 0:
		// Manifest files usually hold no Node at all.
		c.sc.uncovered("the ClusterPolicy asks for confidential computing and these files hold no Node; a live scan judges the nodes")
	default:
		c.sc.unknown("the ClusterPolicy asks for confidential computing and no node that offers nvidia.com/pgpu was read")
	}
	return out
}

// requestsDevice reports whether a container of spec asks for a resource whose
// name starts with prefix.
func requestsDevice(spec map[string]any, prefix string) bool {
	for _, ctr := range model.Containers(spec) {
		for _, field := range []string{"limits", "requests"} {
			for name, v := range model.Map(ctr, "resources", field) {
				// A value that is no quantity counts: it does not say zero.
				_, quantity := model.ParseQuantity(v)
				if strings.HasPrefix(name, prefix) && v != nil && (model.QuantityPositive(v) || !quantity) {
					return true
				}
			}
		}
	}
	return false
}

// gpu reports whether a confidential workload uses a GPU.
func (w workload) gpu(s *scope) bool {
	return slices.ContainsFunc(w.handlers, func(h string) bool {
		return strings.Contains(h, "nvidia-gpu") && s.classify(h) != handlerPlain
	}) || requestsDevice(w.spec, "nvidia.com/")
}

// GPW-305.
func checkConfidentialGPUPod(c *scanInput) []hit {
	var out []hit
	workloads := c.confidentialWorkloads()
	for _, w := range workloads {
		if c.sc.stopped() {
			return nil
		}
		if !w.gpu(c.sc) {
			continue
		}
		if w.res.Kind() != "Pod" {
			switch {
			case !c.withoutPods(w, workloads):
			case c.sc.fromCluster:
				c.sc.unknown("a confidential GPU %s has no pods to judge", w.res.Kind())
			default:
				// Manifest files hold no pods, so this is not a gap there.
				c.sc.uncovered("a confidential GPU %s has no pods in these files; a live scan judges the pods", w.res.Kind())
			}
			continue
		}
		name := model.Str(w.spec, "nodeName")
		if name == "" {
			c.sc.unknown("a confidential GPU pod is not scheduled yet, so its node was not judged")
			continue
		}
		nodes := c.sc.index(c.all).byKindName["Node"][name]
		if len(nodes) == 0 {
			c.sc.unknown("node %q of a confidential GPU pod was not read", name)
			continue
		}
		for _, n := range nodes {
			state := nodeLabel(n, labelCCState)
			if ccOn(state) {
				continue
			}
			says := fmt.Sprintf("reports the confidential computing state %q", state)
			switch state {
			case "":
				says = "reports no confidential computing state"
			case "off", "failed", "devtools":
			default:
				c.sc.unknown("node %q reports the confidential computing state %q, which is not a known one", name, state)
				continue
			}
			// Not the name of the node: a pod can move to another one.
			out = append(out, hit{res: w.res, key: fmt.Sprintf("node state %q", state), message: fmt.Sprintf("confidential GPU pod runs on node %q, which %s", name, says)})
			break
		}
	}
	return out
}

// withoutPods reports whether a long running workload that should have pods
// has no confidential GPU pod of its own among those read.
func (c *scanInput) withoutPods(set workload, all []workload) bool {
	switch set.res.Kind() {
	case "Deployment", "StatefulSet":
		if n, ok := model.Num(set.res, "spec", "replicas"); ok && n == 0 {
			return false
		}
	case "DaemonSet":
		if n, ok := model.Num(set.res, "status", "desiredNumberScheduled"); c.sc.fromCluster && ok && n == 0 {
			return false
		}
	default:
		return false
	}
	if c.owners == nil {
		c.owners = c.podOwners(all)
	}
	// Uids are compared when both sides have one; files often have none.
	uids := c.owners[owner{set.res.Namespace(), set.res.Kind(), set.res.Name()}]
	own := model.Str(set.res, "metadata", "uid")
	return !(uids[""] || uids[own] || own == "" && len(uids) > 0)
}

// controllerRef is the controlling owner of an object.
func controllerRef(r model.Resource) (kind, name, uid string) {
	for _, ref := range model.Slice(r, "metadata", "ownerReferences") {
		if model.Bool(ref, "controller") {
			return model.Str(ref, "kind"), model.Str(ref, "name"), model.Str(ref, "uid")
		}
	}
	return "", "", ""
}

// owner names a long running workload.
type owner struct{ namespace, kind, name string }

// podOwners returns the workloads the confidential GPU pods belong to, by
// ownerReferences, with the uids those references name. A Deployment owns
// through its ReplicaSet; only when that was not read does the name of the
// ReplicaSet stand in for it. The name of a pod proves nothing.
func (c *scanInput) podOwners(all []workload) map[owner]map[string]bool {
	out := map[owner]map[string]bool{}
	add := func(ns, kind, name, uid string) {
		o := owner{ns, kind, name}
		if out[o] == nil {
			out[o] = map[string]bool{}
		}
		out[o][uid] = true
	}
	seen := map[[3]string]bool{} // the pods of one ReplicaSet are alike
	for _, w := range all {
		if c.sc.stopped() {
			return out
		}
		if w.res.Kind() != "Pod" || !w.gpu(c.sc) {
			continue
		}
		ns := w.res.Namespace()
		kind, name, uid := controllerRef(w.res)
		if kind != "ReplicaSet" {
			if kind != "Deployment" { // a Deployment never owns a pod itself
				add(ns, kind, name, uid)
			}
			continue
		}
		if ref := [3]string{ns, name, uid}; seen[ref] {
			continue
		} else {
			seen[ref] = true
		}
		read := false
		for _, rs := range c.sc.index(c.all).byKindName["ReplicaSet"][name] {
			if rs.Namespace() != ns {
				continue
			}
			read = true
			id := model.Str(rs, "metadata", "uid")
			if k, n, u := controllerRef(rs); k == "Deployment" && (uid == "" || id == "" || uid == id) {
				add(ns, k, n, u)
			}
		}
		if !read && len(name) <= 253 { // the longest name there is
			for i := range name {
				if name[i] == '-' {
					add(ns, "Deployment", name[:i], "")
				}
			}
		}
	}
	return out
}

// GPW-306. ccManager and its defaultMode, GPU Operator v26.7.3:
// https://github.com/NVIDIA/gpu-operator/blob/v26.7.3/api/nvidia/v1/clusterpolicy_types.go
func checkOperatorCCMode(c *scanInput) []hit {
	var out []hit
	for _, p := range c.sc.ofKind(c.all, "ClusterPolicy") {
		if !kataPolicy(p) {
			continue
		}
		x := hit{res: p, clusterWide: true}
		if !model.Bool(p, "spec", "ccManager", "enabled") {
			x.key = "ccManager.enabled"
			x.message = "Kata sandbox workloads are on and ccManager is not enabled, so the operator does not set the GPU confidential computing mode"
			out = append(out, x)
			continue
		}
		switch mode := model.Str(p, "spec", "ccManager", "defaultMode"); mode {
		case "", "on", "ppcie":
		case "off", "devtools":
			// Node labels cannot clear this: new or unlisted nodes get the
			// default, and anything in the input could add a labelled node.
			gpuNodes, labelled := 0, 0
			for _, n := range c.nodes() {
				if nvidiaNode(n) || model.QuantityPositive(model.Map(n, "status", "allocatable")[resourcePGPU]) {
					gpuNodes++
					if ccOn(nodeLabel(n, labelCCMode)) {
						labelled++
					}
				}
			}
			nodes := "no GPU node was read"
			if gpuNodes > 0 {
				nodes = fmt.Sprintf("%d of %d GPU nodes that were read set their own %s label to on", labelled, gpuNodes, labelCCMode)
			}
			x.key = "ccManager.defaultMode " + mode
			x.message = fmt.Sprintf("Kata sandbox workloads are on and ccManager.defaultMode is %q, which every GPU node without its own label gets; %s", mode, nodes)
			if mode == "devtools" {
				x.severity = "high"
			}
			out = append(out, x)
		default:
			c.sc.unknown("ccManager.defaultMode %q is not a known mode", mode)
		}
	}
	return out
}

// GPW-307. NVIDIA lists MIG and MPS as not supported in its confidential
// computing configurations:
// https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model
func checkCCSharing(c *scanInput) []hit {
	var out []hit
	for _, n := range c.nodes() {
		if !ccOn(nodeLabel(n, labelCCState)) {
			continue
		}
		var shared, labels []string
		if mig := nodeLabel(n, model.LabelMIGConfig); mig != "" && mig != migConfigDisabled {
			shared = append(shared, fmt.Sprintf("MIG layout %q", mig))
			labels = append(labels, model.LabelMIGConfig)
		}
		if r, err := strconv.Atoi(nodeLabel(n, model.LabelGPUReplicas)); err == nil && r > 1 {
			shared = append(shared, fmt.Sprintf("%d replicas per GPU", r))
			labels = append(labels, model.LabelGPUReplicas)
		}
		if len(shared) > 0 {
			out = append(out, hit{res: n, key: strings.Join(labels, ", "), message: "GPU node reports confidential computing mode on together with " + strings.Join(shared, " and ")})
		}
	}
	return out
}

// Images of the key broker service that the Trustee operator v0.22.0 deploys:
// https://github.com/confidential-containers/trustee-operator/blob/v0.22.0/config/manager/manager.yaml
var brokerImages = []string{"ghcr.io/confidential-containers/key-broker-service", "ghcr.io/confidential-containers/staged-images/kbs"}

// GPW-308. The Trustee documentation says the whole cluster it runs in has to
// be trusted:
// https://confidentialcontainers.org/docs/attestation/installation/kubernetes/
func checkBrokerInCluster(c *scanInput) []hit {
	if len(c.sc.namespaces) > 0 {
		c.sc.uncovered("a --namespace scan does not look at key broker Deployments in other namespaces")
	}
	var found []model.Resource
	for _, r := range c.all {
		switch r.Kind() {
		case "KbsConfig", "TrusteeConfig":
			if strings.HasPrefix(r.APIVersion(), "confidentialcontainers.org/") {
				found = append(found, r)
			}
		case "Deployment":
			spec, ok := model.PodSpec(r)
			if ok && slices.ContainsFunc(model.Containers(spec), func(ctr map[string]any) bool {
				image := model.Str(ctr, "image")
				return slices.ContainsFunc(brokerImages, func(b string) bool {
					rest, has := strings.CutPrefix(image, b)
					return has && (rest == "" || rest[0] == ':' || rest[0] == '@')
				})
			}) {
				found = append(found, r)
			}
		}
	}
	if len(found) == 0 {
		c.sc.uncovered("no key broker was recognized in this input; one that runs outside the cluster was not checked")
		return nil
	}
	sort.SliceStable(found, func(i, j int) bool {
		a, b := found[i].Kind() == "Deployment", found[j].Kind() == "Deployment"
		if a != b {
			return b
		}
		return identity(found[i]) < identity(found[j])
	})
	return []hit{{res: found[0], clusterWide: true, noObject: true, key: "key broker in the cluster",
		message: "a key broker runs in the cluster that also runs confidential workloads, so whoever administers this cluster controls which keys are released"}}
}

// GPW-309. nvidia.com/pgpu is the passthrough resource of confidential
// containers, nvidia.com/gpu the one of the ordinary device plugin:
// https://docs.nvidia.com/confidential-computing/containers/confidential-containers-deploy
func checkTwoGPUResources(c *scanInput) []hit {
	var out []hit
	for _, n := range c.nodes() {
		mode, state := nodeLabel(n, labelCCMode), nodeLabel(n, labelCCState)
		if !ccOn(mode) && mode != "devtools" && !ccOn(state) && state != "devtools" {
			continue
		}
		alloc := model.Map(n, "status", "allocatable")
		if model.QuantityPositive(alloc[resourcePGPU]) && model.QuantityPositive(alloc["nvidia.com/gpu"]) {
			out = append(out, hit{res: n, key: "pgpu and gpu", message: "node in confidential computing mode offers both nvidia.com/pgpu and nvidia.com/gpu"})
		}
	}
	return out
}

// GPW-323.
func checkUnprotectedNetworks(c *scanInput) []hit {
	var out []hit
	for _, w := range c.workloads() {
		if !w.tee(c.sc) && !c.sc.confidentialNamespace(w.res.Namespace()) {
			continue
		}
		var uses []string
		if requestsDevice(w.spec, "rdma/") {
			uses = append(uses, "an RDMA device")
		}
		if v := w.annotations["k8s.v1.cni.cncf.io/networks"]; v != nil && v != "" {
			uses = append(uses, "a secondary network")
		}
		if len(uses) > 0 {
			out = append(out, hit{res: w.res, key: strings.Join(uses, " and "), message: "confidential pod uses " + strings.Join(uses, " and ") +
				"; the encryption settings GPUWarden reads do not cover that traffic"})
		}
	}
	return out
}
