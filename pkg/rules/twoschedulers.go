// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// GPW-081: a node where Slurm jobs can use GPUs that Kubernetes gives to other
// pods. A Slurm worker pod that can open GPUs it does not hold through the
// device plugin leaves the kubelet free to give the same GPUs to another pod.
//
// A tenant can make pods, Slurm custom resources in its namespace and any name
// or label on them. None of these may take a finding away: each worker is
// judged by what it holds itself, and only Options.SlurmNamespaces says whose
// pods are Slurm's own.

package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	checkTwoSchedulers = "gpu-two-schedulers"
	// slurmdName is the container Slinky slurm-operator 1.3.1 and Soperator
	// 5.0.0 run slurmd in.
	slurmdName = "slurmd"
	// bridgeTaint is what slurm-bridge 1.3.1 puts on a node that Slurm also
	// knows. Its value is the name of the bridge's scheduler.
	bridgeTaint = "slinky.slurm.net/managed-node"
	// bridgeExternalNode on a node makes slurm-bridge register it in Slurm
	// itself. It starts no slurmd there. Node labels are the operator's.
	bridgeExternalNode = "scheduler.slinky.slurm.net/external-node"
	// bridgeJobLabel is on every pod slurm-bridge has placed. Its webhook
	// rejects a new pod that sets it.
	bridgeJobLabel = "scheduler.slinky.slurm.net/slurm-jobid"
)

func init() {
	checks[checkTwoSchedulers] = checkTwoSchedulersNode
	checkNeeds[checkTwoSchedulers] = []string{"Node", "Pod"}
	// They say which namespaces hold Slurm, and whether the toolkit reads the
	// variable.
	checkPartial[checkTwoSchedulers] = append(checkPartial[checkTwoSchedulers], "Controller", "SlurmCluster", "NodeSet", "ClusterPolicy")
}

func ofAPIGroup(apiVersion, group string) bool { return strings.HasPrefix(apiVersion, group+"/") }

// slurmNamespacesFound returns the namespaces that hold the custom resource of
// a Slurm cluster. No name or label makes one.
func (sc *scope) slurmNamespacesFound(all []model.Resource) map[string]bool {
	out := map[string]bool{}
	for kind, group := range map[string]string{"Controller": "slinky.slurm.net", "NodeSet": "slinky.slurm.net", "SlurmCluster": "slurm.nebius.ai"} {
		for _, r := range sc.ofKind(all, kind) {
			if ofAPIGroup(r.APIVersion(), group) {
				out[r.Namespace()] = true
			}
		}
	}
	return out
}

// slurmdContainer returns the slurmd container of a Slurm worker pod: one in a
// namespace that holds the custom resource of a Slurm cluster.
func slurmdContainer(pod model.Resource, namespaces map[string]bool) map[string]any {
	if !namespaces[pod.Namespace()] {
		return nil
	}
	return namedSlurmd(pod)
}

func namedSlurmd(pod model.Resource) map[string]any {
	for _, c := range model.Slice(model.Map(pod, "spec"), "containers") {
		if cname(c) == slurmdName {
			return c
		}
	}
	return nil
}

// possibleWorker says why a pod may be a Slurm worker although no custom
// resource of its namespace was read. Its author writes the container name and
// the ownerReference, so they only ever add a note: a pod taken for a worker
// could hold GPUs away from the finding.
func possibleWorker(pod model.Resource, namespaces map[string]bool, o Options) bool {
	if namespaces[pod.Namespace()] || namedSlurmd(pod) == nil {
		return false
	}
	return len(o.Namespaces) > 0 && !slices.Contains(o.Namespaces, pod.Namespace()) ||
		o.NotCollected["Controller"] || o.NotCollected["NodeSet"] || o.NotCollected["SlurmCluster"] ||
		slices.ContainsFunc(model.Slice(pod, "metadata", "ownerReferences"), func(r map[string]any) bool {
			return model.Str(r, "kind") == "NodeSet" && ofAPIGroup(model.Str(r, "apiVersion"), "slinky.slurm.net")
		})
}

// intelDevices are the resources under gpu.intel.com/ that hand out a GPU
// (Intel device plugins v0.34.0). The others are memory and shares of a GPU,
// and the monitoring resources, which open all of them.
var intelDevices = map[string]bool{"gpu.intel.com/i915": true, "gpu.intel.com/xe": true, "gpu.intel.com/dxg": true}

// gpuDevice says whether a resource hands out GPUs. trusted are the names the
// sharing configs of platform namespaces give (trustedResources): a tenant can
// write a config of its own that renames anything.
func gpuDevice(name string, trusted map[string]bool) bool {
	return model.IsGPUResource(name, trusted) && (!strings.HasPrefix(name, "gpu.intel.com/") || intelDevices[name] || trusted[name])
}

// asksForGPU says whether a pod asks for a GPU. A quantity that cannot be read
// counts.
func asksForGPU(spec map[string]any, trusted map[string]bool) bool {
	return slices.ContainsFunc(model.Containers(spec), func(c map[string]any) bool {
		return slices.ContainsFunc(model.ContainerGPUResourcesOrUnreadable(c, trusted), func(name string) bool { return gpuDevice(name, trusted) })
	})
}

// heldGPUs returns the GPUs the device plugin gives a running pod. A quantity
// that cannot be read holds nothing.
func heldGPUs(pod model.Resource, trusted map[string]bool) map[string]float64 {
	held := map[string]float64{}
	spec := model.Map(pod, "spec")
	containers := model.Slice(spec, "containers")
	for _, c := range model.Slice(spec, "initContainers") {
		if model.Str(c, "restartPolicy") == "Always" {
			containers = append(containers, c)
		}
	}
	for _, c := range containers {
		for _, name := range model.ContainerGPUResources(c, trusted) {
			if !gpuDevice(name, trusted) {
				continue
			}
			v, ok := model.Map(c, "resources", "limits")[name]
			if !ok {
				v = model.Map(c, "resources", "requests")[name]
			}
			if n, ok := model.ParseQuantity(v); ok && n > 0 {
				held[name] += n
			}
		}
	}
	return held
}

// toolkitIgnoresVariable says whether a ClusterPolicy turns the variable off
// for unprivileged containers.
func (sc *scope) toolkitIgnoresVariable(all []model.Resource) bool {
	return slices.ContainsFunc(sc.ofKind(all, "ClusterPolicy"), func(p model.Resource) bool {
		v, ok := envValue(model.Slice(model.Map(p, "spec"), "toolkit", "env"), toolkitEnvAcceptUnprivileged)
		return ok && strings.EqualFold(strings.TrimSpace(v), "false")
	})
}

// gpuReach says how a slurmd container can open GPUs that its pod does not
// hold. unsure says why that cannot be told.
func (sc *scope) gpuReach(pod model.Resource, c map[string]any, holds bool, all []model.Resource) (how, unsure string) {
	if model.Bool(c, "securityContext", "privileged") {
		return "privileged", ""
	}
	spec := model.Map(pod, "spec")
	if len(sc.deviceListMounts(pod, spec, c, all)) > 0 {
		return "asks for devices as mounts under " + deviceListRoot, ""
	}
	from, unread, _ := sc.referencedDevices(pod, c, all)
	// Of a variable that is set twice the last one counts.
	value, _ := envValue(model.Slice(c, "env"), model.VisibleDevicesEnv)
	set := from != "" || model.VisibleDevicesGPU(value)
	switch {
	case set && holds:
		return "", "a worker requests GPUs and sets NVIDIA_VISIBLE_DEVICES too, and which of the two the runtime follows is not known"
	case set && sc.toolkitIgnoresVariable(all):
		return "", "a worker sets NVIDIA_VISIBLE_DEVICES, which the ClusterPolicy turns off for unprivileged containers"
	case set:
		return "sets NVIDIA_VISIBLE_DEVICES and requests no GPU", ""
	case unread:
		return "", "NVIDIA_VISIBLE_DEVICES of a worker was not judged, it may come from a Secret, or from a ConfigMap that is not in the input"
	}
	if len(sc.cdiAnnotations(pod, spec)) > 0 {
		return "", "a worker asks for a GPU with a CDI annotation, and whether the runtime of the node acts on it is not known"
	}
	if !holds && slices.ContainsFunc(model.Slice(spec, "volumes"), func(v map[string]any) bool {
		p := model.Str(v, "hostPath", "path")
		if p == "" {
			return false
		}
		verdict, _ := gpuHostPathVerdict(p)
		return verdict != "" && strings.HasPrefix(normalizeHostPath(p)+"/", "/dev/") || p == "/"
	}) {
		return "", "a worker that is not privileged mounts GPU device paths, which the device cgroup normally refuses to open"
	}
	return "", ""
}

// What Slurm is known to do with the GPUs of a worker.
const (
	gresUnknown = iota
	gresNamed   // the configuration names a GPU, so Slurm hands them out
	gresNone    // the whole configuration was read and names none
)

// workerGRES reads the GPU GRES of the Slurm cluster a worker is in. Only a
// Slinky configuration can be known to have none: of Soperator only the
// ConfigMap is read, not the Gres its NodeSets give slurmd.
func (sc *scope) workerGRES(pod model.Resource, all []model.Resource) int {
	if len(heldGPUs(pod, sc.trustedResources(all))) > 0 {
		return gresNamed
	}
	found, unsure := false, sc.notCollected["NodeSet"] || sc.notCollected["Controller"]
	for _, c := range sc.clusters {
		if c.Object.Namespace() != pod.Namespace() {
			continue
		}
		if c.GPU {
			return gresNamed
		}
		found = true
		unsure = unsure || c.Object.Kind() != "Controller" || c.Unjudged != "" || c.NoConf != "" || c.NoGres != "" ||
			c.ClaimsDevices || len(c.Doubts) > 0
	}
	// The NodeSet that owns the worker may give its slurmd a GRES.
	for _, r := range model.Slice(pod, "metadata", "ownerReferences") {
		if model.Str(r, "kind") == "NodeSet" && ofAPIGroup(model.Str(r, "apiVersion"), "slinky.slurm.net") {
			unsure = unsure || !slices.ContainsFunc(sc.ofKindIn(all, "NodeSet", pod.Namespace()), func(n model.Resource) bool { return n.Name() == model.Str(r, "name") })
		}
	}
	// A Gres that follows other words of extraConf is not read into c.GPU.
	for _, n := range sc.ofKindIn(all, "NodeSet", pod.Namespace()) {
		extra := strings.ToLower(model.Str(n, "spec", "extraConf"))
		if strings.Contains(extra, "gres=gpu") {
			return gresNamed
		}
		unsure = unsure || strings.Contains(extra, "gres")
	}
	if !found || unsure {
		return gresUnknown
	}
	return gresNone
}

// gpuPods is what the pods on a node say about who else holds its GPUs.
type gpuPods struct {
	// others hold a GPU and are not Slurm's: a namespace the operator declared
	// for Slurm is, a container name or a custom resource is not.
	others []string
	// slurmd are those of others that have a slurmd container, in a namespace
	// that declaring as Slurm's would change something for.
	slurmd []string
	// placed says that pods carry the label of a pod slurm-bridge placed.
	placed bool
	// unread says that a ResourceClaim of a pod was not read.
	unread bool
}

// tenantGPUPods lists the running tenant pods on a node that hold a GPU. With
// bridge, a pod that slurm-bridge placed is left out.
func (sc *scope) tenantGPUPods(node, bridge string, all []model.Resource) (out gpuPods) {
	dra := sc.draIndex(all)
	trusted := sc.trustedResources(all)
	for _, p := range sc.index(all).podsOnNode[node] {
		spec := model.Map(p, "spec")
		ns := p.Namespace()
		if !sc.workload(ns) || sc.finished(p) || sc.slurm[ns] && namedSlurmd(p) != nil {
			continue
		}
		if !asksForGPU(spec, trusted) && !dra.PodUsesGPU(ns, spec) {
			out.unread = out.unread || slices.ContainsFunc(model.PodClaimRefs(spec), func(r model.ClaimRef) bool { return !dra.ClaimKnown(ns, r) })
			continue
		}
		if bridge != "" && model.Str(spec, "schedulerName") == bridge && model.Str(p, "metadata", "labels", bridgeJobLabel) != "" {
			out.placed = true
			continue
		}
		name := ns + "/" + p.Name()
		out.others = append(out.others, name)
		if namedSlurmd(p) != nil && !sc.slurm[ns] && slices.ContainsFunc(sc.clusters, func(c model.SlurmCluster) bool { return c.Object.Namespace() == ns }) {
			out.slurmd = append(out.slurmd, name)
		}
	}
	return out
}

func (p gpuPods) hint() string {
	if len(p.slurmd) == 0 {
		return ""
	}
	return fmt.Sprintf("; %s has a slurmd container: if it is your Slurm worker, declare its namespace with --slurm-namespaces", shortList(p.slurmd))
}

// twoSchedulers judges one node. There are notes only without a finding.
func (sc *scope) twoSchedulers(node model.Resource, all []model.Resource) (finding string, notes []string) {
	bridged, bridge := false, ""
	var kept []string
	for _, t := range model.Slice(model.Map(node, "spec"), "taints") {
		key, effect := model.Str(t, "key"), model.Str(t, "effect")
		if dedicatingTaint(model.Resource{"spec": map[string]any{"taints": []any{t}}}) {
			kept = append(kept, key+":"+effect)
			if key == bridgeTaint {
				bridged, bridge = true, model.Str(t, "value")
			}
		}
	}
	namespaces := sc.slurmNamespacesFound(all)
	trusted := sc.trustedResources(all)
	allocatable := model.Map(node, "status", "allocatable")
	gpus, unreadable := map[string]float64{}, false
	for name, v := range allocatable {
		if !gpuDevice(name, trusted) {
			continue
		}
		n, ok := model.ParseQuantity(v)
		gpus[name], unreadable = n, unreadable || !ok
	}
	dra := sc.draIndex(all).GPUNode(node.Name())

	// Each worker against what it holds itself: what another pod holds, a
	// worker or not, it can still open.
	free := map[string]float64{}
	var reach []string
	named, without, worker := false, false, false
	for _, p := range sc.index(all).podsOnNode[node.Name()] {
		c := slurmdContainer(p, namespaces)
		if c == nil || sc.finished(p) {
			continue
		}
		worker = true
		held := heldGPUs(p, trusted)
		how, why := sc.gpuReach(p, c, len(held) > 0, all)
		if how == "" && why == "" {
			continue
		}
		left := false
		for name, n := range gpus {
			left = left || n > held[name]
		}
		switch {
		case len(allocatable) == 0:
			notes = append(notes, "the node has no status.allocatable")
		case !left && dra:
			notes = append(notes, "its GPUs are handed out through DRA, and what a Slurm worker holds of them is not judged")
		case !left && unreadable:
			notes = append(notes, "an allocatable GPU quantity of the node cannot be read")
		case !left:
			// Kubernetes has no GPU left to give: the node is Slurm's.
		case how == "":
			notes = append(notes, why)
		default:
			gres := sc.workerGRES(p, all)
			if gres == gresNone {
				notes = append(notes, "a Slurm worker can open GPUs it does not hold, but its Slurm configuration has no GPU GRES, so Slurm does not hand them out; jobs on a privileged worker can open them all the same (GPW-004)")
				continue
			}
			named, without = named || gres == gresNamed, without || gres == gresUnknown
			for name, n := range gpus {
				if n > held[name] {
					free[name] = max(free[name], n-held[name])
				}
			}
			reach = append(reach, fmt.Sprintf("%s/%s (%s)", p.Namespace(), p.Name(), how))
		}
	}

	others := sc.tenantGPUPods(node.Name(), bridge, all)
	if len(reach) > 0 {
		var list []string
		for name, n := range free {
			list = append(list, fmt.Sprintf("%g of %g %s", n, gpus[name], name))
		}
		slices.Sort(list)
		head := "Slurm and Kubernetes can both hand out the GPUs of this node"
		tail := ""
		if !named && without {
			head = "Slurm jobs and Kubernetes pods can end up on the same GPUs of this node"
			tail = " (whether Slurm is configured to hand them out, with a GPU GRES, is not known from this input)"
		}
		msg := fmt.Sprintf("%s: Slurm worker pod %s can open GPUs it does not hold%s, and the node has %s that such a worker does not request, which Kubernetes can give to other pods",
			head, shortList(reach), tail, strings.Join(list, ", "))
		switch {
		case len(kept) == 0:
			return msg + "; no taint keeps them off", nil
		case len(others.others) > 0:
			return fmt.Sprintf("%s; pod %s holds a GPU there despite the taint %s%s", msg, shortList(others.others), shortList(kept), others.hint()), nil
		}
		notes = append(notes, fmt.Sprintf("the taint %s keeps pods off unless they tolerate it, and whether an admission rule stops tenants from adding that toleration is not read", strings.Join(kept, ", ")))
	}
	// The taint of slurm-bridge says that Slurm places work on the node, with
	// a worker pod or without one. On an external node only the bridge does,
	// and it hands out no GPU that the kubelet does not assign.
	if _, external := model.Map(node, "metadata", "labels")[bridgeExternalNode]; bridged && !external {
		if len(others.others) > 0 {
			return fmt.Sprintf("slurm-bridge shares this node with Slurm (taint %s), and pod %s holds a GPU there that slurm-bridge did not place (it names another scheduler or has no slurm-jobid label), so Slurm does not count it%s",
				bridgeTaint, shortList(others.others), others.hint()), nil
		}
		if others.placed {
			notes = append(notes, "pods hold GPUs under the scheduler of slurm-bridge with its slurm-jobid label; its webhook rejects a new pod that sets the label, and whether that webhook runs is not read")
		}
	}
	if worker || bridged {
		notes = append(notes, sc.uncounted(node, gpus, all)...)
	}
	// A claim that was not read may hold a GPU where the answer turns on it.
	if others.unread && (bridged || len(reach) > 0) {
		notes = append(notes, "a ResourceClaim of a pod on the node was not read, so whether the pod holds a GPU is not known")
	}
	return "", notes
}

// uncounted says what on a node with Slurm may be a GPU and is not counted as
// one.
func (sc *scope) uncounted(node model.Resource, gpus map[string]float64, all []model.Resource) (notes []string) {
	trusted, configured := sc.trustedResources(all), sc.gpuResources(all)
	// A plain name that offers nothing may have been renamed.
	renamed := len(gpus) > 0
	for _, n := range gpus {
		renamed = renamed && n == 0
	}
	for name := range model.Map(node, "status", "allocatable") {
		domain, _, extended := strings.Cut(name, "/")
		switch {
		case !extended || strings.HasSuffix(domain, "kubernetes.io") || gpuDevice(name, trusted) || domain == "gpu.intel.com":
		case configured[name]:
			notes = append(notes, fmt.Sprintf("a sharing config outside a platform namespace names %s, which the node offers; it is not counted as a GPU (--platform-namespaces declares a namespace)", name))
		case domain == "amd.com" || renamed:
			notes = append(notes, fmt.Sprintf("the node offers %s, which is not recognized as a GPU and is not counted", name))
		}
	}
	for _, p := range sc.index(all).podsOnNode[node.Name()] {
		if !sc.workload(p.Namespace()) || sc.finished(p) {
			continue
		}
		for _, c := range model.Containers(model.Map(p, "spec")) {
			for _, name := range model.ContainerGPUResourcesOrUnreadable(c, nil) {
				if strings.HasPrefix(name, "gpu.intel.com/") && strings.HasSuffix(name, "_monitoring") {
					notes = append(notes, fmt.Sprintf("a pod requests %s, which opens every Intel GPU of the node, and it is not counted here", name))
				}
			}
		}
	}
	if sc.draIndex(all).GPUSpread() {
		notes = append(notes, "a ResourceSlice publishes GPUs without naming one node, so which nodes have them is not judged")
	}
	return notes
}

func checkTwoSchedulersNode(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != "Node" {
		return nil
	}
	msg, _ := sc.twoSchedulers(res, all)
	if msg == "" {
		return nil
	}
	return []string{sc.key(msg, "GPU node open to Slurm and to Kubernetes")}
}

// TwoSchedulerNotes lists what GPW-081 could not judge.
func TwoSchedulerNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, checkTwoSchedulers)
	if id == "" {
		return nil
	}
	sc := newScope(resources, o)
	places := map[string][]string{}
	read := map[string]bool{}
	for _, n := range sc.ofKind(resources, "Node") {
		read[n.Name()] = true
		_, notes := sc.twoSchedulers(n, resources)
		slices.Sort(notes)
		for _, why := range slices.Compact(notes) {
			places[why] = append(places[why], n.Name())
		}
	}
	namespaces := sc.slurmNamespacesFound(resources)
	tied := false
	for node, pods := range sc.index(resources).podsOnNode {
		if !slices.ContainsFunc(pods, func(p model.Resource) bool { return !sc.finished(p) && slurmdContainer(p, namespaces) != nil }) {
			continue
		}
		tied = tied || read[node]
		if !read[node] {
			places["a Slurm worker runs on a node that was not read"] = append(places["a Slurm worker runs on a node that was not read"], node)
		}
	}
	var out []Skip
	// A manifest has no nodeName before its pod is scheduled.
	if !o.FromCluster && len(namespaces) > 0 && !tied {
		out = append(out, Skip{RuleID: id, Reason: SkipNotJudged, Partial: true,
			Detail: "the input has Slurm objects, but no Slurm worker in it can be tied to a Node that was read"})
	}
	for _, why := range sortedKeys(keysOf(places)) {
		out = append(out, Skip{RuleID: id, Reason: SkipNotJudged, Partial: true,
			Detail: fmt.Sprintf("%s (node %s)", why, shortList(places[why]))})
	}
	var unsure []string
	for node, pods := range sc.index(resources).podsOnNode {
		if slices.ContainsFunc(pods, func(p model.Resource) bool { return !sc.finished(p) && possibleWorker(p, namespaces, o) }) {
			unsure = append(unsure, node)
		}
	}
	if len(unsure) > 0 {
		out = append(out, Skip{RuleID: id, Reason: SkipNotJudged, Partial: true,
			Detail: fmt.Sprintf("a pod with a slurmd container may be a Slurm worker, but no Slurm custom resource of its namespace was read (node %s)", shortList(unsure))})
	}
	return out
}

func keysOf(m map[string][]string) map[string]bool {
	out := map[string]bool{}
	for k := range m {
		out[k] = true
	}
	return out
}
