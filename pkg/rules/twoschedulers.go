// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// GPW-081: a node whose GPUs Slurm and Kubernetes can both hand out. A Slurm
// worker pod that can open GPUs it does not hold through the device plugin
// leaves the kubelet free to give the same GPUs to another pod.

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
)

func init() {
	checks[checkTwoSchedulers] = checkTwoSchedulersNode
	checkNeeds[checkTwoSchedulers] = []string{"Node", "Pod"}
	// They say which namespaces hold Slurm, and whether the toolkit reads the
	// variable.
	checkPartial[checkTwoSchedulers] = []string{"Controller", "SlurmCluster", "NodeSet", "ClusterPolicy"}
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

// heldGPUs adds to held the GPUs the device plugin gives a running pod. A
// quantity that cannot be read holds nothing.
func heldGPUs(pod model.Resource, extra map[string]bool, held map[string]float64) (any bool) {
	spec := model.Map(pod, "spec")
	containers := model.Slice(spec, "containers")
	for _, c := range model.Slice(spec, "initContainers") {
		if model.Str(c, "restartPolicy") == "Always" {
			containers = append(containers, c)
		}
	}
	for _, c := range containers {
		for _, name := range model.ContainerGPUResources(c, extra) {
			v, ok := model.Map(c, "resources", "limits")[name]
			if !ok {
				v = model.Map(c, "resources", "requests")[name]
			}
			if n, ok := model.ParseQuantity(v); ok && n > 0 {
				held[name] += n
				any = true
			}
		}
	}
	return any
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
	if len(deviceListMounts(spec, c)) > 0 {
		return "asks for devices as mounts under " + deviceListRoot, ""
	}
	from, _, _ := sc.referencedDevices(pod, c, all)
	set := from != "" || slices.ContainsFunc(model.Slice(c, "env"), func(e map[string]any) bool {
		return model.Str(e, "name") == model.VisibleDevicesEnv && model.VisibleDevicesGPU(model.Str(e, "value"))
	})
	switch {
	case set && holds:
		return "", "a worker requests GPUs and sets NVIDIA_VISIBLE_DEVICES too, and which of the two the runtime follows is not known"
	case set && sc.toolkitIgnoresVariable(all):
		return "", "a worker sets NVIDIA_VISIBLE_DEVICES, which the ClusterPolicy turns off for unprivileged containers"
	case set:
		return "sets NVIDIA_VISIBLE_DEVICES and requests no GPU", ""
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

// tenantGPUPods lists the running tenant pods on a node that hold a GPU and
// are no Slurm worker. A pod that names the scheduler of skip is left out and
// reported in skipped.
func (sc *scope) tenantGPUPods(node string, namespaces map[string]bool, skip string, all []model.Resource) (out []string, skipped bool) {
	dra := sc.draIndex(all)
	for _, p := range sc.index(all).podsOnNode[node] {
		spec := model.Map(p, "spec")
		if !sc.workload(p.Namespace()) || sc.finished(p) || slurmdContainer(p, namespaces) != nil ||
			!hasGPURequest(spec, all, sc) && !dra.PodUsesGPU(p.Namespace(), spec) {
			continue
		}
		if skip != "" && model.Str(spec, "schedulerName") == skip {
			skipped = true
			continue
		}
		out = append(out, p.Namespace()+"/"+p.Name())
	}
	return out, skipped
}

// twoSchedulers judges one node. At most one of the two results is set.
func (sc *scope) twoSchedulers(node model.Resource, all []model.Resource) (finding, note string) {
	bridge := ""
	var kept []string
	for _, t := range model.Slice(model.Map(node, "spec"), "taints") {
		key, effect := model.Str(t, "key"), model.Str(t, "effect")
		if dedicatingTaint(model.Resource{"spec": map[string]any{"taints": []any{t}}}) {
			kept = append(kept, key+":"+effect)
			if key == bridgeTaint {
				bridge = model.Str(t, "value")
			}
		}
	}
	namespaces := sc.slurmNamespacesFound(all)
	extra := sc.gpuResources(all)
	held := map[string]float64{}
	var workers []model.Resource
	var holding []bool
	for _, p := range sc.index(all).podsOnNode[node.Name()] {
		if slurmdContainer(p, namespaces) == nil || sc.finished(p) {
			continue
		}
		workers = append(workers, p)
		holding = append(holding, heldGPUs(p, extra, held))
	}
	if len(workers) == 0 {
		// Without a worker pod, the taint of slurm-bridge still says that
		// Slurm runs jobs on the node.
		if bridge == "" {
			return "", ""
		}
		others, bridged := sc.tenantGPUPods(node.Name(), namespaces, bridge, all)
		if len(others) > 0 {
			return fmt.Sprintf("slurm-bridge shares this node with Slurm (taint %s), and pod %s holds a GPU there under another scheduler, so Slurm does not count it",
				bridgeTaint, shortList(others)), ""
		}
		if bridged {
			return "", "pods hold GPUs under the scheduler of slurm-bridge, and whether the bridge placed them is not read: whoever writes a pod can name its scheduler and its node"
		}
		return "", ""
	}
	var reach []string
	var unsure string
	for i, p := range workers {
		how, why := sc.gpuReach(p, slurmdContainer(p, namespaces), holding[i], all)
		if how != "" {
			reach = append(reach, fmt.Sprintf("%s/%s (%s)", p.Namespace(), p.Name(), how))
		} else if why != "" {
			unsure = why
		}
	}
	if len(reach) == 0 && unsure == "" {
		return "", ""
	}
	allocatable := model.Map(node, "status", "allocatable")
	if len(allocatable) == 0 {
		return "", "the node has no status.allocatable"
	}
	var free []string
	for name, v := range allocatable {
		if n, ok := model.ParseQuantity(v); ok && model.IsGPUResource(name, extra) && n > held[name] {
			free = append(free, fmt.Sprintf("%g of %g %s", n-held[name], n, name))
		}
	}
	slices.Sort(free)
	switch {
	case len(free) == 0 && sc.draIndex(all).GPUNode(node.Name()):
		return "", "its GPUs are handed out through DRA, and what a Slurm worker holds of them is not judged"
	case len(free) == 0:
		return "", "" // Kubernetes has no GPU left to give: the node is Slurm's.
	case len(reach) == 0:
		return "", unsure
	}
	msg := fmt.Sprintf("Slurm and Kubernetes can both hand out the GPUs of this node: Slurm worker pod %s can open GPUs it does not hold, and the node offers %s to other pods",
		shortList(reach), strings.Join(free, ", "))
	if len(kept) == 0 {
		return msg + "; no taint keeps them off", ""
	}
	if others, _ := sc.tenantGPUPods(node.Name(), namespaces, bridge, all); len(others) > 0 {
		return fmt.Sprintf("%s; pod %s holds a GPU there despite the taint %s", msg, shortList(others), shortList(kept)), ""
	}
	return "", fmt.Sprintf("the taint %s keeps pods off unless they tolerate it, and whether an admission rule stops tenants from adding that toleration is not read", strings.Join(kept, ", "))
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
		if _, why := sc.twoSchedulers(n, resources); why != "" {
			places[why] = append(places[why], n.Name())
		}
	}
	namespaces := sc.slurmNamespacesFound(resources)
	for node, pods := range sc.index(resources).podsOnNode {
		if !read[node] && slices.ContainsFunc(pods, func(p model.Resource) bool { return slurmdContainer(p, namespaces) != nil }) {
			places["a Slurm worker runs on a node that was not read"] = append(places["a Slurm worker runs on a node that was not read"], node)
		}
	}
	var out []Skip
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
