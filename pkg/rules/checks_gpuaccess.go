// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Field and value names of products the scanner does not control. They are
// kept here, and only here, so one place changes when a lab cluster shows a
// different spelling. Everything below is "confirm on lab cluster": it was
// written from the vendor documentation and has not been seen on a real
// cluster yet.
const (
	// confirm on lab cluster: toolkit env that decides whether an unprivileged
	// container may choose its GPUs with NVIDIA_VISIBLE_DEVICES.
	toolkitEnvAcceptUnprivileged = "ACCEPT_NVIDIA_VISIBLE_DEVICES_ENVVAR_WHEN_UNPRIVILEGED"
	// confirm on lab cluster: env that picks how the plugin hands devices to
	// the runtime (envvar, volume-mounts, cdi-annotations, cdi-cri). It is read
	// from the toolkit env and from the device plugin env. ClusterPolicy
	// spec.cdi.enabled is read too.
	envDeviceListStrategy = "DEVICE_LIST_STRATEGY"
	// confirm on lab cluster: handlers of the RuntimeClasses the GPU operator
	// creates (nvidia, nvidia-cdi, nvidia-legacy). Matched by prefix, case blind.
	runtimeHandlerPrefix = "nvidia"
	// confirm on lab cluster: Kueue and Volcano names.
	kueueQueueLabel  = "kueue.x-k8s.io/queue-name"
	kueueAPIGroup    = "kueue.x-k8s.io/"
	volcanoAPIGroup  = "scheduling.volcano.sh/"
	volcanoScheduler = "volcano"
	kindKueueCluster = "ClusterQueue"
	kindKueueLocal   = "LocalQueue"
	kindVolcanoQueue = "Queue"
)

// envValue returns the value of a named entry in a ClusterPolicy env list and
// whether the entry is there. The last entry wins, as in a container.
func envValue(envs []map[string]any, name string) (string, bool) {
	val, found := "", false
	for _, e := range envs {
		if model.Str(e, "name") == name {
			val, found = model.Str(e, "value"), true
		}
	}
	return val, found
}

func hardenedStrategy(v string) bool {
	v = strings.ToLower(v)
	return strings.Contains(v, "volume-mounts") || strings.Contains(v, "cdi")
}

// checkToolkitAcceptsEnvvar flags a GPU operator whose container toolkit runs
// in a hardened device-list mode (volume mounts or CDI) but still accepts
// NVIDIA_VISIBLE_DEVICES from unprivileged containers. A pod that sets the
// variable to all, or an image that bakes it in (nvidia/cuda images do), then
// gets every GPU on the node without asking for one: the device plugin and the
// per-tenant quota never see it. With the default envvar strategy the plugin
// itself uses the variable, so switching the setting off is not an option and
// nothing is reported.
//
// Without a ClusterPolicy (drivers installed on the host) nothing is reported:
// the toolkit config lives on the node and cannot be read here. Test it with
// an active probe: a pod without a GPU request that sets
// NVIDIA_VISIBLE_DEVICES=all and runs nvidia-smi -L.
func checkToolkitAcceptsEnvvar(res model.Resource, _ []model.Resource, sc *scope) []string {
	if res.Kind() != "ClusterPolicy" {
		return nil
	}
	spec := model.Map(res, "spec")
	if model.Map(spec, "toolkit")["enabled"] == false {
		return nil
	}
	toolkitEnv := model.Slice(spec, "toolkit", "env")
	if v, ok := envValue(toolkitEnv, toolkitEnvAcceptUnprivileged); ok && strings.EqualFold(strings.TrimSpace(v), "false") {
		return nil
	}
	how := ""
	if v, ok := envValue(toolkitEnv, envDeviceListStrategy); ok && hardenedStrategy(v) {
		how = "toolkit env " + envDeviceListStrategy + "=" + v
	} else if v, ok := envValue(model.Slice(spec, "devicePlugin", "env"), envDeviceListStrategy); ok && hardenedStrategy(v) {
		how = "device plugin env " + envDeviceListStrategy + "=" + v
	} else if model.Bool(spec, "cdi", "enabled") {
		how = "cdi.enabled"
	}
	if how == "" {
		return nil
	}
	return []string{fmt.Sprintf("container toolkit is enabled with %s and does not set %s=false: an unprivileged pod with NVIDIA_VISIBLE_DEVICES=all (set in the pod or baked into the image) gets every GPU on the node without requesting one, past the device plugin and the GPU quota. Set toolkit.env %s=false",
		how, toolkitEnvAcceptUnprivileged, toolkitEnvAcceptUnprivileged)}
}

// hasGPURequest reports whether any container of the pod spec asks for a GPU.
func hasGPURequest(spec map[string]any, all []model.Resource, sc *scope) bool {
	for _, c := range model.Containers(spec) {
		if requestsGPUOrUnreadable(c, sc.gpuResources(all)) {
			return true
		}
	}
	return false
}

// checkNvidiaRuntimeNoGPU flags a workload that runs under the NVIDIA runtime
// class without requesting a GPU. The runtime injects the GPUs named by
// NVIDIA_VISIBLE_DEVICES (often all, from the image), and the scheduler never
// accounted for them.
func checkNvidiaRuntimeNoGPU(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok {
		return nil
	}
	handler := sc.nvidiaRuntime(spec, all)
	if handler == "" {
		return nil
	}
	name := model.Str(spec, "runtimeClassName")
	var rejected, without []string
	requested := false
	kinds := gpuNameKinds
	for _, c := range model.Containers(spec) {
		ok, names := sc.nvidiaRequest(res, spec, c, all)
		if len(model.Slice(c, "resources", "claims")) > 0 {
			kinds = slices.Concat(gpuNameKinds, draKinds)
		}
		if ok || sc.claimedGPU(res, spec, c, all) {
			requested = true
			continue
		}
		rejected = append(rejected, names...)
		if sc.mayGetGPUs(res, c, all) {
			without = append(without, cname(c))
		}
	}
	if !requested {
		msg := fmt.Sprintf("runtimeClassName %s (handler %s) starts the NVIDIA runtime but no container requests an NVIDIA GPU (a quantity above zero): the runtime can hand out GPUs the scheduler never assigned",
			name, handler)
		shown := sc.noteClaimStatus(sc.rejectedRequest(msg, rejected), msg, res, spec, model.Containers(spec), all)
		return []string{sc.absent(shown, kinds...)}
	}
	if len(without) == 0 {
		return nil
	}
	list := shortList(without)
	msg := fmt.Sprintf("runtimeClassName %s (handler %s) starts the NVIDIA runtime, and container %s requests no GPU but may be handed every GPU: it sets NVIDIA_VISIBLE_DEVICES or runs an image that may set it",
		name, handler, list)
	key := "containers without a GPU request under the NVIDIA runtime: " + list
	noted := slices.DeleteFunc(slices.Clone(model.Containers(spec)), func(c map[string]any) bool { return !slices.Contains(without, cname(c)) })
	msg = sc.noteClaimStatus(sc.key(msg, key), key, res, spec, noted, all)
	return []string{sc.severity(msg, "low")}
}

// mayGetGPUs says whether there is a reason to think the NVIDIA runtime gives a
// container GPUs: it sets the variable, or its image may. An ordinary
// sidecar does neither.
func (sc *scope) mayGetGPUs(res model.Resource, c map[string]any, all []model.Resource) bool {
	for _, e := range model.Slice(c, "env") {
		if model.Str(e, "name") == model.VisibleDevicesEnv && model.VisibleDevicesGPU(model.Str(e, "value")) {
			return true
		}
	}
	from, _, off := sc.referencedDevices(res, c, all)
	return from != "" || !off && nvidiaImage.MatchString(model.Str(c, "image"))
}

// queueNames returns the Kueue queue names the object, its pod template, or
// for a CronJob its job template, asks for. The label is what Kueue reads. The
// annotation is the legacy form of the same setting; it is still accepted here
// (confirm on lab cluster whether the Kueue version in use reads it).
func queueNames(res model.Resource) []string {
	var out []string
	for _, path := range [][]string{
		{"metadata"},
		{"spec", "template", "metadata"},
		{"spec", "jobTemplate", "metadata"},
		{"spec", "jobTemplate", "spec", "template", "metadata"},
	} {
		meta := model.Map(res, path...)
		for _, field := range []string{"labels", "annotations"} {
			if v, ok := model.Map(meta, field)[kueueQueueLabel].(string); ok && v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// queueSelectorMatches evaluates a Kubernetes label selector against labels.
func queueSelectorMatches(sel map[string]any, labels map[string]any) bool {
	for k, v := range model.Map(sel, "matchLabels") {
		if got, ok := labels[k]; !ok || fmt.Sprint(got) != fmt.Sprint(v) {
			return false
		}
	}
	for _, e := range model.Slice(sel, "matchExpressions") {
		key, op, vals := model.Str(e, "key"), model.Str(e, "operator"), model.Strings(e, "values")
		got, has := labels[key]
		gotS := fmt.Sprint(got)
		switch op {
		case "In":
			if !has || !hasString(vals, gotS) {
				return false
			}
		case "NotIn":
			if has && hasString(vals, gotS) {
				return false
			}
		case "Exists":
			if !has {
				return false
			}
		case "DoesNotExist":
			if has {
				return false
			}
		}
	}
	return true
}

// queueManaged judges the queue names of a workload. The label is chosen by
// the tenant, so a name counts only when it leads to something real:
//   - If LocalQueues were not collected the label is taken at its word (the
//     scan is marked incomplete for GPW-052 in that case).
//   - Otherwise a LocalQueue of that name must exist in the workload's namespace,
//     and if it points at a ClusterQueue that was collected, that queue's
//     namespaceSelector must match the namespace. A ClusterQueue or Namespace
//     object that is not in the data cannot be judged and does not block.
//
// A workload with no queue name of its own inherits the verdict of the nearest
// owner that has one, found by the verified controller chain (ownerReferences
// that match a collected object by uid, kind, name and namespace). Kueue puts
// the label on the Job, and the Pods the Job creates do not carry it (confirm
// on lab cluster: whether Kueue copies queue-name to Job pods in the version
// in use). A chain that cannot be verified gives no verdict.
//
// why is empty when managed, and otherwise says what was wrong.
func queueManaged(res model.Resource, all []model.Resource, sc *scope) (managed bool, why string) {
	if len(queueNames(res)) > 0 {
		return queueVerdict(res, all, sc)
	}
	for _, owner := range sc.owners.controllerChain(res) {
		if len(queueNames(owner)) > 0 {
			return queueVerdict(owner, all, sc)
		}
	}
	return false, ""
}

// queueVerdict judges the queue names of one object, see queueManaged.
func queueVerdict(res model.Resource, all []model.Resource, sc *scope) (managed bool, why string) {
	names := queueNames(res)
	if len(names) == 0 {
		return false, ""
	}
	if sc.notCollected[kindKueueLocal] {
		return true, ""
	}
	ns := res.Namespace()
	var reasons []string
	for _, name := range names {
		var lq model.Resource
		for _, r := range sc.ofKindIn(all, kindKueueLocal, ns) {
			if strings.HasPrefix(r.APIVersion(), kueueAPIGroup) && r.Name() == name {
				lq = r
				break
			}
		}
		if lq == nil {
			reasons = append(reasons, fmt.Sprintf("%s=%s names no LocalQueue in namespace %s", kueueQueueLabel, name, ns))
			continue
		}
		if cq := model.Str(lq, "spec", "clusterQueue"); cq != "" && !clusterQueueAdmits(cq, ns, sc.index(all)) {
			reasons = append(reasons, fmt.Sprintf("LocalQueue %s points at ClusterQueue %s, whose namespaceSelector does not match namespace %s", name, cq, ns))
			continue
		}
		return true, ""
	}
	return false, strings.Join(reasons, "; ")
}

// controllerChain returns the owners of res reached through controller
// ownerReferences, nearest first, as far as the chain can be verified: each
// owner must be a collected object that matches the reference on uid, kind and
// name, in the same namespace. It stops at the first reference that cannot be
// verified, at more than one controller, at a duplicate uid, and at a loop.
// A nil index has no chain.
func (ix *ownerIndex) controllerChain(res model.Resource) []model.Resource {
	if ix == nil {
		return nil
	}
	onChain := map[string]bool{}
	if uid := model.Str(res, "metadata", "uid"); uid != "" {
		if ix.dup[uid] {
			return nil
		}
		onChain[uid] = true
	}
	var out []model.Resource
	cur := res
	for depth := 0; depth < 8; depth++ {
		var ctrl []map[string]any
		refs, _ := model.Map(cur, "metadata")["ownerReferences"].([]any)
		for _, o := range refs {
			if ref, _ := o.(map[string]any); ref != nil {
				if isController, _ := ref["controller"].(bool); isController {
					ctrl = append(ctrl, ref)
				}
			}
		}
		if len(ctrl) != 1 {
			return out
		}
		uid, _ := ctrl[0]["uid"].(string)
		kind, _ := ctrl[0]["kind"].(string)
		name, _ := ctrl[0]["name"].(string)
		owner, ok := ix.byUID[uid]
		if !ok || ix.dup[uid] || onChain[uid] || owner.Kind() != kind || owner.Name() != name || owner.Namespace() != cur.Namespace() {
			return out
		}
		onChain[uid] = true
		out = append(out, owner)
		cur = owner
	}
	return out
}

// clusterQueueAdmits reports whether the named ClusterQueue accepts the
// namespace. A ClusterQueue or Namespace that was not collected cannot be
// judged and is taken to admit it. An absent selector matches nothing, as in
// Kueue.
func clusterQueueAdmits(name, ns string, ix *resIndex) bool {
	var cq model.Resource
	for _, r := range ix.byKindName[kindKueueCluster][name] {
		if strings.HasPrefix(r.APIVersion(), kueueAPIGroup) {
			cq = r
		}
	}
	nsObj := ix.nsObjectLast[ns]
	if cq == nil || nsObj == nil {
		return true
	}
	sel, ok := model.Map(cq, "spec")["namespaceSelector"].(map[string]any)
	if !ok {
		return false
	}
	return queueSelectorMatches(sel, model.Map(nsObj, "metadata", "labels"))
}

// clusterQueueAdmitsStrict is clusterQueueAdmits without the benefit of the
// doubt: both the ClusterQueue and the Namespace must have been collected.
func clusterQueueAdmitsStrict(name, ns string, ix *resIndex) bool {
	var haveCQ bool
	for _, r := range ix.byKindName[kindKueueCluster][name] {
		if strings.HasPrefix(r.APIVersion(), kueueAPIGroup) {
			haveCQ = true
		}
	}
	_, haveNS := ix.nsObject[ns]
	return haveCQ && haveNS && clusterQueueAdmits(name, ns, ix)
}

// unscopedQuotaLimits returns what the ResourceQuotas of a namespace cap, by
// spec.hard key. It is the one definition the quota rules (GPW-045, GPW-050,
// GPW-052) share: only spec.hard counts (status.hard is filled in by the
// cluster and says nothing about what is enforced), only quotas that apply to
// every pod (no scopes or scopeSelector), and only a value that parses as a
// quantity. Zero is a cap. With several quotas on one key the smallest wins.
func unscopedQuotaLimits(ns string, ix *resIndex) map[string]float64 {
	out := map[string]float64{}
	for _, q := range ix.byKindNS["ResourceQuota"][ns] {
		if quotaIsScoped(q) {
			continue
		}
		for key, val := range model.Map(q, "spec", "hard") {
			n, ok := model.ParseQuantity(val)
			if !ok {
				continue
			}
			if old, seen := out[key]; !seen || n < old {
				out[key] = n
			}
		}
	}
	return out
}

// hasGPUQuota reports whether a ResourceQuota of the namespace caps a GPU
// resource, by a requests.<gpu resource> key, the sole form Kubernetes
// enforces for extended resources. See unscopedQuotaLimits. A quota silences a
// finding, so only the platform's sharing configs add names here: a tenant
// could rename GPUs to cpu and turn any CPU quota into a GPU quota.
func hasGPUQuota(ns string, all []model.Resource, sc *scope) bool {
	names := sc.trustedResources(all)
	for key := range unscopedQuotaLimits(ns, sc.index(all)) {
		resource, ok := strings.CutPrefix(key, "requests.")
		if ok && isGPUResource(resource, names) && quotaCovers(key, resource) {
			return true
		}
	}
	return false
}

// kueueCapsResource reports whether Kueue limits a GPU resource in the
// namespace: a LocalQueue of the namespace points at a ClusterQueue that was
// collected, whose namespaceSelector matches the namespace and which has a
// nominalQuota for the resource. Anything missing from the data means no.
// This is a statement about the namespace; whether each workload actually
// carries a queue is GPW-052's question. A queue in a file limits nothing: the
// file does not show that Kueue runs, or that this queue is the one in use.
func kueueCapsResource(ns, resource string, all []model.Resource, sc *scope) bool {
	if !sc.fromCluster {
		return false
	}
	// Kueue only limits what goes through it. Every workload in the namespace
	// that asks for this resource must be queue-managed, or one unqueued pod
	// is enough to use GPUs without any cap.
	names := sc.gpuResources(all)
	ix := sc.index(all)
	for _, r := range ix.inNS[ns] {
		if sc.stopped() {
			return false
		}
		spec, ok := model.PodSpec(r)
		if !ok {
			continue
		}
		if sc.finished(r) {
			continue
		}
		asks := false
		for _, c := range model.Containers(spec) {
			for _, key := range model.ContainerGPUResourcesOrUnreadable(c, names) {
				if key == resource {
					asks = true
				}
			}
		}
		if asks {
			if managed, _ := queueManaged(r, all, sc); !managed {
				return false
			}
		}
	}
	for _, lq := range ix.byKindNS[kindKueueLocal][ns] {
		if !strings.HasPrefix(lq.APIVersion(), kueueAPIGroup) {
			continue
		}
		name := model.Str(lq, "spec", "clusterQueue")
		// Strict here: a ClusterQueue or Namespace that was not collected
		// cannot be shown to admit the namespace, so it gives no exemption.
		if name == "" || !clusterQueueAdmitsStrict(name, ns, ix) {
			continue
		}
		for _, cq := range ix.byKindName[kindKueueCluster][name] {
			if !strings.HasPrefix(cq.APIVersion(), kueueAPIGroup) {
				continue
			}
			// In a cohort a ClusterQueue can borrow unused quota from its
			// peers, so nominalQuota alone is not a cap. It counts only with
			// a borrowingLimit that parses.
			cohort := model.Str(cq, "spec", "cohort") != "" || model.Str(cq, "spec", "cohortName") != ""
			for _, rg := range model.Slice(cq, "spec", "resourceGroups") {
				for _, fl := range model.Slice(rg, "flavors") {
					for _, r := range model.Slice(fl, "resources") {
						if _, ok := model.ParseQuantity(r["nominalQuota"]); !ok || model.Str(r, "name") != resource {
							continue
						}
						if _, bounded := model.ParseQuantity(r["borrowingLimit"]); !cohort || bounded {
							return true
						}
					}
				}
			}
		}
	}
	return false
}

// kueueSelectsAll reports whether the key is present and selects everything:
// a label selector with no matchLabels and no matchExpressions. An absent or
// null selector matches nothing in Kueue and is not reported.
func kueueSelectsAll(spec map[string]any, key string) bool {
	sel, ok := spec[key].(map[string]any)
	if !ok {
		return false
	}
	return len(model.Map(sel, "matchLabels")) == 0 && len(model.Slice(sel, "matchExpressions")) == 0
}

// gpuLimitKinds can hold what limits the GPUs of a workload: a quota, or a
// queue, whose name can also come from an owner such as a Job.
var gpuLimitKinds = []string{"ResourceQuota", kindKueueLocal, kindKueueCluster, "Namespace",
	"Job", "ReplicaSet", "Deployment", "StatefulSet"}

// checkQueueBypass covers the Kueue and Volcano admission systems.
//
//   - A GPU workload in a tenant namespace that carries no queue label (Kueue)
//     or does not use the Volcano scheduler, in a namespace with no GPU
//     ResourceQuota, is outside both: nothing limits its GPUs.
//   - A Kueue ClusterQueue with an empty namespaceSelector accepts workloads
//     from every namespace (medium).
func checkQueueBypass(res model.Resource, all []model.Resource, sc *scope) []string {
	ix := sc.index(all)
	kueue, volcano := ix.kueue, ix.volcano
	if !kueue && !volcano {
		return nil
	}
	if res.Kind() == kindKueueCluster && strings.HasPrefix(res.APIVersion(), kueueAPIGroup) {
		if !kueueSelectsAll(model.Map(res, "spec"), "namespaceSelector") {
			return nil
		}
		msg := "ClusterQueue has an empty namespaceSelector ({}), which matches every namespace: any tenant can submit to it and use its quota"
		return []string{sc.severity(msg, "medium")}
	}
	spec, ok := model.PodSpec(res)
	if !ok || !sc.workload(res.Namespace()) || !hasGPURequest(spec, all, sc) {
		return nil
	}
	kueueOK, why := false, ""
	if kueue {
		kueueOK, why = queueManaged(res, all, sc)
	}
	managed := kueueOK || (volcano && model.Str(spec, "schedulerName") == volcanoScheduler)
	if managed && !sc.fromCluster {
		// Queues in files can add this finding but not remove it.
		if hasGPUQuota(res.Namespace(), all, sc) {
			return nil
		}
		return []string{fmt.Sprintf("GPU workload relies on a queue, and namespace %s has no GPU ResourceQuota. Files do not show that the queue is in force in the cluster. Add a GPU ResourceQuota, or check it with a live scan",
			res.Namespace())}
	}
	if managed || hasGPUQuota(res.Namespace(), all, sc) {
		return nil
	}
	var want []string
	if kueue {
		want = append(want, "valid label "+kueueQueueLabel)
	}
	if volcano {
		want = append(want, "schedulerName "+volcanoScheduler)
	}
	msg := fmt.Sprintf("GPU workload has no %s, and namespace %s has no GPU ResourceQuota: nothing in the queueing system limits its GPUs. Require the queue with an admission policy or add a GPU ResourceQuota",
		strings.Join(want, " or "), res.Namespace())
	if why != "" {
		msg += " (the queue label does not count: " + why + ")"
	}
	return []string{sc.absent(sc.key(msg, "no queue and no GPU quota"), gpuLimitKinds...)}
}
