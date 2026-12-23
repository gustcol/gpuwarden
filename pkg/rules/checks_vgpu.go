// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Facts behind GPW-062 and GPW-065. Sources:
// HAMi device plugin (pkg/device-plugin/nvidiadevice/nvinternal/plugin/
// server.go): it leaves out the /etc/ld.so.preload mount, which loads
// HAMi-core, when the container spec sets CUDA_DISABLE_CONTROL to a value
// strconv.ParseBool reads as true. Volcano vGPU device plugin
// (pkg/plugin/server.go): it leaves the mount out when the name is there,
// whatever the value. HAMi-core: GPU_CORE_UTILIZATION_POLICY=disable turns the
// compute limit off, and limits of 0 and 100 are never enforced.
// https://project-hami.io/docs/troubleshooting
// KAI Scheduler docs/gpu-sharing/README.md: NonMemoryEnforced, the default,
// does not enforce the share. Resource and annotation names are the chart
// defaults; confirm on lab cluster.
//
// HAMi-core (src/multiprocess/multiprocess_memory_limit.c) takes
// CUDA_DEVICE_MEMORY_LIMIT_<n> before CUDA_DEVICE_MEMORY_LIMIT and
// CUDA_DEVICE_SM_LIMIT_<n> before CUDA_DEVICE_SM_LIMIT. The plugins set the
// first and the last of these four, and what the container spec says wins over
// them. HAMi 2.11 and later also write those two to /overrideEnv, which HAMi-core loads over the environment, unless the pod
// asks for hami.io/limit-delivery=env (nvinternal/plugin/limits.go).
const (
	envCUDADisableControl = "CUDA_DISABLE_CONTROL"
	envCoreUtilization    = "GPU_CORE_UTILIZATION_POLICY"
	hamiGPUCount          = "nvidia.com/gpu"
	hamiNodeAnnotation    = "hami.io/node-nvidia-register"
	kaiScheduler          = "kai-scheduler"
	hamiLimitDelivery     = "hami.io/limit-delivery"
	preload               = "/etc/ld.so.preload"
	overrideEnv           = "/overrideEnv"
)

var limitVariable = regexp.MustCompile(`^CUDA_DEVICE_(MEMORY|SM)_LIMIT(_[0-9]+)?$`)

// vgpuProduct names the resources of one software GPU sharing layer.
type vgpuProduct struct {
	name, modeAnnotation string
	// memory, percent and cores are the share a container asks for. count is
	// set where the count resource belongs to the product alone.
	count, memory, percent, cores string
}

var (
	hami = vgpuProduct{name: "HAMi", modeAnnotation: "nvidia.com/vgpu-mode",
		memory: "nvidia.com/gpumem", percent: "nvidia.com/gpumem-percentage", cores: "nvidia.com/gpucores"}
	volcanoVGPU = vgpuProduct{name: "Volcano vGPU", modeAnnotation: "volcano.sh/vgpu-mode",
		count: "volcano.sh/vgpu-number", memory: "volcano.sh/vgpu-memory", cores: "volcano.sh/vgpu-cores"}
	vgpuProducts = []vgpuProduct{hami, volcanoVGPU}
)

// asked returns what a container asks of a resource, limits before requests.
func asked(c map[string]any, name string) (any, bool) {
	if name == "" {
		return nil, false
	}
	for _, list := range []string{"limits", "requests"} {
		if v, ok := model.Map(c, "resources", list)[name]; ok {
			return v, true
		}
	}
	return nil, false
}

// asksFor reports a quantity above zero, or one that cannot be read.
func asksFor(c map[string]any, name string) bool {
	v, ok := asked(c, name)
	return ok && model.QuantityPositiveOrUnreadable(v)
}

// partOfGPU reports a percentage between 1 and 99.
func partOfGPU(c map[string]any, name string) bool {
	v, ok := asked(c, name)
	if !ok {
		return false
	}
	n, ok := model.ParseQuantity(v)
	return ok && n > 0 && n < 100
}

// uses reports that the container asks for anything of the product.
func (p vgpuProduct) uses(c map[string]any) bool {
	return slices.ContainsFunc([]string{p.count, p.memory, p.percent, p.cores}, func(r string) bool { return asksFor(c, r) })
}

// shares reports that the container asks for less than a whole GPU.
func (p vgpuProduct) shares(c map[string]any) bool {
	return asksFor(c, p.memory) || partOfGPU(c, p.percent) || partOfGPU(c, p.cores)
}

// migMode reports a pod that asked for MIG instances, which the hardware
// limits. The pod's annotation is enough for HAMi: its scheduler skips every
// card whose operating mode the annotation does not name
// (pkg/device/nvidia/device.go, checkType; the same since v2.5.0).
func (p vgpuProduct) migMode(res model.Resource) bool {
	return podAnnotations(res)[p.modeAnnotation] == "mig"
}

func hamiInstalled(all []model.Resource, sc *scope) bool {
	for _, n := range sc.ofKind(all, "Node") {
		if _, ok := model.Map(n, "metadata", "annotations")[hamiNodeAnnotation]; ok {
			return true
		}
	}
	return false
}

// checkVGPULimitsOff (GPW-062) flags a tenant container that switches off the
// limits of HAMi or Volcano vGPU from its own spec. A value taken from a
// ConfigMap or a field reference is not judged, except where only the name
// counts (Volcano and CUDA_DISABLE_CONTROL).
func checkVGPULimitsOff(res model.Resource, all []model.Resource, sc *scope) []string {
	spec, ok := model.PodSpec(res)
	if !ok || !sc.workload(res.Namespace()) {
		return nil
	}
	var out []string
	for _, c := range model.Containers(spec) {
		named, on, noCores := false, false, false
		for _, e := range model.Slice(c, "env") {
			switch model.Str(e, "name") {
			case envCUDADisableControl:
				named = true
				if b, err := strconv.ParseBool(model.Str(e, "value")); err == nil && b {
					on = true
				}
			case envCoreUtilization:
				// HAMi-core takes these two spellings only.
				p := model.Str(e, "value")
				noCores = p == "disable" || p == "DISABLE"
			}
		}
		add := func(setting, msg string) {
			out = append(out, sc.key(msg, "container "+cname(c)+" "+setting))
		}
		for _, p := range vgpuProducts {
			if !p.uses(c) || p.migMode(res) {
				continue
			}
			switch {
			case p.name == volcanoVGPU.name && named:
				add(p.name+" "+envCUDADisableControl, fmt.Sprintf("container %s sets %s: the Volcano vGPU device plugin then does not load HAMi-core, whatever its value, so the GPU memory and core limits are off",
					cname(c), envCUDADisableControl))
			case on:
				add(p.name+" "+envCUDADisableControl, fmt.Sprintf("container %s sets %s to true: HAMi then does not load HAMi-core, so the GPU memory and core limits are off",
					cname(c), envCUDADisableControl))
			case noCores && partOfGPU(c, p.cores):
				add(p.name+" "+envCoreUtilization, sc.severity(fmt.Sprintf("container %s asks for a share of GPU cores (%s) and sets %s=disable, so HAMi-core does not enforce it. %s also writes this variable when the platform turns the core limit off for everyone",
					cname(c), p.cores, envCoreUtilization, p.name), "medium"))
			}
		}
		out = append(out, ownLimits(res, c, all, sc)...)
		// HAMi serves nvidia.com/gpu too, the name the NVIDIA device plugin
		// uses, so the request alone does not show HAMi: a node has to.
		if on && !hami.uses(c) && !volcanoVGPU.uses(c) && !hami.migMode(res) && asksFor(c, hamiGPUCount) && hamiInstalled(all, sc) {
			add(envCUDADisableControl+" on "+hamiGPUCount, sc.severity(fmt.Sprintf("container %s sets %s to true on a cluster with HAMi, so its limits are off. The request names no memory or core share, so it may hold a whole GPU",
				cname(c), envCUDADisableControl), "medium"))
		}
	}
	for _, m := range out {
		sc.affects(m, res.Namespace())
	}
	return out
}

// switchNames are the variables that turn the limits of HAMi-core off.
var switchNames = []string{envCUDADisableControl, envCoreUtilization, "CUDA_DEVICE_MEMORY_LIMIT", "CUDA_DEVICE_SM_LIMIT"}

// VGPUNotes lists the vGPU containers that take variables from somewhere the
// scan does not read, so GPW-062 cannot say what they switch off. ConfigMaps
// are not collected for this, and a Secret is never read.
func VGPUNotes(rs []Rule, resources []model.Resource, o Options) []Skip {
	id := o.noteRule(rs, "vgpu-limits-off")
	if id == "" {
		return nil
	}
	sc := newScope(resources, o)
	var places []string
	o.tenantPods(resources, func(res model.Resource, spec map[string]any, place string) {
		for _, c := range model.Containers(spec) {
			if unreadSwitch(res, c, resources, sc) {
				places = append(places, place+" container "+cname(c))
			}
		}
	})
	if len(places) == 0 {
		return nil
	}
	sort.Strings(places)
	return []Skip{{RuleID: id, Reason: SkipNotJudged, Partial: true, Detail: fmt.Sprintf(
		"vGPU limit switches not judged (%s): variables come from envFrom or a reference, which is not read", shortList(slices.Compact(places)))}}
}

func unreadSwitch(res model.Resource, c map[string]any, all []model.Resource, sc *scope) bool {
	onHAMi := hami.uses(c) && !hami.migMode(res)
	onVolcano := volcanoVGPU.uses(c) && !volcanoVGPU.migMode(res)
	if !onHAMi && !onVolcano {
		onHAMi = asksFor(c, hamiGPUCount) && !hami.migMode(res) && hamiInstalled(all, sc)
		if !onHAMi {
			return false
		}
	}
	for _, from := range model.Slice(c, "envFrom") {
		prefix := model.Str(from, "prefix")
		if slices.ContainsFunc(switchNames, func(n string) bool { return strings.HasPrefix(n, prefix) }) {
			return true
		}
	}
	// Volcano counts the name alone, so only HAMi's switch needs the value.
	if e := envEntry(c, envCUDADisableControl); onHAMi && e != nil && !literal(e) {
		return true
	}
	e := envEntry(c, envCoreUtilization)
	return e != nil && !literal(e) && (partOfGPU(c, hami.cores) || partOfGPU(c, volcanoVGPU.cores))
}

// literal reports a variable whose value is written in the spec as it is.
func literal(e map[string]any) bool {
	return model.Map(e, "valueFrom") == nil && !strings.Contains(model.Str(e, "value"), "$(")
}

// ownLimits flags a container that writes HAMi-core's limit variables itself,
// or mounts over the file that loads HAMi-core.
func ownLimits(res model.Resource, c map[string]any, all []model.Resource, sc *scope) []string {
	var products []vgpuProduct
	for _, p := range vgpuProducts {
		if p.uses(c) && !p.migMode(res) {
			products = append(products, p)
		}
	}
	if len(products) == 0 && asksFor(c, hamiGPUCount) && !hami.migMode(res) && hamiInstalled(all, sc) {
		products = []vgpuProduct{hami}
	}
	if len(products) == 0 {
		return nil
	}
	// HAMi-core reads these in place of the plugin's limit. HAMi 2.11 writes
	// the replaced ones to /overrideEnv again, never an indexed core limit.
	var replaced, kept, unused []string
	for _, e := range model.Slice(c, "env") {
		name := model.Str(e, "name")
		m := limitVariable.FindStringSubmatch(name)
		switch {
		case m == nil:
		case m[1] == "SM" && m[2] != "":
			kept = append(kept, name)
		case (m[1] == "MEMORY") == (m[2] != ""):
			replaced = append(replaced, name)
		default:
			unused = append(unused, name)
		}
	}
	list := func(names []string) string {
		slices.Sort(names)
		return shortList(slices.Compact(names))
	}
	onHAMi := products[0].name == hami.name
	var out []string
	add := func(setting, msg string) {
		out = append(out, sc.key(msg, "container "+cname(c)+" "+setting))
	}
	own := func(setting string, names []string, then string) {
		add(setting, fmt.Sprintf("container %s writes its own %s limit (%s). HAMi-core takes it in place of the one the device plugin set, so the pod chooses the limit%s",
			cname(c), products[0].name, list(names), then))
	}
	if len(replaced) > 0 {
		then := ""
		if onHAMi {
			switch podAnnotations(res)[hamiLimitDelivery] {
			case "env":
				then = ". The pod sets " + hamiLimitDelivery + "=env, so HAMi 2.11 and later keep its value"
			case "file":
				then = ". HAMi 2.11 and later replace it from /overrideEnv, as the pod asks for file delivery"
			default:
				then = ". HAMi 2.11 and later replace it from /overrideEnv, unless the pod sets " + hamiLimitDelivery +
					"=env or the cluster is set to limitDelivery: env, which the scan does not read"
			}
		}
		own("own limit variable", replaced, then)
	}
	if len(kept) > 0 {
		then := ""
		if onHAMi {
			then = ". HAMi does not write this name to /overrideEnv, so it stays on every release"
		}
		own("own indexed core limit", kept, then)
	}
	if len(unused) > 0 {
		add("unindexed memory limit", sc.severity(fmt.Sprintf("container %s sets %s. The device plugin sets CUDA_DEVICE_MEMORY_LIMIT_<n>, which HAMi-core takes first, so this changes a limit only where that one is missing",
			cname(c), list(unused)), "medium"))
	}
	for _, m := range model.Slice(c, "volumeMounts") {
		switch at := path.Clean("/" + model.Str(m, "mountPath")); {
		case at == preload:
			add("mount over "+preload, fmt.Sprintf("container %s mounts a volume at %s, where the %s device plugin puts the file that loads HAMi-core, so it can start without its limits (not tried on a node)",
				cname(c), preload, products[0].name))
		case at == overrideEnv && onHAMi:
			add("mount over "+overrideEnv, fmt.Sprintf("container %s mounts a volume at %s, where HAMi 2.11 and later put the limits HAMi-core loads, so the pod can supply its own (not tried on a node)",
				cname(c), overrideEnv))
		}
	}
	return out
}

// kaiShare reports a pod that asks KAI Scheduler for part of a GPU, and the
// container that gets it. The annotations count only with the KAI scheduler
// name: without it nothing reads them. nvfractions is set for the annotations
// that name the container in their key (docs/gpu-sharing/README.md). A name
// that no container of the pod has is passed over.
func kaiShare(res model.Resource, spec map[string]any) (container string, nvfractions, ok bool) {
	if model.Str(spec, "schedulerName") != kaiScheduler {
		return "", false, false
	}
	has := map[string]bool{}
	for _, c := range model.Containers(spec) {
		has[model.Str(c, "name")] = true
	}
	ann := podAnnotations(res)
	var named []string
	for key, v := range ann {
		rest, found := strings.CutPrefix(key, "nvidia.com/container.")
		if !found {
			continue
		}
		for _, suffix := range []string{".gpu-memory.request", ".gpu-memory.limit"} {
			if name, isMemory := strings.CutSuffix(rest, suffix); isMemory && model.QuantityPositive(v) {
				nvfractions = true
				if has[name] {
					named = append(named, name)
				}
			}
		}
	}
	text, _ := ann["gpu-fraction"].(string)
	fraction, errFraction := strconv.ParseFloat(text, 64)
	text, _ = ann["gpu-memory"].(string)
	memory, errMemory := strconv.Atoi(text)
	legacy := (errFraction == nil && fraction > 0 && fraction < 1) || (errMemory == nil && memory > 0)
	containers := model.Slice(spec, "containers")
	if (!nvfractions && !legacy) || len(containers) == 0 {
		return "", false, false
	}
	if len(named) > 0 {
		return slices.Min(named), nvfractions, true
	}
	if name, set := ann["gpu-fraction-container-name"].(string); set && has[name] {
		return name, nvfractions, true
	}
	return model.Str(containers[0], "name"), nvfractions, true
}

// sharesAsked lists the GPU shares a workload asks for: product name to the
// first container that does. An ended pod holds nothing.
func sharesAsked(res model.Resource, sc *scope) map[string]string {
	spec, ok := model.PodSpec(res)
	if !ok || sc.finished(res) {
		return nil
	}
	out := map[string]string{}
	containers := model.Containers(spec)
	for _, p := range vgpuProducts {
		for _, c := range containers {
			if p.shares(c) && !p.migMode(res) {
				out[p.name] = cname(c)
				break
			}
		}
	}
	if name, _, ok := kaiShare(res, spec); ok {
		out["KAI Scheduler"] = name
	}
	return out
}

// checkSharedFractions (GPW-065) flags GPU shares while two or more tenant
// namespaces ask the same product for them.
func checkSharedFractions(res model.Resource, all []model.Resource, sc *scope) []string {
	ns := res.Namespace()
	if !sc.workload(ns) {
		return nil
	}
	mine := sharesAsked(res, sc)
	if len(mine) == 0 {
		return nil
	}
	if sc.fractions == nil {
		sc.fractions = map[string][]string{}
		for _, r := range all {
			if !sc.workload(r.Namespace()) {
				continue
			}
			for product := range sharesAsked(r, sc) {
				if !slices.Contains(sc.fractions[product], r.Namespace()) {
					sc.fractions[product] = append(sc.fractions[product], r.Namespace())
				}
			}
		}
		for _, list := range sc.fractions {
			slices.Sort(list)
		}
	}
	var out []string
	for _, product := range []string{hami.name, volcanoVGPU.name, "KAI Scheduler"} {
		tenants := sc.fractions[product]
		container, asks := mine[product]
		if !asks || sc.tenantCount(tenants) < 2 {
			continue
		}
		limit := "HAMi-core enforces the limit inside the container, which protects against overuse, not against a hostile tenant"
		if product == "KAI Scheduler" {
			limit = "KAI does not enforce the share in its default mode (NonMemoryEnforced), and the scan does not read the mode"
			spec, _ := model.PodSpec(res)
			if _, nvfractions, _ := kaiShare(res, spec); nvfractions {
				limit = "KAI enforces NvFractions limits only where the gpu-fractioning runtime is set up, which the scan does not read"
			}
		}
		// The tenant list changes with the cluster, so it comes last.
		msg := fmt.Sprintf("container %s asks %s for part of a GPU. %s. Tenant namespaces that do the same, and can share its card: %s",
			container, product, limit, shortList(slices.Clone(tenants)))
		out = append(out, sc.affects(sc.key(msg, product+" share"), ns))
	}
	return out
}
