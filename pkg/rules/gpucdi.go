// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Two more ways a pod can get a GPU without asking for one (GPW-009): a CDI
// device named in a pod annotation, and a claim that stands between a
// device-list mount and /dev/null.

package rules

import (
	"cmp"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	// cdiPrefix starts the annotations that NVIDIA's container runtime reads
	// devices from (AnnotationPrefix, CDI v1.0.1; the toolkit and the GPU
	// Operator keep it as their default). containerd and CRI-O read their own
	// CDI devices from container annotations, which a pod spec cannot set.
	cdiPrefix = "cdi.k8s.io/"
	// nriDomain is what the NRI plugin of NVIDIA's container toolkit reads from
	// pod annotations (v1.20.3, containerd/nri v0.12.5), for every namespace.
	nriDomain = "nvidia.cdi.k8s.io"
	// managementKind is the kind the NRI plugin keeps to the namespaces it is
	// given. It then injects nothing that the annotation names.
	managementKind = "management.nvidia.com/gpu"
)

// cdiGPUKinds are the CDI kinds of NVIDIA GPUs: of the toolkit (v1.20.3, with
// runtime.nvidia.com made at run time), of the GPU Operator's management spec,
// of the device plugin (v0.18.0) and of the DRA driver (v25.8.0).
var cdiGPUKinds = map[string]bool{
	"nvidia.com/gpu": true, managementKind: true, "runtime.nvidia.com/gpu": true,
	"k8s.device-plugin.nvidia.com/gpu": true,
	"k8s.gpu.nvidia.com/device":        true, "k8s.gpu.nvidia.com/claim": true,
}

var cdiIMEXKinds = map[string]bool{
	"nvidia.com/imex-channel": true, "k8s.device-plugin.nvidia.com/imex-channel": true,
}

// bareDevice matches the names NVIDIA's runtime takes without a kind. In cdi
// mode it puts its default kind, nvidia.com/gpu, in front (cdi.go, v1.20.3).
var bareDevice = regexp.MustCompile(`^(all|[0-9]+(:[0-9]+)?|(GPU|MIG)-.+)$`)

// everyGPU starts the name of a device that stands for all of them.
const everyGPU = "every GPU on the node"

// deviceList is shortList with every GPU first, so that a long list cannot
// push it out of the message.
func deviceList(devices []string) string {
	slices.Sort(devices)
	devices = slices.Compact(devices)
	slices.SortStableFunc(devices, func(a, b string) int {
		return cmp.Compare(boolToInt(strings.HasPrefix(b, everyGPU)), boolToInt(strings.HasPrefix(a, everyGPU)))
	})
	if len(devices) > maxPlaces {
		return fmt.Sprintf("%s and %d more", strings.Join(devices[:maxPlaces], ", "), len(devices)-maxPlaces)
	}
	return strings.Join(devices, ", ")
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// cdiDevices sorts the device names of an annotation value into what they are.
// unknown says that a name is not one of an NVIDIA GPU or IMEX channel. bare
// says that NVIDIA's runtime reads the value, so a name without a kind counts.
func cdiDevices(value string, bare bool) (devices []string, unknown bool) {
	// Both runtimes split on the comma and take each name as written.
	for _, d := range strings.Split(value, ",") {
		kind, name, _ := strings.Cut(d, "=")
		switch {
		case bare && bareDevice.MatchString(d):
			read := " (read as nvidia.com/gpu=" + printable(d) + " in cdi mode)"
			if d == "all" {
				devices = append(devices, everyGPU+" (CDI device all, read as nvidia.com/gpu=all in cdi mode)")
				continue
			}
			devices = append(devices, "CDI device "+printable(d)+read)
		case name == "" || !cdiGPUKinds[kind] && !cdiIMEXKinds[kind]:
			unknown = true
		case !model.VisibleDevicesGPU(name):
		case cdiIMEXKinds[kind]:
			devices = append(devices, "IMEX channel "+printable(name))
		case name == "all":
			devices = append(devices, everyGPU+" (CDI device "+printable(d)+")")
		default:
			devices = append(devices, "CDI device "+printable(d))
		}
	}
	return devices, unknown
}

// cdiAnnotations reports the pod annotations that name a GPU for a runtime to
// inject. They are medium: a GPU is given only on nodes set up to act on them,
// which the scan cannot see. A GPU request does not excuse them: the annotation names its own
// devices. The device plugin's cdi-annotations strategy writes these on the
// container it starts, never on the pod, so here they are the pod author's.
func (sc *scope) cdiAnnotations(res model.Resource, spec map[string]any) []string {
	raw := templateMeta(res)["annotations"]
	annotations, ok := raw.(map[string]any)
	if !ok {
		if raw != nil {
			sc.notJudged(unreadCDI)
		}
		return nil
	}
	read := map[string]bool{}
	for key := range annotations {
		if strings.HasPrefix(key, cdiPrefix) {
			read[key] = false
		}
	}
	// The NRI plugin takes one key per container, the most specific one.
	for _, c := range model.Containers(spec) {
		for _, key := range []string{nriDomain + "/container." + model.Str(c, "name"), nriDomain + "/pod", nriDomain} {
			if _, ok := annotations[key]; ok {
				read[key] = true
				break
			}
		}
	}
	keys := make([]string, 0, len(read))
	for key := range read {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	var out []string
	for _, key := range keys {
		value, ok := annotations[key].(string)
		nri := read[key]
		if !ok || nri && strings.Contains(value, managementKind) {
			sc.notJudged(unreadCDI)
			continue
		}
		devices, unknown := cdiDevices(value, !nri)
		if unknown {
			sc.notJudged(unreadCDI)
		}
		if len(devices) == 0 {
			continue
		}
		who := "containerd and CRI-O do not inject it themselves. NVIDIA's container runtime in cdi mode does where the annotation reaches it: CRI-O passes pod annotations on, containerd only with pod_annotations set"
		if nri {
			who = "the NRI plugin of NVIDIA's container toolkit injects it where it runs (cdi.nriPluginEnabled, off by default)"
		}
		msg := fmt.Sprintf("pod annotation %s asks for %s past the scheduler and the GPU quota: %s",
			printable(key), deviceList(devices), who)
		out = append(out, sc.severity(msg, "medium"))
	}
	return out
}

// mountSource is a path on the node that a volume mounts. through says how a
// claim leads there, and is empty for a hostPath volume.
type mountSource struct{ path, through string }

// mountSources follows the volume of a pod to the node paths it can be. A
// claim or PersistentVolume that is not in the input is not judged.
func (sc *scope) mountSources(res model.Resource, spec map[string]any, volume string, all []model.Resource) []mountSource {
	// The claims of a StatefulSet template are named <template>-<set>-<ordinal>,
	// and take the place of a volume of the same name.
	// Every template of the name is followed: the controller keeps the last one.
	if res.Kind() == "StatefulSet" {
		var out []mountSource
		templated := false
		for _, t := range model.Slice(res, "spec", "volumeClaimTemplates") {
			if model.Str(t, "metadata", "name") != volume {
				continue
			}
			prefix := volume + "-" + res.Name() + "-"
			templated = true
			out = append(out, sc.templateSources(res, model.Str(t, "spec", "volumeName"), func(claim string) bool {
				ordinal, ok := strings.CutPrefix(claim, prefix)
				return ok && ordinal != "" && strings.Trim(ordinal, "0123456789") == ""
			}, all)...)
		}
		if templated {
			return out
		}
	}
	var out []mountSource
	for _, v := range model.Slice(spec, "volumes") {
		if model.Str(v, "name") != volume {
			continue
		}
		if p := model.Str(v, "hostPath", "path"); p != "" {
			out = append(out, mountSource{path: path.Clean(p)})
		}
		if claim := model.Map(v, "persistentVolumeClaim"); claim != nil {
			name := model.Str(claim, "claimName")
			out = append(out, sc.claimSources(res.Namespace(), func(n string) bool { return n == name }, all)...)
		}
		if template := model.Map(v, "ephemeral", "volumeClaimTemplate"); template != nil {
			// Only a pod has a name to tell which claim was made for it.
			made := res.Name() + "-" + volume
			out = append(out, sc.templateSources(res, model.Str(template, "spec", "volumeName"), func(n string) bool {
				return res.Kind() == "Pod" && n == made
			}, all)...)
		}
	}
	return out
}

// templateSources is for a claim template: it names its PersistentVolume, or
// the claims already made from it do.
func (sc *scope) templateSources(res model.Resource, volumeName string, made func(string) bool, all []model.Resource) []mountSource {
	if volumeName != "" {
		return sc.volumeSources("a claim template", volumeName, all)
	}
	return sc.claimSources(res.Namespace(), made, all)
}

func (sc *scope) claimSources(ns string, wanted func(string) bool, all []model.Resource) []mountSource {
	var out []mountSource
	found := false
	for _, pvc := range sc.ofKindIn(all, "PersistentVolumeClaim", ns) {
		if !wanted(pvc.Name()) {
			continue
		}
		found = true
		through := "claim " + printable(pvc.Name())
		if name := model.Str(pvc, "spec", "volumeName"); name != "" {
			out = append(out, sc.volumeSources(through, name, all)...)
			continue
		}
		// A volume can name the claim it is kept for before the claim names it.
		bound := false
		for _, pv := range sc.ofKind(all, kindPersistentVolume) {
			ref := model.Map(pv, "spec", "claimRef")
			if model.Str(ref, "name") == pvc.Name() && model.Str(ref, "namespace") == ns {
				bound = true
				out = append(out, sc.volumeSources(through, pv.Name(), all)...)
			}
		}
		if !bound {
			sc.notJudged(unreadClaim)
		}
	}
	if !found {
		sc.notJudged(unreadClaim)
	}
	return out
}

// volumeSources reads the host path of a PersistentVolume. The kubelet takes
// only a directory or a block device as a local volume, and the other kinds
// mount a directory, so none of them puts /dev/null at a path.
func (sc *scope) volumeSources(through, name string, all []model.Resource) []mountSource {
	volumes := sc.index(all).byKindName[kindPersistentVolume][name]
	if len(volumes) == 0 {
		sc.notJudged(unreadClaim)
	}
	var out []mountSource
	for _, pv := range volumes {
		if model.Map(pv, "spec") == nil {
			sc.notJudged(unreadClaim)
			continue
		}
		if p := model.Str(pv, "spec", "hostPath", "path"); p != "" {
			out = append(out, mountSource{path.Clean(p),
				fmt.Sprintf("%s, whose PersistentVolume %s is host path %s,", through, printable(name), printable(path.Clean(p)))})
		}
	}
	return out
}
