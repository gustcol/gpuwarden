// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Where NVIDIA_VISIBLE_DEVICES can come from besides a literal value in the
// pod spec, and the other ways a container asks for GPUs.

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// nvidiaImage matches images that commonly set NVIDIA_VISIBLE_DEVICES=all
// themselves.
var nvidiaImage = regexp.MustCompile(`(^|[^a-z])cuda([^a-z]|$)|(^|/)nvidia/`)

var annotationOrLabel = regexp.MustCompile(`^metadata\.(annotations|labels)\['(.*)'\]$`)

func templateMeta(res model.Resource) map[string]any {
	switch res.Kind() {
	case "Pod":
		return model.Map(res, "metadata")
	case "CronJob":
		return model.Map(res, "spec", "jobTemplate", "spec", "template", "metadata")
	}
	return model.Map(res, "spec", "template", "metadata")
}

// configValue reads one key of a ConfigMap of a namespace. found says that the
// ConfigMap is in the input, has that it holds the key. With the same object
// twice, a value that asks for a GPU wins.
func (sc *scope) configValue(ns, name, key string, all []model.Resource) (value string, found, has bool) {
	for _, cm := range sc.ofKindIn(all, "ConfigMap", ns) {
		if cm.Name() != name {
			continue
		}
		found = true
		if v, ok := model.Map(cm, "data")[key].(string); ok && !model.VisibleDevicesGPU(value) {
			value, has = v, true
		}
	}
	return value, found, has
}

// referencedDevices resolves NVIDIA_VISIBLE_DEVICES of a container when it is
// not written out: from is where a value that asks for GPUs comes from, and
// unread says that it may come from somewhere that cannot be read. off is true
// when the value is known to ask for no GPU. Kubernetes applies envFrom first,
// in order, then env; a later entry wins, but an optional reference to
// something that is missing is skipped, which leaves what came before. Secrets
// are never read, and no ConfigMap content goes into a message.
func (sc *scope) referencedDevices(res model.Resource, c map[string]any, all []model.Resource) (from string, unread, off bool) {
	ns := res.Namespace()
	env := model.Slice(c, "env")
	for i := len(env) - 1; i >= 0; i-- {
		if model.Str(env[i], "name") != model.VisibleDevicesEnv {
			continue
		}
		source := model.Map(env[i], "valueFrom")
		if source == nil {
			return "", unread, !unread && !model.VisibleDevicesGPU(model.Str(env[i], "value"))
		}
		if ref := model.Map(source, "secretKeyRef"); ref != nil {
			unread = true
			if model.Bool(ref, "optional") {
				continue
			}
			return "", true, false
		}
		if ref := model.Map(source, "configMapKeyRef"); ref != nil {
			name, key := model.Str(ref, "name"), model.Str(ref, "key")
			value, found, has := sc.configValue(ns, name, key, all)
			optional := model.Bool(ref, "optional")
			switch {
			case has && model.VisibleDevicesGPU(value):
				return fmt.Sprintf("key %s of ConfigMap %s", key, name), unread, false
			case has || found && !optional:
				// Without the key the pod does not start.
				return "", unread, !unread
			case !optional:
				return "", true, false
			}
			unread = unread || !found && !sc.configMapsKnown
			continue
		}
		field := model.Str(source, "fieldRef", "fieldPath")
		meta := templateMeta(res)
		var value string
		switch m := annotationOrLabel.FindStringSubmatch(field); {
		case m != nil:
			value, _ = model.Map(meta, m[1])[m[2]].(string)
		case field == "metadata.namespace":
			value = ns
		case field == "metadata.name" && res.Kind() == "Pod":
			value = res.Name()
		default:
			return "", true, false
		}
		if model.VisibleDevicesGPU(value) {
			return field + " of the pod", unread, false
		}
		return "", unread, !unread
	}
	skipped := unread
	for _, src := range model.Slice(c, "envFrom") {
		key, ok := strings.CutPrefix(model.VisibleDevicesEnv, model.Str(src, "prefix"))
		if !ok || key == "" {
			continue
		}
		if model.Map(src, "secretRef") != nil {
			unread = true
			continue
		}
		ref := model.Map(src, "configMapRef")
		if ref == nil {
			continue
		}
		name := model.Str(ref, "name")
		value, found, has := sc.configValue(ns, name, key, all)
		switch {
		case !found:
			unread = unread || !(sc.configMapsKnown && model.Bool(ref, "optional"))
		case has && model.VisibleDevicesGPU(value):
			from, unread, off = fmt.Sprintf("key %s of ConfigMap %s", key, name), false, false
		case has:
			from, unread, off = "", false, true
		}
	}
	return from, unread || skipped, off && !skipped
}

// nvidiaSigns says whether something besides the variable points at the NVIDIA
// runtime. Without it an envFrom Secret, which most pods that have one use for
// something else, is not worth a note.
func (sc *scope) nvidiaSigns(spec, c map[string]any, all []model.Resource) bool {
	if nvidiaImage.MatchString(model.Str(c, "image")) || sc.nvidiaRuntime(spec, all) != "" {
		return true
	}
	byNode, _ := sc.allocatable(all)
	for name := range byNode[model.Str(spec, "nodeName")] {
		if model.NvidiaGPUName(name) {
			return true
		}
	}
	return false
}

// nvidiaRuntime returns the handler of the pod's runtime class when it is
// NVIDIA's, else "".
func (sc *scope) nvidiaRuntime(spec map[string]any, all []model.Resource) string {
	name := model.Str(spec, "runtimeClassName")
	if name == "" {
		return ""
	}
	for _, rc := range sc.index(all).byKindName["RuntimeClass"][name] {
		handler := model.Str(rc, "handler")
		if strings.HasPrefix(strings.ToLower(handler), runtimeHandlerPrefix) {
			return handler
		}
	}
	return ""
}

// deviceListMounts reports the volume mounts of a container that ask NVIDIA's
// container toolkit for devices. A GPU request does not excuse them: the
// toolkit takes the mounts over NVIDIA_VISIBLE_DEVICES, and the device plugin
// adds its own at the runtime, never in the pod spec.
//
// A mount with a subPath comes from a kubelet directory and an emptyDir or
// ConfigMap from its own, so neither has /dev/null as its source. Any other
// host path can be a link to it, which containerd and CRI-O resolve. A claim
// leads to the host path of its PersistentVolume, see mountSources.
func (sc *scope) deviceListMounts(res model.Resource, spec, container map[string]any, all []model.Resource) []string {
	var out []string
	for _, m := range model.Slice(container, "volumeMounts") {
		if model.Str(m, "subPath") != "" || model.Str(m, "subPathExpr") != "" {
			continue
		}
		// The kubelet makes a relative mountPath absolute.
		target := path.Clean("/" + model.Str(m, "mountPath"))
		// A plain prefix, as in the toolkit: no separator is needed.
		rest, under := strings.CutPrefix(target, deviceListRoot)
		device := strings.Trim(rest, "/")
		if !under || device == "" {
			continue
		}
		what := "device " + device
		if device == "all" {
			what = "every GPU on the node"
		} else if d, ok := strings.CutPrefix(device, "cdi/"); ok {
			what = "CDI device " + d
		} else if d, ok := strings.CutPrefix(device, "imex/"); ok {
			what = "IMEX channel " + d
		}
		name := model.Str(container, "name")
		for _, source := range sc.mountSources(res, spec, model.Str(m, "name"), all) {
			from := source.through
			if source.path == "/dev/null" {
				if from == "" {
					from = "/dev/null"
				}
				out = append(out, fmt.Sprintf("container %s mounts %s at %s: where NVIDIA's container toolkit accepts device lists from volume mounts, this gives it %s past the scheduler and the GPU quota",
					name, from, target, what))
				continue
			}
			if from == "" {
				from = "host path " + source.path
			}
			out = append(out, fmt.Sprintf("container %s mounts %s at %s: if that path is a link to /dev/null on the node, NVIDIA's container toolkit reads this as a request for %s where it accepts volume mounts",
				name, from, target, what))
		}
	}
	// Claim templates of one name can give the same message twice.
	slices.Sort(out)
	return slices.Compact(out)
}
