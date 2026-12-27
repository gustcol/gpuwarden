// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import "strings"

// TrimKubeObject returns a copy of a pod or Job with only the fields Kube
// reads (kubeObject). Environment values, command lines, annotations, labels
// and volumes are not in it. A live read passes every page through this before
// it keeps it. A field that Kube starts to read must be added here.
func TrimKubeObject(o map[string]any) map[string]any {
	podSpec := []string{"nodeName", "containers[].resources.limits", "containers[].resources.requests",
		"containers[].restartPolicy", "initContainers[].resources.limits", "initContainers[].resources.requests",
		"initContainers[].restartPolicy", "resourceClaims[]."}
	paths := []string{"kind", "metadata.uid", "metadata.name", "metadata.generateName", "metadata.namespace",
		"metadata.creationTimestamp", "metadata.ownerReferences[].apiVersion", "metadata.ownerReferences[].kind",
		"metadata.ownerReferences[].uid", "metadata.ownerReferences[].controller", "spec.parallelism",
		"status.phase", "status.startTime", "status.completionTime", "status.active", "status.conditions[].type",
		"status.conditions[].status", "status.conditions[].lastTransitionTime",
		"status.containerStatuses[].state.terminated.finishedAt"}
	for _, p := range podSpec {
		paths = append(paths, "spec."+p, "spec.template.spec."+p)
	}
	out := map[string]any{}
	for _, p := range paths {
		keepPath(out, o, strings.Split(p, "."))
	}
	return out
}

// keepPath copies one field from src to dst. "name[]" is a list, each element
// of which keeps the rest of the path; an empty rest keeps only that the
// element is there.
func keepPath(dst, src map[string]any, path []string) {
	key, isList := strings.CutSuffix(path[0], "[]")
	v, ok := src[key]
	if !ok {
		return
	}
	rest := path[1:]
	if isList {
		in, ok := v.([]any)
		if !ok {
			return
		}
		out, _ := dst[key].([]any)
		if len(out) != len(in) {
			out = make([]any, len(in))
			for i := range out {
				out[i] = map[string]any{}
			}
			dst[key] = out
		}
		for i, e := range in {
			if m, ok := e.(map[string]any); ok && len(rest) > 0 && rest[0] != "" {
				keepPath(out[i].(map[string]any), m, rest)
			}
		}
		return
	}
	if len(rest) == 0 {
		// A leaf is a single value, or a map of single values such as the
		// quantities of limits. Anything deeper is not copied.
		switch x := v.(type) {
		case map[string]any:
			m := map[string]any{}
			for k, e := range x {
				if scalar(e) {
					m[k] = e
				}
			}
			dst[key] = m
		default:
			if scalar(v) {
				dst[key] = v
			}
		}
		return
	}
	in, ok := v.(map[string]any)
	if !ok {
		return
	}
	out, _ := dst[key].(map[string]any)
	if out == nil {
		out = map[string]any{}
		dst[key] = out
	}
	keepPath(out, in, rest)
}

func scalar(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return false
	}
	return true
}
