// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "strings"

// podSpecPath is where each workload kind keeps its pod spec.
var podSpecPath = map[string][]string{
	"Pod":                   {"spec"},
	"Deployment":            {"spec", "template", "spec"},
	"StatefulSet":           {"spec", "template", "spec"},
	"DaemonSet":             {"spec", "template", "spec"},
	"ReplicaSet":            {"spec", "template", "spec"},
	"Job":                   {"spec", "template", "spec"},
	"ReplicationController": {"spec", "template", "spec"},
	"DeploymentConfig":      {"spec", "template", "spec"},
	"CronJob":               {"spec", "jobTemplate", "spec", "template", "spec"},
}

// Malformed says why an object cannot be read as a Kubernetes resource, or ""
// when it can. The helpers of this package treat a field of the wrong type as
// absent, so without this check such an object would pass through the rules
// as if it were empty. The reason names the field and never quotes a value.
//
// An object without a kind is not judged here: a manifest directory can hold
// files that are not Kubernetes objects. What is checked is a kind or
// apiVersion that is not a string, metadata (and metadata.name and
// metadata.namespace) of the wrong type, and for a workload kind the path to
// its pod spec and the three container lists (a container list that is not a
// list of maps would hide its containers from every check).
func Malformed(r Resource) string {
	if v, ok := r["kind"]; ok {
		if _, isStr := v.(string); !isStr {
			return "kind is not a string"
		}
	}
	if v, ok := r["apiVersion"]; ok {
		if _, isStr := v.(string); !isStr {
			return "apiVersion is not a string"
		}
	}
	if v, ok := r["metadata"]; ok {
		meta, isMap := v.(map[string]any)
		if !isMap {
			return "metadata is not a map"
		}
		for _, k := range []string{"name", "namespace"} {
			if mv, ok := meta[k]; ok {
				if _, isStr := mv.(string); !isStr {
					return "metadata." + k + " is not a string"
				}
			}
		}
	}
	path, ok := podSpecPath[r.Kind()]
	if !ok {
		return ""
	}
	var cur map[string]any = r
	walked := []string{}
	for _, p := range path {
		v, ok := cur[p]
		walked = append(walked, p)
		if !ok {
			return ""
		}
		next, isMap := v.(map[string]any)
		if !isMap {
			return strings.Join(walked, ".") + " is not a map"
		}
		cur = next
	}
	for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
		v, ok := cur[k]
		if !ok || v == nil {
			continue
		}
		list, isList := v.([]any)
		if !isList {
			return strings.Join(path, ".") + "." + k + " is not a list"
		}
		for _, item := range list {
			if _, isMap := item.(map[string]any); !isMap {
				return strings.Join(path, ".") + "." + k + " has an entry that is not a map"
			}
		}
	}
	return ""
}
