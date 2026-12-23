// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package model holds the generic resource type the scanner works on and
// helpers to read fields from it without importing the Kubernetes client.
package model

import "strings"

// Resource is one Kubernetes or OpenShift object decoded from YAML or JSON.
type Resource map[string]any

func (r Resource) Kind() string      { return Str(r, "kind") }
func (r Resource) Name() string      { return Str(r, "metadata", "name") }
func (r Resource) Namespace() string { return Str(r, "metadata", "namespace") }

// Map walks nested maps and returns the map found at the given path.
func Map(m map[string]any, path ...string) map[string]any {
	cur := m
	for _, p := range path {
		next, ok := cur[p].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

// Str returns the string at the given path, or "" when it is missing.
func Str(m map[string]any, path ...string) string {
	if len(path) == 0 {
		return ""
	}
	parent := Map(m, path[:len(path)-1]...)
	if parent == nil {
		return ""
	}
	s, _ := parent[path[len(path)-1]].(string)
	return s
}

// Bool returns the bool at the given path, false when it is missing.
func Bool(m map[string]any, path ...string) bool {
	if len(path) == 0 {
		return false
	}
	parent := Map(m, path[:len(path)-1]...)
	if parent == nil {
		return false
	}
	b, _ := parent[path[len(path)-1]].(bool)
	return b
}

// Slice returns the list of maps at the given path.
func Slice(m map[string]any, path ...string) []map[string]any {
	if len(path) == 0 {
		return nil
	}
	parent := Map(m, path[:len(path)-1]...)
	if parent == nil {
		return nil
	}
	raw, _ := parent[path[len(path)-1]].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if mm, ok := item.(map[string]any); ok {
			out = append(out, mm)
		}
	}
	return out
}

// Strings returns the list of strings at the given path.
func Strings(m map[string]any, path ...string) []string {
	if len(path) == 0 {
		return nil
	}
	parent := Map(m, path[:len(path)-1]...)
	if parent == nil {
		return nil
	}
	raw, _ := parent[path[len(path)-1]].([]any)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Num returns the number at the given path. YAML and JSON decoders give
// different numeric types, so every common one is accepted.
func Num(m map[string]any, path ...string) (float64, bool) {
	if len(path) == 0 {
		return 0, false
	}
	parent := Map(m, path[:len(path)-1]...)
	if parent == nil {
		return 0, false
	}
	switch v := parent[path[len(path)-1]].(type) {
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint64:
		return float64(v), true
	case float64:
		return v, true
	}
	return 0, false
}

// APIVersion returns the apiVersion of the resource.
func (r Resource) APIVersion() string { return Str(r, "apiVersion") }

// IsWorkload reports whether PodSpec knows where the pod spec of this object is.
// The group counts too: a Volcano Job is no batch Job and keeps its pods
// elsewhere.
func IsWorkload(r Resource) bool {
	group, _, found := strings.Cut(r.APIVersion(), "/")
	if !found {
		group = ""
	}
	switch group {
	case "", "apps", "batch", "extensions", "apps.openshift.io":
		return podSpecPath[r.Kind()] != nil
	}
	return false
}

// PodSpec returns the pod spec of a workload resource, whatever its kind.
func PodSpec(r Resource) (map[string]any, bool) {
	var spec map[string]any
	switch r.Kind() {
	case "Pod":
		spec = Map(r, "spec")
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "ReplicationController", "DeploymentConfig":
		spec = Map(r, "spec", "template", "spec")
	case "CronJob":
		spec = Map(r, "spec", "jobTemplate", "spec", "template", "spec")
	}
	return spec, spec != nil
}

// Containers returns the regular, init and ephemeral containers of a pod spec.
func Containers(spec map[string]any) []map[string]any {
	out := Slice(spec, "containers")
	out = append(out, Slice(spec, "initContainers")...)
	return append(out, Slice(spec, "ephemeralContainers")...)
}

// systemNamespaces are the kube-* namespaces that exist on every Kubernetes
// cluster. They are listed one by one: a bare kube-* prefix would also swallow
// tenant namespaces such as kube-team-a. "default" is not here on purpose.
// Tenants deploy there and it can carry a NetworkPolicy and a quota like any
// other namespace.
var systemNamespaces = map[string]bool{
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
}

// IsSystemNamespace reports whether a namespace is a platform namespace on any
// Kubernetes cluster. Whether openshift-* and the GPU operator namespaces are
// system namespaces depends on the cluster, see IsOpenShiftNamespace and
// IsGPUOperatorNamespace.
func IsSystemNamespace(name string) bool { return systemNamespaces[name] }

// IsOpenShiftNamespace matches the names OpenShift reserves for itself. On
// plain Kubernetes anyone can create such a namespace, so the match only
// means "system" once the cluster is known to be OpenShift.
func IsOpenShiftNamespace(name string) bool {
	return name == "openshift" || strings.HasPrefix(name, "openshift-")
}

// IsFlannelNamespace matches the namespace the flannel manifests install
// into. Like the GPU operator namespaces, the name alone proves nothing: it is
// only a platform namespace when it holds the flannel DaemonSet.
func IsFlannelNamespace(name string) bool { return name == "kube-flannel" }

// IsGPUOperatorNamespace matches the usual NVIDIA GPU operator namespaces.
// The name alone proves nothing; the namespace has to hold the operator.
func IsGPUOperatorNamespace(name string) bool {
	return name == "gpu-operator" || name == "nvidia-gpu-operator"
}
