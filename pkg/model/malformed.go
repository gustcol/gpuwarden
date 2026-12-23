// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"fmt"
	"slices"
	"strings"
)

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
// What is checked is a kind or apiVersion that is missing, empty or not a
// string (no rule looks at such an object, so it must not pass in silence),
// metadata (and metadata.name and
// metadata.namespace) of the wrong type, and for a workload kind the path to
// its pod spec and the three container lists (a container list that is not a
// list of maps would hide its containers from every check). The security fields the
// rules read as a boolean, a number, a map or a list must have that type (see
// wrongField): the API server refuses "privileged: 'true'", and a rule would
// take it for "not set".
func Malformed(r Resource) string {
	if why, ok := r[""].(notRead); ok {
		return string(why)
	}
	for _, k := range []string{"kind", "apiVersion"} {
		v := r[k]
		if v == nil || v == "" {
			return "it has no " + k
		}
		if _, isStr := v.(string); !isStr {
			return k + " is not a string"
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
	for _, f := range objectFields[r.Kind()] {
		if why := wrongField(r, f, ""); why != "" {
			return why
		}
	}
	for _, f := range metadataFields {
		if why := wrongField(r, f, ""); why != "" {
			return why
		}
	}
	if r.Kind() == "Node" {
		for key, v := range Map(r, "metadata", "labels") {
			if _, text := v.(string); v != nil && !text && strings.HasPrefix(key, "nvidia.com/") {
				return "an NVIDIA label of the node is not a string"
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
	if len(path) > 1 {
		parent := path[:len(path)-1]
		for _, f := range metadataFields {
			if why := wrongField(Map(r, parent...), f, strings.Join(parent, ".")+"."); why != "" {
				return why
			}
		}
	}
	where := strings.Join(path, ".") + "."
	var meta map[string]any = r
	if len(path) > 1 {
		meta = Map(r, path[:len(path)-1]...)
	}
	if why := wrongAnnotation(Map(meta, "metadata", "annotations")); why != "" {
		return why
	}
	if why := wrongVolume(cur, where); why != "" {
		return why
	}
	for _, f := range podFields {
		if why := wrongField(cur, f, where); why != "" {
			return why
		}
	}
	for _, k := range []string{"containers", "initContainers", "ephemeralContainers"} {
		v, ok := cur[k]
		if !ok || v == nil {
			continue
		}
		list, isList := v.([]any)
		if !isList {
			return where + k + " is not a list"
		}
		for _, item := range list {
			c, isMap := item.(map[string]any)
			if !isMap {
				return where + k + " has an entry that is not a map"
			}
			for _, f := range containerFields {
				if why := wrongField(c, f, where+k+"[]."); why != "" {
					return why
				}
			}
			if why := wrongEntry(c, where+k+"[]."); why != "" {
				return why
			}
		}
	}
	return ""
}

// notRead is a type no YAML or JSON decoder returns, so a file cannot fake it.
type notRead string

// NotRead stands for a part of the input that holds no object. Malformed
// returns the reason, so the reader reports it like any unreadable object.
func NotRead(reason string) Resource {
	return Resource{"": notRead(reason), "kind": "", "apiVersion": ""}
}

// field is a dotted path in an object and the type its value must have. A
// missing or null value is fine, and so is a missing parent.
type field struct{ path, want string }

const (
	aBool   = "true or false"
	aNumber = "a number"
	aMap    = "a map"
	aList   = "a list"
	aString = "a string"
)

// The fields rules read to decide that an object is safe.
var (
	podFields = []field{
		{"hostPID", aBool}, {"hostIPC", aBool}, {"hostNetwork", aBool}, {"automountServiceAccountToken", aBool},
		{"runtimeClassName", aString}, {"schedulerName", aString}, {"volumes", aList}, {"securityContext", aMap}, {"securityContext.runAsNonRoot", aBool},
		{"securityContext.runAsUser", aNumber}, {"securityContext.seccompProfile", aMap},
	}
	metadataFields  = []field{{"metadata.annotations", aMap}, {"metadata.labels", aMap}}
	containerFields = []field{
		{"image", aString}, {"securityContext", aMap}, {"securityContext.privileged", aBool}, {"securityContext.allowPrivilegeEscalation", aBool},
		{"securityContext.runAsNonRoot", aBool}, {"securityContext.runAsUser", aNumber},
		{"securityContext.capabilities", aMap}, {"securityContext.capabilities.add", aList},
		{"securityContext.seccompProfile", aMap}, {"resources", aMap}, {"resources.limits", aMap},
		{"resources.requests", aMap}, {"ports", aList}, {"env", aList}, {"volumeMounts", aList},
	}
	ciliumFields = []field{
		{"spec.enableDefaultDeny", aMap}, {"spec.enableDefaultDeny.ingress", aBool}, {"spec.enableDefaultDeny.egress", aBool},
	}
	objectFields = map[string][]field{
		"RuntimeClass":   {{"handler", aString}},
		"StatefulSet":    {{"spec.volumeClaimTemplates", aList}},
		"ServiceAccount": {{"automountServiceAccountToken", aBool}},
		"SecurityContextConstraints": {
			{"allowPrivilegedContainer", aBool}, {"allowPrivilegeEscalation", aBool}, {"allowHostIPC", aBool},
			{"allowHostPID", aBool}, {"allowHostNetwork", aBool}, {"allowHostPorts", aBool}, {"allowHostDirVolumePlugin", aBool},
			{"allowedCapabilities", aList}, {"defaultAddCapabilities", aList}, {"volumes", aList}, {"users", aList},
			{"groups", aList}, {"runAsUser", aMap},
		},
		"ClusterPolicy": {
			{"spec", aMap}, {"spec.toolkit", aMap}, {"spec.toolkit.enabled", aBool}, {"spec.driver", aMap},
			{"spec.driver.enabled", aBool},
			{"spec.driver.version", aString}, {"spec.driver.image", aString}, {"spec.toolkit.version", aString}, {"spec.toolkit.image", aString},
			{"spec.cdi", aMap}, {"spec.cdi.enabled", aBool},
			{"spec.sandboxWorkloads", aMap}, {"spec.sandboxWorkloads.enabled", aBool}, {"spec.sandboxWorkloads.mode", aString},
			{"spec.ccManager", aMap}, {"spec.ccManager.enabled", aBool}, {"spec.ccManager.defaultMode", aString},
		},
		"CiliumNetworkPolicy":            ciliumFields,
		"CiliumClusterwideNetworkPolicy": ciliumFields,
	}
)

// The annotations rules read. Every annotation value is a string to the API
// server, and these are the ones a rule would take for "not set" otherwise.
var readAnnotations = []string{"gpu-fraction", "gpu-memory", "gpu-fraction-container-name", "hami.io/limit-delivery",
	"nvidia.com/vgpu-mode", "volcano.sh/vgpu-mode"}

func wrongAnnotation(ann map[string]any) string {
	for key, v := range ann {
		read := slices.Contains(readAnnotations, key) || strings.HasPrefix(key, "nvidia.com/container.")
		if _, text := v.(string); read && v != nil && !text {
			return "a GPU sharing annotation is not a string"
		}
	}
	return ""
}

// volumeSources are the volume types that rules read as a map.
var volumeSources = []field{{"nfs", aMap}, {"iscsi", aMap}, {"fc", aMap}, {"cephfs", aMap}, {"rbd", aMap},
	{"glusterfs", aMap}, {"csi", aMap}, {"csi.driver", aString}, {"flexVolume", aMap}, {"flexVolume.driver", aString},
	{"hostPath", aMap}, {"quobyte", aMap}, {"scaleIO", aMap}, {"storageos", aMap}, {"azureFile", aMap},
	{"azureDisk", aMap}, {"awsElasticBlockStore", aMap}, {"gcePersistentDisk", aMap}, {"cinder", aMap},
	{"vsphereVolume", aMap}, {"portworxVolume", aMap}}

func wrongVolume(spec map[string]any, where string) string {
	list, _ := spec["volumes"].([]any)
	for _, item := range list {
		v, isMap := item.(map[string]any)
		if !isMap {
			return where + "volumes has an entry that is not a map"
		}
		for _, f := range volumeSources {
			if why := wrongField(v, f, where+"volumes[]."); why != "" {
				return why
			}
		}
	}
	return ""
}

// wrongEntry looks inside the lists of a container: a word, a variable or a
// mount of the wrong type would otherwise be dropped without a trace.
func wrongEntry(c map[string]any, where string) string {
	// Only what JSON decodes to is judged here: a caller's own Go types are
	// reported by the loader that takes them.
	for _, k := range []string{"command", "args", "envFrom"} {
		switch c[k].(type) {
		case string, bool, int, int64, uint64, float64, map[string]any:
			return where + k + " is not a list"
		}
	}
	for _, k := range []string{"command", "args"} {
		list, _ := c[k].([]any)
		for _, item := range list {
			if _, text := item.(string); item != nil && !text {
				return where + k + " has an entry that is not a string"
			}
		}
	}
	for _, check := range []struct {
		list  string
		field field
	}{{"env", field{"name", aString}}, {"env", field{"value", aString}}, {"env", field{"valueFrom", aMap}},
		{"env", field{"valueFrom.fieldRef", aMap}}, {"env", field{"valueFrom.fieldRef.fieldPath", aString}},
		{"envFrom", field{"prefix", aString}}, {"volumeMounts", field{"mountPath", aString}}} {
		list, _ := c[check.list].([]any)
		for _, item := range list {
			m, isMap := item.(map[string]any)
			if !isMap {
				return where + check.list + " has an entry that is not a map"
			}
			if why := wrongField(m, check.field, where+check.list+"[]."); why != "" {
				return why
			}
		}
	}
	return ""
}

// wrongField says that a field holds another type than the rules expect, or "".
func wrongField(m map[string]any, f field, where string) string {
	keys := strings.Split(f.path, ".")
	v := Map(m, keys[:len(keys)-1]...)[keys[len(keys)-1]]
	got := ""
	switch v.(type) {
	case nil:
		return ""
	case string:
		got = aString
	case bool:
		got = aBool
	case int, int64, uint64, float64:
		got = aNumber
	case map[string]any:
		got = aMap
	case []any:
		got = aList
	}
	if got == f.want {
		return ""
	}
	return fmt.Sprintf("%s%s is not %s", where, f.path, f.want)
}
