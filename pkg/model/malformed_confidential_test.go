// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

// A quoted boolean would read as "not set" and switch the confidential rules off.
func TestMalformedSandboxSettings(t *testing.T) {
	for _, spec := range []map[string]any{
		{"sandboxWorkloads": "kata"},
		{"sandboxWorkloads": map[string]any{"enabled": "true"}},
		{"ccManager": map[string]any{"enabled": "true"}},
	} {
		r := Resource{"apiVersion": "nvidia.com/v1", "kind": "ClusterPolicy", "spec": spec}
		if Malformed(r) == "" {
			t.Errorf("%v is accepted", spec)
		}
	}
}

// Types no rule can read make the object unreadable, which ends in exit 3.
func TestMalformedConfidentialTypes(t *testing.T) {
	m := func(kv ...any) map[string]any {
		out := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1]
		}
		return out
	}
	obj := func(kind string, kv ...any) Resource {
		r := Resource(m(kv...))
		r["apiVersion"], r["kind"] = "v1", kind
		return r
	}
	container := func(res any) []any { return []any{m("name", "c", "resources", res)} }
	for name, r := range map[string]Resource{
		"sandbox mode":       obj("ClusterPolicy", "spec", m("sandboxWorkloads", m("mode", 5))),
		"default mode":       obj("ClusterPolicy", "spec", m("ccManager", m("defaultMode", []any{"off"}))),
		"runtime class":      obj("Pod", "spec", m("runtimeClassName", 5)),
		"resources":          obj("Pod", "spec", m("containers", container([]any{}))),
		"limits":             obj("Pod", "spec", m("containers", container(m("limits", "x")))),
		"claim templates":    obj("StatefulSet", "spec", m("volumeClaimTemplates", m(), "template", m("spec", m()))),
		"template notes":     obj("Deployment", "spec", m("template", m("metadata", m("annotations", "x"), "spec", m()))),
		"pod annotations":    obj("Pod", "metadata", m("annotations", []any{}), "spec", m()),
		"node mode label":    obj("Node", "metadata", m("labels", m("nvidia.com/cc.mode", 1))),
		"node state label":   obj("Node", "metadata", m("labels", m("nvidia.com/cc.mode.state", true))),
		"node label section": obj("Node", "metadata", m("labels", []any{})),
	} {
		if Malformed(r) == "" {
			t.Errorf("%s is accepted", name)
		}
	}
	for name, r := range map[string]Resource{
		"null fields": obj("Pod", "metadata", m("annotations", nil), "spec", m("runtimeClassName", nil, "containers", container(nil))),
		"other label": obj("Node", "metadata", m("labels", m("zone", "a", "nvidia.com/cc.mode", nil))),
	} {
		if why := Malformed(r); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
}

// A value of the wrong type that a rule would read as "not set".
func TestMalformedVersionsAndVolumes(t *testing.T) {
	pod := func(spec map[string]any) Resource { return Resource{"kind": "Pod", "spec": spec} }
	container := func(c map[string]any) Resource { return pod(map[string]any{"containers": []any{c}}) }
	policy := func(section, field string, v any) Resource {
		return Resource{"kind": "ClusterPolicy", "spec": map[string]any{section: map[string]any{field: v}}}
	}
	node := func(key string, v any) Resource {
		return Resource{"kind": "Node", "metadata": map[string]any{"labels": map[string]any{key: v}}}
	}
	for name, r := range map[string]Resource{
		"image":             container(map[string]any{"image": 7}),
		"fieldRef":          container(map[string]any{"env": []any{map[string]any{"name": "A", "valueFrom": map[string]any{"fieldRef": "x"}}}}),
		"fieldPath":         container(map[string]any{"env": []any{map[string]any{"name": "A", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": 5}}}}}),
		"driver version":    policy("driver", "version", 570),
		"driver image":      policy("driver", "image", 5),
		"toolkit version":   policy("toolkit", "version", 1.17),
		"toolkit image":     policy("toolkit", "image", []any{}),
		"driver label":      node("nvidia.com/cuda.driver-version.full", 570.1),
		"GPU label":         node("nvidia.com/gpu.present", true),
		"handler":           {"kind": "RuntimeClass", "handler": 5},
		"azureFile":         pod(map[string]any{"volumes": []any{map[string]any{"name": "v", "azureFile": 5}}}),
		"quobyte":           pod(map[string]any{"volumes": []any{map[string]any{"name": "v", "quobyte": "x"}}}),
		"persistent disk":   pod(map[string]any{"volumes": []any{map[string]any{"name": "v", "gcePersistentDisk": []any{}}}}),
		"vsphere, portworx": pod(map[string]any{"volumes": []any{map[string]any{"vsphereVolume": 1, "portworxVolume": 1}}}),
	} {
		r["apiVersion"] = "v1"
		if Malformed(r) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, r := range map[string]Resource{
		"image":        container(map[string]any{"image": "a:1", "env": []any{map[string]any{"name": "A", "valueFrom": map[string]any{"fieldRef": map[string]any{"fieldPath": "metadata.name"}}}}}),
		"no image":     container(map[string]any{"image": nil}),
		"version":      policy("driver", "version", "570.1"),
		"node label":   node("nvidia.com/gpu.present", "true"),
		"other label":  node("example.com/n", 5),
		"handler":      {"kind": "RuntimeClass", "handler": "runc"},
		"cloud volume": pod(map[string]any{"volumes": []any{map[string]any{"azureFile": map[string]any{}}}}),
	} {
		r["apiVersion"] = "v1"
		if why := Malformed(r); why != "" {
			t.Errorf("%s: %s", name, why)
		}
	}
}
