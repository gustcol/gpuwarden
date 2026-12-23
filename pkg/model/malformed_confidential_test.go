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
