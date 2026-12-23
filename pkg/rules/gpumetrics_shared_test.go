// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Two workloads may share one spec map. Each is still judged in its own
// namespace, where the config file of the exporter can differ.
func TestGPUMetricsSharedSpec(t *testing.T) {
	spec := map[string]any{
		"containers": []any{map[string]any{"name": "c", "image": "x/dcgm-exporter:4",
			"env": []any{map[string]any{"name": "DCGM_EXPORTER_CONFIG_FILE", "value": "/c/config.yaml"}},
			"volumeMounts": []any{
				map[string]any{"name": "pr", "mountPath": "/var/lib/kubelet/pod-resources"},
				map[string]any{"name": "cfg", "mountPath": "/c"}}}},
		"volumes": []any{map[string]any{"name": "cfg", "configMap": map[string]any{"name": "cfg"}}},
	}
	var all []model.Resource
	for ns, mapping := range map[string]string{"a-off": "false", "b-on": "true"} {
		all = append(all,
			model.Resource{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns}},
			model.Resource{"apiVersion": "v1", "kind": "ConfigMap", "metadata": map[string]any{"name": "cfg", "namespace": ns},
				"data": map[string]any{"config.yaml": "version: 2\nmetrics: [{enrichment: {kubernetes: \"" + mapping + "\"}}]\n"}},
			model.Resource{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": ns}, "spec": spec})
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	// The order of a map above is random, so try both.
	for _, reverse := range []bool{false, true} {
		if reverse {
			for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
				all[i], all[j] = all[j], all[i]
			}
		}
		out, err := rules.Run(context.Background(), rs, all, rules.Options{})
		if err != nil {
			t.Fatal(err)
		}
		found := ""
		for _, f := range out.Findings {
			if f.RuleID == "GPW-067" {
				found += f.Namespace + " "
			}
		}
		if found != "b-on " {
			t.Errorf("findings in %q, want b-on", found)
		}
	}
}

// The same through a file: a List whose second item's spec is an alias.
func TestGPUMetricsAliasedSpec(t *testing.T) {
	res, err := collect.Decode([]byte(`apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata: {name: p, namespace: a-off}
  spec: &spec
    containers:
    - name: c
      image: x/dcgm-exporter:4
      env: [{name: DCGM_EXPORTER_CONFIG_FILE, value: /c/config.yaml}]
      volumeMounts: [{name: pr, mountPath: /var/lib/kubelet/pod-resources}, {name: cfg, mountPath: /c}]
    volumes: [{name: cfg, configMap: {name: cfg}}]
- apiVersion: v1
  kind: Pod
  metadata: {name: p, namespace: b-on}
  spec: *spec
- {apiVersion: v1, kind: Namespace, metadata: {name: a-off}}
- {apiVersion: v1, kind: Namespace, metadata: {name: b-on}}
- {apiVersion: v1, kind: ConfigMap, metadata: {name: cfg, namespace: a-off}, data: {config.yaml: "version: 2\nmetrics: [{enrichment: {kubernetes: \"false\"}}]\n"}}
- {apiVersion: v1, kind: ConfigMap, metadata: {name: cfg, namespace: b-on}, data: {config.yaml: "version: 2\nmetrics: [{enrichment: {kubernetes: \"true\"}}]\n"}}
`))
	if err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res, rules.Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := ""
	for _, f := range out.Findings {
		if f.RuleID == "GPW-067" {
			found += f.Namespace + " "
		}
	}
	if found != "b-on " {
		t.Errorf("findings in %q, want b-on (%d objects)", found, len(res))
	}
}
