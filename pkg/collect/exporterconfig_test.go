// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// A live scan keeps a dcgm-exporter config file and drops other ConfigMaps.
func TestFilterKeepsExporterConfig(t *testing.T) {
	cm := func(name, key string, value any) model.Resource {
		return model.Resource{"apiVersion": "v1", "kind": "ConfigMap",
			"metadata": map[string]any{"name": name, "namespace": "gpu-operator"}, "data": map[string]any{key: value}}
	}
	got := FilterConfigMaps([]model.Resource{
		cm("chart", "exporter.yaml", "version: 2\noutputs: {prometheus: {type: prometheus}}\n"),
		cm("web", "exporter.yaml", "version: 2\nserver: {web_config_file: /w}\n"),
		cm("broken", "config.yaml", 3),
		cm("app", "config.yaml", "version: 1\nlisten: 80\n"),
	})
	names := ""
	for _, r := range got {
		names += r.Name() + " "
	}
	if names != "chart web broken " {
		t.Errorf("kept %q", names)
	}
}
