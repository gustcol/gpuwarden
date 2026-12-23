// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Mirrors of the AMD and Intel exporters are renamed too.
func TestGPUMetricsRenamedVendors(t *testing.T) {
	intel := ", command: [gunicorn, --bind, '0.0.0.0:29999', 'xpum_rest_main:main()'], env: [{name: XPUM_EXPORTER_NO_AUTH, value: '1'}, {name: XPUM_EXPORTER_POD, value: '1'}]" + podRes
	for name, c := range map[string]struct {
		image, ctr string
		findings   int
	}{
		"amd prefix":     {"registry.corp/m/amd-device-metrics-exporter:1", podRes, 1},
		"rocm prefix":    {"registry.corp/m/rocm-device-metrics-exporter:1", podRes, 1},
		"intel prefix":   {"registry.corp/m/intel-xpumanager:1", intel, 1},
		"intel registry": {"registry.corp/x/intel/xpumanager:1", intel, 1},
		"amd other":      {"registry.corp/m/device-metrics-exporter-operator:1", podRes, 0},
		"intel other":    {"registry.corp/m/xpumanager-tools:1", podRes, 0},
		"dcgm other":     {"registry.corp/m/dcgm-exporter-proxy:1", podRes, 0},
	} {
		m := gmNS + exporter(c.image, c.ctr, "")
		if got, notes := run(t, "GPW-067", m, rules.Options{}), metricsNotes(t, m, rules.Options{}); len(got) != c.findings || notes != "" {
			t.Errorf("%s: %v %q", name, got, notes)
		}
	}
}

// Only a variable the exporter itself reads says that a container is one.
func TestGPUMetricsVariables(t *testing.T) {
	for name, want := range map[string]int{
		"DCGM_EXPORTER_LISTEN": 1, "DCGM_EXPORTER_COLLECTORS": 1, "DCGM_EXPORTER_IMAGE": 0, "DCGM_EXPORTER_URL": 0, "DCGM_EXPORTER_": 0,
	} {
		m := gmNS + exporter(other, ", env: [{name: "+name+", value: ':9400'}, {name: KUBERNETES_X, value: a}], args: [--kubernetes]"+podRes, "")
		got, notes := run(t, "GPW-067", m, rules.Options{}), metricsNotes(t, m, rules.Options{})
		if (len(got)+min(len(notes), 1) > 0) != (want == 1) {
			t.Errorf("%s: %v %q", name, got, notes)
		}
	}
}

func TestGPUMetricsMoreCorners(t *testing.T) {
	closed := gmPolicy("{podSelector: {}, ingress: []}")
	loop := func(spec string) string {
		return exporter(dcgmImage, operatorEnv+", args: [--address=127.0.0.1:9400]"+podRes, spec)
	}
	sidecar := func(ports string) string {
		return strings.Replace(loop(""), "containers: [", "containers: [{name: s, image: nginx, ports: ["+ports+"]}, ", 1)
	}
	config := exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_CONFIG_FILE, value: /c/config.yaml}],"+
		" volumeMounts: [{name: pr, mountPath: /var/lib/kubelet/pod-resources}, {name: cfg, mountPath: /c}]",
		", volumes: [{name: cfg, configMap: {name: cfg}}]") + gmConfig(`"version: 2\n# `+strings.Repeat("x", 70<<10)+`\n"`)
	for name, c := range map[string]struct {
		manifest string
		findings int
		note     string
	}{
		"sidecar on a hostPort":      {sidecar("{containerPort: 8080, hostPort: 8080}") + closed, 0, "hostPort"},
		"sidecar behind a NodePort":  {sidecar("{containerPort: 8080}") + closed + gmService("{type: NodePort, selector: {app: exp}, ports: [{port: 8080}]}"), 0, "NodePort"},
		"sidecar not published":      {sidecar("{containerPort: 8080}") + closed, 0, ""},
		"native sidecar":             {loop(", initContainers: [{name: s, image: nginx, restartPolicy: Always}]"), 0, "listens on loopback"},
		"init container that ends":   {loop(", initContainers: [{name: s, image: nginx}]"), 0, ""},
		"--help":                     {exporter(dcgmImage, operatorEnv+", args: [--help]"+podRes, ""), 0, ""},
		"entrypoint script":          {exporter(other, ", command: [/usr/local/dcgm/dcgm-exporter-entrypoint.sh], args: [--kubernetes]"+podRes, ""), 1, ""},
		"config file over the limit": {config, 0, "too large"},
	} {
		m := gmNS + c.manifest
		got, notes := run(t, "GPW-067", m, rules.Options{}), metricsNotes(t, m, rules.Options{})
		if len(got) != c.findings || (c.note == "") != (notes == "") || !strings.Contains(notes, c.note) {
			t.Errorf("%s: %v %q", name, got, notes)
		}
	}
}
