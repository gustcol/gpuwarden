// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestGPUMetricsRecognized(t *testing.T) {
	for name, m := range map[string]string{
		"renamed mirror":   exporter("registry.corp/mirror/nvidia-dcgm-exporter:4", operatorEnv+podRes, ""),
		"another mirror":   exporter("registry.corp/nvidia-k8s-dcgm-exporter:4", operatorEnv+podRes, ""),
		"by its variables": exporter(other, operatorEnv+podRes, ""),
		"hostPath parent":  exporter(dcgmImage, operatorEnv+", volumeMounts: [{name: v, mountPath: /var/lib}]", ", volumes: [{name: v, hostPath: {path: /var/lib}}]"),
		"hostPath root":    exporter(dcgmImage, operatorEnv+", volumeMounts: [{name: v, mountPath: /host}]", ", volumes: [{name: v, hostPath: {path: /}}]"),
		"socket itself":    exporter(dcgmImage, operatorEnv+", volumeMounts: [{name: v, mountPath: /s.sock}]", ", volumes: [{name: v, hostPath: {path: /var/lib/kubelet/pod-resources/kubelet.sock}}]"),
	} {
		if got := run(t, "GPW-067", gmNS+m, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %v %q", name, got, metricsNotes(t, gmNS+m, rules.Options{}))
		}
	}
	elsewhere := exporter(dcgmImage, operatorEnv+", volumeMounts: [{name: v, mountPath: /data}]", ", volumes: [{name: v, hostPath: {path: /var/lib/other}}]")
	if got := run(t, "GPW-067", gmNS+elsewhere, rules.Options{}); len(got) != 0 {
		t.Errorf("a path that does not hold the socket: %v", got)
	}
}

// XPU Manager names pods only when told to.
func TestGPUMetricsIntelPodNames(t *testing.T) {
	for value, want := range map[string]int{"": 0, "0": 0, "1": 1} {
		env := ", env: [{name: XPUM_EXPORTER_NO_AUTH, value: '1'}, {name: XPUM_EXPORTER_POD, value: '" + value + "'}]"
		m := gmNS + exporter("registry.corp/intel/xpumanager:V1.2.38", env+", command: [gunicorn, --bind, '0.0.0.0:29999', 'xpum_rest_main:main()']"+podRes, "")
		if got, notes := run(t, "GPW-067", m, rules.Options{}), metricsNotes(t, m, rules.Options{}); len(got) != want || notes != "" {
			t.Errorf("XPUM_EXPORTER_POD=%q: %v %q", value, got, notes)
		}
	}
}

// Cases that a change to the rule once left unnoticed.
func TestGPUMetricsCorners(t *testing.T) {
	def := exporter(dcgmImage, operatorEnv+podRes, "")
	port := func(p string) string {
		return exporter(dcgmImage, operatorEnv+podRes+", ports: ["+p+"]", "") + monitoringOnly
	}
	amdFile := exporter(amdImage, ", volumeMounts: [{name: pr, mountPath: /var/lib/kubelet/pod-resources}, {name: m, mountPath: /etc/metrics}]", "")
	sub := exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_CONFIG_FILE, value: /c.yaml}],"+
		" volumeMounts: [{name: pr, mountPath: /var/lib/kubelet/pod-resources}, {name: cfg, mountPath: /c.yaml, subPath: config.yaml}]",
		", volumes: [{name: cfg, configMap: {name: cfg}}]") + gmConfig(chartConfig)
	for name, c := range map[string]struct {
		manifest  string
		findings  int
		say, note string
	}{
		"externalIPs":            {def + monitoringOnly + gmService("{selector: {app: exp}, externalIPs: [192.0.2.1], ports: [{port: 9400}]}"), 0, "", "externalIPs"},
		"systemd socket":         {exporter(dcgmImage, operatorEnv+", args: [--web-systemd-socket]"+podRes, ""), 0, "", "systemd"},
		"systemd socket off":     {exporter(dcgmImage, operatorEnv+", args: ['--web-systemd-socket=false']"+podRes, ""), 1, "port 9400", ""},
		"hostPort of other port": {port("{containerPort: 8080, hostPort: 8080}"), 0, "", ""},
		"hostPort on loopback":   {port("{containerPort: 9400, hostPort: 9400, hostIP: 127.0.0.1}"), 0, "", ""},
		"localhost":              {exporter(dcgmImage, operatorEnv+", args: [--address=localhost:9400]"+podRes, ""), 0, "", ""},
		"ConfigMap subPath":      {sub, 1, "port 9400", ""},
		"AMD with a config file": {amdFile, 1, "a port that is not read", ""},
	} {
		m := gmNS + c.manifest
		got, notes := run(t, "GPW-067", m, rules.Options{}), metricsNotes(t, m, rules.Options{})
		if len(got) != c.findings || c.findings == 1 && !strings.Contains(got[0].Message, c.say) ||
			(c.note == "") != (notes == "") || !strings.Contains(notes, c.note) {
			t.Errorf("%s: %v %q", name, got, notes)
		}
	}
}

func TestGPUMetricsOlderRole(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rules.Skips(rs, rules.Options{FromCluster: true, NotCollected: map[string]bool{"Service": true}}) {
		if s.RuleID == "GPW-067" && strings.Contains(s.Detail, "apply the current deploy/scanner-rbac.yaml") {
			return
		}
	}
	t.Error("the skip does not say what to do")
}
