// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	dcgmImage  = "nvcr.io/nvidia/k8s/dcgm-exporter:4.7.0-4.9.0-distroless"
	amdImage   = "docker.io/rocm/device-metrics-exporter:v1.5.4"
	xpumImage  = "intel/xpumanager:V1.2.38"
	proxyImage = "quay.io/brancz/kube-rbac-proxy:v0.18.1"

	gmNS = "apiVersion: v1\nkind: Namespace\nmetadata: {name: gpu-operator}\n---\n"

	podRes = ", volumeMounts: [{name: pr, mountPath: /var/lib/kubelet/pod-resources}]"
	// What the GPU Operator sets on its DaemonSet.
	operatorEnv = ", env: [{name: DCGM_EXPORTER_LISTEN, value: ':9400'}, {name: DCGM_EXPORTER_KUBERNETES, value: 'true'}]"
)

// exporter builds a DaemonSet of gpu-operator labeled app=exp. ctr is added to
// the container and spec to the pod spec.
func exporter(image, ctr, spec string) string {
	return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: exp, namespace: gpu-operator}\n" +
		"spec: {selector: {matchLabels: {app: exp}}, template: {metadata: {labels: {app: exp}}, spec: {containers: [{name: c, image: \"" +
		image + "\"" + ctr + "}]" + spec + "}}}\n---\n"
}

func gmPolicy(spec string) string {
	return "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: p, namespace: gpu-operator}\nspec: " + spec + "\n---\n"
}

var monitoringOnly = gmPolicy("{podSelector: {}, ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: monitoring}}}]}]}")

func gmService(spec string) string {
	return "apiVersion: v1\nkind: Service\nmetadata: {name: svc, namespace: gpu-operator}\nspec: " + spec + "\n---\n"
}

func gmConfig(data string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cfg, namespace: gpu-operator}\ndata:\n  config.yaml: " + data + "\n---\n"
}

// chartStyle is a container of the standalone chart, which reads a ConfigMap.
func chartStyle(env string) string {
	return exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_CONFIG_FILE, value: /etc/dcgm-exporter/chart/config/config.yaml}"+env+"],"+
		" volumeMounts: [{name: pr, mountPath: /var/lib/kubelet/pod-resources}, {name: cfg, mountPath: /etc/dcgm-exporter/chart/config}]",
		", volumes: [{name: cfg, configMap: {name: cfg, items: [{key: config.yaml, path: config.yaml}]}}]")
}

const chartConfig = `"version: 2\nmetrics: [{name: default, enrichment: {kubernetes: auto}}]\noutputs: {prometheus: {type: prometheus, listen: ':9400'}}\n"`

func metricsNotes(t *testing.T, manifest string, o rules.Options) string {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode([]byte(manifest))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, s := range rules.GPUMetricsNotes(rs, res, o) {
		if s.RuleID != "GPW-067" || !s.Partial {
			t.Errorf("note %+v", s)
		}
		out = append(out, s.Reason+": "+s.Detail)
	}
	return strings.Join(out, "\n")
}

func TestGPUMetrics(t *testing.T) {
	const fires, quiet, noted = "fires", "quiet", "noted"
	def := exporter(dcgmImage, operatorEnv+podRes, "")
	amd := func(ctr, spec string) string {
		return exporter(amdImage, ", env: [{name: METRICS_EXPORTER_PORT, value: '5000'}]"+podRes+ctr, spec)
	}
	xpum := func(env, args string) string {
		return exporter(xpumImage, ", env: [{name: XPUM_EXPORTER_ONLY, value: '1'}, {name: XPUM_EXPORTER_POD, value: '1'}"+env+"], command: [gunicorn, --bind, '0.0.0.0:29999'"+args+", 'xpum_rest_main:main()']"+podRes, "")
	}
	proxy := "}, {name: proxy, image: \"" + proxyImage + "\", args: ['--upstream=http://127.0.0.1:4999', '--secure-listen-address=0.0.0.0:5000'], ports: [{containerPort: 5000}]"
	cases := []struct {
		name, manifest, want, say string
	}{
		{"operator default", def, fires, "namespace, pod and container names on port 9400"},
		{"no config at all but mapping by flag", exporter(dcgmImage, ", args: ['-k', 'true']"+podRes, ""), fires, "port 9400"},
		{"address flag", exporter(dcgmImage, operatorEnv+", args: ['--address=:9999']"+podRes, ""), fires, "port 9999"},
		{"short address flag", exporter(dcgmImage, operatorEnv+", args: [-a, '127.0.0.1:9400']"+podRes, ""), quiet, ""},
		{"loopback", exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_LISTEN, value: '127.0.0.1:9400'}, {name: DCGM_EXPORTER_KUBERNETES, value: 'true'}]"+podRes, ""), quiet, ""},
		{"address by reference", exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_LISTEN, valueFrom: {configMapKeyRef: {name: a, key: b}}}, {name: DCGM_EXPORTER_KUBERNETES, value: 'true'}]"+podRes, ""), noted, "address"},
		{"web config flag", exporter(dcgmImage, operatorEnv+", args: [--web-config-file, /w.yaml]"+podRes, ""), noted, "web config file"},
		{"web config variable", exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_WEB_CONFIG_FILE, value: /w.yaml}, {name: DCGM_EXPORTER_KUBERNETES, value: 'true'}]"+podRes, ""), noted, "web config file"},
		{"empty web config variable", exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_WEB_CONFIG_FILE, value: ''}, {name: DCGM_EXPORTER_KUBERNETES, value: 'true'}]"+podRes, ""), fires, "no authentication"},
		{"web config but callers limited", exporter(dcgmImage, operatorEnv+", args: [--web-config-file, /w.yaml]"+podRes, "") + monitoringOnly, quiet, ""},
		{"mapping off", exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_KUBERNETES, value: 'false'}]"+podRes, ""), quiet, ""},
		{"nothing turns the mapping on", exporter(dcgmImage, "", ""), quiet, ""},
		{"pod-resources but no mapping", exporter(dcgmImage, podRes, ""), quiet, ""},
		{"mapping without pod-resources", exporter(dcgmImage, operatorEnv, ""), quiet, ""},
		{"an emptyDir holds no socket", exporter(dcgmImage, operatorEnv+podRes, ", volumes: [{name: pr, emptyDir: {}}]"), quiet, ""},
		{"envFrom", exporter(dcgmImage, ", envFrom: [{configMapRef: {name: e}}]"+podRes, ""), noted, "envFrom"},
		{"script", exporter(dcgmImage, operatorEnv+", command: [/bin/sh, /start.sh]"+podRes, ""), noted, "not read"},
		{"extra arguments", exporter(dcgmImage, operatorEnv+", command: [sh, -c, 'dcgm-exporter $EXTRA_ARGS']"+podRes, ""), noted, "variable"},
		{"sleeping", exporter(dcgmImage, operatorEnv+", command: [sleep, infinity]"+podRes, ""), quiet, ""},
		{"version", exporter(dcgmImage, operatorEnv+", args: [--version]"+podRes, ""), quiet, ""},
		{"init container", exporter("busybox:1", "", ", initContainers: [{name: i, image: \""+dcgmImage+"\"}]"), quiet, ""},
		{"known by command", exporter(other, operatorEnv+", command: [/usr/bin/dcgm-exporter]"+podRes, ""), fires, "port 9400"},
		{"another image", exporter(other, podRes, ""), quiet, ""},

		{"policy lets only monitoring in", def + monitoringOnly, quiet, ""},
		{"policy lets everyone in", def + gmPolicy("{podSelector: {}, ingress: [{}]}"), fires, "NetworkPolicy p lets callers"},
		{"policy for another port", def + gmPolicy("{podSelector: {}, ingress: [{ports: [{port: 80}]}]}"), quiet, ""},
		{"host network", exporter(dcgmImage, operatorEnv+podRes, ", hostNetwork: true") + monitoringOnly, fires, "hostNetwork"},
		{"host port", exporter(dcgmImage, operatorEnv+podRes+", ports: [{containerPort: 9400, hostPort: 9400}]", ""), fires, "hostPort 9400"},
		{"host port and a policy", exporter(dcgmImage, operatorEnv+podRes+", ports: [{containerPort: 9400, hostPort: 9400}]", "") + monitoringOnly, noted, "hostPort"},
		{"node port", def + gmService("{type: NodePort, selector: {app: exp}, ports: [{port: 9400}]}"), fires, "Service svc of type NodePort"},
		{"load balancer by port name", exporter(dcgmImage, operatorEnv+podRes+", ports: [{name: metrics, containerPort: 9400}]", "") +
			gmService("{type: LoadBalancer, selector: {app: exp}, ports: [{port: 80, targetPort: metrics}]}"), fires, "type LoadBalancer"},
		{"node port and a policy", def + monitoringOnly + gmService("{type: NodePort, selector: {app: exp}, ports: [{port: 9400}]}"), noted, "NodePort"},
		{"node port of other pods", def + monitoringOnly + gmService("{type: NodePort, selector: {app: web}, ports: [{port: 9400}]}"), quiet, ""},
		{"node port to another port", def + monitoringOnly + gmService("{type: NodePort, selector: {app: exp}, ports: [{port: 9400, targetPort: 80}]}"), quiet, ""},
		{"cluster IP and a policy", def + monitoringOnly + gmService("{type: ClusterIP, selector: {app: exp}, ports: [{port: 9400}]}"), quiet, ""},

		{"chart ConfigMap", chartStyle("") + gmConfig(chartConfig), fires, "port 9400"},
		{"chart ConfigMap, loopback", chartStyle("") + gmConfig(`"version: 2\noutputs: {prometheus: {type: prometheus, listen: '127.0.0.1:9400'}}\n"`), quiet, ""},
		{"chart ConfigMap, a variable wins", chartStyle(", {name: DCGM_EXPORTER_LISTEN, value: '127.0.0.1:9400'}") + gmConfig(chartConfig), quiet, ""},
		{"chart ConfigMap, web config", chartStyle("") + gmConfig(`"version: 2\noutputs: {prometheus: {type: prometheus}}\nserver: {web_config_file: /w.yaml}\n"`), noted, "web config file"},
		{"chart ConfigMap, mapping off", chartStyle("") + gmConfig(`"version: 2\nmetrics: [{name: default, enrichment: {kubernetes: false}}]\noutputs: {prometheus: {type: prometheus}}\n"`), quiet, ""},
		{"chart ConfigMap, no enrichment block", chartStyle("") + gmConfig(`"version: 2\nmetrics: [{name: default}]\noutputs: {prometheus: {type: prometheus}}\n"`), fires, "port 9400"},
		{"chart ConfigMap missing", chartStyle(""), noted, "config file"},
		{"old config version", chartStyle("") + gmConfig(`"version: 1\noutputs: {prometheus: {type: prometheus}}\n"`), noted, "version"},
		{"broken config", chartStyle("") + gmConfig(`"version: 2\noutputs: [\n"`), noted, "config file"},
		{"config file from nowhere", exporter(dcgmImage, operatorEnv+", args: [--config-file, /x.yaml]"+podRes, ""), noted, "config file"},

		{"AMD default", amd("", ""), fires, "port 5000"},
		{"AMD with no variables", exporter(amdImage, podRes, ""), fires, "port 5000"},
		{"AMD bound to loopback", amd(", args: [--bind=127.0.0.1]", ""), quiet, ""},
		{"AMD behind kube-rbac-proxy", amd(", args: [--bind=127.0.0.1]"+proxy, ""), quiet, ""},
		{"AMD behind a proxy with open paths", amd(", args: [--bind=127.0.0.1]"+strings.Replace(proxy, "args: [", "args: ['--ignore-paths=/metrics', ", 1), ""), noted, "other container"},
		{"AMD without the scheduler client", amd(", args: [-enable-k8s-scl=false]", ""), quiet, ""},
		{"AMD without pod-resources", exporter(amdImage, "", ""), quiet, ""},

		{"Intel XPU Manager", xpum(", {name: XPUM_EXPORTER_NO_AUTH, value: '1'}", ""), fires, "port 29999"},
		{"Intel with TLS only", xpum(", {name: XPUM_EXPORTER_NO_AUTH, value: '1'}", ", --certfile, /c, --keyfile, /k"), fires, "port 29999"},
		{"Intel with its password", xpum("", ""), quiet, ""},
		{"Intel daemon", exporter(xpumImage, ", command: [/usr/bin/xpumd]"+podRes, ""), quiet, ""},
	}
	for _, c := range cases {
		m := gmNS + c.manifest
		got := run(t, "GPW-067", m, rules.Options{})
		notes := metricsNotes(t, m, rules.Options{})
		var ok bool
		switch c.want {
		case fires:
			ok = len(got) == 1 && strings.Contains(got[0].Message, c.say) && got[0].Severity == "medium"
		case quiet:
			ok = len(got) == 0 && notes == ""
		case noted:
			ok = len(got) == 0 && strings.Contains(notes, c.say) && strings.HasPrefix(notes, rules.SkipNotJudged)
		}
		if !ok {
			t.Errorf("%s: want %s %q, got %v notes %q", c.name, c.want, c.say, got, notes)
		}
	}
}

// The GPU Operator namespace is a platform namespace, which a live scan leaves
// out for other rules. This one judges it, once per DaemonSet.
func TestGPUMetricsInPlatformNamespace(t *testing.T) {
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: exp-x, namespace: gpu-operator, uid: p, labels: {app: exp}, ownerReferences: [{apiVersion: apps/v1, kind: DaemonSet, name: exp, uid: d, controller: true}]}\n" +
		"spec: {containers: [{name: c, image: \"" + dcgmImage + "\"" + operatorEnv + podRes + "}]}\nstatus: {phase: Running}\n---\n"
	ds := strings.Replace(exporter(dcgmImage, operatorEnv+podRes, ""), "name: exp, namespace", "name: exp, uid: d, namespace", 1)
	cp := "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: cluster-policy}\nstatus: {namespace: gpu-operator}\n---\n"
	for _, o := range []rules.Options{
		{FromCluster: true},
		{FromCluster: true, IncludeSystem: true},
		{FromCluster: true, SystemNamespaces: []string{"gpu-operator"}},
		{FromCluster: true, Namespaces: []string{"gpu-operator"}},
		{},
	} {
		got := run(t, "GPW-067", gmNS+cp+ds+pod, o)
		if len(got) != 1 || got[0].Kind != "DaemonSet" || !got[0].ClusterWide {
			t.Errorf("%+v: got %+v", o, got)
		}
	}
	done := strings.Replace(pod, "phase: Running", "phase: Succeeded", 1)
	if got := run(t, "GPW-067", gmNS+done, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("finished pod: %+v", got)
	}
	// A --namespace scan did not read the policies of other namespaces.
	o := rules.Options{FromCluster: true, Namespaces: []string{"tenant-a"}}
	if got, notes := run(t, "GPW-067", gmNS+cp+ds, o), metricsNotes(t, gmNS+cp+ds, o); len(got) != 0 || !strings.Contains(notes, "--namespace") {
		t.Errorf("--namespace: %v %q", got, notes)
	}
	// A file without the Namespace may leave the policies out.
	if got, notes := run(t, "GPW-067", ds, rules.Options{}), metricsNotes(t, ds, rules.Options{}); len(got) != 0 || notes == "" {
		t.Errorf("no Namespace object: %v %q", got, notes)
	}
}

// What a tenant writes in its own namespace changes nothing elsewhere.
func TestGPUMetricsTenantObjectsChangeNothing(t *testing.T) {
	tenant := openPolicy("deny", "{podSelector: {}}") +
		"apiVersion: v1\nkind: Service\nmetadata: {name: svc, namespace: tenant-a}\nspec: {type: NodePort, selector: {app: exp}, ports: [{port: 9400}]}\n---\n" +
		strings.Replace(gmConfig(`"version: 2\nmetrics: [{name: d, enrichment: {kubernetes: false}}]\noutputs: {prometheus: {type: prometheus}}\n"`), "namespace: gpu-operator", "namespace: tenant-a", 1) +
		strings.ReplaceAll(exporter(dcgmImage, operatorEnv+podRes, ""), "gpu-operator", "tenant-a")
	def := gmNS + chartStyle("") + gmConfig(chartConfig)
	alone := run(t, "GPW-067", def, rules.Options{FromCluster: true})
	both := run(t, "GPW-067", openNS+tenant+def, rules.Options{FromCluster: true})
	var mine []rules.Finding
	for _, f := range both {
		if f.Namespace == "gpu-operator" {
			mine = append(mine, f)
		}
	}
	if len(alone) != 1 || len(mine) != 1 || alone[0].Message != mine[0].Message {
		t.Errorf("alone %v, with a tenant %v", alone, both)
	}
}

func TestGPUMetricsWrongType(t *testing.T) {
	for name, m := range map[string]string{
		"hostNetwork":   exporter(dcgmImage, operatorEnv+podRes, ", hostNetwork: 'yes'"),
		"args":          exporter(dcgmImage, operatorEnv+podRes+", args: '-a :1'", ""),
		"env value":     exporter(dcgmImage, ", env: [{name: DCGM_EXPORTER_LISTEN, value: 9400}]"+podRes, ""),
		"hostPort":      exporter(dcgmImage, operatorEnv+podRes+", ports: [{containerPort: 9400, hostPort: 'x'}]", ""),
		"mount path":    exporter(dcgmImage, operatorEnv+", volumeMounts: [{name: pr, mountPath: 1}]", ""),
		"Service type":  exporter(dcgmImage, operatorEnv+podRes, "") + gmService("{type: 1, selector: {app: exp}, ports: [{port: 9400}]}"),
		"Service ports": exporter(dcgmImage, operatorEnv+podRes, "") + gmService("{type: NodePort, selector: {app: exp}, ports: 9400}"),
		"ConfigMap":     chartStyle("") + "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: cfg, namespace: gpu-operator}\ndata: {config.yaml: 3}\n---\n",
		"NetworkPolicy": exporter(dcgmImage, operatorEnv+podRes, "") + gmPolicy("{podSelector: {}, ingress: 3}"),
	} {
		if notes := metricsNotes(t, gmNS+m, rules.Options{}); !strings.Contains(notes, rules.SkipSetting) {
			t.Errorf("%s: want the scan incomplete, got %q", name, notes)
		}
	}
	// null is absent.
	null := exporter(dcgmImage, operatorEnv+podRes+", args: null, ports: null", ", hostNetwork: null") +
		gmService("{type: null, selector: null, ports: null}")
	if got, notes := run(t, "GPW-067", gmNS+null, rules.Options{}), metricsNotes(t, gmNS+null, rules.Options{}); len(got) != 1 || notes != "" {
		t.Errorf("null: %v %q", got, notes)
	}
}

// Services and the config file are read once, however many pods there are.
func TestGPUMetricsWork(t *testing.T) {
	var b strings.Builder
	b.WriteString(gmNS + gmConfig(chartConfig))
	const n = 300
	for i := range n {
		fmt.Fprintf(&b, "apiVersion: v1\nkind: Service\nmetadata: {name: s%d, namespace: gpu-operator}\nspec: {type: NodePort, selector: {app: x%d}}\n---\n", i, i)
		b.WriteString(strings.Replace(chartStyle(""), "name: exp,", fmt.Sprintf("name: exp%d,", i), 1))
	}
	res, err := collect.Decode([]byte(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	services, configs := rules.GPUMetricsWork(res)
	if services != n || configs != 1 {
		t.Errorf("read %d services and %d config files", services, configs)
	}
}

// A tenant's egress policy closes nothing on the exporter, and it can start late
// on new pods, so it does not quiet the rule. Only ingress rules for the
// exporter's pods do.
func TestGPUMetricsEgressIsNoProtection(t *testing.T) {
	policy := func(ns, spec string) string {
		return "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: e, namespace: " + ns + "}\nspec: " + spec + "\n---\n"
	}
	tenant := "apiVersion: v1\nkind: Namespace\nmetadata: {name: team-a}\n---\n" + policy("team-a", "{podSelector: {}, policyTypes: [Egress]}")
	def := exporter(dcgmImage, operatorEnv+podRes, "")
	for name, m := range map[string]string{
		"tenant denies egress":               gmNS + tenant + def,
		"exporter's namespace denies egress": gmNS + policy("gpu-operator", "{podSelector: {}, policyTypes: [Egress]}") + def,
	} {
		if got := run(t, "GPW-067", m, rules.Options{FromCluster: true}); len(got) != 1 {
			t.Errorf("%s: %v", name, got)
		}
	}
	if got := run(t, "GPW-067", gmNS+tenant+def+monitoringOnly, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("ingress on the exporter: %v", got)
	}
}
