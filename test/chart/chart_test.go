// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package chart checks the Helm chart. The files the chart copies from deploy/
// are compared on every run. The checks on rendered output need helm, so
// tools/chart-test.sh renders the chart and sets GPUWARDEN_CHART_RENDERED.
package chart

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const root = "../../"

type object = map[string]any

func docs(t *testing.T, path string) []object {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []object
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var d object
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if d != nil {
			out = append(out, d)
		}
	}
}

func dig(v any, path ...any) any {
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, _ := v.(object)
			v = m[k]
		case int:
			l, _ := v.([]any)
			if k >= len(l) {
				return nil
			}
			v = l[k]
		}
	}
	return v
}

func find(t *testing.T, list []object, kind, name string) object {
	t.Helper()
	for _, d := range list {
		if d["kind"] == kind && (name == "" || dig(d, "metadata", "name") == name) {
			return d
		}
	}
	t.Fatalf("no %s %s", kind, name)
	return nil
}

func ruleList(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v []any
	if err := yaml.Unmarshal(data, &v); err != nil || len(v) == 0 {
		t.Fatalf("%s: %d rules, %v", path, len(v), err)
	}
	return v
}

func scannerRules(t *testing.T) any {
	return find(t, docs(t, root+"deploy/scanner-rbac.yaml"), "ClusterRole", "")["rules"]
}

func agentRules(t *testing.T) any {
	return find(t, docs(t, root+"deploy/agent/02-rbac.yaml"), "ClusterRole", "")["rules"]
}

// withoutNodes takes out the rule that agent.nodeAccess adds in the chart: get,
// and nothing else, on nodes. It must be there once.
func withoutNodes(t *testing.T, rules any) any {
	t.Helper()
	node := object{"apiGroups": []any{""}, "resources": []any{"nodes"}, "verbs": []any{"get"}}
	all := rules.([]any)
	out := slices.DeleteFunc(slices.Clone(all), func(r any) bool { return reflect.DeepEqual(r, node) })
	if len(out) != len(all)-1 {
		t.Fatalf("%d rule(s) for nodes in %v, want one", len(all)-len(out), all)
	}
	return out
}

func TestChartFilesMatchDeploy(t *testing.T) {
	files := root + "charts/gpuwarden/files/"
	if !reflect.DeepEqual(ruleList(t, files+"scanner-rules.yaml"), scannerRules(t)) {
		t.Error("the chart's scanner rules differ from deploy/scanner-rbac.yaml")
	}
	if !reflect.DeepEqual(ruleList(t, files+"agent-rules.yaml"), withoutNodes(t, agentRules(t))) {
		t.Error("the chart's agent rules differ from deploy/agent/02-rbac.yaml")
	}
	board, err := os.ReadFile(files + "dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	if src, err := os.ReadFile(root + "deploy/prometheus/grafana/gpuwarden.json"); err != nil || !bytes.Equal(board, src) {
		t.Errorf("the chart's dashboard differs from deploy/prometheus/grafana/gpuwarden.json: %v", err)
	}
	want := docs(t, root+"deploy/prometheus/promtool/rules.yaml")[0]["groups"]
	if got := docs(t, files+"prometheus-rules.yaml")[0]["groups"]; !reflect.DeepEqual(got, want) {
		t.Error("the chart's alert rules differ from deploy/prometheus/promtool/rules.yaml")
	}
}

// rendered returns the objects of each scenario tools/chart-test.sh rendered.
func rendered(t *testing.T) map[string][]object {
	t.Helper()
	dir := os.Getenv("GPUWARDEN_CHART_RENDERED")
	if dir == "" {
		t.Skip("needs helm: run tools/chart-test.sh")
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*", "*.yaml"))
	if len(files) == 0 {
		t.Fatalf("nothing rendered in %s", dir)
	}
	out := map[string][]object{}
	for _, f := range files {
		name := filepath.Base(filepath.Dir(f))
		out[name] = append(out[name], docs(t, f)...)
	}
	return out
}

// A kind that is not listed here fails, so a new one gets a look first.
var allowedKinds = []string{
	"ClusterRole", "ClusterRoleBinding", "ConfigMap", "CronJob", "DaemonSet", "Deployment",
	"NetworkPolicy", "PersistentVolumeClaim", "PrometheusRule", "Role",
	"RoleBinding", "Service", "ServiceAccount", "ServiceMonitor",
}

func strs(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func TestRenderedGrantsNoWrite(t *testing.T) {
	for name, list := range rendered(t) {
		roles, accounts := map[string]bool{}, map[string]bool{}
		for _, d := range list {
			n, _ := dig(d, "metadata", "name").(string)
			switch d["kind"] {
			case "Role", "ClusterRole":
				roles[d["kind"].(string)+"/"+n] = true
			case "ServiceAccount":
				accounts[n] = true
			}
		}
		for _, d := range list {
			kind, _ := d["kind"].(string)
			id := name + ": " + kind + " " + dig(d, "metadata", "name").(string)
			if !slices.Contains(allowedKinds, kind) {
				t.Errorf("%s: kind is not expected", id)
			}
			for k := range asMap(dig(d, "metadata", "annotations")) {
				if strings.HasPrefix(k, "helm.sh/") {
					t.Errorf("%s: %s: no hooks and nothing kept on uninstall", id, k)
				}
			}
			switch kind {
			case "Role", "ClusterRole":
				if d["aggregationRule"] != nil {
					t.Errorf("%s: aggregationRule can pull in rules of other roles", id)
				}
				rules, _ := d["rules"].([]any)
				if len(rules) == 0 {
					t.Errorf("%s: no rules", id)
				}
				for _, r := range rules {
					verbs := strs(dig(r, "verbs"))
					if len(verbs) == 0 {
						t.Errorf("%s: rule without verbs", id)
					}
					for _, v := range verbs {
						if v != "get" && v != "list" && v != "watch" {
							t.Errorf("%s: verb %q is not read only", id, v)
						}
					}
					for _, key := range []string{"apiGroups", "resources", "resourceNames", "verbs", "nonResourceURLs"} {
						for _, x := range strs(dig(r, key)) {
							if strings.Contains(x, "*") {
								t.Errorf("%s: wildcard in %s", id, key)
							}
						}
					}
					for _, res := range strs(dig(r, "resources")) {
						if strings.HasPrefix(res, "secrets") {
							t.Errorf("%s: grants Secrets", id)
						}
					}
				}
			case "RoleBinding", "ClusterRoleBinding":
				// A binding to a role from outside the chart, such as
				// cluster-admin, would grant what no rule here shows.
				ref := dig(d, "roleRef", "kind").(string) + "/" + dig(d, "roleRef", "name").(string)
				if !roles[ref] {
					t.Errorf("%s: binds %s, which the chart does not define", id, ref)
				}
				subjects, _ := d["subjects"].([]any)
				for _, s := range subjects {
					n, _ := dig(s, "name").(string)
					if dig(s, "kind") != "ServiceAccount" || !accounts[n] {
						t.Errorf("%s: subject %v is not an account of the chart", id, s)
					}
				}
			}
		}
	}
}

func asMap(v any) object {
	m, _ := v.(object)
	return m
}

func TestRenderedRulesMatchDeploy(t *testing.T) {
	all := rendered(t)
	seen := 0
	for name, list := range all {
		for _, d := range list {
			if d["kind"] != "ClusterRole" {
				continue
			}
			want := scannerRules(t)
			if dig(d, "metadata", "labels", "app.kubernetes.io/component") == "agent" {
				want = agentRules(t)
				if strings.HasPrefix(name, "nonodes-") {
					want = withoutNodes(t, want)
				}
			}
			seen++
			if !reflect.DeepEqual(d["rules"], want) {
				t.Errorf("%s: %v differs from deploy/", name, dig(d, "metadata", "name"))
			}
		}
	}
	if seen == 0 {
		t.Error("no ClusterRole in any scenario")
	}
}

// The dashboard is off by default. When on, its ConfigMap carries the label
// the Grafana sidecar looks for and the file as it is, and nothing else.
func TestRenderedDashboard(t *testing.T) {
	all := rendered(t)
	want, err := os.ReadFile(root + "deploy/prometheus/grafana/gpuwarden.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, list := range all {
		var maps []object
		for _, d := range list {
			if d["kind"] == "ConfigMap" {
				maps = append(maps, d)
			}
		}
		if name != "everything" && name != "openshift" {
			if len(maps) != 0 {
				t.Errorf("%s: a ConfigMap without grafanaDashboard.enabled", name)
			}
			continue
		}
		if len(maps) != 1 {
			t.Fatalf("%s: %d ConfigMaps", name, len(maps))
		}
		if dig(maps[0], "metadata", "labels", "grafana_dashboard") != "1" {
			t.Errorf("%s: labels %v", name, dig(maps[0], "metadata", "labels"))
		}
		data := asMap(maps[0]["data"])
		got, _ := data["gpuwarden.json"].(string)
		if len(data) != 1 || strings.TrimSpace(got) != strings.TrimSpace(string(want)) {
			t.Errorf("%s: the ConfigMap does not hold the dashboard", name)
		}
	}
}

func workloads(list []object) map[string]any {
	out := map[string]any{}
	for _, d := range list {
		component, _ := dig(d, "metadata", "labels", "app.kubernetes.io/component").(string)
		switch d["kind"] {
		case "Deployment", "DaemonSet":
			out[component] = dig(d, "spec", "template", "spec")
		case "CronJob":
			out[component] = dig(d, "spec", "jobTemplate", "spec", "template", "spec")
		}
	}
	return out
}

func TestRenderedPodsAreHardened(t *testing.T) {
	for name, list := range rendered(t) {
		for _, d := range list {
			if d["kind"] == "ServiceAccount" && d["automountServiceAccountToken"] != false {
				t.Errorf("%s: a service account mounts its token by default", name)
			}
		}
		for component, spec := range workloads(list) {
			id := name + ": " + component
			hostPID := dig(spec, "hostPID") == true
			if hostPID && (component != "agent" || !strings.Contains(name, "hostpid")) {
				t.Errorf("%s: hostPID", id)
			}
			if dig(spec, "hostNetwork") != nil || dig(spec, "hostIPC") != nil {
				t.Errorf("%s: host namespace", id)
			}
			volumes, _ := dig(spec, "volumes").([]any)
			for _, v := range volumes {
				if dig(v, "hostPath") != nil {
					t.Errorf("%s: hostPath volume", id)
				}
			}
			if token := dig(spec, "automountServiceAccountToken"); token != (component != "exporter") {
				t.Errorf("%s: token mounted = %v", id, token)
			}
			if !hostPID && dig(spec, "securityContext", "runAsNonRoot") != true {
				t.Errorf("%s: runAsNonRoot", id)
			}
			if dig(spec, "securityContext", "runAsUser") != nil {
				t.Errorf("%s: pod runAsUser", id)
			}
			if strings.Contains(name, "openshift") && dig(spec, "securityContext", "fsGroup") != nil {
				t.Errorf("%s: restricted-v2 refuses a fixed fsGroup", id)
			}
			if dig(spec, "initContainers") != nil {
				t.Errorf("%s: init containers are not checked", id)
			}
			containers, _ := dig(spec, "containers").([]any)
			if len(containers) != 1 {
				t.Fatalf("%s: %d containers", id, len(containers))
			}
			c := containers[0]
			sc := dig(c, "securityContext")
			if dig(sc, "allowPrivilegeEscalation") != false || dig(sc, "readOnlyRootFilesystem") != true ||
				dig(sc, "privileged") != nil || !slices.Equal(strs(dig(sc, "capabilities", "drop")), []string{"ALL"}) {
				t.Errorf("%s: container security context %v", id, sc)
			}
			added := strs(dig(sc, "capabilities", "add"))
			if (!hostPID && (len(added) != 0 || dig(sc, "runAsUser") != nil)) ||
				(hostPID && !slices.Equal(added, []string{"DAC_READ_SEARCH", "SYS_PTRACE"})) {
				t.Errorf("%s: capabilities %v, runAsUser %v", id, added, dig(sc, "runAsUser"))
			}
			// AppArmor is off only where it was asked for.
			var want any
			if strings.Contains(name, "apparmor") && component == "agent" {
				want = "Unconfined"
			}
			if apparmor := dig(sc, "appArmorProfile", "type"); apparmor != want || dig(spec, "securityContext", "appArmorProfile") != nil {
				t.Errorf("%s: appArmorProfile %v", id, apparmor)
			}
			if dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" &&
				dig(sc, "seccompProfile", "type") != "RuntimeDefault" {
				t.Errorf("%s: seccomp", id)
			}
			// The hostPID agent reads all of /proc.
			if hostPID && !strings.Contains(name, "owncpu") && dig(c, "resources", "limits", "cpu") != "500m" {
				t.Errorf("%s: cpu limit %v", id, dig(c, "resources", "limits", "cpu"))
			}
			for _, k := range []string{"requests", "limits"} {
				if dig(c, "resources", k, "cpu") == nil || dig(c, "resources", k, "memory") == nil {
					t.Errorf("%s: no resource %s", id, k)
				}
			}
		}
	}
}

func same(t *testing.T, what string, got, want any, paths ...[]any) {
	t.Helper()
	for _, p := range paths {
		if g, w := dig(got, p...), dig(want, p...); !reflect.DeepEqual(g, w) {
			t.Errorf("%s: %v = %v, deploy/ has %v", what, p, g, w)
		}
	}
}

// With default values the pods are the ones of the manifests in deploy/.
func TestRenderedPodsMatchDeploy(t *testing.T) {
	all := rendered(t)
	pod := func(path, kind string) any {
		d := find(t, docs(t, root+path), kind, "")
		if kind == "CronJob" {
			return dig(d, "spec", "jobTemplate", "spec", "template", "spec")
		}
		return dig(d, "spec", "template", "spec")
	}
	container := [][]any{
		{"containers", 0, "args"}, {"containers", 0, "env"}, {"containers", 0, "ports"},
		{"containers", 0, "securityContext"}, {"containers", 0, "volumeMounts"},
		{"containers", 0, "resources"}, {"containers", 0, "readinessProbe"},
		{"securityContext"},
	}

	everything := workloads(all["everything"])
	same(t, "scan", everything["scan"], pod("deploy/prometheus/02-cronjob.yaml", "CronJob"), container...)
	same(t, "exporter", everything["exporter"], pod("deploy/prometheus/03-exporter.yaml", "Deployment"), container...)
	same(t, "agent", everything["agent"], pod("deploy/agent/03-daemonset.yaml", "DaemonSet"),
		append(container, []any{"nodeSelector"}, []any{"tolerations"})...)

	// The hostPID variant takes the same resources value as the default one.
	same(t, "hostPID agent", workloads(all["agent-hostpid"])["agent"],
		pod("deploy/agent/optional/hostpid.yaml", "DaemonSet"),
		[]any{"hostPID"}, []any{"securityContext"}, []any{"nodeSelector"}, []any{"tolerations"},
		[]any{"containers", 0, "args"}, []any{"containers", 0, "securityContext"})

	cron := find(t, all["everything"], "CronJob", "")
	wantCron := find(t, docs(t, root+"deploy/prometheus/02-cronjob.yaml"), "CronJob", "")
	for _, k := range []string{"schedule", "concurrencyPolicy", "startingDeadlineSeconds"} {
		same(t, "CronJob", cron, wantCron, []any{"spec", k})
	}
	rule := find(t, all["everything"], "PrometheusRule", "")
	wantRule := find(t, docs(t, root+"deploy/prometheus/prometheusrule.yaml"), "PrometheusRule", "")
	same(t, "PrometheusRule", rule, wantRule, []any{"spec"})
}
