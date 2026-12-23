// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/scan"
)

func tenantPod(name, ns, meta, spec, container string) string {
	return "---\n{apiVersion: v1, kind: Pod, metadata: {name: " + name + ", namespace: " + ns + meta + "}, spec: {" + spec +
		"containers: [{name: c" + container + "}]}}\n"
}

const hamiShare = ", resources: {limits: {nvidia.com/gpumem: 4096}}"

func found(t *testing.T, rule string, docs ...string) []string {
	t.Helper()
	r, err := scan.Run(context.Background(), text(docs...), scan.Options{Platform: "kubernetes", Rules: []string{rule}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Fingerprint)
	}
	slices.Sort(out)
	return out
}

func TestSchedulerRuleFingerprintsSurviveChangingDetails(t *testing.T) {
	limit := func(env, ann string) string {
		return tenantPod("p", "a", ann, "", hamiShare+", env: ["+env+"]")
	}
	const one = `{name: CUDA_DEVICE_MEMORY_LIMIT_0, value: "0"}`
	switches := func(host, flags string) string {
		return tenantPod("p", "a", "", "", ", image: nvcr.io/nvidia/tritonserver:26.07-py3, env: [{name: DYN_ENABLE_FRONTEND_ADMIN_API, value: '1'}, "+
			"{name: DYN_FRONTEND_ADMIN_HOST, "+host+"}], args: [--model-control-mode=explicit"+flags+"]")
	}
	share := func(ns string) string { return tenantPod("p", ns, "", "", hamiShare) }
	server := func(name, ns string) string {
		return tenantPod(name, ns, "", "", ", image: 'vllm/vllm-openai:v0.21.0'")
	}
	for name, c := range map[string]struct{ rule, before, after string }{
		"another limit variable": {"GPW-062", limit(one, ""), limit(one+`, {name: CUDA_DEVICE_MEMORY_LIMIT_1, value: "0"}`, "")},
		"env delivery":           {"GPW-062", limit(one, ""), limit(one, ", annotations: {hami.io/limit-delivery: env}")},
		"another address":        {"GPW-064", switches("value: 0.0.0.0", ""), switches("valueFrom: {fieldRef: {fieldPath: status.podIP}}", ", --allow-http=false")},
		"a third tenant":         {"GPW-065", share("a") + share("b"), share("a") + share("b") + share("c")},
		"another server":         {"GPW-056", server("p", "a"), server("p", "a") + server("o", "a")},
	} {
		before, after := found(t, c.rule, c.before), found(t, c.rule, c.after)
		if len(before) == 0 {
			t.Errorf("%s: no finding", name)
		}
		for _, f := range before {
			if !slices.Contains(after, f) {
				t.Errorf("%s: %v became %v", name, before, after)
			}
		}
	}
	two := found(t, "GPW-056", server("p", "a")+server("p", "b"))
	if len(two) != 2 || two[0] == two[1] {
		t.Errorf("two tenants' servers: %v", two)
	}
	volumes := tenantPod("p", "a", "", "volumes: [{name: v, nfs: {server: s, path: /a}}, {name: w, nfs: {server: s, path: /a}}], ", "")
	if got := found(t, "GPW-063", volumes); len(got) != 2 || got[0] == got[1] {
		t.Errorf("two volumes: %v", got)
	}
}

// A wrong type never ends in silence: the object is reported as not read.
func TestSchedulerFieldsOfTheWrongType(t *testing.T) {
	for name, doc := range map[string]string{
		"schedulerName":  tenantPod("p", "a", "", "schedulerName: 1, ", ""),
		"command":        tenantPod("p", "a", "", "", ", command: vllm"),
		"args item":      tenantPod("p", "a", "", "", ", args: [--port, 8000]"),
		"env value":      tenantPod("p", "a", "", "", ", env: [{name: VLLM_SERVER_DEV_MODE, value: 1}]"),
		"env entry":      tenantPod("p", "a", "", "", ", env: [x]"),
		"valueFrom":      tenantPod("p", "a", "", "", ", env: [{name: X, valueFrom: x}]"),
		"envFrom":        tenantPod("p", "a", "", "", ", envFrom: {configMapRef: {name: a}}"),
		"envFrom prefix": tenantPod("p", "a", "", "", ", envFrom: [{prefix: 1}]"),
		"mountPath":      tenantPod("p", "a", "", "", ", volumeMounts: [{name: v, mountPath: 1}]"),
		"volume":         tenantPod("p", "a", "", "volumes: [v], ", ""),
		"nfs":            tenantPod("p", "a", "", "volumes: [{name: v, nfs: s}], ", ""),
		"csi driver":     tenantPod("p", "a", "", "volumes: [{name: v, csi: {driver: 1}}], ", ""),
		"annotation":     tenantPod("p", "a", ", annotations: {gpu-fraction: 0.5}", "schedulerName: kai-scheduler, ", ""),
	} {
		r, err := scan.Run(context.Background(), text(doc), scan.Options{Platform: "kubernetes"})
		if !errors.Is(err, scan.ErrIncomplete) || r.Complete || !slices.ContainsFunc(r.Gaps, func(g scan.Gap) bool {
			return strings.Contains(g.Detail, "not ")
		}) {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

// A null counts as absent, and nothing a file says about a pod or its
// namespace removes a finding of these rules.
func TestSchedulerRulesAndWhatAFileClaims(t *testing.T) {
	nulls := tenantPod("p", "a", ", annotations: {gpu-fraction: null}", "schedulerName: null, volumes: [{name: v, nfs: null, csi: null}], ",
		", command: null, args: null, envFrom: null, env: [{name: X, value: null, valueFrom: null}], volumeMounts: null, resources: {limits: {nvidia.com/gpumem: null}}")
	for _, rule := range []string{"GPW-062", "GPW-063", "GPW-064", "GPW-065"} {
		if got := found(t, rule, nulls); len(got) != 0 {
			t.Errorf("%s on nulls: %v", rule, got)
		}
	}
	claims := "---\n{apiVersion: v1, kind: Namespace, metadata: {name: a, labels: {openshift.io/run-level: '0', pod-security.kubernetes.io/enforce: privileged}, annotations: {openshift.io/node-selector: ''}}}\n"
	ended := func(ns string) string {
		return "---\n{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: " + ns + ", ownerReferences: [{apiVersion: apps/v1, kind: DaemonSet, name: gone, controller: true}]}, " +
			"spec: {priorityClassName: system-node-critical, volumes: [{name: v, nfs: {server: s, path: /a}}], containers: [{name: c" + hamiShare +
			", env: [{name: CUDA_DISABLE_CONTROL, value: 'true'}, {name: VLLM_SERVER_DEV_MODE, value: '1'}]}]}, status: {phase: Succeeded}}\n"
	}
	for _, rule := range []string{"GPW-062", "GPW-063", "GPW-064", "GPW-065"} {
		if got := found(t, rule, claims, ended("a")+ended("b")); len(got) != 2 {
			t.Errorf("%s: %v", rule, got)
		}
	}
}
