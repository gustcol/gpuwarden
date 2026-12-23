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

const (
	ccClasses = `
{apiVersion: node.k8s.io/v1, kind: RuntimeClass, metadata: {name: snp}, handler: kata-qemu-snp}
---
{apiVersion: node.k8s.io/v1, kind: RuntimeClass, metadata: {name: dev}, handler: kata-qemu-coco-dev}
---
{apiVersion: node.k8s.io/v1, kind: RuntimeClass, metadata: {name: plain}, handler: runc}
`
	ccPod    = "---\n{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: cc, annotations: {%s}}, spec: {runtimeClassName: %s, nodeName: n1, containers: [{name: c, resources: {limits: {nvidia.com/pgpu: 1}}}]}}\n"
	ccNode   = "---\n{apiVersion: v1, kind: Node, metadata: {name: %s, labels: {nvidia.com/cc.mode: 'on', nvidia.com/cc.mode.state: '%s'%s}}, status: {allocatable: {nvidia.com/pgpu: 1, nvidia.com/gpu: 1}}}\n"
	ccPolicy = "---\n{apiVersion: nvidia.com/v1, kind: ClusterPolicy, metadata: {name: cp}, spec: {sandboxWorkloads: {enabled: true, mode: kata}, ccManager: {enabled: true, defaultMode: '%s'}}}\n"
	broker   = "---\n{apiVersion: confidentialcontainers.org/v1alpha1, kind: KbsConfig, metadata: {name: %s, namespace: kbs}}\n"
	apiPod   = "---\n{apiVersion: v1, kind: Pod, metadata: {name: %s, namespace: kube-system, labels: {component: kube-apiserver}}, spec: {containers: [{name: c, command: [kube-apiserver%s]}]}}\n"
	class    = "\n---\n{apiVersion: storage.k8s.io/v1, kind: StorageClass, metadata: {name: s}, provisioner: driver.longhorn.io}\n"
	volume   = "---\n{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: v, namespace: %s}, spec: {storageClassName: s}}\n"
	kernel   = "io.katacontainers.config.hypervisor.kernel: /x"
	debug    = "io.katacontainers.config.hypervisor.enable_debug: 'true'"
)

func TestConfidentialFingerprints(t *testing.T) {
	pod := func(annotations, class string) string { return ccClasses + fill(ccPod, annotations, class) }
	shared := func(replicas string) string {
		return pod("", "snp") + fill(ccNode, "n1", "on", ", nvidia.com/gpu.replicas: '"+replicas+"'")
	}
	for name, c := range map[string]struct {
		rule, before, after string
		same                bool
	}{
		"another runtime class":         {"GPW-300", pod("", "plain"), ccClasses + strings.Replace(fill(ccPod, "", ""), "runtimeClassName: , ", "", 1), false},
		"another handler":               {"GPW-301", pod("", "dev"), strings.Replace(pod("", "dev"), "coco-dev", "snp-debug", 1), false},
		"another annotation":            {"GPW-302", pod(kernel, "snp"), pod(kernel+", "+debug, "snp"), false},
		"another value":                 {"GPW-302", pod(kernel, "snp"), pod(kernel+"y", "snp"), true},
		"an annotation without policy":  {"GPW-303", pod("", "snp"), pod(kernel, "snp"), true},
		"another node state":            {"GPW-304", pod("", "snp") + fill(ccNode, "n1", "failed", ""), pod("", "snp") + fill(ccNode, "n1", "devtools", ""), false},
		"the pod moved":                 {"GPW-305", pod("", "snp") + fill(ccNode, "n1", "failed", ""), strings.ReplaceAll(pod("", "snp")+fill(ccNode, "n1", "failed", ""), "n1", "n2"), true},
		"the pod's node state":          {"GPW-305", pod("", "snp") + fill(ccNode, "n1", "failed", ""), pod("", "snp") + fill(ccNode, "n1", "devtools", ""), false},
		"one more node, default off":    {"GPW-306", pod("", "snp") + fill(ccPolicy, "off"), pod("", "snp") + fill(ccPolicy, "off") + fill(ccNode, "n1", "on", ""), true},
		"another default mode":          {"GPW-306", pod("", "snp") + fill(ccPolicy, "off"), pod("", "snp") + fill(ccPolicy, "devtools"), false},
		"more replicas":                 {"GPW-307", shared("2"), shared("4"), true},
		"MIG as well":                   {"GPW-307", shared("2"), shared("2', nvidia.com/mig.config: 'all-1g.5gb"), false},
		"a second key broker":           {"GPW-308", pod("", "snp") + fill(broker, "b"), pod("", "snp") + fill(broker, "b") + fill(broker, "a"), true},
		"a new plugin on another node":  {"GPW-309", pod("", "snp") + fill(ccNode, "n1", "on", ""), pod("", "snp") + fill(ccNode, "n2", "on", ""), false},
		"another API server":            {"GPW-320", fill(apiPod, "b", ""), fill(apiPod, "b", "") + fill(apiPod, "a", ""), true},
		"an API server that has it":     {"GPW-320", fill(apiPod, "b", ""), fill(apiPod, "b", "") + fill(apiPod, "a", ", --encryption-provider-config=/x"), true},
		"another tenant with a volume":  {"GPW-321", class + fill(volume, "a"), class + fill(volume, "a") + fill(volume, "b"), true},
		"an RDMA device and a network":  {"GPW-323", pod("k8s.v1.cni.cncf.io/networks: x", "snp"), strings.Replace(pod("k8s.v1.cni.cncf.io/networks: x", "snp"), "nvidia.com/pgpu: 1", "rdma/ib: 1", 1), false},
		"another network on the pod":    {"GPW-323", pod("k8s.v1.cni.cncf.io/networks: x", "snp"), pod("k8s.v1.cni.cncf.io/networks: y", "snp"), true},
		"Cilium named another way, off": {"GPW-322", "{apiVersion: v1, kind: ConfigMap, metadata: {name: cilium-config, namespace: kube-system}, data: {}}", "{apiVersion: v1, kind: ConfigMap, metadata: {name: cilium-config, namespace: kube-system}, data: {enable-wireguard: 'false'}}", true},
	} {
		get := func(text1 string) string {
			t.Helper()
			r, err := scan.Run(context.Background(), text(text1), scan.Options{Rules: []string{c.rule}, ConfidentialNamespaces: []string{"cc"}})
			if err != nil && !errors.Is(err, scan.ErrIncomplete) {
				t.Fatalf("%s: %v", name, err)
			}
			if len(r.Findings) != 1 {
				t.Fatalf("%s: %d findings: %+v", name, len(r.Findings), r.Findings)
			}
			if r.Findings[0].Evidence == "" {
				t.Errorf("%s: no evidence level", name)
			}
			return r.Findings[0].Fingerprint
		}
		if before, after := get(c.before), get(c.after); (before == after) != c.same {
			t.Errorf("%s: %s has the same fingerprint = %v, want %v", name, c.rule, !c.same, c.same)
		}
	}
}

func TestConfidentialClaims(t *testing.T) {
	status := func(r *scan.Result, id string) scan.Rule {
		return r.Rules[slices.IndexFunc(r.Rules, func(x scan.Rule) bool { return x.ID == id })]
	}
	reason := func(r *scan.Result, why string) bool {
		return slices.ContainsFunc(r.Notes, func(n scan.Note) bool { return n.Reason == why })
	}
	plain := "{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: a}, spec: {containers: [{name: c}]}}"
	cilium := "\n---\n{apiVersion: v1, kind: ConfigMap, metadata: {name: cilium-config, namespace: kube-system}, data: {enable-wireguard: 'true'}}"

	// Nothing claims it: the rules don't apply, and the scan is complete.
	r := mustRun(t, text(plain+cilium), scan.Options{})
	if s := status(r, "GPW-303"); s.Status != scan.RuleNotApplicable || s.Detail == "" {
		t.Errorf("no claim: %+v", s)
	}
	if !r.Complete || !reason(r, "not-covered") || !reason(r, "not-judged") {
		t.Errorf("complete %v, notes %+v", r.Complete, r.Notes)
	}

	// A claim that could not be judged makes the command exit 3.
	r, err := scan.Run(context.Background(), text(plain), scan.Options{ConfidentialNamespaces: []string{"typo-*"}})
	if !errors.Is(err, scan.ErrIncomplete) {
		t.Fatalf("a claim about no namespace: %v", err)
	}
	if s := status(r, "GPW-300"); s.Status != scan.RulePartial || s.Detail == "" {
		t.Errorf("a claim about no namespace: %+v", s)
	}
	if !slices.ContainsFunc(r.Gaps, func(g scan.Gap) bool { return g.RuleID == "GPW-300" && g.Reason == scan.GapSettingUnknown }) {
		t.Errorf("gaps: %+v", r.Gaps)
	}

	// The handlers in the options reach the rules.
	in := text(strings.Replace(ccClasses, "handler: runc", "handler: mine", 1) + fill(ccPod, "", "plain"))
	r, _ = scan.Run(context.Background(), in, scan.Options{ConfidentialHandlers: []string{"mine"}})
	if r == nil || status(r, "GPW-303").Status == scan.RuleNotApplicable {
		t.Error("ConfidentialHandlers has no effect")
	}
	r, _ = scan.Run(context.Background(), in, scan.Options{OrdinaryHandlers: []string{"mine"}})
	if r == nil || status(r, "GPW-303").Status != scan.RuleNotApplicable {
		t.Error("OrdinaryHandlers has no effect")
	}
	for name, o := range map[string]scan.Options{
		"built in":  {OrdinaryHandlers: []string{"kata-qemu-snp"}},
		"both":      {OrdinaryHandlers: []string{"x"}, ConfidentialHandlers: []string{"x"}},
		"a pattern": {ConfidentialNamespaces: []string{"["}},
		"empty":     {ConfidentialHandlers: []string{""}},
	} {
		if _, err := scan.Run(context.Background(), in, o); err == nil || errors.Is(err, scan.ErrIncomplete) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
