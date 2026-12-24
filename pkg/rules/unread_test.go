// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// hostileWorkload is one object of a workload kind that trips the pod rules.
func hostileWorkload(t *testing.T, kind string) model.Resource {
	t.Helper()
	spec := `{hostIPC: true, hostPID: true, hostNetwork: true, containers: [{name: c, image: i,
	 securityContext: {privileged: true, procMount: Unmasked}, ports: [{hostPort: 1, containerPort: 1}],
	 env: [{name: NVIDIA_VISIBLE_DEVICES, value: all}]}],
	 volumes: [{name: a, hostPath: {path: /dev/nvidia0}}, {name: b, hostPath: {path: /dev/shm}},
	 {name: d, hostPath: {path: /run/containerd/containerd.sock}}]}`
	wrap := "{template: {spec: " + spec + "}}"
	switch kind {
	case "Pod":
		wrap = spec
	case "CronJob":
		wrap = "{jobTemplate: {spec: {template: {spec: " + spec + "}}}}"
	}
	res, err := collect.Decode([]byte(fmt.Sprintf("apiVersion: v1\nkind: %s\nmetadata: {name: w-%s, namespace: tenant-w}\nspec: %s\n",
		kind, kind, wrap)))
	if err != nil {
		t.Fatal(err)
	}
	return res[0]
}

// Whatever a rule finds because of a kind, it cannot find when that kind could
// not be read. So taking a kind away from the input must only ever remove
// findings of rules that then say they are incomplete.
func TestEveryRuleSaysWhenAKindItReadsIsMissing(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var all []model.Resource
	for _, dir := range []string{"../../test/fixtures/bad", "../../test/fixtures/gpu-inventory"} {
		res, err := collect.FromDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, res...)
	}
	for _, kind := range []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
		"ReplicationController", "Job", "CronJob", "DeploymentConfig"} {
		all = append(all, hostileWorkload(t, kind))
	}
	kinds := map[string]bool{}
	for _, r := range all {
		kinds[r.Kind()] = true
	}
	key := func(f rules.Finding) string {
		return f.RuleID + " " + f.Kind + " " + f.Namespace + "/" + f.Name + " " + f.AffectedNamespace + " " + f.Message
	}
	opts := rules.Options{Platform: rules.PlatformOpenShift}
	full := rules.EvaluateWith(rs, all, opts)
	missing := map[string][]string{}
	for kind := range kinds {
		var less []model.Resource
		for _, r := range all {
			if r.Kind() != kind {
				less = append(less, r)
			}
		}
		still := map[string]bool{}
		for _, f := range rules.EvaluateWith(rs, less, opts) {
			still[key(f)] = true
		}
		o := opts
		o.NotCollected = map[string]bool{kind: true}
		said := map[string]bool{}
		for _, s := range rules.Skips(rs, o) {
			said[s.RuleID] = s.Reason == rules.SkipNotCollected
		}
		for _, f := range full {
			// Project objects stand in for Namespaces; the collector reports
			// the pair as Namespace.
			if kind != "Project" && !still[key(f)] && !said[f.RuleID] && !slices.Contains(missing[kind], f.RuleID) {
				missing[kind] = append(missing[kind], f.RuleID)
			}
		}
	}
	for kind, ids := range missing {
		slices.Sort(ids)
		t.Errorf("without %s these rules lose findings and do not say so: %v", kind, ids)
	}
}

// The same for the kinds a rule reads to reach its verdict, which the
// fixtures may not exercise.
func TestRulesArePartialWithoutTheKindsTheyRead(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for kind, checks := range map[string][]string{
		"StatefulSet":           {"privileged", "hostpath", "gpu-no-quota", "gpu-time-slicing", "dra-no-quota"},
		"Job":                   {"privileged", "gpu-queue-bypass", "mig-capability"},
		"ReplicaSet":            {"privileged"},
		"DeploymentConfig":      {"host-ipc"},
		"ResourceClaim":         {"dra-admin-access", "dra-no-quota", "gpu-env-bypass"},
		"ResourceClaimTemplate": {"dra-admin-access", "dra-no-quota", "gpu-env-bypass"},
		"ResourceSlice":         {"gpu-node-shared", "gpu-node-replicas", "gpu-node-mig-state"},
		"DeviceClass":           {"dra-no-quota", "gpu-env-bypass"},
		"ConfigMap":             {"gpu-no-quota", "gpu-node-shared"},
		"Node":                  {"gpu-env-bypass", "gpu-nvidia-runtime"},
		"PersistentVolume":      {"gpu-env-bypass"},
		"PersistentVolumeClaim": {"gpu-env-bypass"},
		"Namespace":             {"psa-missing", "psa-privileged", "psa-baseline", "gpu-queue-bypass"},
	} {
		said := map[string]bool{}
		for _, s := range rules.Skips(rs, rules.Options{Platform: rules.PlatformKubernetes, NotCollected: map[string]bool{kind: true}}) {
			said[s.RuleID] = s.Reason == rules.SkipNotCollected
		}
		for _, check := range checks {
			for _, r := range rs {
				if r.Check == check && r.AppliesTo(rules.PlatformKubernetes) && !said[r.ID] {
					t.Errorf("%s (%s) does not say it lacks %s", r.ID, check, kind)
				}
			}
		}
	}
}

// A kind read only in part leaves the rules that use it partial, never clean.
func TestAKindReadInPartMakesRulesPartial(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	ids := func(o rules.Options) []string {
		var out []string
		for _, s := range rules.Skips(rs, o) {
			if s.Reason == rules.SkipNotCollected {
				out = append(out, s.RuleID)
			}
		}
		return out
	}
	o := rules.Options{Platform: rules.PlatformOpenShift, PartlyRead: map[string]bool{"Namespace": true}}
	got := ids(o)
	want := ids(rules.Options{Platform: rules.PlatformOpenShift, NotCollected: map[string]bool{"Namespace": true}})
	if len(got) == 0 || !slices.Equal(got, want) {
		t.Errorf("partly read: %v, not read: %v", got, want)
	}
	for _, s := range rules.Skips(rs, o) {
		if s.Reason == rules.SkipNotCollected && !s.Partial {
			t.Errorf("%s did not run although there is input", s.RuleID)
		}
	}
}
