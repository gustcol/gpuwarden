// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanned evaluates resources and returns the report's findings. It fails when
// two findings share a fingerprint.
func scanned(t *testing.T, name string, rs []rules.Rule, res []model.Resource, platform string) map[string]report.Finding {
	t.Helper()
	ran, err := rules.Run(context.Background(), rs, res, rules.Options{Platform: platform,
		ConfidentialNamespaces: []string{"tenant-cc"}}) // as the fixtures say
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]report.Finding{}
	for _, f := range report.Build(report.Input{Rules: rs, Findings: ran.Findings}).Findings {
		if other, dup := out[f.Fingerprint]; dup {
			t.Errorf("%s: two findings of %s share a fingerprint:\n%s\n%s", name, f.RuleID, other.Message, f.Message)
		}
		out[f.Fingerprint] = f
	}
	return out
}

// survives checks that every finding of the original scan is still there, under
// the same fingerprint, after each change.
func survives(t *testing.T, rs []rules.Rule, platform string, load func() []model.Resource,
	changes map[string]func([]model.Resource) []model.Resource) {
	t.Helper()
	before := scanned(t, "original", rs, load(), platform)
	covered := map[string]bool{}
	for _, f := range before {
		covered[f.RuleID] = true
	}
	for _, r := range rs {
		if !covered[r.ID] {
			t.Errorf("no fixture has a finding of %s, so it is not tested here", r.ID)
		}
	}
	for name, change := range changes {
		after := scanned(t, name, rs, change(load()), platform)
		for id, f := range before {
			if _, ok := after[id]; !ok {
				t.Errorf("%s: %s on %s %s/%s got a new fingerprint: %s", name, f.RuleID,
					f.Resource.Kind, f.Resource.Namespace, f.Resource.Name, f.Message)
			}
		}
	}
}

// Someone who accepted a finding must not see it again because an unrelated
// tenant, node or pod arrived. This runs every rule.
func TestFingerprintSurvivesUnrelatedObjects(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	load := func() []model.Resource {
		res, err := collect.FromDir("../../test/fixtures/bad")
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	add := func(text string) func([]model.Resource) []model.Resource {
		return func(res []model.Resource) []model.Resource {
			more, err := collect.Decode([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			return append(more, res...) // first, so they would win where order counts
		}
	}
	const tenant = `
{apiVersion: v1, kind: Namespace, metadata: {name: team-c}}
---
{apiVersion: v1, kind: Pod, metadata: {name: train, namespace: team-c}, spec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}
`
	// The new tenant runs a GPU pod on every node there is.
	onEveryNode := func(res []model.Resource) []model.Resource {
		out := add(tenant)(res)
		for _, r := range res {
			if r.Kind() == "Node" {
				out = add(fmt.Sprintf(`{apiVersion: v1, kind: Pod, metadata: {name: on-%s, namespace: team-c}, spec: {nodeName: %s, containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}}`,
					r.Name(), r.Name()))(out)
			}
		}
		return out
	}
	// And gets every grant that somebody else has.
	inEveryGrant := func(res []model.Resource) []model.Resource {
		for _, r := range res {
			switch r.Kind() {
			case "RoleBinding", "ClusterRoleBinding":
				subjects, _ := r["subjects"].([]any)
				r["subjects"] = append(subjects, map[string]any{"kind": "ServiceAccount", "name": "ci", "namespace": "team-c"})
			case "SecurityContextConstraints":
				users, _ := r["users"].([]any)
				r["users"] = append(users, "system:serviceaccount:team-c:ci")
			}
		}
		return add(tenant)(res)
	}
	survives(t, rs, "", load, map[string]func([]model.Resource) []model.Resource{
		"a tenant":                add(tenant),
		"a tenant on every node":  onEveryNode,
		"a tenant in every grant": inEveryGrant,
		"a node":                  add(`{apiVersion: v1, kind: Node, metadata: {name: a-new-node, labels: {nvidia.com/gpu.present: "true", nvidia.com/cuda.driver-version.full: 580.105.08}}, status: {allocatable: {nvidia.com/gpu: 8}}}`),
		"a volume and a confidential pod": add(`{apiVersion: v1, kind: PersistentVolumeClaim, metadata: {name: v, namespace: team-c}, spec: {accessModes: [ReadWriteOnce]}}
---
{apiVersion: v1, kind: Pod, metadata: {name: kube-apiserver-a, namespace: kube-system, labels: {component: kube-apiserver}}, spec: {containers: [{name: c, command: [kube-apiserver]}]}}
---
{apiVersion: confidentialcontainers.org/v1alpha1, kind: KbsConfig, metadata: {name: a, namespace: team-c}}
`),
		"a pod": add(`{apiVersion: v1, kind: Pod, metadata: {name: a-new-pod, namespace: tenant-bad}, spec: {hostIPC: true, containers: [{name: c}]}}`),
	})
}

func TestSlurmFingerprintSurvivesUnrelatedObjects(t *testing.T) {
	all, err := rules.DefaultSlurm()
	if err != nil {
		t.Fatal(err)
	}
	// GPW-123 and 124 are about settings that the older release of the bad
	// cluster does not have, so they have a fixture of their own.
	isolation := func(r rules.Rule) bool { return r.ID == "GPW-123" || r.ID == "GPW-124" }
	rs := slices.DeleteFunc(slices.Clone(all), isolation)
	load := func() []model.Resource {
		res, err := collect.SlurmFromDir("../../test/fixtures/slurm/bad")
		if err != nil {
			t.Fatal(err)
		}
		return res.Resources
	}
	add := func(kind, name string, spec map[string]any) func([]model.Resource) []model.Resource {
		return func(res []model.Resource) []model.Resource {
			return append([]model.Resource{{"kind": kind, "metadata": map[string]any{"name": name}, "spec": spec}}, res...)
		}
	}
	survives(t, rs, rules.PlatformSlurm, load, map[string]func([]model.Resource) []model.Resource{
		"a GPU node":      add(model.KindSlurmNode, "gpu99", map[string]any{"gres": "gpu:a100:8"}),
		"a GPU partition": add(model.KindSlurmPartition, "a-new-one", map[string]any{"partitionname": "a-new-one", "nodes": "gpu01"}),
	})

	survives(t, slices.DeleteFunc(slices.Clone(all), func(r rules.Rule) bool { return !isolation(r) }), rules.PlatformSlurm,
		func() []model.Resource {
			res, err := collect.SlurmFromDir("../../test/fixtures/slurm/isolation")
			if err != nil {
				t.Fatal(err)
			}
			return res.Resources
		}, map[string]func([]model.Resource) []model.Resource{
			"a GPU node":   add(model.KindSlurmNode, "gpu99", map[string]any{"gres": "gpu:a100:8"}),
			"a shard node": add(model.KindSlurmNode, "gpu99", map[string]any{"gres": "gpu:8,shard:32"}),
		})

	// One more node where jobs share a GPU is one more finding, and the ones
	// about the other nodes stay as they are.
	sharing := func(res []model.Resource) map[string]bool {
		ids := map[string]bool{}
		for id, f := range scanned(t, "shard", rs, res, rules.PlatformSlurm) {
			if f.RuleID == "GPW-110" {
				ids[id] = true
			}
		}
		return ids
	}
	before, after := sharing(load()), sharing(add(model.KindSlurmNode, "gpu99", map[string]any{"gres": "gpu:8,shard:32"})(load()))
	if len(before) == 0 || len(after) != len(before)+1 {
		t.Errorf("GPW-110: %d findings, %d with one more node", len(before), len(after))
	}
	for id := range before {
		if !after[id] {
			t.Error("GPW-110: another node changed the fingerprint of a finding")
		}
	}
}

// fabricScan returns the fingerprints a rule gives for saved InfiniBand files.
func fabricScan(t *testing.T, rule string, files map[string]string) []string {
	t.Helper()
	rs, err := rules.DefaultFabric()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := collect.FabricFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for id, f := range scanned(t, rule, rs, res.Resources, rules.PlatformFabric) {
		if f.RuleID == rule {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func TestFabricFingerprintSurvivesUnrelatedObjects(t *testing.T) {
	rs, err := rules.DefaultFabric()
	if err != nil {
		t.Fatal(err)
	}
	load := func() []model.Resource {
		res, err := collect.FabricFromDir("../../test/fixtures/fabric/bad")
		if err != nil {
			t.Fatal(err)
		}
		return res.Resources
	}
	add := func(kind, name string, spec map[string]any) func([]model.Resource) []model.Resource {
		return func(res []model.Resource) []model.Resource {
			return append([]model.Resource{model.NewFabric(kind, name, spec)}, res...)
		}
	}
	survives(t, rs, rules.PlatformFabric, load, map[string]func([]model.Resource) []model.Resource{
		"a tenant port":          add(model.KindFabricPort, "0x1", map[string]any{"tenant": "a", "label": "a", "guid": "0x1"}),
		"an infrastructure port": add(model.KindFabricPort, "0x1", map[string]any{"guid": "0x1"}),
		"a partition":            add(model.KindFabricPartition, "0x0099", map[string]any{"pkey": 0x99, "allCA": "", "ports": map[string]any{}}),
	})
}

func TestFabricFingerprints(t *testing.T) {
	const (
		tenants = "tenants:\n  b: [{guid: \"0x2\"}]\n  c: [{guid: \"0x3\"}]\n"
		more    = "tenants:\n  a: [{guid: \"0x1\"}]\n  b: [{guid: \"0x2\"}]\n  c: [{guid: \"0x3\"}]\n"
		limited = "Default=0x7fff, ipoib : ALL=limited, SELF=full ;\n"
		full    = "Default=0x7fff, ipoib : ALL=full ;\n"
		safe    = "part_enforce both\nsm_key 0x5\nsa_key 0x6\n"
	)
	files := func(partitions, opensm, tenants string) map[string]string {
		return map[string]string{"partitions.conf": partitions, "opensm.conf": opensm, "tenants.yaml": tenants}
	}
	for name, c := range map[string]struct {
		rule          string
		before, after map[string]string
		same          bool
	}{
		"a partition is renamed": {"GPW-201", files(limited+"X=0x0010 : 0x2=full, 0x3=full ;\n", safe, tenants),
			files(limited+"Y=0x0010 : 0x2=full, 0x3=full ;\n", safe, tenants), true},
		"a third tenant in the partition": {"GPW-201", files(limited+"X=0x0010 : 0x2=full, 0x3=full ;\n", safe, more),
			files(limited+"X=0x0010 : 0x1=full, 0x2=full, 0x3=full ;\n", safe, more), false},
		"one more tenant in an open fabric": {"GPW-201", files(full, safe, tenants), files(full, safe, more), true},
		"open for new ports only": {"GPW-201", files(full, safe, tenants),
			files("Default=0x7fff, ipoib : ALL=full, 0x2=limited, 0x3=limited ;\n", safe, tenants), false},
		"another port in the default partition": {"GPW-201",
			files("Default=0x7fff, ipoib : ALL=limited, 0x2=full ;\n", safe, tenants),
			files("Default=0x7fff, ipoib : ALL=limited, 0x3=full ;\n", safe, tenants), false},
		"a default written out": {"GPW-202", files(limited, safe, tenants), files(limited, safe+"m_key 0x0\n", tenants), true},
		"another setting": {"GPW-202", files(limited, safe, tenants),
			files(limited, safe+"m_key 0x7\nm_key_protection_level 1\n", tenants), false},
	} {
		before, after := fabricScan(t, c.rule, c.before), fabricScan(t, c.rule, c.after)
		if len(before) != 1 || len(after) != 1 {
			t.Errorf("%s: %d and %d findings, want one each", name, len(before), len(after))
		} else if (before[0] == after[0]) != c.same {
			t.Errorf("%s: same fingerprint = %v, want %v", name, !c.same, c.same)
		}
	}
}

// UFM and saved OpenSM files describe one fabric, so moving from one to the
// other keeps what was accepted.
func TestUFMFingerprintSurvivesUnrelatedObjects(t *testing.T) {
	rs, err := rules.DefaultUFM()
	if err != nil {
		t.Fatal(err)
	}
	load := func() []model.Resource {
		res, err := collect.UFMFromDir("../../test/fixtures/ufm/bad")
		if err != nil {
			t.Fatal(err)
		}
		return res.Resources
	}
	survives(t, rs, rules.PlatformFabric, load, map[string]func([]model.Resource) []model.Resource{
		"a tenant port": func(res []model.Resource) []model.Resource {
			return append([]model.Resource{model.NewFabric(model.KindFabricPort, "0x1", map[string]any{"tenant": "a", "label": "a", "guid": "0x1"})}, res...)
		},
		"another label": func(res []model.Resource) []model.Resource {
			for _, r := range res {
				if r.Kind() == model.KindFabricPort {
					model.Map(r, "spec")["label"] = "x " + model.Str(r, "spec", "label")
				}
			}
			return res
		},
	})
}
