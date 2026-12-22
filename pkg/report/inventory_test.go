// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

const invDir = "../../test/fixtures/gpu-inventory"

func buildInv(t *testing.T, dir, serverVersion string) report.Report {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.FromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	opts := rules.Options{}
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return report.Build(report.Input{
		Version: "test", SourceType: "dir", SourceLoc: "test/fixtures/gpu-inventory",
		Started: at, Finished: at.Add(2 * time.Second),
		Rules: rs, Resources: len(res), Findings: rules.EvaluateWith(rs, res, opts),
		Cluster: report.BuildCluster(res, serverVersion), Inventory: report.BuildInventory(res, opts),
	})
}

func TestInventoryModes(t *testing.T) {
	rep := buildInv(t, invDir, "v1.31.2")
	got := map[string]report.InventoryNode{}
	for _, n := range rep.Inventory.Nodes {
		got[n.Name] = n
	}
	if _, ok := got["cpu-only"]; ok || len(got) != 6 {
		t.Fatalf("want the 6 GPU nodes only, got %v", got)
	}
	want := map[string]struct {
		mode, src string
		count     int
		nss       []string
	}{
		"gpu-excl":      {"exclusive", report.SourceLabels, 8, []string{"team-a", "team-b"}},
		"gpu-timeslice": {"time-slicing x4", report.SourceLabels, 2, []string{}},
		"gpu-mps":       {"mps x2", report.SourceLabels, 1, []string{}},
		"gpu-mig":       {"mig:1g.10gb", report.SourceAllocatable, 1, []string{"team-a"}},
		"gpu-dra":       {"dra", report.SourceResourceSlice, 2, []string{}},
		"gpu-bare":      {"unknown", report.SourceNone, 2, []string{}},
	}
	for name, w := range want {
		n := got[name]
		if n.Mode != w.mode || n.ModeSource != w.src || n.GPUCount != w.count || !reflect.DeepEqual(n.Namespaces, w.nss) {
			t.Errorf("%s: got %+v, want %+v", name, n, w)
		}
	}
	if got["gpu-excl"].GPUProduct != "NVIDIA-A100-SXM4-80GB" {
		t.Errorf("product not read: %+v", got["gpu-excl"])
	}
	c := rep.Cluster
	if c == nil || c.KubernetesVersion != "v1.31.2" || c.NodeCount != 7 || c.GPUOperatorVersion != "v25.3.0" {
		t.Errorf("cluster: %+v", c)
	}
}

func inv(t *testing.T, yaml string) *report.Inventory {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/x.yaml", []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := collect.FromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return report.BuildInventory(res, rules.Options{})
}

const nodeNoLabels = `
apiVersion: v1
kind: Node
metadata: {name: n1}
status: {allocatable: {nvidia.com/gpu: "4"}}
`

func TestModeFromSharingConfig(t *testing.T) {
	cfg := func(body string) string {
		return nodeNoLabels + `---
apiVersion: nvidia.com/v1
kind: ClusterPolicy
metadata: {name: cp}
spec: {devicePlugin: {config: {name: plugin-cfg}}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plugin-cfg, namespace: gpu-operator}
data:
  any: |
` + body
	}
	cases := []struct{ name, yaml, mode, src string }{
		{"no config at all", nodeNoLabels, "unknown", "none"},
		{"time slicing", cfg("    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n          - {name: nvidia.com/gpu, replicas: 3}\n"), "time-slicing x3", "sharing-config"},
		{"mps", cfg("    version: v1\n    sharing:\n      mps:\n        resources:\n          - {name: nvidia.com/gpu, replicas: 2}\n"), "mps x2", "sharing-config"},
		{"config with one replica", cfg("    version: v1\n    sharing:\n      timeSlicing:\n        resources:\n          - {name: nvidia.com/gpu, replicas: 1}\n"), "exclusive", "sharing-config"},
		{"config without sharing", cfg("    version: v1\n    flags: {migStrategy: none}\n"), "unknown", "none"},
		{"unparsable", cfg("    sharing: [timeSlicing\n"), "unknown", "none"},
	}
	for _, c := range cases {
		i := inv(t, c.yaml)
		if i == nil || len(i.Nodes) != 1 {
			t.Fatalf("%s: no node", c.name)
		}
		if n := i.Nodes[0]; n.Mode != c.mode || n.ModeSource != c.src {
			t.Errorf("%s: got %s from %s, want %s from %s", c.name, n.Mode, n.ModeSource, c.mode, c.src)
		}
	}
}

func TestModeLabelEdgeCases(t *testing.T) {
	node := func(labels string) string {
		return "apiVersion: v1\nkind: Node\nmetadata:\n  name: n1\n  labels:\n" + labels + "status: {allocatable: {nvidia.com/gpu: \"2\"}}\n"
	}
	cases := []struct{ name, labels, mode string }{
		{"mig disabled, none", "    nvidia.com/mig.strategy: none\n    nvidia.com/mig.config: all-disabled\n    nvidia.com/gpu.sharing-strategy: none\n", "exclusive"},
		{"mig single without config", "    nvidia.com/mig.strategy: single\n", "mig:single"},
		{"mig config only", "    nvidia.com/mig.config: all-3g.40gb\n", "mig:all-3g.40gb"},
		{"time slicing, replicas missing", "    nvidia.com/gpu.sharing-strategy: time-slicing\n", "time-slicing"},
		{"replicas without strategy", "    nvidia.com/gpu.replicas: \"4\"\n", "unknown"},
		{"replicas one", "    nvidia.com/gpu.replicas: \"1\"\n", "exclusive"},
		{"new strategy value", "    nvidia.com/gpu.sharing-strategy: something-new\n", "unknown"},
		{"named plugin config", "    nvidia.com/device-plugin.config: tesla-shared\n", "unknown"},
		{"only product", "    nvidia.com/gpu.product: T4\n", "unknown"},
	}
	for _, c := range cases {
		i := inv(t, node(c.labels))
		if i == nil || i.Nodes[0].Mode != c.mode {
			t.Errorf("%s: got %+v, want mode %s", c.name, i, c.mode)
		}
	}
}

func TestNoGPUNodesNoInventory(t *testing.T) {
	if i := inv(t, "apiVersion: v1\nkind: Node\nmetadata: {name: cpu}\nstatus: {allocatable: {cpu: \"4\"}}\n"); i != nil {
		t.Fatalf("want nil, got %+v", i)
	}
}

func TestInventoryAndClusterAreOptionalInJSON(t *testing.T) {
	data, _ := report.Marshal(build(t, "../../test/fixtures/good"))
	for _, k := range []string{`"inventory"`, `"cluster"`} {
		if strings.Contains(string(data), k) {
			t.Errorf("%s present for a scan without GPU nodes or live data", k)
		}
	}
	data, _ = report.Marshal(buildInv(t, invDir, ""))
	if !strings.Contains(string(data), `"inventory"`) || !strings.Contains(string(data), `"gpuOperatorVersion"`) || strings.Contains(string(data), "kubernetesVersion") {
		t.Errorf("unexpected optional fields:\n%s", data)
	}
}

func TestCatalogueCarriesTitles(t *testing.T) {
	rep := build(t, "../../test/fixtures/bad")
	for _, r := range rep.Catalogue.Rules {
		if r.Title == "" {
			t.Errorf("rule %s has no title", r.ID)
		}
	}
}

func goldenCheck(t *testing.T, golden string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(golden, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("output differs from %s; run go test ./pkg/report -update if the change is intended", golden)
	}
}

func TestGoldenInventoryReport(t *testing.T) {
	rep := buildInv(t, invDir, "v1.31.2")
	data, err := report.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	goldenCheck(t, "testdata/inventory.golden.json", data)
	goldenCheck(t, "testdata/inventory.golden.html", render(t, rep))
}

func TestHTMLShowsInventory(t *testing.T) {
	out := string(render(t, buildInv(t, invDir, "v1.31.2")))
	for _, want := range []string{"GPU inventory", "gpu-timeslice", "time-slicing x4", "mig:1g.10gb", "team-a, team-b", "v25.3.0", "v1.31.2"} {
		if !strings.Contains(out, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if out := string(render(t, build(t, "../../test/fixtures/good"))); !strings.Contains(out, "No GPU nodes were found") {
		t.Error("empty inventory not explained")
	}
}

func TestHTMLEscapesHostileInventory(t *testing.T) {
	const evil = `<script>alert(1)</script>`
	rep := buildInv(t, invDir, "")
	n := rep.Inventory.Nodes[0]
	n.Name, n.GPUProduct, n.Mode = evil, evil, evil
	n.Namespaces = []string{evil}
	rep.Inventory.Nodes = append(rep.Inventory.Nodes, n)
	rep.Cluster.KubernetesVersion, rep.Cluster.GPUOperatorVersion = evil, evil
	v := verify.Report{
		SchemaVersion: "1", CLI: evil, Platform: evil, RunID: evil,
		Probes: []verify.ProbeResult{{
			ID: "B1", Name: evil, Verdict: verify.Leak, Reason: evil,
			Broken:   &verify.ModeResult{Outcome: verify.Found, Detail: evil},
			Isolated: &verify.ModeResult{Outcome: verify.Found, Detail: evil},
		}},
	}
	var buf bytes.Buffer
	if err := report.RenderHTMLWithVerify(&buf, rep, &v); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>alert") {
		t.Fatal("hostile string was not escaped")
	}
	if n := strings.Count(out, "<script>"); n != 1 {
		t.Fatalf("want exactly the one built-in script, got %d", n)
	}
	if !strings.Contains(out, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("escaped form not found")
	}
}

func TestVerifySectionInHTML(t *testing.T) {
	v := verify.BuildReport(verify.Meta{Version: "t", CLI: "oc", Platform: "openshift", RunID: "r1"}, []verify.ProbeResult{
		{ID: "B1", Name: "gpu-memory", Verdict: verify.Pass, Reason: "control leaked, isolated did not",
			Broken:   &verify.ModeResult{Outcome: verify.Found, Detail: "marker seen"},
			Isolated: &verify.ModeResult{Outcome: verify.NotFound, Detail: "nothing"}},
		{ID: "B2", Name: "shm", Verdict: verify.Inconclusive, Reason: "no control"},
	})
	var buf bytes.Buffer
	if err := report.RenderHTMLWithVerify(&buf, build(t, "../../test/fixtures/bad"), &v); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Probe results", "gpu-memory", "PASS", "INCONCLUSIVE", "marker seen", "no control", "1 pass, 0 leak, 1 inconclusive"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(string(render(t, build(t, "../../test/fixtures/bad"))), "Probe results") {
		t.Error("probe section shown without a verify report")
	}
}

func TestParseVerify(t *testing.T) {
	v := verify.BuildReport(verify.Meta{Version: "t"}, nil)
	data, _ := verify.Marshal(v)
	if _, err := report.ParseVerify(data); err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{`{"schemaVersion":"2"}`, `{}`, `nope`} {
		if _, err := report.ParseVerify([]byte(in)); err == nil {
			t.Errorf("ParseVerify(%q) should fail", in)
		}
	}
}

// nvidia.com/hostdev and friends are NICs from the Network Operator: a node
// that advertises only those is not a GPU node (review item 7).
func TestInventoryIgnoresNICResources(t *testing.T) {
	nic := `
apiVersion: v1
kind: Node
metadata: {name: n1}
status: {allocatable: {nvidia.com/hostdev: "8", nvidia.com/rdma_shared_device_a: "63"}}
`
	if got := inv(t, nic); got != nil {
		t.Fatalf("NIC resources are not GPUs: %+v", got)
	}
	gpuAndNIC := strings.Replace(nic, "nvidia.com/hostdev:", "nvidia.com/gpu: \"4\", nvidia.com/hostdev:", 1)
	got := inv(t, gpuAndNIC)
	if got == nil || got.Nodes[0].GPUCount != 4 {
		t.Fatalf("only the GPU counts: %+v", got)
	}
}

// Namespaces per node count what GPW-038 and GPW-048 count: pods that hold a
// GPU through a DRA claim, and not pods with a zero GPU request.
func TestInventoryNamespacesCountDRAPods(t *testing.T) {
	const doc = `
apiVersion: v1
kind: Node
metadata: {name: n1}
status: {allocatable: {nvidia.com/gpu: "4"}}
---
apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a}
spec: {nodeName: n1, containers: [{name: c, resources: {limits: {nvidia.com/gpu: "1"}}}]}
---
apiVersion: v1
kind: Pod
metadata: {name: zero, namespace: tenant-z}
spec: {nodeName: n1, containers: [{name: c, resources: {limits: {nvidia.com/gpu: "0"}}}]}
---
apiVersion: resource.k8s.io/v1
kind: DeviceClass
metadata: {name: gpu.nvidia.com}
spec: {selectors: [{cel: {expression: "device.driver == 'gpu.nvidia.com'"}}]}
---
apiVersion: resource.k8s.io/v1
kind: ResourceClaimTemplate
metadata: {name: gpu, namespace: tenant-b}
spec: {spec: {devices: {requests: [{name: g, exactly: {deviceClassName: gpu.nvidia.com}}]}}}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: tenant-b}
spec: {nodeName: n1, containers: [{name: c}], resourceClaims: [{name: g, resourceClaimTemplateName: gpu}]}
`
	got := inv(t, doc)
	if got == nil || !reflect.DeepEqual(got.Nodes[0].Namespaces, []string{"tenant-a", "tenant-b"}) {
		t.Fatalf("namespaces: %+v", got)
	}
}
