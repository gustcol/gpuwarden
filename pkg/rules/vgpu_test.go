// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	managerDS   = "nvidia-vgpu-manager-daemonset"
	oldManager  = "580.159.01-ubuntu22.04"
	goodManager = "580.178.05-ubuntu22.04"
	// The operator's status is what makes gpu-operator a platform namespace.
	operatorNamespace = "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: proof}\nstatus: {namespace: gpu-operator}\nspec: {}\n---\n"
)

// managerSet is the DaemonSet of the ClusterPolicy route.
func managerSet(ns, image, status string) string {
	return fmt.Sprintf("apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: %s, namespace: %s}\nspec:\n  template:\n    spec:\n      initContainers: [{name: k8s-driver-manager, image: 'nvcr.io/nvidia/cloud-native/vgpu-manager:1.0.0'}]\n      containers:\n        - {name: nvidia-vgpu-manager-ctr, image: '%s'}\n        - {name: openshift-driver-toolkit-ctr, image: 'quay.io/openshift/driver-toolkit:4.18'}\n%s---\n",
		managerDS, ns, image, status)
}

func managerImage(tag string) string { return "registry.example.com/nvidia/vgpu-manager:" + tag }

func managerPod(name, node, tag string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Pod\nmetadata: {name: %s, namespace: gpu-operator, labels: {app.kubernetes.io/component: nvidia-vgpu-host-manager}}\nspec:\n  nodeName: %s\n  containers: [{name: nvidia-driver-ctr, image: 'registry.example.com/nvidia/custom-build:%s'}]\n---\n", name, node, tag)
}

func bareNode(name, labels string) string {
	return fmt.Sprintf("apiVersion: v1\nkind: Node\nmetadata:\n  name: %s\n  labels: {%s}\n---\n", name, labels)
}

// vgpu keeps the findings and notes of GPW-056 that are about the manager or a
// driver, in a scan of a live cluster.
func vgpu(t *testing.T, manifest string) (found []rules.Finding, notes []string) {
	t.Helper()
	return vgpuWith(t, operatorNamespace+manifest, rules.Options{FromCluster: true})
}

func vgpuWith(t *testing.T, manifest string, opts rules.Options) (found []rules.Finding, notes []string) {
	t.Helper()
	found, all := versions(t, manifest, opts)
	for _, n := range strings.Split(all, "\n") {
		if strings.Contains(n, "vGPU") || strings.Contains(n, "GPU driver") {
			notes = append(notes, n)
		}
	}
	return found, notes
}

// expect checks that there is one finding for each set of parts, and nothing
// else.
func expect(t *testing.T, found []rules.Finding, parts ...[]string) {
	t.Helper()
	if len(found) != len(parts) {
		t.Fatalf("want %d findings, got %v", len(parts), found)
	}
	for _, want := range parts {
		ok := false
		for _, f := range found {
			all := true
			for _, p := range want {
				all = all && strings.Contains(f.Key+"\n"+f.Message, p)
			}
			ok = ok || all
		}
		if !ok {
			t.Errorf("no finding with %q in %v", want, found)
		}
	}
}

func oneNote(t *testing.T, notes []string, parts ...string) {
	t.Helper()
	if len(notes) != 1 {
		t.Fatalf("want one note, got %q", notes)
	}
	for _, p := range parts {
		if !strings.Contains(notes[0], p) {
			t.Errorf("note %q does not contain %q", notes[0], p)
		}
	}
}

func quiet(t *testing.T, manifest string) {
	t.Helper()
	if found, notes := vgpu(t, manifest); len(found) != 0 || len(notes) != 0 {
		t.Errorf("findings %v notes %q", found, notes)
	}
}

func TestVGPUOperatorRoutes(t *testing.T) {
	found, notes := vgpu(t, managerSet("gpu-operator", managerImage(oldManager), ""))
	expect(t, found, []string{"vgpu-manager 580.159.1", "NVIDIA vGPU Manager 580.159.01 (DaemonSet gpu-operator/" + managerDS + ")",
		"CVE-2026-47489", "fixed in 580.178.05", "2026/5861/5861.md"})
	if found[0].Severity != "high" || len(notes) != 0 {
		t.Errorf("severity %s notes %q", found[0].Severity, notes)
	}
	// The NVIDIADriver route: the pod label and the driver container.
	found, _ = vgpu(t, managerPod("m", "n1", oldManager))
	expect(t, found, []string{"vgpu-manager 580.159.1", "Pod gpu-operator/m"})
	// An image named after the manager, under another container name.
	found, _ = vgpu(t, workload("DaemonSet", "gpu-operator", "x", managerImage(oldManager)))
	expect(t, found, []string{"vgpu-manager 580.159.1"})

	quiet(t, managerSet("gpu-operator", managerImage(goodManager), ""))
	quiet(t, managerSet("gpu-operator", managerImage("595.112.08-ubuntu24.04"), ""))
	quiet(t, managerPod("m", "n1", goodManager))
	// The same names in a tenant namespace say nothing.
	quiet(t, managerSet("team-a", managerImage(oldManager), ""))
	quiet(t, strings.ReplaceAll(managerPod("m", "n1", oldManager), "gpu-operator", "team-a"))
	// The driver container without the label is the ordinary driver's.
	quiet(t, workload("DaemonSet", "gpu-operator", "d", "nvcr.io/nvidia/driver:"+oldManager))
}

func TestVGPUDaemonSetAndItsPods(t *testing.T) {
	none := "status: {desiredNumberScheduled: 0}\n"
	policy := clusterPolicy("  vgpuManager: {enabled: true, version: '580.159.01'}\n  sandboxWorkloads: {enabled: true}\n  toolkit: {version: v1.19.1}")
	found, notes := vgpu(t, policy+managerSet("gpu-operator", managerImage(oldManager), none))
	if len(found) != 0 || len(notes) != 0 {
		t.Errorf("a DaemonSet that runs nowhere: %v %q", found, notes)
	}
	// Fixed DaemonSet, one pod still old.
	found, _ = vgpu(t, managerSet("gpu-operator", managerImage(goodManager), "status: {desiredNumberScheduled: 2}\n")+
		managerPod("old", "n1", oldManager)+managerPod("new", "n2", goodManager))
	expect(t, found, []string{"580.159.01", "Pod gpu-operator/old"})
}

func TestVGPUNotJudged(t *testing.T) {
	for name, c := range map[string]struct{ image, note string }{
		"digest":       {"registry.example.com/nvidia/vgpu-manager@sha256:ab", "pinned by digest"},
		"no tag":       {"registry.example.com/nvidia/vgpu-manager", "no version tag"},
		"custom name":  {managerImage("our-build"), "not a readable version"},
		"a date":       {managerImage("2026.01.01"), "not a Linux version"},
		"guest number": {managerImage("580.178.04-ubuntu22.04"), `version "580.178.04-ubuntu22.04": this is the number of a guest driver, not of a vGPU Manager`},
		"other branch": {managerImage("570.211.01-ubuntu22.04"), "570.211.01"},
	} {
		t.Run(name, func(t *testing.T) {
			found, notes := vgpu(t, managerSet("gpu-operator", c.image, ""))
			if len(found) != 0 {
				t.Errorf("findings %v", found)
			}
			oneNote(t, notes, "NVIDIA vGPU Manager not judged (DaemonSet gpu-operator/"+managerDS+")", c.note)
		})
	}
}

func TestVGPUClusterPolicy(t *testing.T) {
	policy := func(manager, sandbox string) string {
		return clusterPolicy("  vgpuManager: " + manager + "\n  sandboxWorkloads: {enabled: " + sandbox + "}\n  toolkit: {version: v1.19.1}")
	}
	on := "{enabled: true, repository: registry.example.com/nvidia, image: vgpu-manager, version: '580.159.01'}"
	found, _ := vgpu(t, policy(on, "true"))
	expect(t, found, []string{"580.159.01", "ClusterPolicy gpu-policy"})
	found, _ = vgpu(t, policy("{enabled: true, image: 'r.example.com/vgpu-manager:580.159.01-ubuntu22.04'}", "true"))
	expect(t, found, []string{"580.159.01"})
	quiet(t, policy(on, "false"))
	quiet(t, policy("{enabled: false, version: '580.159.01'}", "true"))
	_, notes := vgpu(t, policy("{enabled: true}", "true"))
	oneNote(t, notes, "no version tag")
}

func TestVGPUManagerNodeIsNotAnOrdinaryDriver(t *testing.T) {
	// 595.112.08 is below the ordinary fix, 595.112.13.
	node := gpuNode("n1", driverLabel("595.112.08"))
	found, _ := vgpu(t, node)
	expect(t, found, []string{"gpu-driver 595.112.8"})
	for _, m := range []string{
		node + managerPod("m", "n1", "595.112.08-ubuntu22.04"),
		gpuNode("n1", "") + managerPod("m", "n1", goodManager),
	} {
		found, notes := vgpu(t, m)
		if len(found) != 0 {
			t.Errorf("findings %v", found)
		}
		oneNote(t, notes, "NVIDIA GPU driver not judged (Node n1): a vGPU Manager pod runs on the node")
	}
	// The manager node's label does not stand in for the drivers of others.
	policy := clusterPolicy("  driver: {version: '580.105.08'}\n  toolkit: {version: v1.19.1}")
	found, _ = vgpu(t, policy+node+gpuNode("n2", "")+managerPod("m", "n1", goodManager))
	expect(t, found, []string{"gpu-driver 580.105.8"})
}

// labelledOperator is what a tenant can put into a namespace with the
// operator's second name to have it taken for the operator's.
func labelledOperator(ns string) string {
	return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: d, namespace: " + ns +
		", labels: {app.kubernetes.io/part-of: gpu-operator}}\nspec: {template: {spec: {containers: [{name: c, image: busybox}]}}}\n---\n"
}

func TestVGPUUnprovenPodKeepsTheDriverFinding(t *testing.T) {
	node := gpuNode("n1", driverLabel("595.112.08"))
	pod := func(ns string) string {
		return strings.ReplaceAll(managerPod("m", "n1", goodManager), "namespace: gpu-operator", "namespace: "+ns)
	}
	claim := "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: claim}\nstatus: {namespace: team-a}\nspec: {}\n---\n"
	live := rules.Options{FromCluster: true}
	for name, c := range map[string]struct {
		manifest string
		opts     rules.Options
	}{
		"live, labelled namespace":   {operatorNamespace + labelledOperator("nvidia-gpu-operator") + pod("nvidia-gpu-operator"), live},
		"files, labelled namespace":  {labelledOperator("nvidia-gpu-operator") + pod("nvidia-gpu-operator"), rules.Options{}},
		"files, a claiming policy":   {claim + pod("team-a"), rules.Options{}},
		"files, the operator policy": {operatorNamespace + pod("gpu-operator"), rules.Options{}},
	} {
		t.Run(name, func(t *testing.T) {
			found, _ := vgpuWith(t, c.manifest+node, c.opts)
			expect(t, found, []string{"gpu-driver 595.112.8",
				"Node n1 has a vGPU Manager pod", "If it runs the vGPU Manager, this comparison does not apply"})
			if found[0].Severity != "high" {
				t.Errorf("severity %s", found[0].Severity)
			}
		})
	}
	// What the user declares is proof, also in files.
	found, _ := vgpuWith(t, pod("vgpu-system")+node, rules.Options{PlatformNamespaces: []string{"vgpu-system"}})
	if len(found) != 0 {
		t.Errorf("declared namespace: %v", found)
	}
}

// Neither does such a pod hide what the ClusterPolicy says the operator runs.
func TestVGPUUnprovenWorkloadKeepsThePolicy(t *testing.T) {
	policy := clusterPolicy("  vgpuManager: {enabled: true, version: '580.159.01'}\n  sandboxWorkloads: {enabled: true}\n  toolkit: {version: v1.19.1}")
	tenant := labelledOperator("nvidia-gpu-operator") +
		managerSet("nvidia-gpu-operator", managerImage(goodManager), "status: {desiredNumberScheduled: 0}\n")
	for name, opts := range map[string]rules.Options{"live": {FromCluster: true}, "files": {}} {
		found, _ := vgpuWith(t, policy+tenant, opts)
		if len(found) != 1 || !strings.Contains(found[0].Message, "580.159.01 (ClusterPolicy gpu-policy)") {
			t.Errorf("%s: %v", name, found)
		}
	}
}

// One node's manager says nothing about another node.
func TestVGPUNoteIsPerNode(t *testing.T) {
	labelled := bareNode("n2", "nvidia.com/gpu.workload.config: vm-vgpu")
	_, notes := vgpu(t, bareNode("n1", "nvidia.com/gpu.workload.config: vm-vgpu")+labelled+managerPod("m", "n1", goodManager))
	oneNote(t, notes, "NVIDIA vGPU Manager not judged (Node n2)", "no manager version was seen")
	// Without pods in the input, nothing says which node the DaemonSet is on.
	_, notes = vgpu(t, labelled+managerSet("gpu-operator", managerImage(goodManager), ""))
	oneNote(t, notes, "NVIDIA vGPU Manager not judged (Node n2)")
	// A pod in an unproven namespace does not take the note away.
	found, notes := vgpuWith(t, operatorNamespace+labelled+managerPod("m", "n2", goodManager), rules.Options{})
	if len(found) != 0 {
		t.Errorf("findings %v", found)
	}
	oneNote(t, notes, "NVIDIA vGPU Manager not judged (Node n2)", "proven")
}

func TestVGPUIntentLabelsNeverRemoveAFinding(t *testing.T) {
	plain, _ := vgpu(t, gpuNode("n1", driverLabel("580.105.08")))
	for _, label := range []string{", nvidia.com/gpu.workload.config: vm-vgpu", ", nvidia.com/gpu.deploy.vgpu-manager: 'true'"} {
		found, notes := vgpu(t, gpuNode("n1", driverLabel("580.105.08")+label))
		expect(t, found, []string{"gpu-driver 580.105.8",
			"Node n1 is labeled for vGPU. If it runs the vGPU Manager, this comparison does not apply: run gpuwarden node-check on it"})
		if len(plain) != 1 || found[0].Key != plain[0].Key {
			t.Errorf("the key changed: %v %v", plain, found)
		}
		oneNote(t, notes, "NVIDIA vGPU Manager not judged (Node n1)", "run gpuwarden node-check on it")

		// The label alone: one note in place of the driver's.
		found, notes = vgpu(t, gpuNode("n1", label))
		if len(found) != 0 {
			t.Errorf("findings %v", found)
		}
		oneNote(t, notes, "NVIDIA vGPU Manager not judged (Node n1): the node is labeled for vGPU and no manager version was seen")
	}
	// One node's label says nothing about another.
	found, _ := vgpu(t, gpuNode("n1", ", nvidia.com/gpu.workload.config: vm-vgpu")+gpuNode("n2", driverLabel("580.105.08")))
	expect(t, found, []string{"gpu-driver 580.105.8", "(Node n2)"})
	if strings.Contains(found[0].Message, "labeled for vGPU") {
		t.Errorf("got %s", found[0].Message)
	}
}

func TestVGPUHostBelow(t *testing.T) {
	host := func(v string) string {
		return ", nvidia.com/vgpu.present: 'true', nvidia.com/vgpu.host-driver-version: '" + v + "'"
	}
	// A fixed guest driver on an old host.
	found, notes := vgpu(t, gpuNode("n1", driverLabel("580.196.11")+host("580.159.01")))
	expect(t, found, []string{"vgpu-manager-host 580.159.1", "NVIDIA vGPU Manager of the host below 580.159.01 (Node n1)",
		"comes from a node label", "Whoever runs that machine has to upgrade it"})
	if len(notes) != 0 {
		t.Errorf("notes %q", notes)
	}
	// 580.178.04 is read from the label as any other number: the tag trap is
	// about image tags.
	found, _ = vgpu(t, bareNode("n1", "nvidia.com/vgpu.host-driver-version: '580.178.04'"))
	expect(t, found, []string{"vgpu-manager-host 580.178.4"})
	for name, c := range map[string]struct{ labels, note string }{
		"Windows 582":   {host("582.51"), `version "582.51": not a Linux version`},
		"Windows 596":   {host("596.38"), `version "596.38": not a Linux version`},
		"empty":         {host(""), "has no version"},
		"no host label": {", nvidia.com/vgpu.present: 'true'", "no host driver version label"},
	} {
		t.Run(name, func(t *testing.T) {
			found, notes := vgpu(t, gpuNode("n1", driverLabel("580.196.11")+c.labels))
			if len(found) != 0 {
				t.Errorf("findings %v", found)
			}
			oneNote(t, notes, "NVIDIA vGPU Manager of the host below not judged (Node n1)", c.note)
		})
	}
	// One node's label changed: the other node's finding stays.
	found, _ = vgpu(t, bareNode("n1", "nvidia.com/vgpu.host-driver-version: '580.178.05'")+
		bareNode("n2", "nvidia.com/vgpu.host-driver-version: '580.159.01'"))
	expect(t, found, []string{"580.159.01", "(Node n2)"})
	// The same version as a manager of this cluster stays a finding of its own.
	found, _ = vgpu(t, managerPod("m", "h1", oldManager)+bareNode("n1", "nvidia.com/vgpu.host-driver-version: '580.159.01'"))
	expect(t, found, []string{"vgpu-manager 580.159.1\n"}, []string{"vgpu-manager-host 580.159.1\n"})
	if report.Fingerprint(found[0]) == report.Fingerprint(found[1]) {
		t.Error("one fingerprint for two problems")
	}
}

// The ordinary driver runs in a container of the same name. Only the pod label
// of the operator's host manager makes it a manager.
func TestVGPUOrdinaryDriverPodIsNotAManager(t *testing.T) {
	pod := strings.Replace(managerPod("d", "n1", oldManager), "app.kubernetes.io/component: nvidia-vgpu-host-manager", "app: nvidia-driver-daemonset", 1)
	found, notes := vgpu(t, gpuNode("n1", driverLabel("580.105.08"))+pod)
	expect(t, found, []string{"gpu-driver 580.105.8"})
	if len(notes) != 0 || strings.Contains(found[0].Message, "vGPU Manager") {
		t.Errorf("notes %q finding %s", notes, found[0].Message)
	}
}

// An ended pod runs nothing: no finding of its own, and its node keeps the
// driver finding.
func TestVGPUEndedPods(t *testing.T) {
	for _, phase := range []string{"Succeeded", "Failed"} {
		pod := strings.Replace(managerPod("m", "n1", oldManager), "\n---\n", "\nstatus: {phase: "+phase+"}\n---\n", 1)
		found, notes := vgpu(t, gpuNode("n1", driverLabel("580.105.08"))+pod)
		expect(t, found, []string{"gpu-driver 580.105.8"})
		if len(notes) != 0 {
			t.Errorf("%s: notes %q", phase, notes)
		}
	}
}

// kube-system is the platform's by its name, also in a scan of files.
func TestVGPUKubeSystemIsProof(t *testing.T) {
	pod := strings.ReplaceAll(managerPod("m", "n1", goodManager), "namespace: gpu-operator", "namespace: kube-system")
	found, notes := vgpuWith(t, gpuNode("n1", driverLabel("595.112.08"))+pod, rules.Options{})
	if len(found) != 0 {
		t.Errorf("findings %v", found)
	}
	oneNote(t, notes, "NVIDIA GPU driver not judged (Node n1): a vGPU Manager pod runs on the node")
}

// The toolkit container on OpenShift says nothing about the manager, whatever
// its image is called.
func TestVGPUToolkitContainerIsSkipped(t *testing.T) {
	set := strings.Replace(managerSet("gpu-operator", managerImage(goodManager), ""), "quay.io/openshift/driver-toolkit:4.18", managerImage(oldManager), 1)
	quiet(t, set)
}
