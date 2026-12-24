// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func annotated(annotations, resources string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: a, namespace: tenant-a, annotations: %s}
spec:
  containers: [{name: c%s}]
---
`, annotations, resources)
}

// A runtime can inject a CDI device a pod annotation names, so the pod holds a
// GPU the scheduler never gave it.
func TestCDIAnnotation(t *testing.T) {
	const gpu = ", resources: {limits: {nvidia.com/gpu: 1}}"
	one := func(key, value string) string { return fmt.Sprintf("{%q: %q}", key, value) }
	const k, nri = "cdi.k8s.io/x", "nvidia.cdi.k8s.io/pod"
	tests := []struct {
		name, annotations, resources, says string
		want                               int
		unjudged                           bool
	}{
		{name: "every GPU", annotations: one(k, "nvidia.com/gpu=all"), says: "every GPU on the node", want: 1},
		{name: "one GPU", annotations: one(k, "nvidia.com/gpu=0"), says: "nvidia.com/gpu=0", want: 1},
		{name: "device plugin kind", annotations: one(k, "k8s.device-plugin.nvidia.com/gpu=GPU-1"), want: 1},
		{name: "management kind", annotations: one(k, "management.nvidia.com/gpu=all"), want: 1},
		{name: "automatic kind", annotations: one(k, "runtime.nvidia.com/gpu=all"), want: 1},
		{name: "DRA driver claim", annotations: one(k, "k8s.gpu.nvidia.com/claim=u-gpu-0"), want: 1},
		{name: "IMEX channel", annotations: one(k, "nvidia.com/imex-channel=0"), says: "IMEX channel", want: 1},
		{name: "one finding for a list", annotations: one(k, "nvidia.com/gpu=0,nvidia.com/gpu=1"), want: 1},
		{name: "two keys", annotations: `{"cdi.k8s.io/a": "nvidia.com/gpu=0", "cdi.k8s.io/b": "nvidia.com/gpu=1"}`, want: 2},
		// A request is for what the scheduler counted. The annotation names
		// devices of its own.
		{name: "a request does not excuse it", annotations: one(k, "nvidia.com/gpu=all"), resources: gpu, want: 1},
		{name: "NRI, pod scope", annotations: one(nri, "nvidia.com/gpu=all"), says: "NRI", want: 1},
		{name: "NRI, bare key", annotations: one("nvidia.cdi.k8s.io", "nvidia.com/gpu=all"), want: 1},
		{name: "NRI, container scope", annotations: one("nvidia.cdi.k8s.io/container.c", "nvidia.com/gpu=all"), want: 1},
		// In cdi mode NVIDIA's runtime adds the default kind to a bare name.
		{name: "bare all", annotations: one(k, "all"), says: "nvidia.com/gpu=all in cdi mode", want: 1},
		{name: "bare index", annotations: one(k, "0"), want: 1},
		{name: "bare MIG index", annotations: one(k, "0:1"), want: 1},
		{name: "bare UUID", annotations: one(k, "GPU-8d5e1c0a"), want: 1},
		{name: "a bare name in the NRI annotation is not a CDI name", annotations: one(nri, "all"), unjudged: true},
		{name: "NRI, a container that is not there", annotations: one("nvidia.cdi.k8s.io/container.z", "nvidia.com/gpu=all")},
		{name: "NRI, management devices are kept to platform namespaces", annotations: one(nri, "nvidia.com/gpu=all,management.nvidia.com/gpu=all"), unjudged: true},

		{name: "unknown vendor", annotations: one(k, "example.com/gpu=all"), unjudged: true},
		{name: "unknown NVIDIA class", annotations: one(k, "nvidia.com/gds=all"), unjudged: true},
		{name: "not a CDI name", annotations: one(k, "junk"), unjudged: true},
		{name: "empty", annotations: one(k, ""), unjudged: true},
		{name: "no device name", annotations: one(k, "nvidia.com/gpu="), unjudged: true},
		{name: "spaces are part of the name", annotations: one(k, " nvidia.com/gpu=all"), unjudged: true},
		{name: "a bad name does not hide a good one", annotations: one(k, "junk,nvidia.com/gpu=all"), want: 1, unjudged: true},
		{name: "annotations are not a map", annotations: `"x"`, unjudged: true},
		{name: "not a string", annotations: `{"cdi.k8s.io/x": 3}`, unjudged: true},
		{name: "void", annotations: one(k, "runtime.nvidia.com/gpu=void")},
		{name: "none", annotations: one(k, "nvidia.com/gpu=none")},
		// The runtimes compare the prefix as written.
		{name: "other case", annotations: one("CDI.k8s.io/x", "nvidia.com/gpu=all")},
		{name: "other key", annotations: one("example.com/x", "nvidia.com/gpu=all")},
		{name: "no annotations", annotations: "{}"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := annotated(tt.annotations, tt.resources)
			got := run(t, "GPW-009", m, rules.Options{})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			if tt.want > 0 && !strings.Contains(got[0].Message, tt.says) {
				t.Errorf("want %q in %q", tt.says, got[0].Message)
			}
			note := gpuNotes(t, "GPW-009", m, rules.Options{})
			if strings.Contains(note, "tenant-a/Pod/a") != tt.unjudged {
				t.Errorf("unjudged %v, got note %q", tt.unjudged, note)
			}
			// What the node does with an annotation is not known, so it is
			// a request and not a proven way in.
			for _, f := range got {
				if f.Severity != "medium" || !strings.Contains(f.Message, "asks for") {
					t.Errorf("want a medium finding that says asks for, got %s %q", f.Severity, f.Message)
				}
			}
		})
	}
}

// The annotation that counts is the one on the pod the controller makes.
func TestCDIAnnotationInTemplates(t *testing.T) {
	const meta, spec = `{annotations: {"cdi.k8s.io/x": "nvidia.com/gpu=all"}}`, "{containers: [{name: c}]}"
	for kind, body := range map[string]string{
		"Deployment": "spec: {template: {metadata: " + meta + ", spec: " + spec + "}}",
		"CronJob":    "spec: {jobTemplate: {spec: {template: {metadata: " + meta + ", spec: " + spec + "}}}}",
	} {
		m := "apiVersion: apps/v1\nkind: " + kind + "\nmetadata: {name: a, namespace: tenant-a}\n" + body + "\n"
		if got := run(t, "GPW-009", m, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %+v", kind, got)
		}
	}
	// On the controller itself it reaches no pod.
	m := "apiVersion: apps/v1\nkind: Deployment\nmetadata: " + strings.Replace(meta, "{", "{name: a, namespace: tenant-a, ", 1) +
		"\nspec: {template: {spec: " + spec + "}}\n"
	if got := run(t, "GPW-009", m, rules.Options{}); len(got) != 0 {
		t.Errorf("controller annotation: %+v", got)
	}
}

func claimPod(volume string) string {
	return mountPod("containers", volume, "mountPath: /var/run/nvidia-container-devices/all")
}

func claim(name, volumeName string) string {
	return "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: " + name + ", namespace: tenant-a}\nspec: {volumeName: \"" + volumeName + "\"}\n---\n"
}

func volume(name, spec string) string {
	return "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: " + name + "}\nspec: " + spec + "\n---\n"
}

// A claim can stand between the mount and /dev/null.
func TestDeviceListMountThroughAClaim(t *testing.T) {
	const direct = "persistentVolumeClaim: {claimName: c1}"
	null := volume("v1", "{hostPath: {path: /dev/null}}")
	bound := "{claimRef: {namespace: tenant-a, name: c1}, hostPath: {path: /dev/null}}"
	tests := []struct {
		name, volume, input, says string
		want                      int
		unjudged                  bool
	}{
		{name: "dev null", volume: direct, input: claim("c1", "v1") + null, says: "PersistentVolume v1 is host path /dev/null", want: 1},
		{name: "another host path may be a link", volume: direct, input: claim("c1", "v1") + volume("v1", "{hostPath: {path: /srv/x}}"), says: "link", want: 1},
		{name: "pre-bound by the volume", volume: direct, input: claim("c1", "") + volume("v1", bound), want: 1},
		{name: "a network volume is a directory", volume: direct, input: claim("c1", "v1") + volume("v1", "{nfs: {server: s, path: /dev/null}}")},
		// The kubelet takes only a directory or a block device as a local volume.
		{name: "a local volume", volume: direct, input: claim("c1", "v1") + volume("v1", "{local: {path: /dev/null}}")},
		{name: "no claim", volume: direct, input: null, unjudged: true},
		{name: "no volume", volume: direct, input: claim("c1", "v1"), unjudged: true},
		{name: "claim not bound", volume: direct, input: claim("c1", "") + null, unjudged: true},
		{name: "claim of another namespace", volume: direct, input: strings.Replace(claim("c1", "v1"), "tenant-a", "tenant-b", 1) + null, unjudged: true},
		{name: "volume spec is not a map", volume: direct, input: claim("c1", "v1") + volume("v1", "x"), unjudged: true},
		{name: "two objects of one name", volume: direct, input: claim("c1", "v1") + volume("v1", "{nfs: {}}") + null, want: 1},
		{name: "ephemeral, volume named", volume: "ephemeral: {volumeClaimTemplate: {spec: {volumeName: v1}}}", input: null, want: 1},
		{name: "ephemeral, claim made", volume: "ephemeral: {volumeClaimTemplate: {spec: {}}}", input: claim("a-d", "v1") + null, want: 1},
		{name: "ephemeral, no claim yet", volume: "ephemeral: {volumeClaimTemplate: {spec: {}}}", unjudged: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := claimPod(tt.volume) + tt.input
			got := run(t, "GPW-009", m, rules.Options{})
			if len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
			if tt.want > 0 && !strings.Contains(got[0].Message, tt.says) {
				t.Errorf("want %q in %q", tt.says, got[0].Message)
			}
			note := gpuNotes(t, "GPW-009", m, rules.Options{})
			if strings.Contains(note, "tenant-a/Pod/a") != tt.unjudged {
				t.Errorf("unjudged %v, got note %q", tt.unjudged, note)
			}
		})
	}
	// A claim mounted elsewhere is nobody's business here.
	m := mountPod("containers", direct, "mountPath: /data")
	if got := gpuNotes(t, "GPW-009", m, rules.Options{}); got != "" {
		t.Errorf("note for an ordinary claim: %q", got)
	}
}

func TestDeviceListMountThroughAStatefulSetClaim(t *testing.T) {
	set := func(templateSpec string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: tenant-a}\nspec:\n" +
			"  volumeClaimTemplates: [{metadata: {name: d}, spec: " + templateSpec + "}]\n" +
			"  template: {spec: {containers: [{name: c, volumeMounts: [{name: d, mountPath: /var/run/nvidia-container-devices/all}]}]}}\n---\n"
	}
	null := volume("v1", "{hostPath: {path: /dev/null}}")
	for name, m := range map[string]string{
		"volume named": set("{volumeName: v1}") + null,
		"claim made":   set("{}") + claim("d-s-0", "v1") + null,
	} {
		if got := run(t, "GPW-009", m, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if got := gpuNotes(t, "GPW-009", set("{}")+claim("d-s-x", "v1")+null, rules.Options{}); !strings.Contains(got, "tenant-a/StatefulSet/s") {
		t.Errorf("want a note, got %q", got)
	}
}

// A manifest often names no namespace. What cannot be judged in it is said
// all the same, as its findings are reported all the same.
func TestNotJudgedWithoutANamespace(t *testing.T) {
	bare := func(m string) string {
		return strings.NewReplacer(", namespace: tenant-a", "", "namespace: tenant-a, ", "").Replace(m)
	}
	for name, m := range map[string]string{
		"annotation": annotated(`{"cdi.k8s.io/x": "example.com/gpu=all"}`, ""),
		"claim":      claimPod("persistentVolumeClaim: {claimName: c1}"),
		"variable": "apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec:\n  containers: [{name: c, env: [" +
			"{name: NVIDIA_VISIBLE_DEVICES, valueFrom: {secretKeyRef: {name: s, key: k}}}]}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			m = bare(m)
			if strings.Contains(m, "tenant-a") {
				t.Fatalf("still in a namespace: %s", m)
			}
			if note := gpuNotes(t, "GPW-009", m, rules.Options{}); !strings.Contains(note, "Pod/a") {
				t.Errorf("want a note, got %q", note)
			}
		})
	}
}

// "all" is in the message however long the list is.
func TestCDIAnnotationNamesEveryGPUFirst(t *testing.T) {
	var names []string
	for i := range 8 {
		names = append(names, fmt.Sprintf("nvidia.com/gpu=%d", i))
	}
	for _, all := range []string{"nvidia.com/gpu=all", "all"} {
		value := strings.Join(append(names, all), ",")
		got := run(t, "GPW-009", annotated(fmt.Sprintf(`{"cdi.k8s.io/x": %q}`, value), ""), rules.Options{})
		if len(got) != 1 || !strings.Contains(got[0].Message, "asks for every GPU on the node") {
			t.Errorf("%s: %+v", all, got)
		}
	}
}

// The controller keeps the last of two claim templates of one name, so every
// one of them is judged.
func TestDeviceListMountThroughClaimTemplatesOfOneName(t *testing.T) {
	m := "apiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: s, namespace: tenant-a}\nspec:\n" +
		"  volumeClaimTemplates: [{metadata: {name: d}, spec: {volumeName: nfs}}, {metadata: {name: d}, spec: {volumeName: v1}}]\n" +
		"  template: {spec: {containers: [{name: c, volumeMounts: [{name: d, mountPath: /var/run/nvidia-container-devices/all}]}]}}\n---\n" +
		volume("nfs", "{nfs: {server: s, path: /x}}") + volume("v1", "{hostPath: {path: /dev/null}}")
	if got := run(t, "GPW-009", m, rules.Options{}); len(got) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestGPUsPastTheSchedulerCatalogueText(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.ID != "GPW-009" {
			continue
		}
		if !strings.Contains(r.Title, "CDI annotation") {
			t.Errorf("title: %s", r.Title)
		}
		for _, want := range []string{"cdi.k8s.io", "nvidia.cdi.k8s.io", "PersistentVolume"} {
			if !strings.Contains(r.Remediation, want) {
				t.Errorf("remediation does not name %s: %s", want, r.Remediation)
			}
		}
		return
	}
	t.Error("no GPW-009")
}
