// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// gpod builds a pod. meta is added to metadata, ctr to the one container and
// spec to the pod spec; each starts with ", " when not empty.
func gpod(ns, name, meta, ctr, spec string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + meta + "}\n" +
		"spec: {containers: [{name: c" + ctr + "}]" + spec + "}\n---\n"
}

func limits(l string) string { return ", resources: {limits: {" + l + "}}" }

func envs(e string) string { return ", env: [" + e + "]" }

const (
	hamiMem  = `nvidia.com/gpu: 1, nvidia.com/gpumem: 3000`
	hamiCore = `nvidia.com/gpu: 1, nvidia.com/gpucores: 30`
	vcMem    = `volcano.sh/vgpu-number: 1, volcano.sh/vgpu-memory: 3000`
	offTrue  = `{name: CUDA_DISABLE_CONTROL, value: "true"}`
	coreOff  = `{name: GPU_CORE_UTILIZATION_POLICY, value: disable}`
	hamiNode = "apiVersion: v1\nkind: Node\nmetadata: {name: n1, annotations: {hami.io/node-nvidia-register: x}}\n---\n"
)

type wantFinding struct{ manifest, severity, say string }

func checkFires(t *testing.T, id string, cases map[string]wantFinding) {
	t.Helper()
	for name, c := range cases {
		got := run(t, id, c.manifest, rules.Options{})
		if len(got) != 1 || got[0].Severity != c.severity || !strings.Contains(got[0].Message, c.say) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func checkQuiet(t *testing.T, id string, cases map[string]string) {
	t.Helper()
	for name, m := range cases {
		if got := run(t, id, m, rules.Options{}); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// ---- GPW-062 ----

func TestVGPULimitsOffFires(t *testing.T) {
	checkFires(t, "GPW-062", map[string]wantFinding{
		"HAMi memory share": {gpod("tenant-a", "p", "", limits(hamiMem)+envs(offTrue), ""), "high", "CUDA_DISABLE_CONTROL"},
		"HAMi value 1":      {gpod("tenant-a", "p", "", limits(hamiMem)+envs(`{name: CUDA_DISABLE_CONTROL, value: "1"}`), ""), "high", "CUDA_DISABLE_CONTROL"},
		"init container": {"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: tenant-a}\nspec: {containers: [{name: c}], initContainers: [{name: i" +
			limits(hamiCore) + envs(offTrue) + "}]}\n", "high", "container i"},
		"Volcano":                  {gpod("tenant-a", "p", "", limits(vcMem)+envs(offTrue), ""), "high", "Volcano"},
		"Volcano reads only names": {gpod("tenant-a", "p", "", limits(vcMem)+envs(`{name: CUDA_DISABLE_CONTROL, value: "false"}`), ""), "high", "whatever its value"},
		"whole GPU on a HAMi node": {hamiNode + gpod("tenant-a", "p", "", limits("nvidia.com/gpu: 1")+envs(offTrue), ""), "medium", "no memory or core share"},
		"core policy":              {gpod("tenant-a", "p", "", limits(hamiCore)+envs(coreOff), ""), "medium", "GPU_CORE_UTILIZATION_POLICY"},
		"core policy upper case":   {gpod("tenant-a", "p", "", limits(`volcano.sh/vgpu-number: 1, volcano.sh/vgpu-cores: 50`)+envs(`{name: GPU_CORE_UTILIZATION_POLICY, value: DISABLE}`), ""), "medium", "GPU_CORE_UTILIZATION_POLICY"},
	})
}

func TestVGPULimitsOffClean(t *testing.T) {
	checkQuiet(t, "GPW-062", map[string]string{
		"no variable":                    gpod("tenant-a", "p", "", limits(hamiMem), ""),
		"HAMi false":                     gpod("tenant-a", "p", "", limits(hamiMem)+envs(`{name: CUDA_DISABLE_CONTROL, value: "false"}`), ""),
		"HAMi value from a ConfigMap":    gpod("tenant-a", "p", "", limits(hamiMem)+envs(`{name: CUDA_DISABLE_CONTROL, valueFrom: {configMapKeyRef: {name: a, key: b}}}`), ""),
		"envFrom is not read":            gpod("tenant-a", "p", "", limits(hamiMem)+", envFrom: [{configMapRef: {name: a}}]", ""),
		"whole GPU without HAMi":         gpod("tenant-a", "p", "", limits("nvidia.com/gpu: 1")+envs(offTrue), ""),
		"no GPU at all":                  hamiNode + gpod("tenant-a", "p", "", envs(offTrue), ""),
		"MIG mode":                       gpod("tenant-a", "p", ", annotations: {nvidia.com/vgpu-mode: mig}", limits(hamiMem)+envs(offTrue), ""),
		"platform namespace":             gpod("kube-system", "p", "", limits(hamiMem)+envs(offTrue), ""),
		"core policy without core share": gpod("tenant-a", "p", "", limits(hamiMem)+envs(coreOff), ""),
		"core policy on a full share":    gpod("tenant-a", "p", "", limits(`nvidia.com/gpu: 1, nvidia.com/gpucores: 100`)+envs(coreOff), ""),
		"core policy force":              gpod("tenant-a", "p", "", limits(hamiCore)+envs(`{name: GPU_CORE_UTILIZATION_POLICY, value: force}`), ""),
		"other container has the share": "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: tenant-a}\nspec: {containers: [{name: a" +
			limits(hamiMem) + "}, {name: b" + envs(offTrue) + "}]}\n",
	})
}

// ---- GPW-063 ----

func vol(ns, v string) string { return gpod(ns, "p", "", "", ", volumes: ["+v+"]") }

func TestNetworkVolumeFires(t *testing.T) {
	checkFires(t, "GPW-063", map[string]wantFinding{
		"nfs":                     {vol("tenant-a", "{name: v, nfs: {server: nas.example, path: /export}}"), "high", "nas.example:/export"},
		"cephfs":                  {vol("tenant-a", "{name: v, cephfs: {monitors: [a]}}"), "medium", "cephfs"},
		"rbd":                     {vol("tenant-a", "{name: v, rbd: {monitors: [a], image: i}}"), "medium", "rbd"},
		"iscsi":                   {vol("tenant-a", "{name: v, iscsi: {targetPortal: a, iqn: b, lun: 0}}"), "medium", "iscsi"},
		"glusterfs in a template": {"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: tenant-a}\nspec: {template: {spec: {containers: [{name: c}], volumes: [{name: v, glusterfs: {endpoints: e, path: p}}]}}}\n", "medium", "glusterfs"},
	})
}

func TestNetworkVolumeClean(t *testing.T) {
	const nfs = "{name: v, nfs: {server: a, path: /b}}"
	checkQuiet(t, "GPW-063", map[string]string{
		"claim":              vol("tenant-a", "{name: v, persistentVolumeClaim: {claimName: c}}"),
		"csi and projected":  vol("tenant-a", "{name: v, csi: {driver: d}}, {name: w, projected: {sources: []}}, {name: x, emptyDir: {}}"),
		"platform namespace": vol("kube-system", nfs),
	})
	if got := run(t, "GPW-063", vol("storage", nfs), rules.Options{PlatformNamespaces: []string{"storage"}}); len(got) != 0 {
		t.Errorf("declared platform namespace: %+v", got)
	}
}

// ---- GPW-064 ----

func srv(ns, ctr string) string { return gpod(ns, "s", "", ctr, "") }

func args(a string) string { return ", args: [" + a + "]" }

const triton = ", image: 'nvcr.io/nvidia/tritonserver:26.07-py3'"

func TestInferenceSwitchFires(t *testing.T) {
	checkFires(t, "GPW-064", map[string]wantFinding{
		"vLLM dev mode":               {srv("tenant-a", envs(`{name: VLLM_SERVER_DEV_MODE, value: "1"}`)), "medium", "VLLM_SERVER_DEV_MODE"},
		"vLLM runtime LoRA":           {srv("tenant-a", args(`--model, m, --enable-lora`)+envs(`{name: VLLM_ALLOW_RUNTIME_LORA_UPDATING, value: "True"}`)), "medium", "LoRA"},
		"vLLM LoRA in a shell line":   {srv("tenant-a", `, command: [sh, -c, "vllm serve m --enable_lora"]`+envs(`{name: VLLM_ALLOW_RUNTIME_LORA_UPDATING, value: "1"}`)), "medium", "LoRA"},
		"Dynamo admin API widened":    {srv("tenant-a", envs(`{name: DYN_ENABLE_FRONTEND_ADMIN_API, value: "yes"}, {name: DYN_FRONTEND_ADMIN_HOST, value: "0.0.0.0"}`)), "medium", "DYN_FRONTEND_ADMIN_HOST"},
		"Triton model control":        {srv("tenant-a", triton+args(`--model-control-mode=explicit`)), "medium", "model-repository"},
		"Triton only HTTP restricted": {srv("tenant-a", `, command: [tritonserver]`+args(`"--model-control-mode=explicit", "--http-restricted-api=model-repository:k=v"`)), "medium", "gRPC"},
	})
}

func TestInferenceSwitchClean(t *testing.T) {
	checkQuiet(t, "GPW-064", map[string]string{
		"dev mode 0":                srv("tenant-a", envs(`{name: VLLM_SERVER_DEV_MODE, value: "0"}`)),
		"dev mode from a reference": srv("tenant-a", envs(`{name: VLLM_SERVER_DEV_MODE, valueFrom: {configMapKeyRef: {name: a, key: b}}}`)),
		"LoRA without enable-lora":  srv("tenant-a", envs(`{name: VLLM_ALLOW_RUNTIME_LORA_UPDATING, value: "True"}`)),
		"enable-lora alone":         srv("tenant-a", args(`--enable-lora`)),
		"Dynamo admin API loopback": srv("tenant-a", envs(`{name: DYN_ENABLE_FRONTEND_ADMIN_API, value: "1"}`)),
		"Dynamo loopback named":     srv("tenant-a", envs(`{name: DYN_ENABLE_FRONTEND_ADMIN_API, value: "1"}, {name: DYN_FRONTEND_ADMIN_HOST, value: "127.0.0.1"}`)),
		"Triton default mode":       srv("tenant-a", triton+args(`--model-repository=/m`)),
		"Triton poll":               srv("tenant-a", triton+args(`--model-control-mode=poll`)),
		"Triton restricted":         srv("tenant-a", triton+args(`"--model-control-mode=explicit", "--http-restricted-api=health,model-repository:k=v", "--grpc-restricted-protocol=model-repository:k=v"`)),
		"Triton no gRPC":            srv("tenant-a", triton+args(`"--model-control-mode=explicit", "--allow-grpc=false", "--http-restricted-api=model-repository:k=v"`)),
		"mode from a variable":      srv("tenant-a", triton+args(`"--model-control-mode=$(MODE)"`)),
		"not Triton":                srv("tenant-a", args(`--model-control-mode=explicit`)),
		"platform namespace":        srv("kube-system", envs(`{name: VLLM_SERVER_DEV_MODE, value: "1"}`)),
	})
}

// ---- GPW-065 ----

func kai(ns, name, ann string) string {
	return gpod(ns, name, ", annotations: {"+ann+"}", "", ", schedulerName: kai-scheduler")
}

func TestSharedFractionsFire(t *testing.T) {
	cases := map[string]struct{ manifest, say string }{
		"HAMi":    {gpod("tenant-a", "a", "", limits(hamiMem), "") + gpod("tenant-b", "b", "", limits(hamiCore), ""), "HAMi"},
		"Volcano": {gpod("tenant-a", "a", "", limits(vcMem), "") + gpod("tenant-b", "b", "", limits(vcMem), ""), "Volcano"},
		"KAI":     {kai("tenant-a", "a", `gpu-fraction: "0.5"`) + kai("tenant-b", "b", `gpu-memory: "4096"`), "KAI"},
	}
	for name, c := range cases {
		got := run(t, "GPW-065", c.manifest, rules.Options{})
		if len(got) != 2 || got[0].Severity != "medium" || got[0].AffectedNamespace != "tenant-a" ||
			!strings.Contains(got[0].Message, c.say) || !strings.Contains(got[0].Message, "tenant-a, tenant-b") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestSharedFractionsClean(t *testing.T) {
	a := gpod("tenant-a", "a", "", limits(hamiMem), "")
	checkQuiet(t, "GPW-065", map[string]string{
		"one tenant":          a + gpod("tenant-a", "b", "", limits(hamiMem), ""),
		"other is platform":   a + gpod("kube-system", "b", "", limits(hamiMem), ""),
		"other is whole GPU":  a + gpod("tenant-b", "b", "", limits("nvidia.com/gpu: 1"), ""),
		"other is 100 of 100": a + gpod("tenant-b", "b", "", limits("nvidia.com/gpu: 1, nvidia.com/gpumem-percentage: 100, nvidia.com/gpucores: 100"), ""),
		"other is MIG mode":   a + gpod("tenant-b", "b", ", annotations: {nvidia.com/vgpu-mode: mig}", limits(hamiMem), ""),
		"different products":  a + gpod("tenant-b", "b", "", limits(vcMem), ""),
		"KAI annotation, other scheduler": gpod("tenant-a", "a", `, annotations: {gpu-fraction: "0.5"}`, "", "") +
			gpod("tenant-b", "b", `, annotations: {gpu-fraction: "0.5"}`, "", ""),
		"KAI values that are no share": kai("tenant-a", "a", `gpu-fraction: "1"`) + kai("tenant-b", "b", `gpu-fraction: "x"`),
	})
}

// A status says an ended pod holds nothing only when it comes from a cluster:
// the API server ignores the status of a file it is given.
func TestEndedPodCountsInAFile(t *testing.T) {
	m := gpod("tenant-a", "a", "", limits(hamiMem), "") +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: b, namespace: tenant-b}\nspec: {containers: [{name: c" + limits(hamiMem) + "}]}\nstatus: {phase: Succeeded}\n"
	if got := run(t, "GPW-065", m, rules.Options{}); len(got) != 2 {
		t.Errorf("file: %+v", got)
	}
	if got := run(t, "GPW-065", m, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("cluster: %+v", got)
	}
}

// ---- GPW-056: schedulers and inference servers ----

func TestVersionsInferenceServers(t *testing.T) {
	m := workload("Deployment", "tenant-a", "llm", "vllm/vllm-openai:v0.21.0") +
		workload("Deployment", "tenant-b", "llm", "docker.io/vllm/vllm-openai:v0.21.0")
	found, notes := versions(t, m, rules.Options{})
	if len(found) != 2 || notes != "" {
		t.Fatalf("want one finding per tenant, got %q %+v", notes, found)
	}
	for i, ns := range []string{"tenant-a", "tenant-b"} {
		f := found[i]
		// CVE-2026-48746 is rated critical; a tenant's own server is capped.
		if f.AffectedNamespace != ns || f.ClusterWide || f.Severity != "high" ||
			!strings.Contains(f.Message, "vLLM 0.21.0") || !strings.Contains(f.Message, "CVE-2026-48746") {
			t.Errorf("%+v", f)
		}
	}
}

func TestVersionsSchedulers(t *testing.T) {
	cases := map[string]struct{ image, say string }{
		"YuniKorn": {"apache/yunikorn:admission-1.9.0", "Apache YuniKorn 1.9.0"},
		"Volcano":  {"volcanosh/vc-webhook-manager:v1.13.2", "Volcano 1.13.2"},
		"Argo":     {"quay.io/argoproj/workflow-controller:v3.7.14", "Argo Workflows 3.7.14"},
		"Triton":   {"nvcr.io/nvidia/tritonserver:26.02-py3", "26.02"},
		"Dynamo":   {"nvcr.io/nvidia/ai-dynamo/vllm-runtime:1.6.1", "Dynamo 1.6.1"},
		"SGLang":   {"lmsysorg/sglang:v0.5.21", "SGLang 0.5.21"},
	}
	for name, c := range cases {
		found, notes := versions(t, workload("Deployment", "sched", "d", c.image), rules.Options{})
		if len(found) != 1 || notes != "" || !strings.Contains(found[0].Message, c.say) {
			t.Errorf("%s: %q %+v", name, notes, found)
		}
	}
}

func TestVersionsInferenceQuietAndUnjudged(t *testing.T) {
	quiet := workload("Deployment", "tenant-a", "a", "vllm/vllm-openai:v0.35.0") +
		workload("Deployment", "tenant-a", "b", "apache/yunikorn:scheduler-1.10.0") +
		workload("Deployment", "tenant-a", "c", "apache/yunikorn:web-1.2.0") +
		workload("Deployment", "tenant-a", "d", "example.com/team/vllm-openai:v0.1.0") +
		workload("Deployment", "tenant-a", "e", "quay.io/argoproj/argoexec:v3.0.0")
	if found, notes := versions(t, quiet, rules.Options{}); len(found) != 0 || notes != "" {
		t.Errorf("findings %v notes %q", found, notes)
	}
	found, notes := versions(t, workload("Deployment", "tenant-a", "a", "vllm/vllm-openai:latest"), rules.Options{})
	if len(found) != 0 || !strings.Contains(notes, "vLLM not judged") {
		t.Errorf("findings %v notes %q", found, notes)
	}
}
