// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const openNS = "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n---\n"

// server builds a pod of tenant-a labeled app=model. ctr is added to the
// container and spec to the pod spec.
func server(image, ctr, spec string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: s, namespace: tenant-a, labels: {app: model}}\n" +
		"spec: {containers: [{name: c, image: \"" + image + "\"" + ctr + "}]" + spec + "}\n---\n"
}

func openPolicy(name, spec string) string {
	return "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: " + name + ", namespace: tenant-a}\nspec: " + spec + "\n---\n"
}

const (
	vllm        = "vllm/vllm-openai:v0.35.0"
	sglang      = "lmsysorg/sglang:v0.5.9"
	tgi         = "ghcr.io/huggingface/text-generation-inference:3.3.0"
	ollama      = "ollama/ollama:0.14.0"
	dynamo      = "nvcr.io/nvidia/ai-dynamo/dynamo-frontend:1.0.0"
	tritonImage = "nvcr.io/nvidia/tritonserver:25.10-py3"
	other       = "registry.example.com/model:1"
)

func withArgs(a string) string { return ", args: [" + a + "]" }

func command(a string) string { return ", command: [" + a + "]" }

func shell(script string) string { return ", command: [sh, -c, '" + script + "']" }

// openNotes returns the notes of GPW-066, those of a wrong type marked.
func openNotes(t *testing.T, manifest string, o rules.Options) string {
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
	for _, s := range rules.OpenServerNotes(rs, res, o) {
		if s.RuleID != "GPW-066" || !s.Partial {
			t.Errorf("note %+v", s)
		}
		out = append(out, s.Reason+": "+s.Detail)
	}
	return strings.Join(out, "\n")
}

func TestOpenServerAuth(t *testing.T) {
	const fires, quiet, noted = "fires", "quiet", "noted"
	secret := ", env: [{name: %, valueFrom: {secretKeyRef: {name: k, key: k}}}]"
	ref := func(name string) string { return strings.Replace(secret, "%", name, 1) }
	cases := []struct {
		name, manifest, want, say string
	}{
		{"vLLM image", server(vllm, withArgs("--model, m"), ""), fires, "vLLM on port 8000 with no --api-key or VLLM_API_KEY"},
		{"vLLM image, no args", server(vllm, "", ""), fires, "port 8000"},
		{"vllm serve", server(other, command("vllm, serve, m, --port, '9000'"), ""), fires, "port 9000"},
		{"python module", server(other, command("python3, -m, vllm.entrypoints.openai.api_server"), ""), fires, "vLLM"},
		{"shell line", server(other, shell("exec vllm serve m --host 0.0.0.0"), ""), fires, "vLLM"},
		{"key flag", server(vllm, withArgs("--api-key, s3cret"), ""), quiet, ""},
		{"key flag with equals and underscore", server(vllm, withArgs("--api_key=s3cret"), ""), quiet, ""},
		{"key from a variable", server(vllm, withArgs("--api-key, $(KEY)")+ref("KEY"), ""), quiet, ""},
		{"key variable in a script", server(vllm, shell(`vllm serve m --api-key "$KEY"`)+ref("KEY"), ""), quiet, ""},
		{"empty key flag", server(vllm, withArgs("--api-key, ''"), ""), fires, "no --api-key"},
		{"VLLM_API_KEY", server(vllm, ", env: [{name: VLLM_API_KEY, value: s3cret}]", ""), quiet, ""},
		{"VLLM_API_KEY from a Secret", server(vllm, ref("VLLM_API_KEY"), ""), quiet, ""},
		{"empty VLLM_API_KEY", server(vllm, ", env: [{name: VLLM_API_KEY, value: ''}], envFrom: [{secretRef: {name: k}}]", ""), fires, "vLLM"},
		{"exported in the script", server(vllm, shell("export VLLM_API_KEY=$(cat /k); vllm serve m"), ""), quiet, ""},
		{"envFrom", server(vllm, ", envFrom: [{secretRef: {name: k}}]", ""), noted, "envFrom"},
		{"envFrom with a prefix", server(vllm, ", envFrom: [{secretRef: {name: k}, prefix: HF_}]", ""), fires, "vLLM"},
		{"config file", server(vllm, withArgs("--config, /etc/vllm.yaml"), ""), noted, "--config"},
		{"middleware", server(vllm, withArgs("--middleware, auth.check"), ""), noted, "--middleware"},
		{"client certificates", server(vllm, withArgs("--ssl-ca-certs, /ca.pem, --ssl-cert-reqs, '2'"), ""), quiet, ""},
		{"optional client certificates", server(vllm, withArgs("--ssl-ca-certs, /ca.pem, --ssl-cert-reqs, '1'"), ""), fires, "vLLM"},
		{"unix socket", server(vllm, withArgs("--uds, /run/v.sock"), ""), quiet, ""},
		{"loopback", server(vllm, withArgs("--host, 127.0.0.1"), ""), quiet, ""},
		{"pod address", server(vllm, withArgs("--host=$(IP)")+", env: [{name: IP, valueFrom: {fieldRef: {fieldPath: status.podIP}}}]", ""), fires, "vLLM"},
		{"host from a ConfigMap", server(vllm, withArgs("--host, $(H)")+", env: [{name: H, valueFrom: {configMapKeyRef: {name: c, key: h}}}]", ""), noted, "address"},
		{"port from an unset variable", server(vllm, shell("vllm serve m --port $PORT"), ""), fires, "a port that a variable sets"},
		{"model variable", server(vllm, withArgs("$(MODEL)")+", env: [{name: MODEL, value: m}]", ""), fires, "vLLM"},
		{"extra arguments", server(vllm, shell("vllm serve m $EXTRA_ARGS"), ""), noted, "variable"},
		{"arguments after a switch", server(vllm, shell("vllm serve m --trust-remote-code $EXTRA_ARGS"), ""), noted, "variable"},
		{"all arguments", server(vllm, shell(`vllm serve m "$@"`), ""), noted, "variable"},
		{"sourced file", server(vllm, shell("source /vault/env && vllm serve m"), ""), noted, "script"},
		{"parser plugin", server(vllm, withArgs("--tool-parser-plugin, /p/parser.py"), ""), fires, "vLLM"},
		{"script in a vLLM image", server(vllm, command("/bin/bash, /scripts/start.sh"), ""), noted, "script or program that is not read"},
		{"open quote", server(vllm, shell(`vllm serve "m`), ""), noted, "not read"},
		{"sleeping vLLM image", server(vllm, command("sleep, infinity"), ""), quiet, ""},
		{"benchmark client", server(vllm, command("vllm, bench, serve"), ""), quiet, ""},
		{"unknown image", server(other, withArgs("--port, '8000'"), ""), quiet, ""},

		{"SGLang listens on loopback by default", server(sglang, command("python3, -m, sglang.launch_server, --model-path, m"), ""), quiet, ""},
		{"SGLang", server(sglang, command("python3, -m, sglang.launch_server, --model-path, m, --host, 0.0.0.0"), ""), fires, "SGLang on port 30000 with no --api-key"},
		{"sglang serve", server(other, command("sglang, serve, m, --host, 0.0.0.0, --port, '8000'"), ""), fires, "port 8000"},
		{"SGLang key", server(sglang, command("sglang, serve, m, --host, 0.0.0.0, --api-key, k"), ""), quiet, ""},
		{"SGLang admin key only", server(sglang, command("sglang, serve, m, --host, 0.0.0.0, --admin-api-key, k"), ""), fires, "SGLang"},
		{"SGLang envFrom gives no key", server(sglang, command("sglang, serve, m, --host, 0.0.0.0")+", envFrom: [{secretRef: {name: k}}]", ""), fires, "SGLang"},

		{"TGI image", server(tgi, withArgs("--model-id, m"), ""), fires, "Text Generation Inference on port 80 with no --api-key or API_KEY"},
		{"TGI launcher", server(other, command("text-generation-launcher, -p, '8080'"), ""), fires, "port 8080"},
		{"TGI API_KEY", server(tgi, ref("API_KEY"), ""), quiet, ""},
		{"TGI loopback", server(tgi, ", env: [{name: HOSTNAME, value: 127.0.0.1}]", ""), quiet, ""},
		{"TGI envFrom", server(tgi, ", envFrom: [{configMapRef: {name: k}}]", ""), noted, "envFrom"},

		{"Ollama image", server(ollama, "", ""), fires, "Ollama on port 11434 with no API key to set (the image sets OLLAMA_HOST=0.0.0.0:11434)"},
		{"ollama serve in a script", server(ollama, shell("ollama serve & sleep 5; ollama pull $MODEL; wait"), ""), fires, "Ollama"},
		{"OLLAMA_HOST wide", server(other, command("ollama, serve")+", env: [{name: OLLAMA_HOST, value: '0.0.0.0:8000'}]", ""), fires, "port 8000"},
		{"OLLAMA_HOST loopback", server(ollama, ", env: [{name: OLLAMA_HOST, value: 'localhost:11434'}]", ""), quiet, ""},
		{"OLLAMA_HOST port only", server(ollama, ", env: [{name: OLLAMA_HOST, value: ':11434'}]", ""), fires, "(OLLAMA_HOST=:11434)"},
		{"empty OLLAMA_HOST", server(ollama, ", env: [{name: OLLAMA_HOST, value: ''}]", ""), quiet, ""},
		{"Dynamo image with no command", server(dynamo, "", ""), noted, "Dynamo frontend image runs"},
		{"OLLAMA_HOST set in the script", server(ollama, shell("OLLAMA_HOST=127.0.0.1 ollama serve"), ""), quiet, ""},
		{"Ollama in another image", server(other, command("ollama, serve"), ""), noted, "image sets"},
		{"Ollama envFrom", server(ollama, ", envFrom: [{configMapRef: {name: k}}]", ""), noted, "OLLAMA_HOST"},
		{"Ollama client", server(ollama, withArgs("pull, m"), ""), quiet, ""},

		{"Dynamo frontend", server(dynamo, command("python3, -m, dynamo.frontend"), ""), fires, "the Dynamo frontend on port 8000 with no client certificate"},
		{"Dynamo port from env", server(dynamo, command("python3, -m, dynamo.frontend")+", env: [{name: DYN_HTTP_PORT, value: '9001'}]", ""), fires, "port 9001"},
		{"Dynamo client CA", server(dynamo, command("python3, -m, dynamo.frontend, --tls-client-ca-cert-path, /ca"), ""), quiet, ""},
		{"Dynamo loopback", server(dynamo, command("python3, -m, dynamo.frontend")+", env: [{name: DYN_HTTP_HOST, value: 127.0.0.1}]", ""), quiet, ""},
		{"Dynamo envFrom", server(dynamo, command("python3, -m, dynamo.frontend")+", envFrom: [{configMapRef: {name: k}}]", ""), noted, "envFrom"},

		{"Triton", server(tritonImage, command("tritonserver, --model-repository=/m"), ""), fires, "Triton on HTTP port 8000 and gRPC port 8001 with no client certificate"},
		{"Triton HTTP only", server(tritonImage, command("tritonserver, --allow-grpc=false"), ""), fires, "HTTP port 8000 with"},
		{"Triton loopback", server(tritonImage, command("tritonserver, --http-address=127.0.0.1, --grpc-address, 127.0.0.1"), ""), quiet, ""},
		{"Triton mutual TLS on gRPC", server(tritonImage, command("tritonserver, --allow-http=off, --grpc-use-ssl-mutual=true"), ""), quiet, ""},
		{"Triton mutual TLS leaves HTTP", server(tritonImage, command("tritonserver, --grpc-use-ssl-mutual=true"), ""), fires, "HTTP port 8000 with"},
		{"Triton restricted inference", server(tritonImage, command("tritonserver, --allow-grpc=0, '--http-restricted-api=inference,health:k=v'"), ""), quiet, ""},
		{"Triton restricted model control only", server(tritonImage, command("tritonserver, --allow-grpc=0, '--http-restricted-api=model-repository:k=v'"), ""), fires, "Triton"},

		{"init container", "apiVersion: v1\nkind: Pod\nmetadata: {name: s, namespace: tenant-a}\nspec: {containers: [{name: c}], initContainers: [{name: i, image: " + vllm + "}]}\n---\n", quiet, ""},
		{"loopback behind a proxy", server(vllm, withArgs("--host, 127.0.0.1")+"}, {name: proxy, ports: [{containerPort: 8443}]", ""), noted, "loopback"},
		{"system namespace", strings.ReplaceAll(server(vllm, "", ""), "tenant-a", "kube-system"), quiet, ""},
	}
	for _, c := range cases {
		manifest := openNS + c.manifest
		got := run(t, "GPW-066", manifest, rules.Options{FromCluster: true})
		notes := openNotes(t, manifest, rules.Options{FromCluster: true})
		switch c.want {
		case fires:
			severity := "medium"
			if strings.Contains(c.say, "Ollama") || strings.HasPrefix(c.name, "OLLAMA") || strings.HasPrefix(c.name, "ollama") {
				severity = "high"
			}
			if len(got) != 1 || got[0].Severity != severity || !strings.Contains(got[0].Message, c.say) || notes != "" {
				t.Errorf("%s: %+v %q", c.name, got, notes)
			}
		case quiet:
			if len(got) != 0 || notes != "" {
				t.Errorf("%s: %+v %q", c.name, got, notes)
			}
		case noted:
			if len(got) != 0 || !strings.HasPrefix(notes, rules.SkipNotJudged) || !strings.Contains(notes, c.say) {
				t.Errorf("%s: %+v %q", c.name, got, notes)
			}
		}
	}
}

func TestOpenServerPolicies(t *testing.T) {
	const fires, quiet, noted, wrong = "fires", "quiet", "noted", "wrong"
	pod := server(vllm, ", ports: [{name: http, containerPort: 8000}]", "")
	all := "{podSelector: {}, ingress: "
	from := func(f string) string { return all + "[{from: " + f + "}]}" }
	ports := func(p string) string { return all + "[{ports: " + p + "}]}" }
	deny := openPolicy("deny", "{podSelector: {}, policyTypes: [Ingress]}")
	cilium := func(spec string) string {
		return "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: c, namespace: tenant-a}\nspec: " + spec + "\n---\n"
	}
	anp := func(action string) string {
		return "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\nmetadata: {name: a}\nspec: {ingress: [{action: " + action + "}]}\n---\n"
	}
	cases := []struct {
		name, policies, want, say string
	}{
		{"none", "", fires, "the namespace has no NetworkPolicy"},
		{"default deny", deny, quiet, ""},
		{"policyTypes default is ingress", openPolicy("p", "{podSelector: {}}"), quiet, ""},
		{"egress only policy", openPolicy("p", "{podSelector: {}, policyTypes: [Egress]}"), fires, "selects the pod for ingress"},
		{"selects another pod", openPolicy("p", "{podSelector: {matchLabels: {app: web}}}"), fires, "selects the pod for ingress"},
		{"selects by label", openPolicy("p", "{podSelector: {matchLabels: {app: model}}}"), quiet, ""},
		{"selects by expression", openPolicy("p", "{podSelector: {matchExpressions: [{key: app, operator: In, values: [model]}]}}"), quiet, ""},
		{"expression that does not match", openPolicy("p", "{podSelector: {matchExpressions: [{key: app, operator: NotIn, values: [model]}]}}"), fires, "selects the pod"},
		{"allow all rule", openPolicy("open", all+"[{}]}"), fires, "NetworkPolicy open lets callers"},
		{"empty from", openPolicy("open", from("[]")), fires, "NetworkPolicy open"},
		{"policies add up", deny + openPolicy("open", from("[{namespaceSelector: {}}]")), fires, "NetworkPolicy open"},
		{"same namespace", openPolicy("p", from("[{podSelector: {}}]")), quiet, ""},
		{"named namespace", openPolicy("p", from("[{namespaceSelector: {matchLabels: {team: b}}}]")), quiet, ""},
		{"every namespace with a pod label", openPolicy("p", from("[{namespaceSelector: {}, podSelector: {matchLabels: {role: client}}}]")), fires, "NetworkPolicy p"},
		{"all but one namespace", openPolicy("p", from("[{namespaceSelector: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [x]}]}}]")), fires, "NetworkPolicy p"},
		{"every address", openPolicy("p", from("[{ipBlock: {cidr: 0.0.0.0/0}}]")), fires, "NetworkPolicy p"},
		{"one address", openPolicy("p", from("[{ipBlock: {cidr: 192.0.2.1/32}}]")), quiet, ""},
		{"the port", openPolicy("p", ports("[{port: 8000}]")), fires, "NetworkPolicy p"},
		{"another port", openPolicy("p", ports("[{port: 9090}]")), quiet, ""},
		{"range with the port", openPolicy("p", ports("[{port: 7000, endPort: 9000}]")), fires, "NetworkPolicy p"},
		{"range without it", openPolicy("p", ports("[{port: 9000, endPort: 9100}]")), quiet, ""},
		{"named port", openPolicy("p", ports("[{port: http}]")), fires, "NetworkPolicy p"},
		{"other named port", openPolicy("p", ports("[{port: metrics}]")), quiet, ""},
		{"UDP", openPolicy("p", ports("[{port: 8000, protocol: UDP}]")), quiet, ""},
		{"protocol only", openPolicy("p", ports("[{protocol: TCP}]")), fires, "NetworkPolicy p"},
		{"Cilium", cilium("{endpointSelector: {}, ingress: [{fromEndpoints: [{}]}]}"), fires, "Unconfirmed"},
		{"Cilium egress only", cilium("{endpointSelector: {}, egress: [{}]}"), fires, "no NetworkPolicy"},
		{"Cilium allow all next to a deny", deny + cilium("{endpointSelector: {}, ingress: [{fromEntities: [all]}]}"), noted, "not evaluated"},
		{"admin policy", anp("Deny"), fires, "Unconfirmed"},
		{"admin allow next to a deny", deny + anp("Allow"), noted, "not evaluated"},
		{"admin deny next to a deny", deny + anp("Deny"), quiet, ""},
		{"Calico policy", "apiVersion: projectcalico.org/v3\nkind: NetworkPolicy\nmetadata: {name: q, namespace: tenant-a}\nspec: {ingress: [{action: Allow}]}\n---\n", fires, "Unconfirmed"},
		{"unknown operator", openPolicy("p", "{podSelector: {matchExpressions: [{key: app, operator: Like}]}}"), noted, "unknown selector operator"},
		{"podSelector of the wrong type", openPolicy("p", "{podSelector: all}"), wrong, "spec.podSelector"},
		{"port of the wrong type", openPolicy("p", ports("[{port: true}]")), wrong, "ports[].port"},
		{"from of the wrong type", openPolicy("p", from("everyone")), wrong, "ingress[].from"},
	}
	for _, c := range cases {
		manifest := openNS + pod + c.policies
		got := run(t, "GPW-066", manifest, rules.Options{FromCluster: true})
		notes := openNotes(t, manifest, rules.Options{FromCluster: true})
		ok := false
		switch c.want {
		case fires:
			ok = len(got) == 1 && strings.Contains(got[0].Message, c.say) && notes == ""
		case quiet:
			ok = len(got) == 0 && notes == ""
		case noted:
			ok = len(got) == 0 && strings.HasPrefix(notes, rules.SkipNotJudged) && strings.Contains(notes, c.say)
		case wrong:
			ok = len(got) == 0 && strings.HasPrefix(notes, rules.SkipSetting) && strings.Contains(notes, c.say)
		}
		if !ok {
			t.Errorf("%s: %+v %q", c.name, got, notes)
		}
	}
}

func TestOpenServerFiles(t *testing.T) {
	pod := server(vllm, "", "")
	if got, notes := run(t, "GPW-066", pod, rules.Options{}), openNotes(t, pod, rules.Options{}); len(got) != 0 || !strings.Contains(notes, "may leave the policies out") {
		t.Errorf("a file without the namespace: %+v %q", got, notes)
	}
	for name, m := range map[string]string{
		"with the Namespace": openNS + pod,
		"with a policy":      openPolicy("p", "{podSelector: {matchLabels: {app: web}}}") + pod,
	} {
		if got := run(t, "GPW-066", m, rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A status that says the pod ended proves nothing in a file.
	done := openNS + strings.Replace(pod, "\n---\n", "\nstatus: {phase: Succeeded}\n---\n", 1)
	if got := run(t, "GPW-066", done, rules.Options{}); len(got) != 1 {
		t.Errorf("status in a file: %+v", got)
	}
	if got := run(t, "GPW-066", done, rules.Options{FromCluster: true}); len(got) != 0 {
		t.Errorf("finished pod: %+v", got)
	}

	host := openNS + openPolicy("deny", "{podSelector: {}}") + server(vllm, "", ", hostNetwork: true")
	if got := run(t, "GPW-066", host, rules.Options{}); len(got) != 1 || !strings.Contains(got[0].Message, "hostNetwork") {
		t.Errorf("host network: %+v", got)
	}

	// The key names the container and the server, not the port or the policy.
	a := run(t, "GPW-066", openNS+server(vllm, withArgs("--port, '8000'"), ""), rules.Options{})
	b := run(t, "GPW-066", openNS+openPolicy("open", "{podSelector: {}, ingress: [{}]}")+server(vllm, withArgs("--port, '9000'"), ""), rules.Options{})
	if len(a) != 1 || len(b) != 1 || a[0].Key == "" || a[0].Key != b[0].Key || a[0].Message == b[0].Message {
		t.Errorf("keys: %+v %+v", a, b)
	}

	template := openNS + openPolicy("p", "{podSelector: {matchLabels: {pod-template-hash: x}}}") +
		"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: tenant-a}\n" +
		"spec: {template: {metadata: {labels: {app: model}}, spec: {containers: [{name: c, image: \"" + vllm + "\"}]}}}\n---\n"
	if notes := openNotes(t, template, rules.Options{}); !strings.Contains(notes, "a controller adds") {
		t.Errorf("controller label: %q", notes)
	}
}

func TestInferenceSwitchNotesFromSources(t *testing.T) {
	ref := func(name string) string {
		return "{name: " + name + ", valueFrom: {configMapKeyRef: {name: c, key: k}}}"
	}
	frontend := command("python3, -m, dynamo.frontend")
	source := ", envFrom: [{configMapRef: {name: c}}]"
	for name, c := range map[string]struct{ manifest, say string }{
		"LoRA from a reference":                  {server(vllm, withArgs("--enable-lora")+", env: ["+ref("VLLM_ALLOW_RUNTIME_LORA_UPDATING")+"]", ""), "VLLM_ALLOW_RUNTIME_LORA_UPDATING"},
		"LoRA from envFrom":                      {server(vllm, withArgs("--enable-lora")+source, ""), "VLLM_ALLOW_RUNTIME_LORA_UPDATING"},
		"envFrom without LoRA":                   {server(vllm, source, ""), "VLLM_SERVER_DEV_MODE"},
		"LoRA set in env":                        {server(vllm, withArgs("--enable-lora")+", env: [{name: VLLM_ALLOW_RUNTIME_LORA_UPDATING, value: '0'}]"+source, ""), "VLLM_SERVER_DEV_MODE"},
		"admin switch from a reference":          {server(dynamo, frontend+", env: ["+ref("DYN_ENABLE_FRONTEND_ADMIN_API")+", {name: DYN_FRONTEND_ADMIN_HOST, value: 0.0.0.0}]", ""), "admin API"},
		"admin switch from envFrom":              {server(dynamo, frontend+source, ""), "admin API"},
		"admin host from envFrom":                {server(dynamo, frontend+", env: [{name: DYN_ENABLE_FRONTEND_ADMIN_API, value: '1'}]"+source, ""), "admin API"},
		"switch from a reference, loopback host": {server(dynamo, frontend+", env: ["+ref("DYN_ENABLE_FRONTEND_ADMIN_API")+"]", ""), ""},
		"envFrom on another container":           {server(other, source, ""), ""},
	} {
		got := notesOf(t, "GPW-064", c.manifest)
		lora := strings.Contains(got, "VLLM_ALLOW_RUNTIME_LORA_UPDATING")
		if (c.say == "") != (got == "") || !strings.Contains(got, c.say) || lora != strings.HasPrefix(name, "LoRA from") {
			t.Errorf("%s: %q", name, got)
		}
	}
}
