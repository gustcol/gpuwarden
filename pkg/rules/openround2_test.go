// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestOpenServerImageNames(t *testing.T) {
	for _, image := range []string{"vllm/vllm:v0.33.0", "vllm/vllm-openai-rocm:v0.33.0", "vllm/vllm-openai-cpu:latest",
		"vllm/vllm-openai-xpu:latest", "vllm/vllm-rocm:v0.33.0", "docker.io/vllm/vllm-xpu:latest"} {
		if got := run(t, "GPW-066", openNS+server(image, "", ""), rules.Options{}); len(got) != 1 {
			t.Errorf("%s: %+v", image, got)
		}
	}
	for _, image := range []string{"lmsysorg/sglang-runtime:latest", "lmsysorg/sglang-rocm:v0.5.9", "lmsysorg/sglang-cpu:v0.5.9-xeon",
		"lmsysorg/sglang-nightly:dev", "lmsysorg/sglang-npu:latest", "lmsysorg/sglang-xpu:latest"} {
		m := openNS + server(image, command("sglang, serve, m, --host, 0.0.0.0"), "")
		silent := openNS + server(image, command("/start.sh"), "")
		if len(run(t, "GPW-066", m, rules.Options{})) != 1 || openNotes(t, silent, rules.Options{}) == "" {
			t.Errorf("%s is not recognized", image)
		}
	}
	for _, image := range []string{"ghcr.io/huggingface/tgi-gaudi:2.3.1", "nvcr.io/nvidia/ai-dynamo/dynamo-frontend-enterprise:1.0.0"} {
		if got, notes := run(t, "GPW-066", openNS+server(image, "", ""), rules.Options{}), openNotes(t, openNS+server(image, "", ""), rules.Options{}); len(got) == 0 && notes == "" {
			t.Errorf("%s is silent", image)
		}
	}
	// A suffix neither hides a version nor reads as a pre-release.
	version := func(image string) string {
		var out []string
		for _, f := range run(t, "GPW-056", server(image, "", ""), rules.Options{}) {
			out = append(out, f.Message)
		}
		return strings.Join(out, "\n")
	}
	for _, c := range [][2]string{
		{"vllm/vllm-openai:v0.8.0", "vllm/vllm:v0.8.0-rocm"},
		{"vllm/vllm-openai:v0.8.0", "vllm/vllm-openai-rocm:v0.8.0"},
		{"vllm/vllm-openai:v0.8.0", "vllm/vllm:v0.8.0-cu134"},
		{"lmsysorg/sglang:v0.4.0", "lmsysorg/sglang-cpu:v0.4.0-xeon"},
	} {
		plain, suffixed := version(c[0]), version(c[1])
		if plain == "" || strings.Count(plain, "\n") != strings.Count(suffixed, "\n") || suffixed == "" {
			t.Errorf("%s: %q, %s: %q", c[0], plain, c[1], suffixed)
		}
	}
}

func TestOpenServerShellRound(t *testing.T) {
	sh := func(script string) string { return server(vllm, shell(script), "") }
	ollamaSh := func(script string) string { return server(ollama, shell(script), "") }
	hook := func(image, ctr string) string {
		return server(image, ctr+", lifecycle: {postStart: {exec: {command: [sh, -c, 'ollama serve &']}}}", "")
	}
	checkOpen(t, []openCase{
		{"a sourced file and nothing else", sh("source /recipe/env.sh"), "noted", "not read", ""},
		{"a dot file and sleep", sh(". /env.sh; sleep 1"), "noted", "not read", ""},
		{"an activated environment and sleep", sh("source /v/bin/activate; sleep 1"), "quiet", "", ""},

		{"a key for one command", sh("VLLM_API_KEY=k vllm serve a --port 8000 & vllm serve b --port 8001"), "fires", "on port 8001 with", "8000"},
		{"a host for one command", ollamaSh("OLLAMA_HOST=127.0.0.1 ollama list; ollama serve"), "fires", "port 11434", ""},
		{"a host of the same command", ollamaSh("OLLAMA_HOST=127.0.0.1 ollama serve"), "quiet", "", ""},
		{"a variable set after the launch", sh("vllm serve m; export VLLM_API_KEY=k"), "fires", "port 8000", ""},
		{"a word after the launch", sh("vllm serve m VLLM_API_KEY=k"), "fires", "port 8000", ""},
		{"exported later", sh("VLLM_API_KEY=k; export VLLM_API_KEY; vllm serve m"), "quiet", "", ""},
		{"set and not exported", sh("VLLM_API_KEY=k; vllm serve m"), "noted", "without export", ""},
		{"unset key", server(vllm, shell("unset VLLM_API_KEY; vllm serve m")+openEnvs("{name: VLLM_API_KEY, value: k}"), ""), "noted", "unsets", ""},
		{"env without the key", server(vllm, shell("env -u VLLM_API_KEY vllm serve m")+openEnvs("{name: VLLM_API_KEY, value: k}"), ""), "noted", "unsets", ""},
		{"unset host", server(ollama, shell("unset OLLAMA_HOST; ollama serve")+openEnvs("{name: OLLAMA_HOST, value: 127.0.0.1}"), ""), "noted", "unsets", ""},
		{"an entry without a value", server(vllm, openEnvs("{name: VLLM_API_KEY}"), ""), "fires", "port 8000", ""},

		{"gRPC and headless", server(vllm, withArgs("--grpc, --headless"), ""), "fires", "gRPC port 8000", ""},
		{"a hook starts a server", hook(ollama, command("sleep, infinity")), "noted", "postStart", ""},
		{"a hook in another image", hook(other, command("sleep, infinity")), "noted", "postStart", ""},
		{"empty flag and variable", server(vllm, withArgs("--api-key, ''")+openEnvs("{name: VLLM_API_KEY, value: k}"), ""), "noted", "not certain", "0.11"},

		{"a key from a pipe", sh("vllm serve m --api-key $(cat /k | tr -d x) --port 8000"), "noted", "pipe", ""},
		{"a key from a quoted pipe", sh(`vllm serve m --api-key "$(cat /k | tr -d x)"`), "noted", "pipe", ""},
		{"a key after a pipe", sh("vllm serve $(ls /m | head -1) --api-key k"), "quiet", "", ""},
		{"a key after backquotes", sh("vllm serve --model `ls /m` --api-key k"), "quiet", "", ""},
		{"a key in backquotes", sh("vllm serve m --api-key `cat /k`"), "quiet", "", ""},
		{"an option after a pipe", sh("vllm serve --model $(ls /m | head -1)"), "fires", "port 8000", ""},
		{"a substitution that does not end", sh("vllm serve m --x $(cat"), "noted", "not read", ""},
		{"a substitution with a parenthesis", sh("vllm serve m --x $( (cat) ) --api-key k"), "quiet", "", ""},

		{"tools around the server", sh("test -d /m && [[ -d /m ]] && touch /tmp/x; grep x /f | tr a b | tee /l; vllm serve m --api-key k || exit 1"), "quiet", "", ""},
		{"all output redirected", sh("vllm serve m --api-key k &> /log"), "quiet", "", ""},
		{"redirected sleep", sh("sleep 1 &> /log"), "quiet", "", ""},
		{"a fetched script", sh("curl -o /s http://x && vllm serve m --api-key k"), "noted", "part of the command", ""},
		{"an installed package", sh("pip install x; sleep 1"), "noted", "not read", ""},
	}, rules.Options{FromCluster: true})
}

func TestOpenServerNetworkRound(t *testing.T) {
	pod := server(vllm, "", "")
	all := func(rules string) string { return openPolicy("p", "{podSelector: {}, ingress: "+rules+"}") }
	template := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d, namespace: tenant-a}\n" +
		"spec: {template: {metadata: {labels: {app: model}}, spec: {containers: [{name: c, image: \"" + vllm + "\"}]}}}\n---\n"
	anp := "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\nmetadata: {name: a}\n" +
		"spec: {subject: {namespaces: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: NotIn, values: [tenant-a]}]}}, ingress: [{action: Deny}]}\n---\n"
	cilium := "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: c, namespace: tenant-a}\n" +
		"spec: {endpointSelector: {matchLabels: {pod-template-hash: x}}, ingress: [{}]}\n---\n"
	checkOpen(t, []openCase{
		{"an SCTP rule", pod + all("[{ports: [{port: 8000, protocol: SCTP}]}]"), "quiet", "", ""},
		{"a controller label in an expression", template + openPolicy("p", "{podSelector: {matchExpressions: [{key: pod-template-hash, operator: Exists}]}}"), "noted", "a controller adds", ""},
		{"a controller label for Cilium", template + cilium, "fires", "Unconfirmed", ""},
		{"an admin policy that excludes this namespace", pod + anp, "fires", "no NetworkPolicy", "Unconfirmed"},
	}, rules.Options{FromCluster: true})
}

// A policy that cannot be read is reported next to the finding another allows.
func TestOpenServerWrongTypeNextToOpen(t *testing.T) {
	m := openNS + server(vllm, "", "") + openPolicy("bad", "{podSelector: all}") + openPolicy("p", "{podSelector: {}, ingress: [{}]}")
	got, notes := run(t, "GPW-066", m, rules.Options{}), openNotes(t, m, rules.Options{})
	if len(got) != 1 || !strings.Contains(notes, "spec.podSelector") {
		t.Errorf("%+v %q", got, notes)
	}
}

// within fails when a scan of the manifest takes far longer than it should.
// The limit is generous: it is there for work that grows with a square.
func within(t *testing.T, manifest string) {
	t.Helper()
	start := time.Now()
	openNotes(t, manifest, rules.Options{})
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestOpenServerManyShellFlags(t *testing.T) {
	within(t, openNS+server(vllm, withArgs(strings.Repeat("'-a -b -r', ", 19000)+"-r"), ""))
}

func TestOpenServerManyPorts(t *testing.T) {
	var launches, ports []string
	for i := range 32 {
		launches = append(launches, fmt.Sprintf("vllm serve m --host 127.0.0.1 --port %d", 9000+i))
		ports = append(ports, fmt.Sprintf("{containerPort: %d}", 7000+i))
	}
	var m strings.Builder
	m.WriteString(openNS)
	for i := range 3000 {
		m.WriteString(openPolicy(fmt.Sprint("p", i), "{podSelector: {}, ingress: [{from: [{namespaceSelector: {}}], ports: [{port: 1}]}]}"))
	}
	for i := range 60 {
		m.WriteString(strings.Replace(server(vllm, shell(strings.Join(launches, " & "))+"}, {name: side, ports: ["+strings.Join(ports, ", ")+"]", ""),
			"name: s,", fmt.Sprintf("name: s%d,", i), 1))
	}
	within(t, m.String())
}
