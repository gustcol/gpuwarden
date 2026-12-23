// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

type openCase struct {
	name, manifest string
	// want is "fires", "quiet" or "noted". say is in the message or the note,
	// not must be in neither.
	want, say, not string
}

func checkOpen(t *testing.T, cases []openCase, o rules.Options) {
	t.Helper()
	for _, c := range cases {
		manifest := openNS + c.manifest
		got := run(t, "GPW-066", manifest, o)
		notes := openNotes(t, manifest, o)
		all, ok := notes, false
		for _, f := range got {
			all += " " + f.Message
		}
		switch c.want {
		case "fires":
			ok = len(got) == 1 && strings.Contains(got[0].Message, c.say) && notes == ""
		case "quiet":
			ok = len(got) == 0 && notes == ""
		case "noted":
			ok = len(got) == 0 && strings.Contains(notes, c.say)
		}
		if !ok || (c.not != "" && strings.Contains(all, c.not)) {
			t.Errorf("%s: %+v %q", c.name, got, notes)
		}
	}
}

func openEnvs(list string) string { return ", env: [" + list + "]" }

const (
	googleImage = "us-docker.pkg.dev/deeplearning-platform-release/gcr.io/huggingface-text-generation-inference-cu124.2-3.ubuntu2204.py311"
	secretEnv   = "{name: KEY, valueFrom: {secretKeyRef: {name: k, key: k}}}"
)

func TestOpenServerCommands(t *testing.T) {
	two := "vllm serve a --port 8000 & vllm serve b --port 8001 --api-key k"
	sgl := func(rest string) string {
		return server(sglang, shell("sglang serve m "+rest), "")
	}
	checkOpen(t, []openCase{
		{"key of a later launch", server(vllm, shell(two), ""), "fires", "on port 8000 with", "8001"},
		{"key of an earlier launch", server(vllm, shell("vllm serve a --api-key k & vllm serve b --port 8001"), ""), "fires", "on port 8001 with", "8000"},
		{"key of a warm up", server(vllm, shell("vllm serve m & python3 warm.py --api-key dummy; wait"), ""), "fires", "port 8000", ""},
		{"two open launches", server(vllm, shell("vllm serve a & vllm serve b --port 8001"), ""), "fires", "port 8000 and port 8001", ""},
		{"parameters of the shell", server(vllm, ", command: [sh, -c, 'vllm serve m'], args: [--api-key, k]", ""), "fires", "port 8000", ""},
		{"redirection", server(vllm, shell("vllm serve m 2>&1 --api-key k"), ""), "quiet", "", ""},
		{"continued line", server(vllm, `, command: [sh, -c, "vllm serve m \\\n --api-key k"]`, ""), "quiet", "", ""},
		{"key from a command", server(vllm, shell("vllm serve m --api-key $(cat /k) --host 0.0.0.0"), ""), "quiet", "", ""},
		{"key from a quoted command", server(vllm, shell(`vllm serve m --api-key "$(cat /k)"`), ""), "quiet", "", ""},
		{"last port wins", server(vllm, withArgs("--port, '1111', --port, '9000'"), ""), "fires", "port 9000", "1111"},
		{"last key wins", server(vllm, withArgs("--api-key, k, '--api-key='"), ""), "fires", "port 8000", ""},

		{"SGLang extra arguments", sgl("$EXTRA_ARGS"), "noted", "variable", ""},
		{"SGLang all arguments", sgl(`"$@"`), "noted", "variable", ""},
		{"SGLang config", sgl("--config /c.yaml"), "noted", "--config", ""},
		{"SGLang sourced file", server(sglang, shell("source /e; sglang serve m"), ""), "noted", "script", ""},
		{"SGLang open quote", sgl(`--model "m`), "noted", "not read", ""},
		{"loopback with extra arguments", server(vllm, shell("vllm serve m --host 127.0.0.1 $EXTRA_ARGS"), ""), "noted", "variable", ""},
		{"activated environment", server(vllm, shell("source /venv/bin/activate && vllm serve m"), ""), "fires", "port 8000", ""},

		{"bash -e", server(vllm, command("bash, -e, /start.sh"), ""), "noted", "not read", ""},
		{"bash -x", server(vllm, command("bash, -x, /start.sh"), ""), "noted", "not read", ""},
		{"python -u", server(vllm, command("python3, -u, /app/server.py"), ""), "noted", "not read", ""},
		{"ollama start", server(ollama, command("ollama, start"), ""), "fires", "port 11434", ""},
		{"vllm cli module", server(other, command("python3, -m, vllm.entrypoints.cli.main, serve, m"), ""), "fires", "port 8000", ""},
		{"program of the image", server(vllm, command("/scripts/start"), ""), "noted", "vLLM image runs", ""},
		{"module of the image", server(vllm, command("python3, -m, mycorp.serve"), ""), "noted", "vLLM image runs", ""},
		{"argument of the image", server(vllm, withArgs("/scripts/start"), ""), "noted", "vLLM image runs", ""},
		{"a shell and nothing else", server(vllm, command("bash"), ""), "noted", "vLLM image runs", ""},
		{"a loop that sleeps", server(vllm, shell("while true; do sleep 1; done"), ""), "quiet", "", ""},
		{"keyed server and unknown program", server(vllm, shell("vllm serve m --api-key k & python3 -m mycorp.serve"), ""), "noted", "part of the command", ""},

		{"gRPC ignores the key", server(vllm, withArgs("--grpc, --api-key, k"), ""), "fires", "gRPC port 8000 with no authentication", ""},
		{"gRPC beside HTTP", server(vllm, withArgs("--api-key, k, --grpc-port, '50051'"), ""), "fires", "gRPC port 50051", "8000"},
		{"gRPC and HTTP open", server(vllm, withArgs("--grpc-port, '50051'"), ""), "fires", "port 8000 and gRPC port 50051", ""},

		{"empty key variable", server(vllm, withArgs("--api-key, $(KEY)")+openEnvs("{name: KEY, value: ''}"), ""), "fires", "port 8000", ""},
		{"undefined key variable", server(vllm, withArgs("--api-key, $(KEY)"), ""), "noted", "does not set", ""},
		{"optional Secret by flag", server(vllm, withArgs("--api-key, $(KEY)")+openEnvs("{name: KEY, valueFrom: {secretKeyRef: {name: k, key: k, optional: true}}}"), ""), "noted", "optional", ""},
		{"optional Secret by env", server(vllm, openEnvs("{name: VLLM_API_KEY, valueFrom: {secretKeyRef: {name: k, key: k, optional: true}}}"), ""), "noted", "optional", ""},
		{"text and a variable", server(vllm, withArgs("--api-key, sk-$(KEY)")+openEnvs(secretEnv), ""), "quiet", "", ""},
		{"empty flag with the variable", server(vllm, withArgs("--api-key, ''")+openEnvs("{name: VLLM_API_KEY, value: k}"), ""), "noted", "not certain", ""},

		{"headless", server(vllm, withArgs("--headless"), ""), "quiet", "", ""},
		{"no API server", server(vllm, withArgs("--api-server-count, '0'"), ""), "quiet", "", ""},
		{"SGLang second node", sgl("--host 0.0.0.0 --node-rank 1"), "quiet", "", ""},
		{"SGLang first node", sgl("--host 0.0.0.0 --node-rank 0"), "fires", "port 30000", ""},
		{"SGLang rank from a variable", sgl("--host 0.0.0.0 --node-rank $RANK"), "noted", "--node-rank", ""},

		{"certificates without a CA", server(vllm, withArgs("--ssl-cert-reqs, '2'"), ""), "fires", "port 8000", ""},
		{"TGI key flag", server(tgi, withArgs("--api-key, k"), ""), "quiet", "", ""},
		{"TGI hostname flag", server(tgi, withArgs("--hostname, 127.0.0.1"), ""), "quiet", "", ""},
		{"TGI PORT", server(tgi, openEnvs("{name: PORT, value: '9002'}"), ""), "fires", "port 9002", ""},
		{"TGI from Google", server(googleImage, withArgs("--model-id, m"), ""), "fires", "port 8080", ""},
		{"Dynamo host flag", server(dynamo, command("python3, -m, dynamo.frontend, --http-host, 127.0.0.1"), ""), "quiet", "", ""},
		{"Dynamo port flag", server(dynamo, command("python3, -m, dynamo.frontend, --http-port, '9003'"), ""), "fires", "port 9003", ""},
		{"Ollama with http", server(ollama, openEnvs("{name: OLLAMA_HOST, value: 'http://0.0.0.0'}"), ""), "fires", "port 80 ", ""},
		{"Ollama with https", server(ollama, openEnvs("{name: OLLAMA_HOST, value: 'https://0.0.0.0'}"), ""), "fires", "port 443", ""},
		{"Ollama with a scheme and port", server(ollama, openEnvs("{name: OLLAMA_HOST, value: 'http://0.0.0.0:7000'}"), ""), "fires", "port 7000", ""},
		{"quoted OLLAMA_HOST", server(ollama, openEnvs(`{name: OLLAMA_HOST, value: '"127.0.0.1"'}`), ""), "quiet", "", ""},
		{"Triton Vertex only", server(tritonImage, command("tritonserver, --allow-http=false, --allow-grpc=false, --allow-vertex-ai=true"), ""), "fires", "Vertex AI port 8080", ""},
		{"Triton SageMaker only", server(tritonImage, command("tritonserver, --allow-http=false, --allow-grpc=false, --allow-sagemaker, --sagemaker-port=9004"), ""), "fires", "SageMaker port 9004", ""},

		{"sidecar init container", "apiVersion: v1\nkind: Pod\nmetadata: {name: s, namespace: tenant-a}\nspec: {containers: [{name: c}], initContainers: [{name: i, restartPolicy: Always, image: " + vllm + "}]}\n---\n", "fires", "container i", ""},
		{"loopback next to a proxy without ports", server(vllm, withArgs("--host, 127.0.0.1")+"}, {name: proxy", ""), "noted", "loopback", ""},
	}, rules.Options{FromCluster: true})
}

func TestOpenServerNetwork(t *testing.T) {
	pod := server(vllm, ", ports: [{name: http, containerPort: 8000}]", "")
	deny := openPolicy("deny", "{podSelector: {}}")
	all := func(rules string) string { return openPolicy("p", "{podSelector: {}, ingress: "+rules+"}") }
	only8000 := all("[{ports: [{port: 8000}]}]")
	cilium := func(kind, body string) string {
		ns := ", namespace: tenant-a"
		if kind == "CiliumClusterwideNetworkPolicy" {
			ns = ""
		}
		return "apiVersion: cilium.io/v2\nkind: " + kind + "\nmetadata: {name: c" + ns + "}\n" + body + "\n---\n"
	}
	admin := func(kind, spec string) string {
		return "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: " + kind + "\nmetadata: {name: a}\nspec: " + spec + "\n---\n"
	}
	anp := func(subject, action string) string {
		return admin("AdminNetworkPolicy", "{subject: "+subject+", ingress: [{action: "+action+"}]}")
	}
	mine := "{namespaces: {}}"
	elsewhere := "{namespaces: {matchLabels: {kubernetes.io/metadata.name: other}}}"
	otherPods := "{pods: {namespaceSelector: {}, podSelector: {matchLabels: {app: web}}}}"
	script := server(vllm, command("/scripts/start.sh"), "")
	proxied := server(vllm, withArgs("--host, 127.0.0.1")+"}, {name: proxy, ports: [{containerPort: 8443}]", "")
	ciliumAny := cilium("CiliumNetworkPolicy", "spec: {endpointSelector: {}, ingress: [{}]}")
	namespaces := func(expr string) string {
		return all("[{from: [{namespaceSelector: {matchExpressions: [" + expr + "]}}]}]")
	}
	checkOpen(t, []openCase{
		{"script, one port allowed", script + only8000, "noted", "not read", ""},
		{"script, Cilium", script + ciliumAny, "noted", "not read", ""},
		{"script, closed", script + deny, "quiet", "", ""},
		{"proxy, one port allowed", proxied + all("[{ports: [{port: 8443}]}]"), "noted", "loopback", ""},
		{"proxy, Cilium", proxied + ciliumAny, "noted", "loopback", ""},
		{"proxy, closed", proxied + deny, "quiet", "", ""},
		{"unknown port", server(vllm, shell("vllm serve m --port $P"), "") + only8000, "noted", "port is not known", ""},
		{"named port of another number", server(vllm, ", ports: [{name: http, containerPort: 9000}]", "") + all("[{ports: [{port: http}]}]"), "quiet", "", ""},
		{"named port of another protocol", server(vllm, ", ports: [{name: http, containerPort: 8000, protocol: UDP}]", "") + all("[{ports: [{port: http}]}]"), "quiet", "", ""},

		{"only excluded by a label", pod + namespaces("{key: team, operator: NotIn, values: [a]}"), "fires", "NetworkPolicy p", ""},
		{"only without a label", pod + namespaces("{key: restricted, operator: DoesNotExist}"), "fires", "NetworkPolicy p", ""},
		{"a label required", pod + namespaces("{key: team, operator: Exists}"), "quiet", "", ""},
		{"no name label", pod + namespaces("{key: kubernetes.io/metadata.name, operator: DoesNotExist}"), "quiet", "", ""},
		{"null namespaceSelector", pod + all("[{from: [{podSelector: {}, namespaceSelector: null}]}]"), "quiet", "", ""},
		{"null ipBlock", pod + all("[{from: [{podSelector: {}, ipBlock: null}]}]"), "quiet", "", ""},
		{"null ipBlock next to every namespace", pod + all("[{from: [{namespaceSelector: {}, ipBlock: null}]}]"), "fires", "NetworkPolicy p", ""},
		{"null rule", pod + all("[null]"), "fires", "NetworkPolicy p", ""},
		{"private range", pod + all("[{from: [{ipBlock: {cidr: 10.0.0.0/8}}]}]"), "fires", "NetworkPolicy p", ""},
		{"pod range", pod + all("[{from: [{ipBlock: {cidr: 10.244.0.0/16}}]}]"), "noted", "address block", ""},
		{"a small private block", pod + all("[{from: [{ipBlock: {cidr: 10.1.2.0/24}}]}]"), "quiet", "", ""},
		{"private range, another port", pod + all("[{from: [{ipBlock: {cidr: 10.0.0.0/8}}], ports: [{port: 9090}]}]"), "quiet", "", ""},

		{"admin policy for another namespace", pod + anp(elsewhere, "Deny"), "fires", "no NetworkPolicy", "Unconfirmed"},
		{"admin policy for other pods", pod + anp(otherPods, "Deny"), "fires", "no NetworkPolicy", "Unconfirmed"},
		{"admin allow for another namespace", pod + deny + anp(elsewhere, "Allow"), "quiet", "", ""},
		{"admin deny here", pod + anp(mine, "Deny"), "fires", "Unconfirmed", ""},
		{"admin allow where open", pod + anp(mine, "Allow"), "fires", "no NetworkPolicy", "Unconfirmed"},
		{"admin next to an open policy", pod + all("[{}]") + anp(mine, "Deny"), "fires", "Unconfirmed", ""},
		{"cluster policy accepts", pod + deny + admin("ClusterNetworkPolicy", "{tier: Admin, subject: "+mine+", ingress: [{action: Accept}]}"), "noted", "not evaluated", ""},
		{"baseline next to a policy", pod + deny + admin("BaselineAdminNetworkPolicy", "{subject: "+mine+", ingress: [{action: Allow}]}"), "quiet", "", ""},
		{"baseline where open", pod + admin("BaselineAdminNetworkPolicy", "{subject: "+mine+", ingress: [{action: Deny}]}"), "fires", "Unconfirmed", ""},

		{"Cilium for other pods", pod + cilium("CiliumNetworkPolicy", "spec: {endpointSelector: {matchLabels: {app: web}}, ingress: [{}]}"), "fires", "no NetworkPolicy", "Unconfirmed"},
		{"Cilium specs", pod + cilium("CiliumNetworkPolicy", "specs: [{endpointSelector: {matchLabels: {k8s:app: model}}, ingress: [{}]}]"), "fires", "Unconfirmed", ""},
		{"Cilium cluster wide", pod + cilium("CiliumClusterwideNetworkPolicy", "spec: {endpointSelector: {}, ingress: [{}]}"), "fires", "Unconfirmed", ""},
		{"Cilium cluster wide elsewhere", pod + cilium("CiliumClusterwideNetworkPolicy", "spec: {endpointSelector: {matchLabels: {io.kubernetes.pod.namespace: other}}, ingress: [{}]}"), "fires", "no NetworkPolicy", "Unconfirmed"},
		{"Cilium deny next to an open policy", pod + all("[{}]") + cilium("CiliumNetworkPolicy", "spec: {endpointSelector: {}, ingressDeny: [{fromEntities: [all]}]}"), "fires", "Unconfirmed", ""},
	}, rules.Options{FromCluster: true})

	// Without the Namespace a file may leave the policies out.
	for name, m := range map[string]string{"script": script, "proxy": proxied} {
		if notes := openNotes(t, m, rules.Options{}); notes == "" {
			t.Errorf("%s without a Namespace: no note", name)
		}
	}
	cron := openNS + openPolicy("p", "{podSelector: {matchLabels: {app: model}}}") +
		"apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: j, namespace: tenant-a}\n" +
		"spec: {schedule: '0 1 * * *', jobTemplate: {spec: {template: {metadata: {labels: {app: model}}, spec: {containers: [{name: c, image: \"" + vllm + "\"}]}}}}}\n---\n"
	if got, notes := run(t, "GPW-066", cron, rules.Options{}), openNotes(t, cron, rules.Options{}); len(got) != 0 || notes != "" {
		t.Errorf("CronJob labels: %+v %q", got, notes)
	}
}

// The work on a pod must not grow with the square of what a tenant writes.
func TestOpenServerWork(t *testing.T) {
	var env, args []string
	for i := range 19000 {
		env = append(env, fmt.Sprintf("{name: V%d, value: x}", i))
		args = append(args, "$(V1)")
	}
	manifest := openNS + server(vllm, withArgs(strings.Join(args, ", "))+openEnvs(strings.Join(env, ", ")), "")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	openNotes(t, manifest, rules.Options{})
	runtime.ReadMemStats(&after)
	// Listing the variables once for each word takes gigabytes.
	if used := after.TotalAlloc - before.TotalAlloc; used > 500<<20 {
		t.Errorf("allocated %d MiB", used>>20)
	}
}

func TestInferenceSwitchNotesDevMode(t *testing.T) {
	source := ", envFrom: [{configMapRef: {name: c}}]"
	if got := notesOf(t, "GPW-064", server(vllm, source, "")); !strings.Contains(got, "VLLM_SERVER_DEV_MODE") {
		t.Errorf("vLLM: %q", got)
	}
	if got := notesOf(t, "GPW-064", server(other, source, "")); got != "" {
		t.Errorf("another image: %q", got)
	}
}

// Cases that a mutation of the code showed to be untested.
func TestOpenServerEdges(t *testing.T) {
	var many []string
	for i := range 33 {
		many = append(many, fmt.Sprintf("vllm serve m%d --api-key k", i))
	}
	deny := openPolicy("deny", "{podSelector: {}}")
	only9090 := openPolicy("p", "{podSelector: {}, ingress: [{ports: [{port: 9090}]}]}")
	cilium := "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\nmetadata: {name: c, namespace: tenant-a}\n" +
		"spec: {endpointSelector: {}, ingress: [{fromEntities: [all]}, {fromEndpoints: [{matchLabels: {a: b}}]}]}\n---\n"
	others := "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\nmetadata: {name: a}\n" +
		"spec: {subject: {namespaces: {matchExpressions: [{key: kubernetes.io/metadata.name, operator: In, values: [other]}]}}, ingress: [{action: Deny}]}\n---\n"
	script := server(vllm, command("/start.sh"), "")
	checkOpen(t, []openCase{
		{"a wide IPv6 block", server(vllm, "", "") + openPolicy("p", "{podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 'fd00::/48'}}]}]}"), "noted", "address block", ""},
		{"admin policy by name expression", server(vllm, "", "") + others, "fires", "no NetworkPolicy", "Unconfirmed"},
		{"one Cilium rule of two is open", server(vllm, "", "") + deny + cilium, "noted", "not evaluated", ""},
		{"two ways in", server(vllm, shell("vllm serve a & vllm serve b --grpc --port 9000"), ""), "fires", "VLLM_API_KEY and no authentication (the gRPC server", ""},
		{"more servers than are judged", server(vllm, shell(strings.Join(many, " & ")), ""), "noted", "more launches", ""},
		{"script and a policy of the wrong type", script + openPolicy("p", "{podSelector: all}"), "noted", "spec.podSelector", ""},
		{"arguments that may move the port", server(vllm, shell("vllm serve m $EXTRA_ARGS"), "") + only9090, "noted", "variable", ""},
		{"a subcommand of the module", server(other, command("python3, -m, vllm.entrypoints.cli.main, bench"), ""), "quiet", "", ""},
		{"help", server(vllm, command("vllm, serve, --help"), ""), "quiet", "", ""},
		{"a wrapper program", server(vllm, command("python3, /app/wrap.py, vllm, serve, m"), ""), "noted", "script", ""},
		{"all arguments as a value", server(vllm, shell(`vllm serve --model "$@"`), ""), "noted", "variable", ""},
		{"key of two variables", server(vllm, shell(`vllm serve m --api-key "$A$B"`), ""), "noted", "built from a variable", ""},
		{"key variable built from another", server(vllm, withArgs("--api-key, $(KEY)")+openEnvs("{name: KEY, value: $(X)}"), ""), "noted", "KEY is built", ""},
		{"gRPC on loopback with a key", server(vllm, withArgs("--host, 127.0.0.1, --api-key, k, --grpc-port, '50051'"), ""), "quiet", "", ""},
		{"SageMaker off", server(tritonImage, command("tritonserver, --allow-http=0, --allow-grpc=0, --allow-sagemaker=false"), ""), "quiet", "", ""},
		{"Triton off with more arguments", server(tritonImage, shell("tritonserver --allow-http=0 --allow-grpc=0 $EXTRA_ARGS"), ""), "noted", "variable", ""},
		{"Calico rule that only logs", server(vllm, "", "") + "apiVersion: projectcalico.org/v3\nkind: NetworkPolicy\nmetadata: {name: q, namespace: tenant-a}\nspec: {ingress: [{action: Log}]}\n---\n", "fires", "Unconfirmed", ""},
		{"a port out of range", server(vllm, withArgs("--port, '65536'"), ""), "fires", "a port that is not read", ""},
	}, rules.Options{FromCluster: true})
}
