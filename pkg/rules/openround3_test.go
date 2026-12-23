// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// block is a container whose command is a script, written as a YAML block.
func block(image, script string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: s, namespace: tenant-a}\nspec:\n  containers:\n  - name: c\n    image: \"" + image +
		"\"\n    command: [bash, -c]\n    args:\n    - |\n      " + strings.ReplaceAll(script, "\n", "\n      ") + "\n---\n"
}

// Whatever a script does before it starts a server, the answer is not silence.
func TestOpenServerNeverSilentAfterAPrelude(t *testing.T) {
	preludes := []string{
		`echo ">>> Starting vLLM >>>"`, `echo "Starting -->"`, `echo "Serving model: <$MODEL>"`, `echo ">>>"`,
		`echo 'a &> b'`, `printf '%s\n' "x >"`, `echo done >&2`, `ls /m 2>&1`, `ls /m &> /tmp/l`, `ls >& /tmp/l`, `echo hi >| /tmp/f`,
		"set -e", "set -euo pipefail", "export HF_HOME=/m", "cd /models && ls", "sleep 5", "# it's a comment >",
		"until curl -sf http://db:80; do sleep 1; done", "while ! test -f /m/done; do sleep 1; done",
		"hf download org/model", "huggingface-cli download org/model", "pip install x", "uv pip install x",
		"wget -q http://x/m -O /m/w", `trap "kill 0" EXIT`, "if [ -d /m ]; then echo ok; fi",
		"for f in a b; do echo $f; done", "mkdir -p /tmp/x && chmod 700 /tmp/x", "nvidia-smi || true", "ulimit -n 65535",
		"export IP=$(hostname -i)", "D=$(date) # <",
	}
	launches := []string{
		"vllm serve m --host 0.0.0.0", "exec vllm serve m", "sglang serve m --host 0.0.0.0",
		"python3 -m sglang.launch_server --host 0.0.0.0", "python3 -m vllm.entrypoints.openai.api_server",
		"text-generation-launcher", "OLLAMA_HOST=0.0.0.0 ollama serve", "tritonserver", "python3 -m dynamo.frontend",
	}
	for _, prelude := range preludes {
		for _, launch := range launches {
			for _, between := range []string{"\n", "; "} {
				if between == "; " && strings.Contains(prelude, "#") {
					continue
				}
				m := openNS + block(other, prelude+between+launch)
				if len(run(t, "GPW-066", m, rules.Options{FromCluster: true})) == 0 && openNotes(t, m, rules.Options{FromCluster: true}) == "" {
					t.Errorf("silent: %q then %q", prelude+between, launch)
				}
			}
		}
	}
}

func TestOpenServerShellThird(t *testing.T) {
	sh := func(script string) string { return server(vllm, shell(script), "") }
	keyed := func(prelude string) string { return block(vllm, prelude+"\nvllm serve m --api-key k") }
	checkOpen(t, []openCase{
		{"a banner", block(vllm, "echo \">>> Starting >>>\"\nvllm serve m --host 0.0.0.0"), "fires", "port 8000", ""},
		{"an arrow", block(vllm, "echo \"Starting -->\"; exec vllm serve m"), "fires", "port 8000", ""},
		{"redirected to standard error", sh("vllm serve m 2>&1 --api-key k"), "quiet", "", ""},
		{"a command that prints a launch", sh("echo vllm serve"), "noted", "not", ""},
		{"a variable called __output", sh("vllm serve m --api-key $__output"), "noted", "does not set", ""},
		{"a variable called __piped", sh(`vllm serve m --host 0.0.0.0 --api-key "${__piped}"`), "noted", "does not set", ""},
		{"an env file", sh("export $(cat /vault/.env | xargs); vllm serve m"), "noted", "exports", ""},
		{"an env file for one command", sh("env $(cat /vault/.env) vllm serve m"), "noted", "exports", ""},
		{"an env file and a key", sh("export $(cat /vault/.env); vllm serve m --api-key k"), "quiet", "", ""},
		{"a readiness loop", keyed("until curl -sf http://db; do sleep 1; done"), "quiet", "", ""},
		{"a model download", keyed("hf download org/m\nhuggingface-cli download org/m\npip install x\nuv pip install y\nwget -q http://x"), "quiet", "", ""},
		{"curl into a shell", keyed("curl -s http://x | sh"), "noted", "part of the command", ""},
		{"curl into bash -s", keyed("curl -s http://x | bash -s -"), "noted", "part of the command", ""},
		{"a fetched script that is run", keyed("wget -O /s http://x && /s"), "noted", "part of the command", ""},
		{"a fetched script for bash", keyed("curl -o /s http://x; bash /s"), "noted", "part of the command", ""},
		{"a substituted download", keyed("bash <(curl -s http://x)"), "noted", "part of the command", ""},
		{"the output of a download", keyed("$(curl -s http://x)"), "noted", "part of the command", ""},
		{"the host name as address", sh("vllm serve m --host $(hostname)"), "noted", "a command or a variable", ""},
	}, rules.Options{FromCluster: true})

	// A container past its budget does not stop the others from being judged.
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf("vllm serve m%d --api-key k", i))
	}
	for name, first := range map[string]string{
		"too many launches": shell(strings.Join(many, " & ")),
		"too much text":     withArgs(strings.Repeat("--flag-x, ", 8000) + "-r"),
	} {
		m := openNS + server(vllm, first+"}, {name: d, image: \""+vllm+"\"", "")
		got, notes := run(t, "GPW-066", m, rules.Options{}), openNotes(t, m, rules.Options{})
		if len(got) != 1 || !strings.Contains(got[0].Message, "container d") || !strings.Contains(notes, "container c") {
			t.Errorf("%s: %+v %q", name, got, notes)
		}
	}
}

func TestOpenServerManyObjects(t *testing.T) {
	var m strings.Builder
	m.WriteString(openNS)
	for i := range 3 {
		var ports []string
		for p := range 30000 {
			ports = append(ports, fmt.Sprintf("{from: [{namespaceSelector: {}}], ports: [{port: %d}]}", 10000+p))
		}
		m.WriteString(openPolicy(fmt.Sprint("p", i), "{podSelector: {}, ingress: ["+strings.Join(ports, ", ")+"]}"))
	}
	for i := range 3000 {
		fmt.Fprintf(&m, "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d%d, namespace: tenant-a}\n"+
			"spec: {replicas: 0, template: {metadata: {labels: {app: a%d}}, spec: {containers: [{name: c, image: \"%s\"}]}}}\n---\n", i, i, vllm)
	}
	within(t, m.String())
}
