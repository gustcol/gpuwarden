// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Every container with a known server image, or a command that starts a
// server, gets an answer, and every answer says why.
func TestJudgeContainerAlwaysAnswers(t *testing.T) {
	images := []string{"vllm/vllm-openai:v1", "lmsysorg/sglang:v1", "ghcr.io/huggingface/text-generation-inference:3",
		"ollama/ollama:1", "nvcr.io/nvidia/ai-dynamo/dynamo-frontend:1", "nvcr.io/nvidia/tritonserver:25", "example.com/m:1"}
	commands := []string{"", "vllm serve m", "vllm serve m --api-key k", "vllm serve m --host 127.0.0.1", "vllm serve --headless",
		"sglang serve m", "ollama serve", "ollama pull m", "tritonserver", "tritonserver --allow-http=0 --allow-grpc=0",
		"text-generation-launcher", "python3 -m dynamo.frontend", "sleep infinity", "bash", "/start.sh", "bash -e /start.sh",
		"echo vllm serve", "vllm serve \"m", "$CMD", "true && # nothing", "vllm serve $X", "python3 -c pass", "&", ""}
	policies := []map[string]any{nil, {"podSelector": map[string]any{}},
		{"podSelector": map[string]any{}, "ingress": []any{map[string]any{"ports": []any{map[string]any{"port": 1}}}}},
		{"podSelector": "all"}}
	for _, image := range images {
		for _, script := range commands {
			for _, field := range []string{"command", "args"} {
				for _, policy := range policies {
					c := map[string]any{"name": "c", "image": image}
					if script != "" {
						c[field] = []any{"sh", "-c", script}
						if field == "args" {
							c[field] = []any{script}
						}
					}
					pod := model.Resource{"apiVersion": "v1", "kind": "Pod",
						"metadata": map[string]any{"name": "p", "namespace": "a"},
						"spec":     map[string]any{"containers": []any{c}}}
					all := []model.Resource{pod}
					if policy != nil {
						all = append(all, model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
							"metadata": map[string]any{"name": "n", "namespace": "a"}, "spec": policy})
					}
					sc := newScope(all, Options{FromCluster: true})
					spec, _ := model.PodSpec(pod)
					out := judgeContainer(all, "a", viewPod(pod, spec), spec, c, false, sc)
					where := fmt.Sprintf("%s %s %q %v", image, field, script, policy)
					known, _ := serverImage(image)
					found, _, _ := readContainer(c).launches(known)
					if (known != "" || len(found) > 0) && len(out) == 0 {
						t.Errorf("%s: no answer", where)
					}
					for _, o := range out {
						switch {
						case o.kind == outcomeFinding && len(o.ports) > 0 && o.why != "" && len(o.auth) > 0:
						case (o.kind == outcomeLimited || o.kind == outcomeNotServer) && o.reason != "":
						case o.kind == outcomeNote && (o.reason != "" || o.wrongType != ""):
						default:
							t.Errorf("%s: %+v", where, o)
						}
					}
				}
			}
		}
	}
}

// A policy is checked once, however many pods there are.
func TestOpenServerReadsPoliciesOnce(t *testing.T) {
	var all []model.Resource
	for i := range 50 {
		all = append(all, model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": fmt.Sprint(i), "namespace": "a"},
			"spec":     map[string]any{"podSelector": map[string]any{}}})
	}
	for i := range 50 {
		all = append(all, model.Resource{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": fmt.Sprint(i), "namespace": "a"},
			"spec":     map[string]any{"containers": []any{map[string]any{"name": "c", "image": "vllm/vllm-openai:v1"}}}})
	}
	sc := newScope(all, Options{})
	for _, pod := range all[50:] {
		checkOpenServer(pod, all, sc)
	}
	if got := sc.openCache().shaped; got != 50 {
		t.Errorf("checked %d policies, want 50", got)
	}
}
