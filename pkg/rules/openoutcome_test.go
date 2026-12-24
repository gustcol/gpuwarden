// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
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

// A pod that asks for more work than its budget is not judged, and costs no
// more than the budget.
func TestOpenServerBudget(t *testing.T) {
	var all []model.Resource
	// Policies that all select differently cannot be grouped.
	for i := range 3000 {
		var labels []any
		for range 100 {
			labels = append(labels, "x")
		}
		all = append(all, model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": fmt.Sprint(i), "namespace": "a"},
			"spec": map[string]any{"podSelector": map[string]any{"matchExpressions": []any{
				map[string]any{"key": fmt.Sprint("k", i), "operator": "NotIn", "values": labels}}}}})
	}
	pod := func(name string, args []any) model.Resource {
		return model.Resource{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name, "namespace": "a"},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "vllm/vllm-openai:v1", "args": args}}}}
	}
	long := []any{}
	for range 40000 {
		long = append(long, "--flag-x")
	}
	for name, p := range map[string]model.Resource{"policy steps": pod("p", nil), "command text": pod("q", long)} {
		resources := append(all[:len(all):len(all)], p)
		sc := newScope(resources, Options{FromCluster: true})
		spec, _ := model.PodSpec(p)
		out := openServers(p, spec, resources, sc)
		if len(out) != 1 || out[0].kind != outcomeNote || out[0].reason != overBudget {
			t.Errorf("%s: %+v", name, out)
		}
		if got := sc.openCache().read; got > 2*maxPodSteps+200 {
			t.Errorf("%s: %d steps", name, got)
		}
	}
}

// Policies that select the same pods and name the same ports are read as one.
func TestOpenServerGroupsPolicies(t *testing.T) {
	var all []model.Resource
	for i := range 3000 {
		all = append(all, model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": fmt.Sprint(i), "namespace": "a"},
			"spec": map[string]any{"podSelector": map[string]any{}, "ingress": []any{map[string]any{
				"ports": []any{map[string]any{"port": 1}}}}}})
	}
	pod := model.Resource{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "a"},
		"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "vllm/vllm-openai:v1"}}}}
	all = append(all, pod)
	sc := newScope(all, Options{FromCluster: true})
	spec, _ := model.PodSpec(pod)
	if out := openServers(pod, spec, all, sc); len(out) != 1 || out[0].kind != outcomeLimited {
		t.Errorf("%+v", out)
	}
	if got := sc.openCache().read; got > 20 {
		t.Errorf("%d steps", got)
	}
}

// Splitting the arguments is one pass. Looking back over the earlier words for
// each argument takes minutes here.
func TestCommandSegmentsIsLinear(t *testing.T) {
	args := make([]any, maxCommandWords)
	for i := range args {
		args[i] = strings.Repeat("-a ", 200)
	}
	costtest.Within(t, "split", 30*time.Second, func() { commandSegments(map[string]any{"args": args}) })
}

// The work of one namespace is bounded, and no other namespace pays for it.
func TestOpenServerNamespaceBudget(t *testing.T) {
	var all []model.Resource
	var values []any
	for range 100 {
		values = append(values, "x")
	}
	for i := range 500 {
		all = append(all, model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
			"metadata": map[string]any{"name": fmt.Sprint(i), "namespace": "a"},
			"spec": map[string]any{"podSelector": map[string]any{"matchExpressions": []any{
				map[string]any{"key": fmt.Sprint("k", i), "operator": "NotIn", "values": values}}}}})
	}
	pod := func(ns string, i int, labels map[string]any) model.Resource {
		return model.Resource{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": fmt.Sprint(i), "namespace": ns, "labels": labels},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "vllm/vllm-openai:v1"}}}}
	}
	var pods []model.Resource
	for i := range 200 {
		pods = append(pods, pod("a", i, map[string]any{"n": fmt.Sprint(i)}))
	}
	pods = append(pods, pod("b", 0, nil))
	all = append(all, pods...)
	sc := newScope(all, Options{FromCluster: true})
	judge := func(p model.Resource) outcome {
		spec, _ := model.PodSpec(p)
		out := openServers(p, spec, all, sc)
		if len(out) != 1 {
			t.Fatalf("%s: %+v", p.Name(), out)
		}
		return out[0]
	}
	noted := 0
	for _, p := range pods[:200] {
		if o := judge(p); o.kind == outcomeNote && o.reason == overShared {
			noted++
		}
	}
	if noted < 100 || noted == 200 {
		t.Errorf("%d pods over the budget of the namespace", noted)
	}
	if got := sc.openCache().read; got > maxNamespaceSteps+200*maxPodSteps/100 {
		t.Errorf("%d steps", got)
	}
	if o := judge(pods[200]); o.kind != outcomeFinding {
		t.Errorf("the other namespace: %+v", o)
	}
}

// Pods that look the same are worked out once.
func TestOpenServerSharesViews(t *testing.T) {
	all := []model.Resource{{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "p", "namespace": "a"}, "spec": map[string]any{"podSelector": map[string]any{}}}}
	for i := range 100 {
		all = append(all, model.Resource{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": fmt.Sprint(i), "namespace": "a", "labels": map[string]any{"app": "m"}},
			"spec":     map[string]any{"containers": []any{map[string]any{"name": "c", "image": "vllm/vllm-openai:v1"}}}})
	}
	sc := newScope(all, Options{FromCluster: true})
	for _, p := range all[1:] {
		spec, _ := model.PodSpec(p)
		openServers(p, spec, all, sc)
	}
	if got := sc.openCache().read; got > 5 {
		t.Errorf("%d steps", got)
	}
}

// The words before a launch are read once, however many there are.
func TestAssignedReadsAPrefixOnce(t *testing.T) {
	l := launched{prefix: slices.Repeat([]string{"a"}, 400_000)}
	done := make(chan bool, 1)
	go func() {
		_, found := (&containerCommand{}).assigned(l, "VLLM_API_KEY")
		done <- found
	}()
	select {
	case found := <-done:
		if found {
			t.Error("found a variable that is not there")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the time grows with the square of the words")
	}
	for prefix, want := range map[string]bool{"env $VARS": true, "$VARS env": false, "env A=b": false} {
		if _, found := (&containerCommand{}).assigned(launched{prefix: strings.Fields(prefix)}, "VLLM_API_KEY"); found != want {
			t.Errorf("%q: found %v", prefix, found)
		}
	}
}
