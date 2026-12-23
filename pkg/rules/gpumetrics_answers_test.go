// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"fmt"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// Every recognized exporter gets an answer with a reason, and one that another
// container may pass on is never put down as out of reach.
func TestGPUMetricsAlwaysAnswers(t *testing.T) {
	socket := map[string]any{"name": "v", "hostPath": map[string]any{"path": "/var/lib/kubelet/pod-resources"}}
	mounts := map[string]map[string]any{
		"socket": socket,
		"parent": {"name": "v", "hostPath": map[string]any{"path": "/var/lib"}},
		"root":   {"name": "v", "hostPath": map[string]any{"path": "/"}},
		"empty":  {"name": "v", "emptyDir": map[string]any{}},
		"none":   nil,
	}
	sidecars := map[string]map[string]any{
		"none":  nil,
		"nginx": {"name": "s", "image": "nginx", "ports": []any{map[string]any{"containerPort": 8080}}},
		"open proxy": {"name": "s", "image": "quay.io/brancz/kube-rbac-proxy:v1", "args": []any{"--ignore-paths=/metrics"},
			"ports": []any{map[string]any{"containerPort": 8080}}},
		"proxy": {"name": "s", "image": "quay.io/brancz/kube-rbac-proxy:v1", "ports": []any{map[string]any{"containerPort": 8080}}},
	}
	// Who the policy lets in: everyone without one.
	policies := map[string]any{
		"open":          nil,
		"closed":        []any{},
		"exporter shut": []any{map[string]any{"ports": []any{map[string]any{"port": 8080}}}},
	}
	images := []string{"nvcr.io/nvidia/k8s/dcgm-exporter:4", "rocm/device-metrics-exporter:1", "intel/xpumanager:1"}
	listens := []string{"0.0.0.0", "127.0.0.1"}
	for _, image := range images {
		for _, listen := range listens {
			for _, host := range []bool{false, true} {
				for mountName, volume := range mounts {
					for sidecarName, sidecar := range sidecars {
						for policyName, ingress := range policies {
							c := map[string]any{"name": "c", "image": image,
								"env": []any{map[string]any{"name": "DCGM_EXPORTER_KUBERNETES", "value": "true"},
									map[string]any{"name": "XPUM_EXPORTER_NO_AUTH", "value": "1"},
									map[string]any{"name": "XPUM_EXPORTER_POD", "value": "1"}}}
							switch {
							case strings.Contains(image, "dcgm"):
								c["args"] = []any{"--address=" + listen + ":9400"}
							case strings.Contains(image, "device-metrics"):
								c["args"] = []any{"--bind=" + listen}
							default:
								c["command"] = []any{"gunicorn", "--bind", listen + ":9400", "xpum_rest_main:main()"}
							}
							spec := map[string]any{"hostNetwork": host, "containers": []any{c}}
							if volume != nil {
								c["volumeMounts"] = []any{map[string]any{"name": "v", "mountPath": "/m"}}
								spec["volumes"] = []any{volume}
							}
							if sidecar != nil {
								spec["containers"] = []any{c, sidecar}
							}
							pod := model.Resource{"apiVersion": "v1", "kind": "Pod",
								"metadata": map[string]any{"name": "p", "namespace": "a"}, "spec": spec}
							all := []model.Resource{pod, {"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": "a"}}}
							if ingress != nil {
								all = append(all, model.Resource{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
									"metadata": map[string]any{"name": "n", "namespace": "a"},
									"spec":     map[string]any{"podSelector": map[string]any{}, "ingress": ingress}})
							}
							where := fmt.Sprintf("%s listen %s host %t mount %s sidecar %s policy %s", image, listen, host, mountName, sidecarName, policyName)
							out := metricsOutcomes(pod, spec, all, newScope(all, Options{FromCluster: true}))
							if len(out) == 0 {
								t.Errorf("%s: silent", where)
								continue
							}
							for _, o := range out {
								switch {
								case o.kind == outcomeFinding && len(o.ports) > 0 && o.why != "":
								case (o.kind == outcomeLimited || o.kind == outcomeNotServer) && o.reason != "":
								case o.kind == outcomeNote && (o.reason != "" || o.wrongType != ""):
								default:
									t.Errorf("%s: %+v", where, o)
								}
							}
							names := mountName == "socket" || mountName == "parent" || mountName == "root"
							passesOn := sidecarName == "nginx" || sidecarName == "open proxy"
							reachableSidecar := host || policyName != "closed"
							if names && passesOn && reachableSidecar && out[0].kind != outcomeFinding && out[0].kind != outcomeNote {
								t.Errorf("%s: %s %q, want a finding or a note", where, "limited", out[0].reason)
							}
						}
					}
				}
			}
		}
	}
}

// The check and the notes read one exporter's command once.
func TestGPUMetricsReadsOnce(t *testing.T) {
	c := map[string]any{"name": "c", "image": "x/dcgm-exporter:4", "args": []any{"--address=:9400"}}
	spec := map[string]any{"containers": []any{c}}
	o := Options{judged: map[[2]uintptr]judgedExporter{}}
	_, first, _ := judgeExporter(nil, "a", spec, c, newScope(nil, o))
	c["args"] = []any{"--address=127.0.0.1:9400"}
	_, again, _ := judgeExporter(nil, "a", spec, c, newScope(nil, o))
	if len(o.judged) != 1 || first.host != again.host {
		t.Errorf("read twice: %d %+v %+v", len(o.judged), first, again)
	}
}
