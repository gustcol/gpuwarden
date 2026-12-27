// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package chart

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// collectDocs are all manifests of deploy/collect.
func collectDocs(t *testing.T) []object {
	t.Helper()
	var out []object
	err := filepath.WalkDir(root+"deploy/collect", func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, docs(t, path)...)
		}
		return err
	})
	if err != nil || len(out) == 0 {
		t.Fatal(len(out), err)
	}
	return out
}

// collectProblems lists what would give the collect job more than reading
// pods and Jobs. Anything that is not expected is a problem.
func collectProblems(list []object) []string {
	var out []string
	bad := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	allowed := map[string]string{"pods": "", "jobs": "batch"}
	roles := map[string]bool{}
	for _, d := range list {
		if k, _ := d["kind"].(string); k == "Role" || k == "ClusterRole" {
			roles[fmt.Sprint(k, "/", dig(d, "metadata", "name"))] = true
		}
	}
	rules, jobs := 0, 0
	for _, d := range list {
		kind, _ := d["kind"].(string)
		switch kind {
		case "ServiceAccount", "ConfigMap", "PersistentVolumeClaim":
		case "NetworkPolicy":
			// No ingress at all, so that nothing reaches the pod.
			if in, _ := dig(d, "spec", "ingress").([]any); len(in) != 0 || !slices.Contains(strs(dig(d, "spec", "policyTypes")), "Ingress") {
				bad("the NetworkPolicy lets something in")
			}
		case "Role", "ClusterRole":
			if d["aggregationRule"] != nil {
				bad("aggregationRule")
			}
			list, _ := d["rules"].([]any)
			for _, r := range list {
				rules++
				m, _ := r.(object)
				for key := range m {
					if key != "apiGroups" && key != "resources" && key != "verbs" {
						bad("rule with %s", key)
					}
				}
				verbs, groups, resources := strs(dig(r, "verbs")), strs(dig(r, "apiGroups")), strs(dig(r, "resources"))
				if len(verbs) == 0 || len(resources) == 0 || len(groups) != 1 {
					bad("rule without verbs or resources, or with several groups")
					continue
				}
				for _, v := range verbs {
					if v != "get" && v != "list" {
						bad("verb %q", v)
					}
				}
				for _, res := range resources {
					if group, ok := allowed[res]; !ok || group != groups[0] {
						bad("resource %q of group %q", res, groups[0])
					}
				}
			}
		case "RoleBinding", "ClusterRoleBinding":
			ref := fmt.Sprint(dig(d, "roleRef", "kind"), "/", dig(d, "roleRef", "name"))
			if !roles[ref] {
				bad("binds %s, which is not defined here", ref)
			}
			subjects, _ := d["subjects"].([]any)
			for _, s := range subjects {
				if dig(s, "kind") != "ServiceAccount" || dig(s, "name") != "gpuwarden-collect" || dig(s, "namespace") != "gpuwarden-system" {
					bad("bound to %v %v of %v", dig(s, "kind"), dig(s, "name"), dig(s, "namespace"))
				}
			}
		case "CronJob":
			jobs++
			spec, _ := dig(d, "spec", "jobTemplate", "spec", "template", "spec").(object)
			for key := range spec {
				if !slices.Contains([]string{"restartPolicy", "serviceAccountName", "automountServiceAccountToken",
					"securityContext", "containers", "volumes"}, key) {
					bad("pod with %s", key) // hostPID, hostNetwork, initContainers, ...
				}
			}
			if spec["serviceAccountName"] != "gpuwarden-collect" {
				bad("another service account")
			}
			if dig(spec, "securityContext", "runAsNonRoot") != true || dig(spec, "securityContext", "runAsUser") == 0 ||
				dig(spec, "securityContext", "seccompProfile", "type") != "RuntimeDefault" {
				bad("pod may run as root or without the default seccomp profile")
			}
			containers, _ := spec["containers"].([]any)
			for _, c := range containers {
				m, _ := c.(object)
				for key := range m {
					if !slices.Contains([]string{"name", "image", "args", "env", "securityContext", "resources", "volumeMounts"}, key) {
						bad("container with %s", key) // envFrom, command, ...
					}
				}
				args := strs(m["args"])
				if len(args) == 0 || args[0] != "collect" || slices.ContainsFunc(args[1:], func(a string) bool {
					return !strings.HasPrefix(a, "--config=") && !strings.HasPrefix(a, "--out=") && !strings.HasPrefix(a, "--keep=")
				}) {
					bad("other arguments")
				}
				sc, _ := m["securityContext"].(object)
				if sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true ||
					!slices.Equal(strs(dig(sc, "capabilities", "drop")), []string{"ALL"}) || len(sc) != 3 ||
					dig(sc, "capabilities", "add") != nil {
					bad("container security context is not the restricted one")
				}
				env, _ := m["env"].([]any)
				for _, e := range env {
					if dig(e, "valueFrom") != nil {
						bad("environment from another object")
					}
				}
			}
			volumes, _ := spec["volumes"].([]any)
			for _, v := range volumes {
				for key := range v.(object) {
					if !slices.Contains([]string{"name", "configMap", "persistentVolumeClaim", "emptyDir"}, key) {
						bad("volume of type %s", key) // secret, hostPath, projected, ...
					}
				}
			}
		default:
			bad("kind %q is not expected", kind)
		}
	}
	if rules == 0 || jobs != 1 {
		bad("%d rules and %d CronJobs", rules, jobs)
	}
	return out
}

// The manifests of gpuwarden collect grant no write access and no Secrets.
func TestCollectManifestsReadOnly(t *testing.T) {
	if p := collectProblems(collectDocs(t)); len(p) > 0 {
		t.Fatal(strings.Join(p, "\n"))
	}
	// The check must see each of these.
	rule := func(d []object) object { return dig(find(t, d, "ClusterRole", ""), "rules", 0).(object) }
	pod := func(d []object) object {
		return dig(find(t, d, "CronJob", ""), "spec", "jobTemplate", "spec", "template", "spec").(object)
	}
	for name, change := range map[string]func([]object){
		"write verb": func(d []object) { rule(d)["verbs"] = []any{"get", "list", "patch"} },
		"watch":      func(d []object) { rule(d)["verbs"] = []any{"watch"} },
		"secrets":    func(d []object) { rule(d)["resources"] = []any{"pods", "secrets"} },
		"exec":       func(d []object) { rule(d)["resources"] = []any{"pods/exec"} },
		"node proxy": func(d []object) { rule(d)["resources"] = []any{"nodes/proxy"} },
		"wildcard":   func(d []object) { rule(d)["apiGroups"] = []any{"*"} },
		"cluster-admin": func(d []object) {
			dig(find(t, d, "ClusterRoleBinding", ""), "roleRef").(object)["name"] = "cluster-admin"
		},
		"other subject": func(d []object) { dig(find(t, d, "RoleBinding", ""), "subjects", 0).(object)["name"] = "default" },
		"host PID":      func(d []object) { pod(d)["hostPID"] = true },
		"root":          func(d []object) { dig(pod(d), "securityContext").(object)["runAsUser"] = 0 },
		"privileged":    func(d []object) { dig(pod(d), "containers", 0, "securityContext").(object)["privileged"] = true },
		"host path":     func(d []object) { dig(pod(d), "volumes", 0).(object)["hostPath"] = object{"path": "/var/log"} },
		"secret volume": func(d []object) { dig(pod(d), "volumes", 0).(object)["secret"] = object{"secretName": "x"} },
		"secret env":    func(d []object) { dig(pod(d), "containers", 0, "env", 0).(object)["valueFrom"] = object{} },
		"subject elsewhere": func(d []object) {
			dig(find(t, d, "ClusterRoleBinding", ""), "subjects", 0).(object)["namespace"] = "team-a"
		},
		"subject of another kind": func(d []object) {
			dig(find(t, d, "ClusterRoleBinding", ""), "subjects", 0).(object)["kind"] = "Group"
		},
		"other command": func(d []object) { dig(pod(d), "containers", 0).(object)["args"] = []any{"verify"} },
		"other kubeconfig": func(d []object) {
			c := dig(pod(d), "containers", 0).(object)
			c["args"] = append(c["args"].([]any), "--kubeconfig=/x")
		},
		"open ingress":   func(d []object) { dig(find(t, d, "NetworkPolicy", ""), "spec").(object)["ingress"] = []any{object{}} },
		"other workload": func(d []object) { find(t, d, "ConfigMap", "")["kind"] = "DaemonSet" },
	} {
		d := collectDocs(t)
		change(d)
		if len(collectProblems(d)) == 0 {
			t.Error("not seen:", name)
		}
	}
}
