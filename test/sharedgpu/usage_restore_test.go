// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package sharedgpu

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A stand-in for the restore step of lab/gpu/shared-usage.sh. Files in $ZZ say
// what goes wrong.
const usageKubectl = `#!/usr/bin/env bash
a="$*"
echo "$a" >>"$ZZ/calls"
case "$a" in *" get "*) [ ! -f "$ZZ/blip" ] || { echo "Unable to connect to the server" >&2; exit 1; } ;; esac
case "$a" in
*"get namespace kube-system -o jsonpath={.metadata.uid}"*) cat "$ZZ/uid" 2>/dev/null || echo uid-1 ;;
*"get crd clusterpolicies.nvidia.com "*) echo customresourcedefinition.apiextensions.k8s.io/clusterpolicies.nvidia.com ;;
*"jsonpath={range .spec.dcgmExporter.env[*]}"*) cat "$ZZ/exporter-env" 2>/dev/null || true ;;
*"jsonpath={.spec.devicePlugin.config.name}"*) cat "$ZZ/config-name" 2>/dev/null || true ;;
*"get pod,service,serviceaccount,configmap -A -l gpw-lab=shared-usage"*)
  [ ! -f "$ZZ/labelled" ] || echo configmap/gpw-shared-usage ;;
*"delete pod -l gpw-lab/load=true"*) [ ! -f "$ZZ/pod-stuck" ] || { echo "timed out waiting for the condition" >&2; exit 1; } ;;
*"delete namespace tenant-a "*) [ -f "$ZZ/stuck" ] || : >"$ZZ/gone-tenant-a" ;;
*"config current-context"*) cat "$ZZ/context" 2>/dev/null || echo default ;;
*"get clusterpolicies.nvidia.com/cluster-policy -o json"*)
  cat "$ZZ/policy" 2>/dev/null || echo '{"spec":{"dcgmExporter":{"enabled":true,"hostPID":false,"env":[]},"devicePlugin":{"config":null}}}' ;;
*"config view --minify"*) cat "$ZZ/server" 2>/dev/null || echo https://127.0.0.1:6443 ;;
*"delete pod,service,serviceaccount -l gpw-lab=shared-usage"*)
  [ ! -f "$ZZ/delete-fails" ] || { echo "timed out waiting for the condition" >&2; exit 1; } ;;
*"get pod,service,serviceaccount -l gpw-lab=shared-usage"*)
  [ ! -f "$ZZ/delete-fails" ] || echo pod/gpw-uid ;;
*"get namespace tenant-a "*) [ -f "$ZZ/gone-tenant-a" ] || echo "tenant-a:shared-usage" ;;
*"get namespace tenant-b "*) echo "tenant-b:" ;;
*"get namespace gpuwarden-system "*) echo "gpuwarden-system:" ;;
*"get pods -l app=nvidia-dcgm-exporter -o json"*)
  if [ -f "$ZZ/gone" ]; then echo '{"items":[]}'; else
    echo '{"items":[{"metadata":{},"spec":{"containers":[{}]},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}'
  fi ;;
esac
`

func TestSharedUsageRestore(t *testing.T) {
	for _, tool := range []string{"bash", "python3", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal("no " + tool)
		}
	}
	for name, tc := range map[string]struct {
		mark      string // a file of the stand-in
		noImage   bool   // the operator ran no exporter before the lab
		exit      int
		verdict   string
		note      string
		keepsFile bool
	}{
		"all is well":                               {"", false, 0, "PASS", "as before", false},
		"our exporter cannot be deleted":            {"delete-fails", false, 1, "FAIL", "delete by hand: pod/gpw-uid", true},
		"the exporter does not come back":           {"gone", false, 1, "FAIL", "no Ready exporter pod of the operator", true},
		"the policy is not as before":               {"policy", false, 1, "FAIL", "does not have the saved settings", true},
		"a namespace cannot finish deleting":        {"stuck", false, 1, "FAIL", "still there: tenant-a", false},
		"a namespace stays and the policy is wrong": {"stuck policy", false, 1, "FAIL", "still there: tenant-a", true},
		"a load pod cannot be deleted":              {"pod-stuck", false, 1, "FAIL", "a load pod could not be deleted", true},
		"the saved file is of another cluster":      {"uid", false, 1, "FAIL", "not of this cluster", true},
		"there was no exporter to look at":          {"gone", true, 4, "COULD NOT TELL", "none was seen running", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			home, results := filepath.Join(dir, "home"), filepath.Join(dir, "results")
			files := map[string]string{
				filepath.Join(dir, "kubectl"):            usageKubectl,
				filepath.Join(home, "kube/kubeconfig"):   "x\n",
				filepath.Join(home, "usage-before.json"): `{"cluster":"uid-1","spec":{"dcgmExporter":{"enabled":true,"hostPID":false,"env":[]},"devicePlugin":{"config":null}}}`,
			}
			if !tc.noImage {
				files[filepath.Join(home, "exporter-image")] = "registry.example.com/dcgm-exporter:1\n"
			}
			for _, mark := range strings.Fields(tc.mark) {
				files[filepath.Join(dir, mark)] = ""
			}
			if tc.mark == "uid" {
				files[filepath.Join(dir, "uid")] = "uid-2"
			}
			if strings.Contains(tc.mark, "policy") {
				files[filepath.Join(dir, "policy")] = `{"spec":{"dcgmExporter":{"enabled":true,"hostPID":true,"env":[]},"devicePlugin":{}}}`
			}
			for path, body := range files {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("timeout", "60", "bash", "../../lab/gpu/shared-usage.sh", "--results", results, "--only", "restore")
			cmd.Env = append(os.Environ(), "ZZ="+dir, "LAB_HOME="+home, "PATH="+dir+":"+os.Getenv("PATH"), "EXPORTER_WAIT_S=1", "NS_WAIT_S=1")
			out, err := cmd.CombinedOutput()
			exit := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				exit = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			summary, err := os.ReadFile(filepath.Join(results, "summary.md"))
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			calls, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil {
				t.Fatal(err)
			}
			if exit != tc.exit || !strings.Contains(string(summary), "| "+tc.verdict+" |") {
				t.Errorf("exit %d, want %d and %s:\n%s", exit, tc.exit, tc.verdict, out)
			}
			if !strings.Contains(string(out), tc.note) {
				t.Errorf("no %q:\n%s", tc.note, out)
			}
			if tc.mark == "uid" {
				if strings.Contains(string(calls), "delete ") || strings.Contains(string(calls), "patch ") {
					t.Errorf("another cluster was changed:\n%s", calls)
				}
				return
			}
			// Only the namespace that the script made is deleted.
			if !strings.Contains(string(calls), "delete namespace tenant-a ") || strings.Contains(string(calls), "delete namespace tenant-b") ||
				strings.Contains(string(calls), "delete namespace gpuwarden-system") || strings.Contains(string(calls), "delete clusterrole,clusterrolebinding gpuwarden-agent") {
				t.Errorf("wrong namespaces deleted:\n%s", calls)
			}
			// Nothing is deleted by a name that somebody else could have taken.
			for _, name := range []string{"gpw-uid", "configmap gpw-"} {
				for _, call := range strings.Split(string(calls), "\n") {
					if strings.Contains(call, "delete ") && strings.Contains(call, name) {
						t.Errorf("a delete by name: %s", call)
					}
				}
			}
			// The settings go back in every case, and no delete waits forever.
			if !strings.Contains(string(calls), "patch clusterpolicies.nvidia.com/cluster-policy") {
				t.Errorf("the policy was not patched:\n%s", calls)
			}
			for _, call := range strings.Split(string(calls), "\n") {
				if strings.Contains(call, "delete ") && strings.Contains(call, "serviceaccount") && !strings.Contains(call, "--timeout=") {
					t.Errorf("a delete without a time limit: %s", call)
				}
			}
			if _, err := os.Stat(filepath.Join(home, "usage-before.json")); (err == nil) != tc.keepsFile {
				t.Errorf("usage-before.json kept: %v, want %v", err == nil, tc.keepsFile)
			}
		})
	}
}

// The kit names its own context on every call, and does nothing with a file
// that is on another context or points at another machine.
func TestSharedUsageCluster(t *testing.T) {
	for name, tc := range map[string]struct {
		file, value string
		exit        int
	}{
		"its own":         {"", "", 0},
		"another context": {"context", "production", 4},
		"another machine": {"server", "https://192.0.2.10:6443", 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			home, results := filepath.Join(dir, "home"), filepath.Join(dir, "results")
			files := map[string]string{
				filepath.Join(dir, "kubectl"):            usageKubectl,
				filepath.Join(home, "kube/kubeconfig"):   "x\n",
				filepath.Join(home, "usage-before.json"): `{"cluster":"uid-1","spec":{"dcgmExporter":{"enabled":true,"hostPID":false,"env":[]},"devicePlugin":{"config":null}}}`,
				filepath.Join(home, "exporter-image"):    "registry.example.com/dcgm-exporter:1\n",
			}
			if tc.file != "" {
				files[filepath.Join(dir, tc.file)] = tc.value + "\n"
			}
			for path, body := range files {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("timeout", "60", "bash", "../../lab/gpu/shared-usage.sh", "--results", results, "--only", "restore")
			cmd.Env = append(os.Environ(), "ZZ="+dir, "LAB_HOME="+home, "PATH="+dir+":"+os.Getenv("PATH"), "EXPORTER_WAIT_S=1")
			out, err := cmd.CombinedOutput()
			exit := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				exit = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			calls, err := os.ReadFile(filepath.Join(dir, "calls"))
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if exit != tc.exit {
				t.Errorf("exit %d, want %d:\n%s", exit, tc.exit, out)
			}
			for _, call := range strings.Split(strings.TrimSpace(string(calls)), "\n") {
				if strings.Contains(call, "config current-context") {
					continue
				}
				if !strings.Contains(call, "--context default") {
					t.Errorf("no context: %s", call)
				}
				if tc.exit != 0 && !strings.Contains(call, "config view") {
					t.Errorf("a call to a cluster that is not the kit's: %s", call)
				}
			}
		})
	}
}

// The functions of the script, without the session around them.
const usageFunctions = `set -euo pipefail
eval "$(sed -n '/^NS_MARK=/p;/^ns_mark() {/,/^}/p' ../../lab/gpu/k8s.sh)"
eval "$(sed -n '/^own_or_absent() {/,/^}/p;/^uid_exporter_room() {/,/^}/p;/^usage_room() {/,/^}/p;/^policy_save() {/,/^}/p' ../../lab/gpu/shared-usage.sh)"
kc() { kubectl "$@"; }
fail() { echo "FAIL: $*"; exit 1; }
cant() { echo "CANT: $*"; exit 4; }
AGENT_NS=gpuwarden-system SHARE_CM=gpw-shared-usage GPU_NS=gpu-operator POLICY=clusterpolicy
`

// A stand-in that answers one lookup with $ANSWER and exit $CODE.
const roomKubectl = `#!/usr/bin/env bash
echo "$*" >>"$ZZ/calls"
case " $* " in
*" get clusterpolicy "*) echo '{"spec":{"dcgmExporter":{"env":[{"name":"A","value":"1"}]}}}' ;;
*"$LOOKUP"*) printf '%s' "$ANSWER"; exit "${CODE:-0}" ;;
esac
`

func usageShell(t *testing.T, script string, env ...string) (string, int) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "kubectl"), []byte(roomKubectl), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("timeout", "60", "bash", "-c", usageFunctions+script)
	cmd.Env = append(os.Environ(), append(env, "ZZ="+dir, "PATH="+dir+":"+os.Getenv("PATH"))...)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}

func TestSharedUsageRoom(t *testing.T) {
	for name, tc := range map[string]struct {
		lookup, answer, code string
		exit                 int
	}{
		"nothing there":                  {"no such lookup", "", "0", 0},
		"an agent without its namespace": {" get clusterrole,clusterrolebinding gpuwarden-agent ", "clusterrole/gpuwarden-agent", "0", 1},
		"the agent lookup fails":         {" get clusterrole,clusterrolebinding gpuwarden-agent ", "", "1", 4},
		"another's sharing config":       {" get configmap gpw-shared-usage ", "gpw-shared-usage:", "0", 1},
		"our sharing config":             {" get configmap gpw-shared-usage ", "gpw-shared-usage:shared-usage", "0", 0},
		"another's exporter pod":         {" get pod gpw-uid ", "gpw-uid:", "0", 1},
		"another's cluster role":         {" get clusterrole gpw-uid ", "gpw-uid:other", "0", 1},
		"another's load config":          {" -n tenant-b get configmap gpw-shared-load ", "gpw-shared-load:", "0", 1},
		"another's load pod":             {" -n tenant-a get pod gpw-share-a ", ":gpw-share-a", "0", 1},
		"a lookup fails":                 {" get service gpw-uid ", "", "1", 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, exit := usageShell(t, "usage_room\n", "LOOKUP="+tc.lookup, "ANSWER="+tc.answer, "CODE="+tc.code)
			if exit != tc.exit {
				t.Errorf("exit %d, want %d:\n%s", exit, tc.exit, out)
			}
		})
	}
}

// A setting that was not there is not there again after restore.
func TestSharedUsagePolicySave(t *testing.T) {
	out, exit := usageShell(t, "policy_save /dev/stdout\n", "LOOKUP=none")
	want := `{"spec": {"dcgmExporter": {"enabled": null, "hostPID": null, "env": [{"name": "A", "value": "1"}]}, "devicePlugin": {"config": null}}}`
	if exit != 0 || strings.TrimSpace(out) != want {
		t.Errorf("exit %d:\n%s", exit, out)
	}
}

// restore forgets the saved settings only when the policy, read back, has them.
func TestSharedUsagePolicyReadBack(t *testing.T) {
	for name, tc := range map[string]struct {
		saved, now string
		back       bool
	}{
		"as saved":            {`{"enabled":true,"hostPID":false,"env":[{"name":"A","value":"1"}]}`, `{"enabled":true,"hostPID":false,"env":[{"name":"A","value":"1"}]}`, true},
		"was not there":       {`{"enabled":null,"hostPID":null,"env":null}`, `{"enabled":true,"env":[]}`, true},
		"our env is left":     {`{"enabled":true,"hostPID":false,"env":[]}`, `{"enabled":true,"hostPID":false,"env":[{"name":"KUBERNETES_VIRTUAL_GPUS","value":"true"}]}`, false},
		"hostPID is left":     {`{"enabled":true,"hostPID":null,"env":null}`, `{"enabled":true,"hostPID":true}`, false},
		"the exporter is off": {`{"enabled":true,"hostPID":false,"env":[]}`, `{"enabled":false,"hostPID":false,"env":[]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "usage-before.json"),
				[]byte(`{"spec":{"dcgmExporter":`+tc.saved+`,"devicePlugin":{"config":null}}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			script := `set -euo pipefail
eval "$(sed -n '/^policy_save() {/,/^}/p;/^policy_is_back() {/,/^}/p' ../../lab/gpu/shared-usage.sh)"
POLICY=p
kc() { printf '%s' "$NOW"; }
policy_is_back
`
			cmd := exec.Command("timeout", "60", "bash", "-c", script)
			cmd.Env = append(os.Environ(), "LAB_HOME="+dir, `NOW={"spec":{"dcgmExporter":`+tc.now+`,"devicePlugin":{}}}`)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.back {
				t.Errorf("back %v, want %v: %s", err == nil, tc.back, out)
			}
		})
	}
}

// With no saved settings, restore looks before it says that nothing was changed.
func TestSharedUsageNothingSaved(t *testing.T) {
	for name, tc := range map[string]struct {
		files   []string // of the stand-in
		home    []string // of LAB_HOME
		exit    int
		verdict string
		note    string
	}{
		"nothing is there":            {[]string{"gone-tenant-a"}, []string{"kube/kubeconfig"}, 0, "PASS", "nothing was changed"},
		"no Kubernetes of the kit":    {nil, nil, 0, "PASS", "installed no Kubernetes"},
		"its kubeconfig is gone":      {nil, []string{"k3s-installed"}, 4, "COULD NOT TELL", "Check by hand"},
		"our namespace is there":      {nil, []string{"kube/kubeconfig"}, 1, "FAIL", "namespace/tenant-a"},
		"the file is empty":           {nil, []string{"kube/kubeconfig", "usage-before.json"}, 1, "FAIL", "namespace/tenant-a"},
		"the policy names our config": {[]string{"gone-tenant-a", "config-name"}, []string{"kube/kubeconfig"}, 1, "FAIL", "gpw-shared-usage"},
		"the exporter has our values": {[]string{"gone-tenant-a", "exporter-env"}, []string{"kube/kubeconfig"}, 1, "FAIL", "DCGM_EXPORTER_INTERVAL=5000"},
		"an object has our label":     {[]string{"gone-tenant-a", "labelled"}, []string{"kube/kubeconfig"}, 1, "FAIL", "configmap/gpw-shared-usage"},
		"the lookup fails":            {[]string{"gone-tenant-a", "blip"}, []string{"kube/kubeconfig"}, 4, "COULD NOT TELL", "Check by hand"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			home, results := filepath.Join(dir, "home"), filepath.Join(dir, "results")
			files := map[string]string{filepath.Join(dir, "kubectl"): usageKubectl}
			for _, f := range tc.files {
				files[filepath.Join(dir, f)] = ""
				if f == "config-name" {
					files[filepath.Join(dir, f)] = "gpw-shared-usage"
				}
				if f == "exporter-env" {
					files[filepath.Join(dir, f)] = "DCGM_EXPORTER_LISTEN=:9400\nDCGM_EXPORTER_INTERVAL=5000\n"
				}
			}
			for _, f := range tc.home {
				files[filepath.Join(home, f)] = "x\n"
				if f == "usage-before.json" {
					files[filepath.Join(home, f)] = ""
				}
			}
			for path, body := range files {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("timeout", "60", "bash", "../../lab/gpu/shared-usage.sh", "--results", results, "--only", "restore")
			cmd.Env = append(os.Environ(), "ZZ="+dir, "LAB_HOME="+home, "PATH="+dir+":"+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			exit := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				exit = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			summary, err := os.ReadFile(filepath.Join(results, "summary.md"))
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if exit != tc.exit || !strings.Contains(string(summary), "| "+tc.verdict+" |") || !strings.Contains(string(out), tc.note) {
				t.Errorf("exit %d, want %d, %s and %q:\n%s", exit, tc.exit, tc.verdict, tc.note, out)
			}
		})
	}
}

// What usage-setup saves is what the first run found: a repeat must not save the
// lab's own settings over it. A key that restore would have to take away is
// saved as null.
func TestSharedUsageSavedOnce(t *testing.T) {
	dir := t.TempDir()
	script := `set -euo pipefail
eval "$(sed -n '/^policy_save() {/,/^}/p;/^policy_is_back() {/,/^}/p;/^cluster_uid() /p;/^saved_here() {/,/^}/p;/^keep_before() {/,/^}/p' ../../lab/gpu/shared-usage.sh)"
POLICY=p
kc() { case "$*" in *kube-system*) printf '%s' "$CLUSTER" ;; *) printf '%s' "$NOW" ;; esac; }
cant() { echo "$*"; exit 4; }
fail() { echo "$*"; exit 1; }
keep_before
`
	run := func(cluster, policy string) (string, error) {
		cmd := exec.Command("timeout", "60", "bash", "-c", script)
		cmd.Env = append(os.Environ(), "LAB_HOME="+dir, "CLUSTER="+cluster, `NOW={"spec":{"devicePlugin":`+policy+`}}`)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	saved := func() string {
		body, err := os.ReadFile(filepath.Join(dir, "usage-before.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if out, err := run("uid-1", `{"config":{"name":"admins"}}`); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	first := saved()
	for _, want := range []string{`"cluster": "uid-1"`, `"name": "admins"`, `"default": null`} {
		if !strings.Contains(first, want) {
			t.Errorf("no %s in %s", want, first)
		}
	}
	if out, err := run("uid-1", `{"config":{"name":"gpw-shared-usage","default":"mps"}}`); err != nil || saved() != first {
		t.Errorf("a repeat: %v %s\n%s", err, out, saved())
	}
	if out, err := run("uid-2", `{}`); err == nil || saved() != first || !strings.Contains(out, "not of this cluster") {
		t.Errorf("on another cluster: %v %s\n%s", err, out, saved())
	}
}
