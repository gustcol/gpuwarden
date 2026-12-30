// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package labcleanup tests that the lab scripts delete only what they made.
// Every tool that could reach a cluster or a host is a stand-in.
package labcleanup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The stand-in for any tool. It logs the call as "tool arguments" and answers
// from the first rule of $ZZ/rules that matches it: pattern, exit code and
// output, separated by tabs. Without a rule it prints nothing and succeeds.
const standIn = `#!/usr/bin/env bash
call="$(basename "$0") $*"
echo "$call" >>"$ZZ/calls"
[ -t 0 ] || cat >/dev/null
while IFS=$'\t' read -r pattern code out; do
  if [[ "$call" =~ $pattern ]]; then
    [ -z "$out" ] || printf '%b\n' "$out"
    exit "$code"
  fi
done <"$ZZ/rules"
`

type rule struct{ pattern, code, out string }

type lab struct {
	dir, root string
}

func newLab(t *testing.T, rules []rule, tools ...string) lab {
	t.Helper()
	for _, tool := range []string{"bash", "timeout", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal("no " + tool)
		}
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	l := lab{t.TempDir(), root}
	var b strings.Builder
	for _, r := range append(rules[:len(rules):len(rules)], rule{"get node [^ ]+ -o json", "0", `{"metadata":{}}`}) {
		b.WriteString(r.pattern + "\t" + r.code + "\t" + r.out + "\n")
	}
	l.write(t, "rules", b.String())
	l.write(t, "calls", "")
	for _, tool := range tools {
		l.write(t, "bin/"+tool, standIn)
	}
	l.write(t, "bin/sleep", "#!/bin/sh\n")
	return l
}

func (l lab) path(name string) string { return filepath.Join(l.dir, name) }

func (l lab) write(t *testing.T, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(l.path(name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.path(name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (l lab) copy(t *testing.T, files ...string) {
	t.Helper()
	for _, f := range files {
		body, err := os.ReadFile(filepath.Join(l.root, f))
		if err != nil {
			t.Fatal(err)
		}
		l.write(t, "repo/"+f, string(body))
	}
}

// bash runs in the repository and returns the calls, the output and the exit code.
func (l lab) bash(t *testing.T, env []string, args ...string) (string, string, int) {
	t.Helper()
	cmd := exec.Command("timeout", append([]string{"90", "bash"}, args...)...)
	cmd.Dir = l.root
	cmd.Env = append(os.Environ(), append(env, "ZZ="+l.dir, "TMPDIR="+l.dir, "PATH="+l.path("bin")+":"+os.Getenv("PATH"))...)
	out, err := cmd.CombinedOutput()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	calls, err := os.ReadFile(l.path("calls"))
	if err != nil {
		t.Fatal(err)
	}
	return string(calls), string(out), code
}

// check asserts which calls were made. Patterns are regular expressions.
func check(t *testing.T, calls, out string, want, not []string) {
	t.Helper()
	for _, p := range want {
		if !regexp.MustCompile("(?m)" + p).MatchString(calls) {
			t.Errorf("no call %q\ncalls:\n%s\n%s", p, calls, out)
		}
	}
	for _, p := range not {
		if regexp.MustCompile("(?m)" + p).MatchString(calls) {
			t.Errorf("call %q was made\ncalls:\n%s\n%s", p, calls, out)
		}
	}
}

const forbidden = "Error from server (Forbidden)"

func TestTwoSchedulers(t *testing.T) {
	node := []rule{
		{"get nodes -o name", "0", "node/n1"},
		{"get nodes -o jsonpath", "0", "n1"},
		{"get node n1 .*allocatable", "0", "1"},
		{"current-context", "0", "fake"},
	}
	nothing := []string{" create ", " apply ", " delete "}
	for name, tc := range map[string]struct {
		rules     []rule
		want, not []string
	}{
		"lookups are refused":              {[]rule{{"get (crd|namespace)/", "1", forbidden}}, nil, nothing},
		"the definition is there":          {[]rule{{"get crd/", "0", "customresourcedefinition/nodesets.slinky.slurm.net"}}, nil, nothing},
		"a namespace is there":             {[]rule{{"get namespace/gpw081-tenant", "0", "namespace/gpw081-tenant"}}, nil, nothing},
		"the taints cannot be read":        {[]rule{{"get node n1 .*taints", "1", forbidden}}, nil, nothing},
		"the definition cannot be created": {[]rule{{" create -f -", "1", "already exists"}}, nil, []string{" delete "}},
		"the second namespace cannot be created": {[]rule{{"create namespace gpw081-tenant", "1", "already exists"}},
			[]string{"delete namespace gpw081-slurm ", "delete crd "}, []string{"delete namespace gpw081-tenant"}},
		"a NodeSet of somebody else": {[]rule{{" wait ", "1", ""}, {"get nodesets", "0", "nodeset.slinky.slurm.net/theirs"}},
			[]string{"delete namespace gpw081-slurm ", "delete namespace gpw081-tenant "}, []string{"delete crd"}},
		"the NodeSets cannot be listed": {[]rule{{" wait ", "1", ""}, {"get nodesets", "1", forbidden}}, nil, []string{"delete crd"}},
		"all its own": {[]rule{{" wait ", "1", ""}},
			[]string{"delete namespace gpw081-slurm ", "delete namespace gpw081-tenant ", "delete crd "}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, append(tc.rules, node...), "kubectl")
			l.write(t, "kubeconfig", "x\n")
			calls, out, code := l.bash(t, nil, "lab/gpu/two-schedulers.sh", l.path("kubeconfig"), "/bin/true")
			if code == 0 {
				t.Errorf("exit 0:\n%s", out)
			}
			check(t, calls, out, tc.want, tc.not)
		})
	}
}

// The helpers of the two-node steps, with the step functions run as the kit
// runs them.
const twoNode = `set -euo pipefail
eval "$(sed -n '/^kc() {/,/^}/p' lab/gpu/k8s.sh)"
kc() { kubectl "$@"; }
eval "$(sed -n '/^NS_MARK=/p;/^ns_mark() {/,/^}/p;/^ns_create() {/,/^}/p' lab/gpu/k8s.sh)"
STEP_DIR="$ZZ" RESULTS="$ZZ" DL="$ZZ" KIT_DIR=lab/gpu GPU_NS=gpu-operator N1=n1 N2=n2
IMAGE_CUDA_PINNED=c IMAGE_BUSYBOX=b AGENT_TAG=a KUEUE_VERSION=1 KUEUE_URL=u KUEUE_SHA=s VOLCANO_VERSION=1 DRA_DRIVER_VERSION=1 VOLCANO_URL=u VOLCANO_SHA=s
. lab/gpu/two-node-rules.sh
eval "$(sed -n '/^unconfirmed() /p;/^step_cleanup() {/,/^}/p' lab/gpu/lib.sh)"
E_FAIL=10
. lab/gpu/two-node-agent.sh
note() { echo "note: $*"; }
fail() { echo "FAIL: $*"; exit 1; }
cant() { echo "CANT: $*"; exit 4; }
clean_rules() { :; }
agent_install() { :; }
agent_ready_nodes() { echo 2; }
run_phase() { return 1; }
kueue_install() { return 1; }
dra_install() { return 1; }
fetch() { return 1; }
hami_install() { return 1; }
vm_only() { :; }
`

// The agent step deletes only namespaces that carry its mark.
func TestTwoNodeAgent(t *testing.T) {
	const ours = "gpuwarden-lab/created-by=two-node\n"
	for name, tc := range map[string]struct {
		ns    map[string]string
		marks []string
		says  string
		kept  []string
	}{
		"its own":                     {nil, nil, "did not finish", nil},
		"an earlier run left its own": {map[string]string{"gpuwarden-system": ours, "gpw-job-a": ours}, []string{"agent"}, "did not finish", nil},
		"the agent's is there":        {map[string]string{"gpuwarden-system": ""}, nil, "did not make it", []string{"gpuwarden-system"}},
		"a job's is there":            {map[string]string{"gpw-job-b": ""}, nil, "did not make it", []string{"gpw-job-b"}},
		"an agent elsewhere":          {nil, []string{"agent"}, "installed already", nil},
		"the lookup fails":            {map[string]string{"gpuwarden-system": ours}, []string{"blind"}, "cannot tell", []string{"gpuwarden-system"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, nil)
			l.write(t, "bin/kubectl", nsKubectl)
			l.write(t, "ns/.keep", "")
			for n, body := range tc.ns {
				l.write(t, "ns/"+n, body)
			}
			for _, m := range tc.marks {
				l.write(t, m, "")
			}
			calls, out, _ := l.bash(t, nil, "-c", twoNode+"step_agent\n")
			if !strings.Contains(out, tc.says) {
				t.Errorf("no %q:\n%s\n%s", tc.says, out, calls)
			}
			for _, ns := range []string{"gpuwarden-system", "gpw-job-a", "gpw-job-b"} {
				want := false
				for _, k := range tc.kept {
					want = want || k == ns
				}
				if l.has(ns) != want {
					t.Errorf("%s there: %v, want %v\n%s\n%s", ns, l.has(ns), want, out, calls)
				}
			}
		})
	}
}

// A step of two-node.sh that installs something refuses when it is there: its
// cleanup would take away what was there before.
func TestTwoNodeInstalls(t *testing.T) {
	for name, tc := range map[string]struct{ step, there string }{
		"kueue namespace 2":  {"step_kueue", "get namespace kueue-system"},
		"kueue namespace":    {"step_kueue", "get namespace kueue-system"},
		"volcano":            {"step_volcano", "get namespace volcano-system"},
		"dra":                {"step_dra", "get namespace dra-driver"},
		"dra device class":   {"step_dra", "get deviceclass"},
		"hami":               {"step_hami", "get namespace hami-system"},
		"exporter policy":    {"step_metrics", "get networkpolicy gpw-lab-exporter"},
		"sharing config":     {"step_sharing", "get configmap gpw-sharing"},
		"sharing of another": {"step_sharing", "get clusterpolicies"},
	} {
		for _, answer := range []rule{{tc.there, "0", "theirs"}, {tc.there, "1", forbidden}} {
			t.Run(name+" "+answer.code, func(t *testing.T) {
				t.Parallel()
				l := newLab(t, []rule{answer}, "kubectl")
				calls, out, code := l.bash(t, nil, "-c", twoNode+tc.step+"\n")
				if code == 0 {
					t.Errorf("exit 0:\n%s", out)
				}
				check(t, calls, out, nil, []string{" delete ", " apply ", " create ", " patch ", " label ", "uninstall"})
			})
		}
	}
}

// A namespace without the lab's label must not be labelled by an apply.
func TestTwoNodeRulesRoom(t *testing.T) {
	const yaml = "---\napiVersion: v1\nkind: Namespace\nmetadata: {name: gpw-a, labels: {gpw-lab: rules}}\n"
	for name, tc := range map[string]struct {
		rule    rule
		applies bool
	}{
		"not there":    {rule{"get namespace gpw-a", "0", ""}, true},
		"the lab's":    {rule{"get namespace gpw-a", "0", "gpw-a:rules"}, true},
		"not labelled": {rule{"get namespace gpw-a", "0", "gpw-a:"}, false},
		"refused":      {rule{"get namespace gpw-a", "1", forbidden}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, []rule{tc.rule}, "kubectl")
			l.write(t, "x.yaml", yaml)
			calls, out, _ := l.bash(t, nil, "-c", twoNode+"apply_yaml \"$ZZ/x.yaml\"\n")
			if got := strings.Contains(calls, " apply "); got != tc.applies {
				t.Errorf("applied: %v, want %v\n%s\n%s", got, tc.applies, calls, out)
			}
		})
	}
}

func TestKindScripts(t *testing.T) {
	for _, script := range []string{"demo", "two-node"} {
		for mode, tc := range map[string]struct {
			rules   []rule
			deletes bool
		}{
			"list fails":   {[]rule{{"get clusters", "1", "cannot connect"}}, false},
			"name taken":   {[]rule{{"get clusters", "0", "mine"}, {"^kubectl", "1", ""}}, false},
			"create fails": {[]rule{{"create cluster", "1", ""}}, true},
			"delete fails": {[]rule{{"create cluster", "1", ""}, {"delete cluster", "1", ""}}, true},
		} {
			t.Run(script+" "+mode, func(t *testing.T) {
				t.Parallel()
				l := newLab(t, tc.rules, "kind", "kubectl", "docker", "go")
				args := []string{"lab/gpu/test/two-node-kind.sh", "mine", l.path("work")}
				if script == "demo" {
					// It runs from the root of a repository with a built binary.
					l.copy(t, "lab/kind-demo.sh")
					for _, f := range []string{"lab/e2-tenants.yaml", "lab/e4-broken.yaml", "bin/gpuwarden"} {
						l.write(t, "repo/"+f, "#!/bin/sh\n")
					}
					args = []string{"-c", `cd "$0" && exec bash lab/kind-demo.sh`, l.path("repo")}
				}
				calls, out, code := l.bash(t, []string{"CLUSTER=mine", "KIND=" + l.path("bin/kind"), "GPUWARDEN_BIN=/bin/true"}, args...)
				if code == 0 {
					t.Errorf("exit 0:\n%s", out)
				}
				if got := strings.Contains(calls, "kind delete cluster"); got != tc.deletes {
					t.Errorf("deleted: %v, want %v\n%s\n%s", got, tc.deletes, calls, out)
				}
				if mode == "list fails" && strings.Contains(calls, "create cluster") {
					t.Errorf("created after a failed list:\n%s", calls)
				}
				if mode == "delete fails" && !strings.Contains(out, "is still there") {
					t.Errorf("no word on what is left:\n%s", out)
				}
			})
		}
	}
}

func TestIdleXid(t *testing.T) {
	base := []rule{
		{"current-context", "0", "fake"},
		{"config view", "0", "https://127.0.0.1:6443"},
		{"version -o json", "0", "v1.35.0+k3s1"},
		{"get nodes -o name", "0", "node/n1"},
		{"get node n1", "0", "1"},
		{"get pods -A", "0", `{"items":[]}`},
		{"get service", "0", "10.0.0.1"},
	}
	for name, tc := range map[string]struct {
		rules []rule
		says  string
	}{
		"the lookup fails": {[]rule{{"get namespace", "1", forbidden}}, "cannot tell whether namespace"},
		"it is there":      {[]rule{{"get namespace", "0", "namespace/gpw-idle-xid"}}, "exists already"},
		"the create fails": {[]rule{{"create namespace", "1", "already exists"}}, "could not create namespace"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, append(tc.rules, base...), "kubectl", "nvidia-smi", "curl")
			l.write(t, "kubeconfig", "x\n")
			l.write(t, "gw", "#!/bin/sh\necho --idle-after\n")
			calls, out, _ := l.bash(t, []string{"GPUWARDEN=" + l.path("gw")}, "lab/gpu/idle-xid.sh", l.path("kubeconfig"), l.path("out"))
			if !strings.Contains(out, tc.says) {
				t.Errorf("no %q:\n%s", tc.says, out)
			}
			check(t, calls, out, nil, []string{"delete namespace"})
		})
	}
}

func TestB2Probe(t *testing.T) {
	for name, tc := range map[string]struct {
		rule    rule
		touches bool
	}{
		"a pod of somebody else":  {rule{"get pod b2-reader", "0", "b2-reader:"}, false},
		"the lookup fails":        {rule{"get pod b2-reader", "1", forbidden}, false},
		"a pod of an earlier run": {rule{"get pod b2-reader", "0", "b2-reader:gpuwarden-b2"}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, []rule{tc.rule, {" wait ", "1", ""}}, "kubectl")
			calls, out, _ := l.bash(t, []string{"CLI=kubectl", "NODE=n1"}, "lab/b2-shm-probe.sh", "isolated")
			got := strings.Contains(calls, " delete ") || strings.Contains(calls, " apply ")
			if got != tc.touches {
				t.Errorf("changed: %v, want %v\n%s\n%s", got, tc.touches, calls, out)
			}
		})
	}
}

// hpc-containers.sh removes the users it created and no other.
func TestHPCUsers(t *testing.T) {
	const script = `set -euo pipefail
eval "$(sed -n '/^MADE_USERS=()/p;/^cleanup() {/,/^}/p' lab/gpu/hpc-containers.sh)"
A=alice B=bob WORK="$ZZ/w"
`
	l := newLab(t, nil, "userdel")
	calls, out, _ := l.bash(t, nil, "-c", script+"cleanup\n")
	check(t, calls, out, nil, []string{"userdel"})
	calls, out, _ = l.bash(t, nil, "-c", script+"MADE_USERS=(alice)\ncleanup\n")
	check(t, calls, out, []string{"userdel -r alice"}, []string{"userdel -r bob"})
}

func TestAbuseLab(t *testing.T) {
	const down = `cd lab/k8s-abuse && WORK="$ZZ/work" exec bash down.sh`
	t.Run("down without a mark", func(t *testing.T) {
		l := newLab(t, []rule{{"docker ps", "0", "c1"}, {"network ls", "0", "n1"}}, "kind", "docker")
		calls, out, _ := l.bash(t, nil, "-c", down)
		check(t, calls, out, []string{"docker rm -f c1$", "docker network rm n1$", "ps -aq --filter label=gpw-lab=abuse"},
			[]string{"kind delete", "rm .*gw-lab"})
	})
	t.Run("down with the mark", func(t *testing.T) {
		l := newLab(t, nil, "kind", "docker")
		l.write(t, "work/made-cluster", "")
		calls, out, _ := l.bash(t, nil, "-c", down)
		check(t, calls, out, []string{"kind delete cluster --name gw-lab"}, []string{"docker rm ", "network rm"})
	})
	for name, after := range map[string]string{"listed after it": "echo gw-lab", "no list after it": "exit 1"} {
		t.Run("up after a failed create, "+name, func(t *testing.T) {
			l := newLab(t, []rule{{"df ", "0", "Avail\\n500G"}}, "kubectl", "helm", "docker", "df")
			l.write(t, "bin/kind", "#!/usr/bin/env bash\ncase \"$*\" in\n\"create cluster\"*) touch \"$ZZ/tried\"; exit 1 ;;\n\"get clusters\") [ ! -f \"$ZZ/tried\" ] || { "+after+"; } ;;\nesac\n")
			_, out, code := l.bash(t, nil, "-c", `cd lab/k8s-abuse && WORK="$ZZ/work" exec bash up.sh`)
			if code == 0 || !strings.Contains(out, "mark in") {
				t.Errorf("exit %d:\n%s", code, out)
			}
			if _, err := os.Stat(l.path("work/made-cluster")); err != nil {
				t.Errorf("the mark is gone:\n%s", out)
			}
		})
	}
	t.Run("up after a failed create", func(t *testing.T) {
		l := newLab(t, []rule{{"create cluster", "1", "already exists"}, {"df ", "0", "Avail\\n500G"}}, "kind", "kubectl", "helm", "docker", "df")
		_, out, code := l.bash(t, nil, "-c", `cd lab/k8s-abuse && WORK="$ZZ/work" exec bash up.sh`)
		if code == 0 || !strings.Contains(out, "could not create cluster") {
			t.Errorf("exit %d:\n%s", code, out)
		}
		if _, err := os.Stat(l.path("work/made-cluster")); err == nil {
			t.Errorf("the mark is still there:\n%s", out)
		}
	})
	t.Run("up after a failed list", func(t *testing.T) {
		l := newLab(t, []rule{{"get clusters", "1", "cannot connect"}}, "kind", "kubectl", "helm", "docker")
		calls, out, code := l.bash(t, nil, "-c", `cd lab/k8s-abuse && WORK="$ZZ/work" exec bash up.sh`)
		if code == 0 {
			t.Errorf("exit 0:\n%s", out)
		}
		check(t, calls, out, nil, []string{"create", "docker run"})
	})
}

func TestSlurmRehearsalDown(t *testing.T) {
	const down = "lab/gpu/test/slurm-lab-containers.sh"
	t.Run("only what carries the label", func(t *testing.T) {
		l := newLab(t, []rule{{"docker ps", "0", "c1"}}, "docker")
		calls, out, _ := l.bash(t, nil, down, "down")
		check(t, calls, out, []string{"docker rm -f c1$", "--filter label=gpw-lab=slurm-rehearsal"},
			[]string{"rm .*gw-slurmlab", "network rm", "image rm"})
	})
	t.Run("the list fails", func(t *testing.T) {
		l := newLab(t, []rule{{"docker ps", "1", "cannot connect"}}, "docker")
		calls, out, code := l.bash(t, nil, down, "down")
		if code == 0 {
			t.Errorf("exit 0:\n%s", out)
		}
		check(t, calls, out, nil, []string{" rm "})
	})
}

// Any definition of the group stops the step, and so does a list that fails.
func TestTwoNodeDefinitions(t *testing.T) {
	for name, tc := range map[string]struct{ step, crd string }{
		"kueue":   {"step_kueue", "workloads.kueue.x-k8s.io"},
		"volcano": {"step_volcano", "jobs.batch.volcano.sh"},
		"dra":     {"step_dra", "computedomains.resource.nvidia.com"},
	} {
		for _, answer := range []rule{{"get crd -o name", "0", "customresourcedefinition.apiextensions.k8s.io/" + tc.crd}, {"get crd -o name", "1", forbidden}} {
			t.Run(name+" "+answer.code, func(t *testing.T) {
				t.Parallel()
				l := newLab(t, []rule{answer}, "kubectl")
				calls, out, code := l.bash(t, nil, "-c", twoNode+tc.step+"\n")
				if code == 0 {
					t.Errorf("exit 0:\n%s", out)
				}
				check(t, calls, out, nil, []string{" delete ", " apply ", " create ", " patch ", " label ", "uninstall"})
			})
		}
	}
}

// two-node.sh takes a cluster of the caller only when every node says it is a
// kind node. Nothing is created before that.
func TestTwoNodeTakesOnlyKind(t *testing.T) {
	context := rule{"current-context", "0", "kind-looks-like-it"}
	for name, tc := range map[string]struct {
		nodes   rule
		refused bool
	}{
		"kind":             {rule{"get nodes", "0", "a kind://docker/x/a\\nb kind://docker/x/b"}, false},
		"k3s":              {rule{"get nodes", "0", "a k3s://a"}, true},
		"one of two":       {rule{"get nodes", "0", "a kind://docker/x/a\\nb aws:///b"}, true},
		"no providerID":    {rule{"get nodes", "0", "a \\nb kind://docker/x/b"}, true},
		"no node":          {rule{"get nodes", "0", ""}, true},
		"the lookup fails": {rule{"get nodes", "1", forbidden}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, []rule{tc.nodes, context}, "kubectl")
			l.write(t, "kubeconfig", "x\n")
			env := []string{"LAB_ALLOW_NONROOT=1", "LAB_HOME=" + l.path("home"), "LAB_CLUSTER_KUBECONFIG=" + l.path("kubeconfig")}
			calls, out, code := l.bash(t, env, "lab/gpu/two-node.sh", "--results", l.path("results"), "--only", "preflight")
			if got := strings.Contains(out, "nothing was changed") || strings.Contains(out, "Nothing was changed"); got != tc.refused {
				t.Errorf("refused %v, want %v:\n%s\n%s", got, tc.refused, out, calls)
			}
			if tc.refused && code == 0 {
				t.Errorf("exit 0:\n%s", out)
			}
			check(t, calls, out, nil, []string{" delete ", " apply ", " create ", " patch ", " label "})
		})
	}
}

// A cluster for the steps that go on to judge: the scans are left out.
const noScan = `
scan_to() { :; }
judge() { echo found; }
result() { :; }
rules_end() { :; }
apply_yaml() { :; }
until_ok() { :; }
helm_lab() { echo "helm $*" >>"$ZZ/calls"; }
SETTLE_S=0 HAMI_VERSION=1
`

// The real chart can fail after it made its DeviceClass. The step goes on, and
// afterwards removes what helm leaves.
func TestDRAWithAChartThatFails(t *testing.T) {
	// The definitions of the chart: not there before it, there afterwards.
	l := newLab(t, []rule{{"get compute.* -A", "0", ""}}, "kubectl")
	script := twoNode + noScan + `
kc() {
  case "$*" in
  "get deviceclass gpu.nvidia.com"*) [ ! -f "$ZZ/class" ] || echo deviceclass/gpu.nvidia.com; return 0 ;;
  "get crd -o name") [ ! -f "$ZZ/class" ] || printf 'crd/computedomains.resource.nvidia.com\ncrd/computedomaincliques.resource.nvidia.com\n'; return 0 ;;
  esac
  kubectl "$@"
}
dra_install() { : >"$ZZ/class"; return 1; }
step_dra
`
	calls, out, code := l.bash(t, nil, "-c", script)
	if code != 0 {
		t.Errorf("exit %d:\n%s", code, out)
	}
	check(t, calls, out, []string{"helm uninstall dra-driver", "delete namespace dra-driver ",
		"delete crd computedomains.resource.nvidia.com ", "delete crd computedomaincliques.resource.nvidia.com "}, nil)
}

func TestHAMiRemovesItsNamespace(t *testing.T) {
	l := newLab(t, nil, "kubectl")
	calls, out, _ := l.bash(t, nil, "-c", twoNode+noScan+"hami_off\n")
	check(t, calls, out, []string{"delete namespace hami-system "}, nil)
}

// Queues hold a finalizer of the controller, so their delete is printed first.
func TestKueueLeftOver(t *testing.T) {
	l := newLab(t, []rule{{"get namespace kueue-system", "0", "namespace/kueue-system"}}, "kubectl")
	calls, out, _ := l.bash(t, nil, "-c", twoNode+"step_kueue\n")
	first := strings.Index(out, "kubectl delete clusterqueues.kueue.x-k8s.io/gpw-cq resourceflavors.kueue.x-k8s.io/gpw-flavor")
	then := strings.Index(out, "kubectl delete namespace kueue-system")
	if first < 0 || then < first {
		t.Errorf("wrong order:\n%s\n%s", out, calls)
	}
}

func TestToolkitEnvvarKeepsWhatIsThere(t *testing.T) {
	policy := func(v string) rule { return rule{"get clusterpolicies.*toolkit", "0", v} }
	label := func(v string) rule {
		if v == "" {
			return rule{"get node n[12] -o json", "0", `{"metadata":{}}`}
		}
		return rule{"get node n[12] -o json", "0", `{"metadata":{"labels":{"nvidia.com/gpu.deploy.container-toolkit":"` + v + `"}}}`}
	}
	for name, tc := range map[string]struct {
		rules   []rule
		refused bool
	}{
		"as the kit leaves it": {[]rule{policy("false:"), label("true")}, false},
		"an empty env":         {[]rule{policy("false:[]"), label("")}, false},
		"enabled":              {[]rule{policy("true:"), label("true")}, true},
		"enabled by default":   {[]rule{policy(":"), label("true")}, true},
		"an env":               {[]rule{policy(`false:[{"name":"A"}]`), label("true")}, true},
		"a label":              {[]rule{policy("false:"), label("false")}, true},
		"no answer":            {[]rule{{"get clusterpolicies.*toolkit", "1", forbidden}}, true},
		"no node":              {[]rule{policy("false:"), {"get node n2 ", "1", forbidden}}, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, tc.rules, "kubectl")
			calls, out, code := l.bash(t, nil, "-c", twoNode+noScan+"step_toolkit_envvar\n")
			if tc.refused {
				if code == 0 {
					t.Errorf("exit 0:\n%s", out)
				}
				check(t, calls, out, nil, []string{" patch ", " label "})
				return
			}
			check(t, calls, out, []string{" patch "}, nil)
		})
	}
}

// An option that only lists does not get a step past the kind check.
func TestTwoNodeRunStepWithList(t *testing.T) {
	l := newLab(t, []rule{{"get nodes", "0", "a k3s://a"}, {"current-context", "0", "c"}}, "kubectl")
	l.write(t, "kubeconfig", "x\n")
	env := []string{"LAB_ALLOW_NONROOT=1", "LAB_HOME=" + l.path("home"), "LAB_CLUSTER_KUBECONFIG=" + l.path("kubeconfig"),
		"STEP_DIR=" + l.dir, "RESULTS=" + l.dir}
	calls, out, code := l.bash(t, env, "lab/gpu/two-node.sh", "--run-step", "kueue", "--list")
	if code == 0 || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	check(t, calls, out, nil, []string{" delete ", " apply ", " create ", " patch ", " label "})
}

// A killed run of the Kueue step is removed by the next one, the queues first.
// Without the mark nothing is touched, and an object of somebody else keeps
// Kueue.
func TestKueueOwnLeftOver(t *testing.T) {
	const script = twoNode + noScan + `
fetch() { :; }
kc() {
  case "$*" in
  "get namespace kueue-system"*jsonpath*) [ ! -f "$ZZ/ns" ] || cat "$ZZ/ns"; return 0 ;;
  "delete --ignore-not-found --wait=true"*) rm -f "$ZZ/ns" ;;
  esac
  kubectl "$@"
}
kueue_leftovers
`
	defs := rule{"get crd -o name", "0", "customresourcedefinition.apiextensions.k8s.io/clusterqueues.kueue.x-k8s.io"}
	ours := rule{"get clusterqueues.kueue.x-k8s.io/gpw-cq .*jsonpath", "0", "two-node"}
	for name, tc := range map[string]struct {
		mark      string
		objects   string
		want, not []string
	}{
		"its own": {"kueue-system:kueue", "gpw-cq:two-node",
			[]string{"delete clusterqueues.kueue.x-k8s.io/gpw-cq", "delete --ignore-not-found --wait=true"}, nil},
		"no mark": {"kueue-system:", "gpw-cq:two-node", nil, []string{"delete"}},
		"a queue of another": {"kueue-system:kueue", "gpw-cq:two-node\\ntheirs:", []string{"delete clusterqueues.kueue.x-k8s.io/gpw-cq"},
			[]string{"delete --ignore-not-found --wait=true"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, []rule{defs, ours, {"get clusterqueues.kueue.x-k8s.io -A", "0", tc.objects}}, "kubectl")
			l.write(t, "ns", tc.mark)
			calls, out, _ := l.bash(t, nil, "-c", script)
			check(t, calls, out, tc.want, tc.not)
			if q, k := strings.Index(calls, "delete clusterqueues"), strings.Index(calls, "delete --ignore-not-found --wait=true"); k >= 0 && (q < 0 || q > k) {
				t.Errorf("the queues go first:\n%s", calls)
			}
		})
	}
}

// The DRA definitions stay when they hold an object.
func TestDRADefinitions(t *testing.T) {
	defs := rule{"get crd -o name", "0", "customresourcedefinition.apiextensions.k8s.io/computedomains.resource.nvidia.com"}
	for name, tc := range map[string]struct {
		objects rule
		deleted bool
	}{
		"empty":          {rule{"get computedomains.resource.nvidia.com -A", "0", ""}, true},
		"with an object": {rule{"get computedomains.resource.nvidia.com -A", "0", "computedomain/theirs"}, false},
		"the list fails": {rule{"get computedomains.resource.nvidia.com -A", "1", forbidden}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, []rule{defs, tc.objects}, "kubectl")
			calls, out, _ := l.bash(t, nil, "-c", twoNode+"dra_definitions_off\n")
			if got := strings.Contains(calls, "delete crd computedomains."); got != tc.deleted {
				t.Errorf("deleted %v, want %v:\n%s\n%s", got, tc.deleted, out, calls)
			}
		})
	}
}

// A label that was there keeps the steps that would change or remove it out.
func TestNodeLabelsThatWereThere(t *testing.T) {
	for name, tc := range map[string]struct{ step, label, value string }{
		"mig":       {"step_mig", "nvidia.com/mig.config", "all-1g.5gb"},
		"mig-state": {"step_mig_state", "nvidia.com/mig.config", "all-balanced"},
		"dra":       {"step_dra", "nvidia.com/gpu.deploy.device-plugin", "false"},
		"sharing":   {"step_sharing", "nvidia.com/device-plugin.config", "theirs"},
		"hami":      {"step_hami", "gpu", "on"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, []rule{{"get node n[12] -o json", "0", `{"metadata":{"labels":{"` + tc.label + `":"` + tc.value + `"}}}`}}, "kubectl")
			calls, out, code := l.bash(t, nil, "-c", twoNode+noScan+tc.step+"\n")
			if code == 0 || !strings.Contains(out, "has the label") {
				t.Errorf("exit %d:\n%s\n%s", code, out, calls)
			}
			check(t, calls, out, nil, []string{" label ", " patch ", " apply ", " create ", " delete (pod|crd|deviceclass gpu)"})
		})
	}
}

// slurm-mig.sh changes nothing on a GPU that has MIG on, holds instances or
// cannot be read, and removes instances only after it turned MIG on itself.
func TestSlurmMIG(t *testing.T) {
	const smi = `#!/usr/bin/env bash
echo "nvidia-smi $*" >>"$ZZ/calls"
case "$*" in
*mig.mode.current*)
  [ "$CASE" != unreadable ] || exit 9
  if [ "$CASE" = on ] || [ -f "$ZZ/on" ]; then echo Enabled; else echo Disabled; fi ;;
*-lgi*)
  case "$CASE" in
  instances) echo "|   0  MIG 1g.5gb          19        7          0:1     |" ;;
  nolist) echo "Unknown Error"; exit 3 ;;
  *) echo "No MIG-enabled devices found."; exit 6 ;;
  esac ;;
*"-mig 1"*) [ "$CASE" = refuses ] || touch "$ZZ/on" ;;
*"-cgi"*) exit 1 ;;
esac
`
	const script = `set -euo pipefail
eval "$(sed -n '/^say() /p;/^mig_mode() /p;/^mig_room() {/,/^}/p;/^mig_restore() {/,/^}/p;/^mig_run() {/,/^}/p' lab/gpu/slurm-mig.sh)"
die() { echo "$*"; exit 1; }
set_aside() { :; }
node_prep() { :; }
node_gpu_env() { :; }
node_gpu_facts() { :; }
node_dev_facts() { :; }
node_dcgm() { :; }
mig_share() { :; }
dcgm_rm() { :; }
systemctl() { :; }
KIT_DIR="$ZZ" LAB_HOME="$ZZ" BIN="$ZZ/out" GPUWARDEN="$ZZ/out/gpuwarden" REC="$ZZ/rec" SHARE="$ZZ/share" MIG_PROFILE=19
NVIDIA_SMI="$ZZ/smi"
GPUWARDEN_SHA256="$(sha256sum "$ZZ/given-gpuwarden" | cut -d' ' -f1)"
mig_run
`
	for name, tc := range map[string]struct {
		code      int
		want, not []string
	}{
		"on":         {2, nil, []string{" -dci", " -dgi", " -mig "}},
		"instances":  {2, nil, []string{" -dci", " -dgi", " -mig "}},
		"unreadable": {2, nil, []string{" -dci", " -dgi", " -mig "}},
		"nolist":     {2, nil, []string{" -dci", " -dgi", " -mig "}},
		"refuses":    {0, []string{" -mig 0$"}, []string{" -dci", " -dgi"}},
		"off":        {0, []string{" -dci$", " -dgi$", " -mig 0$"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLab(t, nil)
			l.write(t, "node.sh", "")
			l.write(t, "given-gpuwarden", "#!/bin/sh\n")
			l.write(t, "smi", smi)
			calls, out, code := l.bash(t, []string{"CASE=" + name}, "-c", script)
			if code != tc.code {
				t.Errorf("exit %d, want %d:\n%s\n%s", code, tc.code, out, calls)
			}
			check(t, calls, out, tc.want, tc.not)
		})
	}
}

// A stand-in that keeps node labels: $ZZ/labels/NODE/KEY, with / in a key
// written as _. $ZZ/blind fails every node lookup.
const labelKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$ZZ/calls"
file() { printf '%s/labels/%s/%s' "$ZZ" "$1" "${2//\//_}"; }
case "$1 $2" in
"get node")
  [ ! -f "$ZZ/blind" ] || exit 1
  python3 -I -c 'import json,os,sys
d = sys.argv[1]
print(json.dumps({"metadata": {"labels": {f.replace("_", "/"): open(os.path.join(d, f)).read() for f in os.listdir(d)}}}))' "$ZZ/labels/$3" ;;
"label node")
  shift 2
  nodes=()
  for a in "$@"; do
    case "$a" in
    --*) ;;
    *=*) for n in "${nodes[@]}"; do printf '%s' "${a#*=}" >"$(file "$n" "${a%%=*}")"; done ;;
    *-) for n in "${nodes[@]}"; do rm -f "$(file "$n" "${a%-}")"; done ;;
    *) nodes+=("$a") ;;
    esac
  done ;;
esac
[ -t 0 ] || cat >/dev/null
`

// The steps as the kit runs them, with the functions that set the labels.
const labelSteps = twoNode + noScan + `
eval "$(sed -n '/^dra_install() {/,/^}/p;/^hami_install() {/,/^}/p' lab/gpu/two-node-rules.sh)"
fetch() { :; }
DRA_DRIVER_URL=u DRA_DRIVER_SHA=s HAMI_URL=u HAMI_SHA=s
label_of() { echo 81920; }
gpus_on() { echo 4; }
wait_node() { :; }
ready() { :; }
sharing_apply() { :; }
sharing_pods() { :; }
`

func labelLab(t *testing.T, before map[string]string) lab {
	t.Helper()
	l := newLab(t, nil)
	l.write(t, "bin/kubectl", labelKubectl)
	for _, n := range []string{"n1", "n2"} {
		l.write(t, "labels/"+n+"/.keep-not-a-label", "")
		if err := os.Remove(l.path("labels/" + n + "/.keep-not-a-label")); err != nil {
			t.Fatal(err)
		}
		for k, v := range before {
			l.write(t, "labels/"+n+"/"+strings.ReplaceAll(k, "/", "_"), v)
		}
	}
	return l
}

func (l lab) labels(t *testing.T) string {
	t.Helper()
	var out []string
	for _, n := range []string{"n1", "n2"} {
		files, err := os.ReadDir(l.path("labels/" + n))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			v, err := os.ReadFile(l.path("labels/" + n + "/" + f.Name()))
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, n+" "+f.Name()+"="+string(v))
		}
	}
	return strings.Join(out, "\n")
}

// Every step writes its node labels back as they were: not there, "true" as the
// GPU Operator sets it, or "all-disabled" as the MIG manager does.
func TestNodeLabelsAreWrittenBack(t *testing.T) {
	const (
		toolkit = "nvidia.com/gpu.deploy.container-toolkit"
		plugin  = "nvidia.com/gpu.deploy.device-plugin"
		mig     = "nvidia.com/mig.config"
	)
	policy := `
kc() {
  case "$*" in "get clusterpolicies.nvidia.com/cluster-policy -o jsonpath={.spec.toolkit.enabled}"*) echo false: ;; *) kubectl "$@" ;; esac
}
`
	for name, tc := range map[string]struct {
		step   string
		before map[string]string
		sets   string
	}{
		"toolkit, absent":         {"step_toolkit_envvar", nil, "container-toolkit=false"},
		"toolkit, true":           {"step_toolkit_envvar", map[string]string{toolkit: "true"}, "container-toolkit=false"},
		"dra, absent":             {"step_dra", nil, "device-plugin=false"},
		"dra, true":               {"step_dra", map[string]string{plugin: "true"}, "device-plugin=false"},
		"hami, absent":            {"step_hami", nil, "gpu=on"},
		"hami, true":              {"step_hami", map[string]string{plugin: "true"}, "device-plugin=false"},
		"sharing, absent":         {"step_sharing", nil, "device-plugin.config=ts"},
		"mig, absent":             {"step_mig", nil, "mig.config=all-1g"},
		"mig, all-disabled":       {"step_mig", map[string]string{mig: "all-disabled"}, "mig.config=all-1g"},
		"mig-state, absent":       {"step_mig_state", nil, "mig.config=gpw-no-such-layout"},
		"mig-state, all-disabled": {"step_mig_state", map[string]string{mig: "all-disabled"}, "mig.config=gpw-no-such-layout"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := labelLab(t, tc.before)
			want := l.labels(t)
			calls, out, code := l.bash(t, nil, "-c", labelSteps+policy+tc.step+"\n")
			if code != 0 || !strings.Contains(calls, tc.sets) {
				t.Errorf("exit %d, or no %q:\n%s\n%s", code, tc.sets, out, calls)
			}
			if got := l.labels(t); got != want {
				t.Errorf("labels:\n%s\nwant:\n%s\n%s\n%s", got, want, out, calls)
			}
		})
	}
}

// A label that somebody else wrote during the run stays, and a node that cannot
// be read stops the step before any change.
func TestNodeLabelsChangedOrUnreadable(t *testing.T) {
	l := labelLab(t, nil)
	calls, out, _ := l.bash(t, nil, "-c", labelSteps+`
label_room n1 gpu "" on
kc label node n1 gpu=theirs --overwrite
labels_back
`)
	if got := l.labels(t); got != "n1 gpu=theirs" || !strings.Contains(out, "changed during the run") {
		t.Errorf("labels %q:\n%s\n%s", got, out, calls)
	}
	for _, step := range []string{"step_toolkit_envvar", "step_dra", "step_hami", "step_sharing", "step_mig", "step_mig_state"} {
		l := labelLab(t, nil)
		l.write(t, "blind", "")
		calls, out, code := l.bash(t, nil, "-c", labelSteps+`
kc() {
  case "$*" in "get clusterpolicies.nvidia.com/cluster-policy -o jsonpath={.spec.toolkit.enabled}"*) echo false: ;; *) kubectl "$@" ;; esac
}
`+step+"\n")
		if code == 0 || !strings.Contains(out, "cannot read node") {
			t.Errorf("%s: exit %d:\n%s", step, code, out)
		}
		check(t, calls, out, nil, []string{" label ", " patch ", " apply ", " create "})
	}
}

// GPU feature discovery changes its labels while MIG is on: the memory is that
// of one slice. $ZZ/mig says whether MIG is on; removing the config label leaves
// it as it was. With STUCK, all-disabled does not turn it off.
const migNode = labelSteps + `
sleep() { :; }
until_ok() { shift; "$@"; }
rules_end() { echo PASS; exit 0; }
kc() {
  case "$*" in
    "label node n2 nvidia.com/mig.config=all-1g"*) touch "$ZZ/mig" ;;
    "label node n2 nvidia.com/mig.config=all-disabled"*) [ "${STUCK:-}" ] || rm -f "$ZZ/mig" ;;
  esac
  kubectl "$@"
}
gpus_on() { if [ -f "$ZZ/mig" ]; then echo 7; else echo 1; fi; }
label_of() {
  case "$2" in
    nvidia.com/gpu.memory) if [ -f "$ZZ/mig" ]; then echo 9728; else echo 81920; fi ;;
    nvidia.com/gpu.product) if [ -f "$ZZ/mig" ]; then echo GPU-MIG-1g.10gb; else echo GPU; fi ;;
    nvidia.com/mig.config.state)
      case "$(cat "$ZZ/labels/n2/nvidia.com_mig.config" 2>/dev/null)" in gpw-no-such-layout) echo failed ;; *) echo success ;; esac ;;
  esac
}
`

func TestMIGIsOffAfterwards(t *testing.T) {
	const key = "nvidia.com/mig.config"
	disabled := map[string]string{key: "all-disabled"}
	for name, tc := range map[string]struct {
		before map[string]string
		env    []string
		script string
		code   int
	}{
		"absent":                  {nil, nil, "step_mig", 0},
		"all-disabled":            {disabled, nil, "step_mig", 0},
		"stuck, absent":           {nil, []string{"STUCK=1"}, "step_mig", 10},
		"stuck, all-disabled":     {disabled, []string{"STUCK=1"}, "step_mig", 10},
		"fails on the way":        {nil, nil, `ready() { return 1; }; step_mig`, 4},
		"fails on the way, stuck": {nil, []string{"STUCK=1"}, `ready() { return 1; }; step_mig`, 10},
		"somebody else's layout":  {nil, nil, `scan_to() { kubectl label node n2 nvidia.com/mig.config=all-3g --overwrite; }; step_mig`, 10},
		"mig-state":               {nil, nil, "step_mig_state", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := labelLab(t, tc.before)
			want := l.labels(t)
			calls, out, code := l.bash(t, tc.env, "-c", migNode+tc.script+"\n")
			if code != tc.code || strings.Contains(out, "PASS") != (tc.code == 0) {
				t.Errorf("exit %d, want %d:\n%s\n%s", code, tc.code, out, calls)
			}
			_, err := os.Stat(l.path("mig"))
			on := err == nil
			theirs := name == "somebody else's layout"
			if wantOn := theirs || len(tc.env) > 0; on != wantOn {
				t.Errorf("MIG on is %v, want %v:\n%s\n%s", on, wantOn, out, calls)
			}
			if tc.code == 10 && !strings.Contains(out, "not confirmed off on node n2") {
				t.Errorf("the node is not named:\n%s", out)
			}
			if theirs {
				want = "n2 nvidia.com_mig.config=all-3g"
			}
			if got := l.labels(t); got != want {
				t.Errorf("labels %q, want %q:\n%s", got, want, out)
			}
		})
	}
}

// A node that offers slices already is left as it is.
func TestMIGAlreadyOn(t *testing.T) {
	l := labelLab(t, nil)
	l.write(t, "mig", "")
	calls, out, code := l.bash(t, nil, "-c", migNode+"step_mig\n")
	if code != 1 || !strings.Contains(out, "offers MIG slices already") {
		t.Errorf("exit %d:\n%s", code, out)
	}
	check(t, calls, out, nil, []string{" label ", " apply "})
}

// After a killed run of toolkit-envvar the way back is printed, but not over
// somebody's own settings.
func TestToolkitAfterAKill(t *testing.T) {
	for had, offered := range map[string]bool{
		"true:": true,
		`true:[{"name":"ACCEPT_NVIDIA_VISIBLE_DEVICES_ENVVAR_WHEN_UNPRIVILEGED","value":"false"}]`: true,
		`true:[{"name":"THEIRS","value":"1"}]`:                                                     false,
	} {
		l := labelLab(t, nil)
		calls, out, code := l.bash(t, []string{"HAD=" + had}, "-c", labelSteps+`
kc() { case "$*" in "get clusterpolicies"*) printf '%s' "$HAD" ;; *) kubectl "$@" ;; esac; }
step_toolkit_envvar
`)
		if code != 1 || strings.Contains(out, `'{"spec":{"toolkit":{"enabled":false,"env":null}}}'`) != offered {
			t.Errorf("%s: exit %d:\n%s", had, code, out)
		}
		check(t, calls, out, nil, []string{" label ", " patch "})
	}
}

// A node that cannot be read at the clean-up: the label stays, the step says
// what was there before, and it is not a PASS.
func TestNodeUnreadableAtCleanUp(t *testing.T) {
	for _, step := range []string{"step_toolkit_envvar", "step_dra", "step_hami", "step_sharing", "step_mig", "step_mig_state"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			l := labelLab(t, nil)
			calls, out, code := l.bash(t, nil, "-c", labelSteps+`
kc() {
  case "$*" in "get clusterpolicies.nvidia.com/cluster-policy -o jsonpath={.spec.toolkit.enabled}"*) echo false: ;; *) kubectl "$@" ;; esac
}
scan_to() { touch "$ZZ/blind"; }
rules_end() { touch "$ZZ/blind"; }
`+step+"\n")
			if code != 10 || !strings.Contains(out, "not confirmed back (before the run: not there)") {
				t.Errorf("exit %d:\n%s\n%s", code, out, calls)
			}
		})
	}
}
