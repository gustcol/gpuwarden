// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	goodSlurm = "ClusterName=x\nProctrackType=proctrack/cgroup\nTaskPlugin=task/cgroup\nPrologFlags=Contain\nPrivateData=jobs,usage,users\n" +
		"AccountingStorageEnforce=associations,limits\nNamespaceType=namespace/linux\nTLSType=tls/s2n\n"
	goodCgroup = "ConstrainDevices=yes\nConstrainCores=yes\nConstrainRAMSpace=yes\n"
	badCgroup  = "ConstrainDevices=no\nConstrainCores=yes\nConstrainRAMSpace=yes\n"
	gpuSet     = "{controllerRef: {name: slurm}, slurmd: {resources: {limits: {nvidia.com/gpu: \"4\"}}}}"
	cpuNode    = "---\n{apiVersion: v1, kind: Node, metadata: {name: n}, status: {allocatable: {cpu: \"4\"}}}\n"
)

func controller(name, spec string) string {
	return "---\napiVersion: slinky.slurm.net/v1beta1\nkind: Controller\nmetadata: {name: " + name + ", namespace: slurm}\nspec: " + spec + "\n"
}

func nodeSet(ns, spec string) string {
	return "---\napiVersion: slinky.slurm.net/v1beta1\nkind: NodeSet\nmetadata: {name: w, namespace: " + ns + "}\nspec: " + spec + "\n"
}

func configMap(name string, files ...string) string {
	data := map[string]string{}
	for i := 0; i+1 < len(files); i += 2 {
		data[files[i]] = files[i+1]
	}
	j, _ := json.Marshal(data)
	return "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: " + name + ", namespace: slurm}\ndata: " + string(j) + "\n"
}

func scanText(t *testing.T, o rules.Options, docs ...string) rules.Outcome {
	t.Helper()
	res, err := collect.Decode([]byte(strings.Join(docs, "")))
	if err != nil {
		t.Fatal(err)
	}
	// As the collector and the file scan do.
	return clusterScan(t, collect.FilterConfigMaps(res), o)
}

var k8s = rules.Options{Platform: rules.PlatformKubernetes}

func found(out rules.Outcome, object, id string) bool { return slices.Contains(ids(out, object), id) }

// The operator sorts the refs by name and the kubelet lets the last one win.
func TestSlurmRefsInProjectionOrder(t *testing.T) {
	for _, refs := range []string{"[{name: b-bad}, {name: a-good}]", "[{name: a-good}, {name: b-bad}]"} {
		out := scanText(t, k8s, controller("slurm", "{configFileRefs: "+refs+"}"), nodeSet("slurm", gpuSet),
			configMap("slurm-config", "slurm.conf", goodSlurm), configMap("b-bad", "cgroup.conf", badCgroup), configMap("a-good", "cgroup.conf", goodCgroup))
		if !found(out, "Controller/slurm/slurm", "GPW-100") {
			t.Errorf("%s: b-bad is the live cgroup.conf: %v", refs, lines(out))
		}
	}
	// A script ref is projected in the same place and by the same order.
	out := scanText(t, k8s, controller("slurm", "{configFileRefs: [{name: a-good}], prologScriptRefs: [{name: z}]}"), nodeSet("slurm", gpuSet),
		configMap("slurm-config", "slurm.conf", goodSlurm), configMap("a-good", "cgroup.conf", goodCgroup), configMap("z", "cgroup.conf", badCgroup))
	if !found(out, "Controller/slurm/slurm", "GPW-100") {
		t.Errorf("script ref: %v", lines(out))
	}
	// A script ref with nothing but its script changes nothing.
	out = scanText(t, k8s, controller("slurm", "{prologScriptRefs: [{name: p}]}"), nodeSet("slurm", gpuSet),
		configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", badCgroup), configMap("p", "prolog.sh", "true"))
	if !found(out, "Controller/slurm/slurm", "GPW-100") {
		t.Errorf("plain script ref: %v %q", lines(out), notJudged(out, "GPW-100"))
	}
}

func TestSlurmIncludesInOtherFiles(t *testing.T) {
	spec := controller("slurm", "{configFileRefs: [{name: e}]}")
	main := configMap("slurm-config", "slurm.conf", goodSlurm)
	out := scanText(t, k8s, spec, nodeSet("slurm", gpuSet), main,
		configMap("e", "cgroup.conf", goodCgroup+"include more.conf\n", "more.conf", "ConstrainDevices=no\n"))
	if !found(out, "Controller/slurm/slurm", "GPW-100") {
		t.Errorf("cgroup include: %v", lines(out))
	}
	out = scanText(t, k8s, spec, nodeSet("slurm", gpuSet), main, configMap("e", "cgroup.conf", goodCgroup+"include gone.conf\n"))
	if !strings.Contains(notJudged(out, "GPW-100"), "include") {
		t.Errorf("unresolved cgroup include: %q %v", notJudged(out, "GPW-100"), lines(out))
	}
	cpu := nodeSet("slurm", "{controllerRef: {name: slurm}}")
	bad := configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", badCgroup)
	out = scanText(t, k8s, spec, cpu, cpuNode, bad, configMap("e", "gres.conf", "include g.conf\n", "g.conf", "Name=gpu File=/dev/nvidia0\n"))
	if !found(out, "Controller/slurm/slurm", "GPW-100") {
		t.Errorf("gres include: %v %q", lines(out), notJudged(out, "GPW-100"))
	}
	out = scanText(t, k8s, spec, cpu, cpuNode, bad, configMap("e", "gres.conf", "include gone.conf\n"))
	for _, id := range []string{"GPW-100", "GPW-110"} {
		if !strings.Contains(notJudged(out, id), "gres.conf") {
			t.Errorf("unresolved gres include, %s: %q", id, notJudged(out, id))
		}
	}
}

func TestSlurmTwoDefinitions(t *testing.T) {
	bad := []string{controller("slurm", "{}"), nodeSet("slurm", gpuSet), configMap("slurm-config", "slurm.conf", "TaskPlugin=task/none\n", "cgroup.conf", badCgroup)}
	for name, second := range map[string]string{
		"ConfigMap":       configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", goodCgroup),
		"empty ConfigMap": configMap("slurm-config", "a", "b"),
		"Controller":      controller("slurm", "{external: true}"),
		"NodeSet":         nodeSet("slurm", "{controllerRef: {name: slurm}}"),
	} {
		for _, docs := range [][]string{append(slices.Clone(bad), second), append([]string{second}, bad...)} {
			out := scanText(t, k8s, docs...)
			if got := ids(out, "Controller/slurm/slurm"); len(got) != 0 {
				t.Errorf("%s: judged anyway: %v", name, got)
			}
			if !strings.Contains(notJudged(out, "GPW-102"), "two different") {
				t.Errorf("%s: %q", name, notJudged(out, "GPW-102"))
			}
		}
	}
	// The same object twice is one object.
	out := scanText(t, k8s, append(slices.Clone(bad), bad...)...)
	if !found(out, "Controller/slurm/slurm", "GPW-102") {
		t.Errorf("same twice: %v %q", lines(out), notJudged(out, "GPW-102"))
	}
}

// Only what the operator writes itself is judged.
func TestSlurmOwnCommandIsNotJudged(t *testing.T) {
	main := configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", goodCgroup)
	for _, c := range []string{
		"command: [slurmctld, -f, /x/slurm.conf]", `args: ["-c", "exec slurmctld -f /x"]`, `args: ["-Df", "/x/slurm.conf"]`,
		"args: -f/x", "envFrom: [{configMapRef: {name: z}}]", "env: [{name: A, value: b}]", "volumeMounts: [{name: x, mountPath: /etc}]",
	} {
		for _, spec := range []string{"{slurmctld: {" + c + "}}", "{template: {spec: {containers: [{name: slurmctld, " + c + "}]}}}"} {
			out := scanText(t, k8s, controller("slurm", spec), nodeSet("slurm", gpuSet), main)
			if notJudged(out, "GPW-102") == "" || len(ids(out, "Controller/slurm/slurm")) != 0 {
				t.Errorf("controller %s: judged", spec)
			}
		}
		for _, field := range []string{"slurmd: {" + c + "}", "template: {spec: {containers: [{name: slurmd, " + c + "}]}}"} {
			out := scanText(t, k8s, controller("slurm", "{}"), nodeSet("slurm", "{controllerRef: {name: slurm}, "+field+"}"), main)
			if !strings.Contains(notJudged(out, "GPW-100"), "NodeSet w") {
				t.Errorf("NodeSet %s: %q", field, notJudged(out, "GPW-100"))
			}
		}
	}
	out := scanText(t, k8s, controller("slurm", "{slurmctld: {args: [], env: [], volumeMounts: []}}"),
		nodeSet("slurm", "{controllerRef: {name: slurm}, slurmd: {args: [], env: [], volumeMounts: [{name: s, mountPath: /scratch}]}}"),
		configMap("slurm-config", "slurm.conf", "ClusterName=x\n"))
	if !found(out, "Controller/slurm/slurm", "GPW-102") {
		t.Errorf("what the charts write: %v %q", lines(out), notJudged(out, "GPW-102"))
	}
}

func TestSlurmGPUsFromDRA(t *testing.T) {
	bad := configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", badCgroup)
	claim := nodeSet("slurm", "{controllerRef: {name: slurm}, template: {spec: {resourceClaims: [{name: g, resourceClaimTemplateName: gpu}]}}}")
	plain := nodeSet("slurm", "{controllerRef: {name: slurm}}")
	slice := "---\n{apiVersion: resource.k8s.io/v1, kind: ResourceSlice, metadata: {name: s}, spec: {driver: gpu.nvidia.com, nodeName: n, devices: [{name: g}]}}\n"
	for name, docs := range map[string][]string{
		"claim":           {claim, cpuNode},
		"slice":           {plain, cpuNode, slice},
		"container claim": {nodeSet("slurm", "{controllerRef: {name: slurm}, slurmd: {resources: {claims: [{name: g}]}}}"), cpuNode},
	} {
		out := scanText(t, k8s, append(docs, controller("slurm", "{}"), bad)...)
		for _, id := range []string{"GPW-100", "GPW-103", "GPW-110"} {
			if notJudged(out, id) == "" {
				t.Errorf("%s: %s is neither run nor listed", name, id)
			}
		}
	}
	o := k8s
	o.NotCollected = map[string]bool{"ResourceSlice": true}
	if out := scanText(t, o, controller("slurm", "{}"), plain, cpuNode, bad); notJudged(out, "GPW-103") == "" {
		t.Error("ResourceSlices not read: GPW-103 is not listed")
	}
}

func TestSlurmClusterKeepsToItself(t *testing.T) {
	main := configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", badCgroup)
	for name, set := range map[string]string{
		"other controller": nodeSet("slurm", "{controllerRef: {name: other}, slurmd: {resources: {limits: {nvidia.com/gpu: \"4\"}}}}"),
		"other namespace":  nodeSet("team", gpuSet),
	} {
		out := scanText(t, k8s, controller("slurm", "{}"), set, cpuNode, main)
		if found(out, "Controller/slurm/slurm", "GPW-100") {
			t.Errorf("%s: its GPUs counted", name)
		}
	}
	// Two clusters, and each finding on its own.
	out := scanText(t, k8s, controller("slurm", "{}"), configMap("slurm-config", "slurm.conf", "ClusterName=x\n"),
		controller("two", "{}"), configMap("two-config", "slurm.conf", goodSlurm))
	if found(out, "Controller/slurm/two", "GPW-102") || !found(out, "Controller/slurm/slurm", "GPW-102") {
		t.Errorf("findings crossed clusters: %v", lines(out))
	}
	// A slurm.conf in a ref would replace the operator's, which refuses it.
	out = scanText(t, k8s, controller("slurm", "{configFileRefs: [{name: e}]}"), main, configMap("e", "slurm.conf", "ClusterName=y\n"))
	if !strings.Contains(notJudged(out, "GPW-102"), "slurm.conf of its own") || len(ids(out, "Controller/slurm/slurm")) != 0 {
		t.Errorf("slurm.conf from a ref: %q %v", notJudged(out, "GPW-102"), lines(out))
	}
	// A ref that is not in the input may replace anything.
	out = scanText(t, k8s, controller("slurm", "{configFileRefs: [{name: gone, optional: true}]}"), main)
	if !strings.Contains(notJudged(out, "GPW-102"), "gone") || len(ids(out, "Controller/slurm/slurm")) != 0 {
		t.Errorf("lost ref: %q %v", notJudged(out, "GPW-102"), lines(out))
	}
}

func TestWebhookHalvesMustMatch(t *testing.T) {
	pair := func(kind, sel1, sel2, extra1, extra2 string) string {
		h := func(name, op, sel, extra string) string {
			return "  - name: " + name + "\n    namespaceSelector: " + sel + "\n" + extra +
				"    matchConditions: [{name: m, expression: 'object.spec.schedulerName " + op + " \"x\"'}]\n" +
				"    rules: [{apiGroups: [\"\"], apiVersions: [v1], operations: [CREATE], resources: [pods]}]\n" +
				"    clientConfig: {service: {namespace: kube-system, name: s, path: /m}}\n"
		}
		return "apiVersion: admissionregistration.k8s.io/v1\nkind: " + kind + "\nmetadata: {name: c}\nwebhooks:\n" +
			h("a.example.com", "==", sel1, extra1) + h("b.example.com", "!=", sel2, extra2) +
			"---\n{apiVersion: v1, kind: Namespace, metadata: {name: team-a}}\n"
	}
	const on = `{matchLabels: {policy: "on"}}`
	const nowhere = `{matchLabels: {kubernetes.io/metadata.name: nowhere}}`
	for _, kind := range []string{"MutatingWebhookConfiguration", "ValidatingWebhookConfiguration"} {
		id := map[string]string{"MutatingWebhookConfiguration": "GPW-041", "ValidatingWebhookConfiguration": "GPW-032"}[kind]
		for name, m := range map[string]string{
			"one side narrower":   pair(kind, "{}", on, "", ""),
			"other side narrower": pair(kind, on, "{}", "", ""),
			"nowhere":             pair(kind, "{}", nowhere, "", ""),
			"failurePolicy":       pair(kind, "{}", "{}", "    failurePolicy: Ignore\n", ""),
			"timeout":             pair(kind, "{}", "{}", "    timeoutSeconds: 1\n", ""),
		} {
			if got := run(t, id, m, rules.Options{}); len(got) != 1 {
				t.Errorf("%s, %s: %d findings", kind, name, len(got))
			}
		}
		if got := run(t, id, pair(kind, "{}", "{}", "", ""), rules.Options{}); len(got) != 0 {
			t.Errorf("%s, equal halves: %+v", kind, got)
		}
	}
	extra := strings.Replace(pair("MutatingWebhookConfiguration", "{}", "{}", "", ""),
		`!= "x"'}]`, `!= "x"'}, {name: n, expression: 'false'}]`, 1)
	if got := run(t, "GPW-041", extra, rules.Options{}); len(got) != 2 {
		t.Errorf("an extra condition: %+v", got)
	}
	// What neither half reaches is still named for mutating webhooks, which no
	// other rule does. For validating ones GPW-039 does.
	for kind, id := range map[string]string{"MutatingWebhookConfiguration": "GPW-041", "ValidatingWebhookConfiguration": "GPW-039"} {
		got := run(t, id, pair(kind, on, on, "", ""), rules.Options{})
		if len(got) != 1 || !strings.Contains(got[0].Message, "team-a") {
			t.Errorf("%s: %+v", kind, got)
		}
	}
}

func TestSlurmNamespaceWithoutAClusterQuietsNothing(t *testing.T) {
	docs := []string{"---\n{apiVersion: v1, kind: Namespace, metadata: {name: team-a}}\n",
		"---\n{apiVersion: v1, kind: Pod, metadata: {name: p, namespace: team-a}, spec: {containers: [{name: c, securityContext: {privileged: true}}]}}\n"}
	o := k8s
	o.SlurmNamespaces = []string{"team-a"}
	out := scanText(t, o, docs...)
	for _, id := range []string{"GPW-012", "GPW-013"} {
		if !found(out, "Pod/team-a/p", id) {
			t.Errorf("%s quieted: %v", id, lines(out))
		}
	}
	if len(out.Quieted) != 0 {
		t.Errorf("quieted: %+v", out.Quieted)
	}
}

func TestSlurmNamespaceSaysWhatItQuieted(t *testing.T) {
	out := clusterScan(t, slinky(t, "default"), operatorSays())
	var got []string
	for _, f := range out.Quieted {
		got = append(got, f.RuleID)
	}
	sort.Strings(got)
	got = slices.Compact(got)
	for _, id := range []string{"GPW-011", "GPW-012", "GPW-013", "GPW-034", "GPW-045"} {
		if !slices.Contains(got, id) {
			t.Errorf("%s is not listed as quieted: %v", id, got)
		}
	}
}
