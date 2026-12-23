// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// scanDir writes one file per document and reads them as --dir does.
func scanDir(t *testing.T, o rules.Options, files ...string) rules.Outcome {
	t.Helper()
	dir := t.TempDir()
	for i, f := range files {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)+".yaml"), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dr, err := collect.ScanDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(dr.Origins) != len(dr.Resources) {
		t.Fatalf("%d origins for %d resources", len(dr.Origins), len(dr.Resources))
	}
	return clusterScan(t, dr.Resources, o)
}

const critical = "Controller/slurm/slurm"

func binaryConfigMap(name, file string) string {
	return "---\n{apiVersion: v1, kind: ConfigMap, metadata: {name: " + name + ", namespace: slurm}, binaryData: {" + file + ": eA==}}\n"
}

func TestSlurmDirKeepsWhatTheRefsNeed(t *testing.T) {
	good := configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", goodCgroup)
	base := []string{controller("slurm", "{}"), nodeSet("slurm", gpuSet), good}
	for name, second := range map[string]string{
		"binaryData": binaryConfigMap("slurm-config", "cgroup.conf"),
		"other keys": configMap("slurm-config", "a", "b"),
	} {
		out := scanDir(t, k8s, append(base, second)...)
		if !strings.Contains(notJudged(out, "GPW-100"), "two different") {
			t.Errorf("%s: no note: %q", name, notJudged(out, "GPW-100"))
		}
	}
	// The ref is in the folder, in another file than the Controller.
	out := scanDir(t, k8s, controller("slurm", "{epilogScriptRefs: [{name: p}]}"), nodeSet("slurm", gpuSet),
		configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", badCgroup), configMap("p", "epilog.sh", "true"))
	if !found(out, critical, "GPW-100") || strings.Contains(notJudged(out, "GPW-100"), "not in the input") {
		t.Errorf("script ref: %v %q", lines(out), notJudged(out, "GPW-100"))
	}
}

// A doubt about one part adds a note and removes nothing that another part
// shows.
func TestSlurmDoubtNeverHidesTheRest(t *testing.T) {
	bad := configMap("slurm-config", "slurm.conf", "TaskPlugin=task/none\n", "cgroup.conf", badCgroup)
	base := []string{controller("slurm", "{}"), nodeSet("slurm", gpuSet), bad}
	second := func(spec string) string {
		return strings.Replace(nodeSet("slurm", spec), "name: w,", "name: x,", 1)
	}
	for name, extra := range map[string]string{
		"env":           second("{controllerRef: {name: slurm}, slurmd: {env: [{name: A, value: b}]}}"),
		"postStart":     second("{controllerRef: {name: slurm}, slurmd: {lifecycle: {postStart: {exec: {command: [a]}}}}}"),
		"sbin":          second("{controllerRef: {name: slurm}, slurmd: {volumeMounts: [{name: v, mountPath: /usr/sbin}]}}"),
		"two NodeSets":  nodeSet("slurm", "{controllerRef: {name: slurm}}"),
		"moved NodeSet": nodeSet("slurm", "{controllerRef: {name: other}}"),
	} {
		for _, docs := range [][]string{append(base[:3:3], extra), append([]string{extra}, base...)} {
			out := scanDir(t, k8s, docs...)
			for _, id := range []string{"GPW-100", "GPW-102"} {
				if !found(out, critical, id) {
					t.Errorf("%s: %s is gone: %v", name, id, lines(out))
				}
			}
			if !strings.Contains(notJudged(out, "GPW-100"), "NodeSet ") {
				t.Errorf("%s: no note: %q", name, notJudged(out, "GPW-100"))
			}
		}
	}
	// A ref that is missing may replace any file but slurm.conf, which the
	// operator refuses in a ref.
	out := scanDir(t, k8s, controller("slurm", "{prologScriptRefs: [{name: gone}]}"), nodeSet("slurm", gpuSet), bad)
	if !found(out, critical, "GPW-102") || found(out, critical, "GPW-100") || !strings.Contains(notJudged(out, "GPW-100"), "gone") {
		t.Errorf("missing ref: %v %q", lines(out), notJudged(out, "GPW-100"))
	}
	// A ref sorted after the missing one wins over it.
	out = scanDir(t, k8s, controller("slurm", "{configFileRefs: [{name: z}, {name: a}]}"), nodeSet("slurm", gpuSet), bad,
		configMap("z", "cgroup.conf", badCgroup))
	if !found(out, critical, "GPW-100") || !found(out, critical, "GPW-102") {
		t.Errorf("file from a later ref: %v", lines(out))
	}
	// An include line of slurm.conf says nothing about cgroup.conf.
	out = scanDir(t, k8s, controller("slurm", "{}"), nodeSet("slurm", gpuSet),
		configMap("slurm-config", "slurm.conf", goodSlurm+"include gone.conf\n", "cgroup.conf", badCgroup))
	if !found(out, critical, "GPW-100") || !strings.Contains(notJudged(out, "GPW-102"), "include") {
		t.Errorf("unresolved include: %v %q", lines(out), notJudged(out, "GPW-102"))
	}
}

func TestSlurmControllerHooksAndBinaries(t *testing.T) {
	good := configMap("slurm-config", "slurm.conf", "ClusterName=x\n")
	for _, c := range []string{
		"lifecycle: {postStart: {exec: {command: [a]}}}", "volumeMounts: [{name: v, mountPath: /usr/sbin}]",
		"volumeMounts: [{name: v, mountPath: /usr}]", "volumeMounts: [{name: v, mountPath: /usr/sbin/slurmctld}]",
	} {
		out := scanDir(t, k8s, controller("slurm", "{slurmctld: {"+c+"}}"), good)
		if notJudged(out, "GPW-102") == "" || len(ids(out, critical)) != 0 {
			t.Errorf("%s: judged", c)
		}
	}
	out := scanDir(t, k8s, controller("slurm", "{slurmctld: {lifecycle: {}, volumeMounts: [{name: v, mountPath: /usr/local/share}]}}"), good)
	if !found(out, critical, "GPW-102") {
		t.Errorf("harmless: %v %q", lines(out), notJudged(out, "GPW-102"))
	}
}

// Two different objects under one name are input that contradicts itself, so
// the scan is incomplete. The same object twice is one object.
func TestSlurmContradictionMakesTheScanIncomplete(t *testing.T) {
	good := configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", goodCgroup)
	base := []string{controller("slurm", "{}"), nodeSet("slurm", gpuSet),
		configMap("slurm-config", "slurm.conf", goodSlurm, "cgroup.conf", badCgroup)}
	if out := scanDir(t, k8s, append(base, base...)...); rules.Incomplete(out.Skips) || !found(out, critical, "GPW-100") {
		t.Errorf("identical duplicates: incomplete %v %v", rules.Incomplete(out.Skips), lines(out))
	}
	for name, second := range map[string]string{
		"Controller": controller("slurm", "{external: true}"),
		"ConfigMap":  good,
		"NodeSet":    nodeSet("slurm", "{controllerRef: {name: slurm}}"),
	} {
		out := scanDir(t, k8s, append(base, second)...)
		if !rules.Incomplete(out.Skips) {
			t.Errorf("%s: the scan is complete", name)
		}
		if !strings.Contains(notJudged(out, "GPW-100"), "two different") {
			t.Errorf("%s: %q", name, notJudged(out, "GPW-100"))
		}
	}
	// Also where no rule of the cluster would judge anything either way.
	out := scanDir(t, k8s, controller("slurm", "{external: true}"), controller("slurm", "{}"), cpuNode)
	if !rules.Incomplete(out.Skips) {
		t.Error("no GPU: the scan is complete")
	}
}

// --slurm-namespaces and a tenant map each take out their own findings, and
// together no more than that.
func TestSlurmNamespacesAndTenantGroupingDoNotWiden(t *testing.T) {
	res := slinky(t, "default")
	more, err := collect.Decode([]byte("apiVersion: v1\nkind: Namespace\nmetadata: {name: team-a}\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: team-a}\nspec: {containers: [{name: c, securityContext: {privileged: true}}]}\n---\n" +
		"apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: b, namespace: slurm}\n" +
		"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: admin}\nsubjects: [{kind: ServiceAccount, name: default, namespace: team-a}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	// GPUs shared by HAMi are a finding between two tenants, which grouping
	// takes out.
	hami, err := collect.Decode([]byte(hamiPods("slurm", "team-a")))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range hami {
		r["metadata"].(map[string]any)["name"] = "hami"
	}
	res = append(append(res, more...), hami...)
	group := map[string]string{"slurm": "one", "team-a": "one"}
	run := func(slurm, grouped bool) (map[string]bool, rules.Outcome) {
		o := operatorSays()
		if !slurm {
			o.SlurmNamespaces = nil
		}
		if grouped {
			o.TenantMap = group
		}
		out := clusterScan(t, res, o)
		keys := map[string]bool{}
		for _, f := range out.Findings {
			keys[f.RuleID+" "+f.Kind+"/"+f.Namespace+"/"+f.Name] = true
		}
		return keys, out
	}
	plain, _ := run(false, false)
	declared, alone := run(true, false)
	grouped, _ := run(false, true)
	both, out := run(true, true)
	for k := range plain {
		if !both[k] && declared[k] && grouped[k] {
			t.Errorf("only the two together remove %s", k)
		}
	}
	for _, k := range []string{"GPW-012 Pod/team-a/p", "GPW-013 Pod/team-a/p"} {
		if !both[k] {
			t.Errorf("%s is quieted outside the Slurm namespace", k)
		}
	}
	for _, f := range out.Quieted {
		if !slices.ContainsFunc(alone.Quieted, func(a rules.Finding) bool {
			return a.RuleID == f.RuleID && a.Namespace == f.Namespace && a.Name == f.Name
		}) {
			t.Errorf("grouping widened what was quieted: %s %s/%s", f.RuleID, f.Namespace, f.Name)
		}
	}
	if len(out.Quieted) == 0 || out.Grouping == nil || len(out.Grouping.Removed) == 0 {
		t.Fatalf("the test shows nothing: quieted %d, grouping %+v", len(out.Quieted), out.Grouping)
	}
}
