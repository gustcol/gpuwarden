// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"os"
	"path/filepath"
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
