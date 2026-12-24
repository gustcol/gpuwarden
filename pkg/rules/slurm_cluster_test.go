// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func slinky(t *testing.T, name string, edit ...string) []model.Resource {
	t.Helper()
	data, err := os.ReadFile("testdata/slinky/" + name + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for i := 0; i+1 < len(edit); i += 2 {
		if !strings.Contains(text, edit[i]) {
			t.Fatalf("%s: no %q to replace", name, edit[i])
		}
		text = strings.Replace(text, edit[i], edit[i+1], 1)
	}
	res, err := collect.Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// operatorSays is what an operator of the fixture cluster declares.
func operatorSays() rules.Options {
	return rules.Options{FromCluster: true, Platform: rules.PlatformKubernetes,
		PlatformNamespaces: []string{"slinky"}, SlurmNamespaces: []string{"slurm"}}
}

func clusterScan(t *testing.T, res []model.Resource, o rules.Options) rules.Outcome {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	o.SlurmClusters = collect.SlurmClusters(res)
	rs, err = rules.WithSlurmClusters(rs, o)
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res, o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// lines is "rule kind/namespace/name" of every finding, sorted and without repeats.
func lines(out rules.Outcome) []string {
	var l []string
	for _, f := range out.Findings {
		l = append(l, f.RuleID+" "+f.Kind+"/"+f.Namespace+"/"+f.Name)
	}
	slices.Sort(l)
	return slices.Compact(l)
}

// ids returns the rule ids of the findings on one object.
func ids(out rules.Outcome, object string) []string {
	var l []string
	for _, f := range out.Findings {
		if f.Kind+"/"+f.Namespace+"/"+f.Name == object {
			l = append(l, f.RuleID)
		}
	}
	slices.Sort(l)
	return slices.Compact(l)
}

func notJudged(out rules.Outcome, rule string) string {
	var d []string
	for _, s := range out.Skips {
		if s.RuleID == rule && s.Reason != rules.SkipPlatform {
			d = append(d, s.Detail)
		}
	}
	return strings.Join(d, "; ")
}

func TestDefaultSlinkyInstall(t *testing.T) {
	out := clusterScan(t, slinky(t, "default"), operatorSays())
	all := lines(out)
	for _, l := range all {
		id, object, _ := strings.Cut(l, " ")
		switch id {
		case "GPW-011", "GPW-045":
			if strings.HasSuffix(object, "//slurm") {
				t.Errorf("quota rule in the Slurm namespace: %s", l)
			}
		case "GPW-034":
			t.Errorf("false finding: %s", l)
		}
	}
	for _, f := range out.Findings {
		if f.RuleID == "GPW-039" && (strings.Contains(f.Message, "namespace slurm,") || strings.Contains(f.Message, "namespace slinky,")) {
			t.Errorf("false finding: %s", f.Message)
		}
	}
	// The bridge's halves do not cover the same namespaces, so whoever creates a
	// pod outside the managed one still chooses whether they see it.
	if !slices.Contains(all, "GPW-032 ValidatingWebhookConfiguration//slurm-bridge-admission") {
		t.Error("GPW-032 on unequal halves is gone")
	}
	// slurmd has to run as root and is privileged: GPW-004 says that, and it stays.
	if got := ids(out, "Pod/slurm/slurm-worker-slinky-0"); !slices.Equal(got, []string{"GPW-004", "GPW-005"}) {
		t.Errorf("worker: %v", got)
	}
	// A container that needs no root keeps the finding.
	if got := ids(out, "Pod/slurm/slurm-login-slinky-0"); !slices.Contains(got, "GPW-012") {
		t.Errorf("login: %v", got)
	}
	if !slices.Contains(all, "GPW-010 Namespace//slurm") {
		t.Error("the Slurm namespace has no NetworkPolicy and that is not reported")
	}
	// The same answers as scontrol gave on the cluster this is modeled on.
	// GPW-080: there is no NetworkPolicy.
	want := []string{"GPW-080", "GPW-100", "GPW-102", "GPW-106", "GPW-107", "GPW-108", "GPW-109", "GPW-111", "GPW-130"}
	if got := ids(out, "Controller/slurm/slurm"); !slices.Equal(got, want) {
		t.Errorf("controller: %v, want %v", got, want)
	}
	for _, id := range []string{"GPW-101", "GPW-103", "GPW-104", "GPW-105", "GPW-112", "GPW-113"} {
		if notJudged(out, id) == "" {
			t.Errorf("%s is neither a finding nor not judged", id)
		}
	}
	if rules.Incomplete(out.Skips) {
		t.Errorf("what only scontrol shows does not make the scan incomplete: %+v", out.Skips)
	}
}

func TestBadSlinkyInstall(t *testing.T) {
	out := clusterScan(t, slinky(t, "bad"), operatorSays())
	want := []string{"GPW-080", "GPW-100", "GPW-101", "GPW-102", "GPW-106", "GPW-107", "GPW-108", "GPW-109", "GPW-110", "GPW-111", "GPW-114", "GPW-130"}
	if got := ids(out, "Controller/slurm/slurm"); !slices.Equal(got, want) {
		t.Errorf("controller: %v, want %v", got, want)
	}
}

func TestSlurmClusterSettingsThatAreSet(t *testing.T) {
	out := clusterScan(t, slinky(t, "default",
		"    CgroupPlugin=cgroup/v2\n", "    CgroupPlugin=cgroup/v2\n    ConstrainDevices=yes\n    ConstrainCores=yes\n    ConstrainRAMSpace=yes\n",
		"    NodeSet=slinky", "    ProctrackType=proctrack/cgroup\n    TaskPlugin=task/cgroup,task/affinity\n    PrologFlags=Contain\n    PrivateData=jobs,usage,users\n"+
			"    AccountingStorageEnforce=associations,limits\n    NamespaceType=namespace/linux\n    TLSType=tls/s2n\n    NodeSet=slinky"), operatorSays())
	if got := ids(out, "Controller/slurm/slurm"); !slices.Equal(got, []string{"GPW-080"}) {
		t.Errorf("a locked down config: %v", got)
	}
}

// Whatever a tenant writes, a namespace stays judged until the operator
// declares it.
func TestSlurmLookAlikesChangeNothing(t *testing.T) {
	tenant := `
---
{apiVersion: v1, kind: Namespace, metadata: {name: team, labels: {kubernetes.io/metadata.name: team}}}
---
{apiVersion: v1, kind: ConfigMap, metadata: {name: slurm-config, namespace: team}, data: {slurm.conf: "TaskPlugin=task/cgroup", cgroup.conf: "ConstrainDevices=yes"}}
---
apiVersion: v1
kind: Pod
metadata:
  name: p
  namespace: team
  labels: {app.kubernetes.io/name: slurmd, app.kubernetes.io/component: worker, slinky.slurm.net/cluster: slurm}
  ownerReferences: [{apiVersion: slinky.slurm.net/v1beta1, kind: NodeSet, name: slurm-worker-slinky, uid: "1", controller: true}]
spec: {containers: [{name: slurmd, securityContext: {privileged: true}}]}
`
	res, err := collect.Decode([]byte(tenant))
	if err != nil {
		t.Fatal(err)
	}
	out := clusterScan(t, append(slinky(t, "default"), res...), operatorSays())
	got := ids(out, "Pod/team/p")
	for _, id := range []string{"GPW-004", "GPW-012", "GPW-013"} {
		if !slices.Contains(got, id) {
			t.Errorf("tenant pod dressed as slurmd lost %s: %v", id, got)
		}
	}
	if !slices.Contains(lines(out), "GPW-011 Namespace//team") {
		t.Error("tenant namespace lost its quota finding")
	}
	// Its ConfigMap belongs to no Controller, so it judges nothing.
	if got := ids(out, "Controller/slurm/slurm"); !slices.Contains(got, "GPW-100") {
		t.Errorf("another namespace's ConfigMap changed the verdict: %v", got)
	}
}

func TestUndeclaredSlurmNamespaceIsATenant(t *testing.T) {
	o := operatorSays()
	o.SlurmNamespaces = nil
	got := lines(clusterScan(t, slinky(t, "default"), o))
	for _, want := range []string{"GPW-011 Namespace//slurm", "GPW-045 Namespace//slurm",
		"GPW-012 Pod/slurm/slurm-worker-slinky-0", "GPW-034 ValidatingWebhookConfiguration//slurm-bridge-admission"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestSlurmClusterNotJudged(t *testing.T) {
	cases := []struct {
		name, why string
		edit      []string
	}{
		{"no ConfigMap", "Secret", []string{"name: slurm-config, namespace: slurm}", "name: other, namespace: slurm}"}},
		{"external controller", "outside Kubernetes", []string{"external: false", "external: true"}},
		{"replaced by a volume", "replaces", []string{"spec: {nodeSelector:", "spec: {volumes: [{name: slurm-etc, projected: {sources: [{secret: {name: s}}]}}], nodeSelector:"}},
		{"mounted over", "replaces", []string{"args: [], env: []", "args: [], env: [], volumeMounts: [{name: x, mountPath: /etc/slurm/slurm.conf}]"}},
		{"other file", "its own", []string{"args: [], env: []", "args: [-f, /tmp/slurm.conf], env: []"}},
		{"environment", "its own", []string{"args: [], env: []", "args: [], env: [{name: SLURM_CONF, value: /tmp/s}]"}},
		{"unresolved include", "include", []string{"    NodeSet=slinky", "    include /etc/slurm/more.conf\n    NodeSet=slinky"}},
		{"include that loops", "include", []string{"    NodeSet=slinky", "    Include slurm.conf\n    NodeSet=slinky"}},
		{"empty slurm.conf", "no settings", []string{"  slurm.conf: |\n", "  slurm.conf: \"\"\n  other: |\n"}},
		{"not text", "not text", []string{"  slurm.conf: |\n", "  slurm.conf: 3\n  other: |\n"}},
	}
	for _, c := range cases {
		out := clusterScan(t, slinky(t, "default", c.edit...), operatorSays())
		// A doubt about slurm.conf alone leaves cgroup.conf judged.
		rest := []string{"GPW-102", "GPW-109"}
		// GPW-080 does not read the configuration.
		got := slices.DeleteFunc(ids(out, "Controller/slurm/slurm"), func(id string) bool { return id == "GPW-080" })
		if strings.Contains(c.name, "include") || strings.Contains(c.name, "slurm.conf") || c.name == "not text" {
			got = slices.DeleteFunc(got, func(id string) bool { return id == "GPW-100" || id == "GPW-111" })
		} else {
			rest = append(rest, "GPW-100")
		}
		if len(got) != 0 {
			t.Errorf("%s: judged anyway: %v", c.name, got)
		}
		for _, id := range rest {
			if d := notJudged(out, id); !strings.Contains(d, c.why) {
				t.Errorf("%s: %s: %q does not say %q", c.name, id, d, c.why)
			}
		}
	}
}

func TestSlurmClusterWithoutCgroupConf(t *testing.T) {
	out := clusterScan(t, slinky(t, "default", "  cgroup.conf: |\n", "  other: |\n"), operatorSays())
	got := ids(out, "Controller/slurm/slurm")
	for _, id := range []string{"GPW-100", "GPW-111"} {
		if slices.Contains(got, id) || !strings.Contains(notJudged(out, id), "cgroup.conf") {
			t.Errorf("%s: %v %q", id, got, notJudged(out, id))
		}
	}
}

// Privileged workers see the devices of their node, so a config that names no
// GPU does not show that there is none.
func TestSlurmClusterGPUsNotKnown(t *testing.T) {
	edit := []string{`resources: {limits: {nvidia.com/gpu: "4"}}}`, "resources: {}}"}
	out := clusterScan(t, slinky(t, "default", edit...), operatorSays())
	if slices.Contains(ids(out, "Controller/slurm/slurm"), "GPW-100") || !strings.Contains(notJudged(out, "GPW-100"), "GPU") {
		t.Errorf("GPU node in the cluster: %q", notJudged(out, "GPW-100"))
	}
	out = clusterScan(t, slinky(t, "default", append(edit, `allocatable: {nvidia.com/gpu: "4"}`, "allocatable: {cpu: \"4\"}")...), operatorSays())
	if slices.Contains(ids(out, "Controller/slurm/slurm"), "GPW-100") || notJudged(out, "GPW-100") != "" {
		t.Errorf("no GPU anywhere: %q", notJudged(out, "GPW-100"))
	}
}

func TestSlurmClusterRefusedRead(t *testing.T) {
	for _, kind := range []string{"ConfigMap", "NodeSet", "Controller"} {
		o := operatorSays()
		o.NotCollected = map[string]bool{kind: true}
		res := slinky(t, "default")
		res = slices.DeleteFunc(res, func(r model.Resource) bool { return r.Kind() == kind })
		out := clusterScan(t, res, o)
		if got := ids(out, "Controller/slurm/slurm"); slices.Contains(got, "GPW-100") {
			t.Errorf("%s refused: %v", kind, got)
		}
		if !rules.Incomplete(out.Skips) || !strings.Contains(notJudged(out, "GPW-100"), kind) {
			t.Errorf("%s refused: %q", kind, notJudged(out, "GPW-100"))
		}
	}
}

func TestNoSlurmClusterAddsNoRules(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"", "{apiVersion: example.com/v1, kind: Controller, metadata: {name: a, namespace: b}}"} {
		res, err := collect.Decode([]byte(m))
		if err != nil {
			t.Fatal(err)
		}
		got, err := rules.WithSlurmClusters(rs, rules.Options{SlurmClusters: collect.SlurmClusters(res)})
		if err != nil || len(got) != len(rs) {
			t.Errorf("%q: %d rules, %v", m, len(got), err)
		}
	}
}

func TestSoperatorSettings(t *testing.T) {
	const cluster = `
{apiVersion: slurm.nebius.ai/v1, kind: SlurmCluster, metadata: {name: s, namespace: sop}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: s-slurm-configs, namespace: sop}
data:
  slurm.conf: |
    include /etc/slurm/slurm_base.conf.noedit
    include /etc/slurm/slurm_k8s_extra.conf.noedit
  slurm_base.conf.noedit: |
    MetricsType=metrics/openmetrics
    ProctrackType=proctrack/cgroup
    TaskPlugin=task/cgroup,task/affinity
    NodeName=w-[0-1] State=CLOUD Gres=gpu:nvidia-b200:4
  slurm_k8s_extra.conf.noedit: "# CUSTOM SLURM CONFIG"
  cgroup.conf: "ConstrainCores=yes\nConstrainDevices=yes\nConstrainRAMSpace=yes"
  gres.conf: AutoDetect=nvidia
`
	res, err := collect.Decode([]byte(cluster))
	if err != nil {
		t.Fatal(err)
	}
	out := clusterScan(t, res, rules.Options{FromCluster: true, Platform: rules.PlatformKubernetes})
	got := ids(out, "SlurmCluster/sop/s")
	want := []string{"GPW-080", "GPW-106", "GPW-107", "GPW-108", "GPW-109", "GPW-114", "GPW-130"}
	if !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestWebhookPairsThatCoverEachOther(t *testing.T) {
	const pair = `
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata: {name: c}
webhooks:
  - name: a.example.com
    matchConditions: [{name: m, expression: 'object.spec.schedulerName == "x"'}]
    clientConfig: {service: {namespace: kube-system, name: s, path: /v}}
    rules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]
  - name: b.example.com
    matchConditions: [{name: m, expression: 'object.spec.schedulerName != "x"'}]
    clientConfig: {service: {namespace: kube-system, name: s, path: /v}}
    rules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]
`
	cases := []struct {
		name, old, new string
		want           int
	}{
		{"opposites", "", "", 0},
		{"another value", `!= "x"`, `!= "y"`, 1},
		{"the same operator", `!= "x"`, `== "x"`, 1},
		{"more in the expression", `!= "x"'`, `!= "x" && false'`, 1},
		{"another backend path", "path: /v}}\n    rules: [{apiGroups: [\"\"], apiVersions: [v1], operations: [CREATE], resources: [pods]}]\n", "path: /w}}\n    rules: [{apiGroups: [\"\"], apiVersions: [v1], operations: [CREATE], resources: [pods]}]\n", 1},
		{"other rules", "operations: [CREATE]", "operations: [CREATE, UPDATE]", 1},
		{"an object selector too", "  - name: b.example.com\n", "  - name: b.example.com\n    objectSelector: {matchLabels: {a: b}}\n", 2},
	}
	for _, c := range cases {
		m := pair
		if c.old != "" {
			if !strings.Contains(m, c.old) {
				t.Fatalf("%s: nothing to replace", c.name)
			}
			m = strings.Replace(m, c.old, c.new, 1)
		}
		if got := run(t, "GPW-032", m, rules.Options{}); len(got) != c.want {
			t.Errorf("%s: %d findings: %+v", c.name, len(got), got)
		}
	}
	// A field the API server may leave out fails both conditions alike.
	labels := strings.ReplaceAll(pair, "object.spec.schedulerName", "object.spec.priorityClassName")
	if got := run(t, "GPW-032", labels, rules.Options{}); len(got) != 1 {
		t.Errorf("optional field: %+v", got)
	}
}
