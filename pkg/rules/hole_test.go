// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// everyRule runs the whole catalogue and returns one line per finding.
func everyRule(t *testing.T, platform string, res []model.Resource) []string {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, f := range rules.EvaluateWith(rs, res, rules.Options{FromCluster: true, Platform: platform}) {
		out = append(out, strings.Join([]string{f.Kind, f.Namespace, f.Name, f.RuleID, f.Severity, f.AffectedNamespace, f.Message}, "|"))
	}
	slices.Sort(out)
	return out
}

func manifests(t *testing.T, doc string) []model.Resource {
	t.Helper()
	res, err := collect.Decode([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// copied is a deep copy of an object under another name and uid, with the
// given controller owner or none.
func copied(t *testing.T, r model.Resource, name, uid string, owner model.Resource) model.Resource {
	t.Helper()
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var out model.Resource
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	meta, _ := out["metadata"].(map[string]any)
	meta["name"], meta["uid"] = name, uid
	delete(meta, "ownerReferences")
	if owner != nil {
		meta["ownerReferences"] = []any{map[string]any{"apiVersion": owner.APIVersion(), "kind": owner.Kind(),
			"name": owner.Name(), "uid": model.Str(owner, "metadata", "uid"), "controller": true}}
	}
	return out
}

// An object with no pod spec was never compared, so naming a controller must
// not change what is reported about it. This walks over every such kind the
// rules report on: each object gets a copy that names it as controller, and the
// result must be the one of a copy with no owner.
func TestOwnershipNeverMergesWhatHasNoPodSpec(t *testing.T) {
	files, err := filepath.Glob("../../test/fixtures/bad/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatal("no fixtures", err)
	}
	inputs := map[string]string{"binding": `apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: ba, namespace: team-a, uid: u-ba}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: Group, name: "system:authenticated", apiGroup: rbac.authorization.k8s.io}]
---
apiVersion: ray.io/v1
kind: RayCluster
metadata: {name: a, namespace: team-a, uid: u-ra}
spec: {headGroupSpec: {serviceType: LoadBalancer, template: {spec: {containers: [{name: h, image: "x/custom:1"}]}}}}
---
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: na, namespace: team-a, uid: u-na}
spec: {config: '{"cniVersion":"0.3.1","type":"sriov","trust":"on","spoofchk":"off","vlan":5}'}
`}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		inputs[filepath.Base(f)] = string(data)
	}
	covered := map[string]bool{}
	for name, doc := range inputs {
		for _, platform := range []string{rules.PlatformKubernetes, rules.PlatformOpenShift} {
			base := manifests(t, doc)
			reported := map[string]bool{}
			for _, line := range everyRule(t, platform, base) {
				part := strings.Split(line, "|")
				reported[strings.Join(part[:3], "|")] = true
			}
			owned, free := slices.Clone(base), slices.Clone(base)
			for i, r := range base {
				if _, runs := model.PodSpec(r); runs || !reported[r.Kind()+"|"+r.Namespace()+"|"+r.Name()] {
					continue
				}
				covered[r.Kind()] = true
				parent := maps.Clone(r)
				meta := maps.Clone(model.Map(r, "metadata"))
				if meta["uid"] == nil {
					meta["uid"] = fmt.Sprint("uid-", i)
				}
				parent["metadata"] = meta
				owned[i], free[i] = parent, parent
				child := r.Name() + "-copy"
				owned = append(owned, copied(t, parent, child, fmt.Sprint("copy-", i), parent))
				free = append(free, copied(t, parent, child, fmt.Sprint("copy-", i), nil))
			}
			got, want := everyRule(t, platform, owned), everyRule(t, platform, free)
			for _, line := range want {
				if !slices.Contains(got, line) {
					t.Errorf("%s on %s: ownership removed %s", name, platform, line)
				}
			}
		}
	}
	for _, kind := range []string{"RoleBinding", "ClusterRoleBinding", "RayCluster", "NetworkAttachmentDefinition",
		"Namespace", "SecurityContextConstraints", "ValidatingWebhookConfiguration", "ClusterPolicy", "Node"} {
		if !covered[kind] {
			t.Errorf("no finding on a %s was tried", kind)
		}
	}
	t.Logf("kinds: %v", slices.Sorted(maps.Keys(covered)))
}

// A chain of forged owners keeps every link.
func TestChainWithoutPodSpecsKeepsEveryLink(t *testing.T) {
	var docs []string
	for i := range 6 {
		owner := ""
		if i > 0 {
			owner = fmt.Sprintf(", ownerReferences: [{kind: RayCluster, name: r%d, uid: u%d, controller: true}]", i-1, i-1)
		}
		docs = append(docs, fmt.Sprintf("apiVersion: ray.io/v1\nkind: RayCluster\nmetadata: {name: r%d, namespace: team-a, uid: u%d%s}\nspec: {headGroupSpec: {serviceType: LoadBalancer, template: {spec: {containers: [{name: h, image: 'evil/%d:1'}]}}}}\n", i, i, owner, i))
	}
	found := everyRule(t, rules.PlatformKubernetes, manifests(t, strings.Join(docs, "---\n")))
	for i := range 6 {
		if !slices.ContainsFunc(found, func(l string) bool { return strings.HasPrefix(l, fmt.Sprintf("RayCluster|team-a|r%d|", i)) }) {
			t.Errorf("nothing on r%d: %v", i, found)
		}
	}
}

// readAccount is the ServiceAccount of the cluster pods.
const readAccount = "---\nkind: ServiceAccount\nmetadata: {name: run, namespace: t}\n"

// namespaceWithSCC is a namespace as OpenShift annotates it.
func namespaceWithSCC(name string) string {
	return "---\nkind: Namespace\nmetadata: {name: " + name + ", annotations: {openshift.io/sa.scc.mcs: 's0:c26,c5', openshift.io/sa.scc.uid-range: 1000650000/10000, openshift.io/sa.scc.supplemental-groups: 1000650000/10000}}\n"
}

// hasPod reports whether the pod of a cluster keeps a finding.
func hasPod(t *testing.T, platform string, c cluster, docs []string) bool {
	t.Helper()
	return slices.Contains(onPlatform(t, platform, docs), "Pod/"+podName(c))
}

// The ServiceAccount plugin adds no token volume where the account says false,
// so one that is there was written by hand.
func TestTokenVolumeAgainstTheServiceAccount(t *testing.T) {
	account := func(value string) string {
		return "---\nkind: ServiceAccount\nmetadata: {name: run, namespace: t}\n" + value
	}
	c := clusters(false)["DaemonSet"]
	for what, want := range map[string]struct {
		account, template string
		keeps             bool
		note              string
	}{
		"says false":       {account("automountServiceAccountToken: false\n"), "", true, ""},
		"says nothing":     {account(""), "", false, ""},
		"says true":        {account("automountServiceAccountToken: true\n"), "", false, ""},
		"not collected":    {"", "", false, "1: ds-abcde spec.volumes"},
		"template says so": {account("automountServiceAccountToken: false\n"), "      automountServiceAccountToken: true\n", false, ""},
	} {
		docs := slices.Clone(c.docs)
		docs[0] = strings.Replace(docs[0], readAccount, "", 1)
		if want.template != "" {
			docs[0] = strings.Replace(docs[0], "      hostPID: true\n", "      hostPID: true\n"+want.template, 1)
			docs[1] = strings.Replace(docs[1], "  hostPID: true\n", "  hostPID: true\n  automountServiceAccountToken: true\n", 1)
		}
		docs[0] += want.account
		got, note := merged(t, "kubernetes", c.top, docs...)
		if slices.Contains(got, "Pod/ds-abcde") != want.keeps || note != want.note {
			t.Errorf("%s: %v, note %q", what, got, note)
		}
	}
}

// SCC admission fills in what the namespace was given. Anything else was
// written by hand, and so it may be where the namespace was not read.
func TestSCCValuesComeFromTheNamespace(t *testing.T) {
	for what, c := range map[string]struct {
		old, new string
		keeps    bool
	}{
		"as admitted":           {"runAsUser: 1000650000", "runAsUser: 1000650000", false},
		"uid in the range":      {"runAsUser: 1000650000", "runAsUser: 1000659999", false},
		"uid past the range":    {"runAsUser: 1000650000", "runAsUser: 1000660000", true},
		"uid below the range":   {"runAsUser: 1000650000", "runAsUser: 4242", true},
		"another level":         {"{level: 's0:c26,c5'}", "{level: 's0:c1,c2'}", true},
		"another group":         {"fsGroup: 1000650000", "fsGroup: 2000", true},
		"group past the first":  {"fsGroup: 1000650000", "fsGroup: 1000650001", true},
		"seccomp annotation":    {"  namespace: t\n", "  namespace: t\n  annotations: {seccomp.security.alpha.kubernetes.io/pod: runtime/default}\n", false},
		"unconfined annotation": {"  namespace: t\n", "  namespace: t\n  annotations: {seccomp.security.alpha.kubernetes.io/pod: unconfined}\n", true},
	} {
		cl := clusters(true)["DaemonSet"]
		if got := hasPod(t, "openshift", cl, changed(t, cl, c.old, c.new)); got != c.keeps {
			t.Errorf("%s: keeps %v", what, got)
		}
	}
	cl := clusters(true)["DaemonSet"]
	for what, namespace := range map[string]string{
		"not read":        "",
		"no annotations":  "---\nkind: Namespace\nmetadata: {name: t}\n",
		"two that differ": namespaceWithSCC("t") + "---\nkind: Namespace\nmetadata: {name: t}\n",
	} {
		docs := slices.Clone(cl.docs)
		docs[0] = strings.Replace(docs[0], namespaceWithSCC("t"), namespace, 1)
		if !hasPod(t, "openshift", cl, docs) {
			t.Errorf("namespace %s: the pod merged", what)
		}
	}
	// A project listing carries the same annotations.
	docs := slices.Clone(cl.docs)
	docs[0] = strings.Replace(docs[0], "kind: Namespace", "kind: Project", 1)
	if hasPod(t, "openshift", cl, docs) {
		t.Error("project: the pod kept its findings")
	}
}

// Container runtimes act on annotations that no rule reads.
func TestRuntimeAnnotationsAreCode(t *testing.T) {
	cl := clusters(false)["DaemonSet"]
	for _, key := range []string{"cdi.k8s.io/x", "io.kubernetes.cri-o.Devices", "io.cri-o.userns-mode", "io.katacontainers.kernel",
		"container.apparmor.security.beta.kubernetes.io/c", "seccomp.security.alpha.kubernetes.io/pod",
		"container.seccomp.security.alpha.kubernetes.io/c", "dev.gvisor.flag.debug", "cpu-quota.crio.io", "seccomp-profile.kubernetes.cri-o.io",
		"org.systemd.property.DeviceAllow", "run.oci.keep_original_groups", "nvidia.cdi.k8s.io/x", "cdi.k8s.io/y"} {
		docs := changed(t, cl, "  namespace: t\n", "  namespace: t\n  annotations: {"+key+": x}\n")
		if !hasPod(t, "kubernetes", cl, docs) {
			t.Errorf("%s: the pod merged", key)
		}
		// The same on the template is no difference.
		docs[0] = strings.Replace(docs[0], "  template:\n", "  template:\n    metadata: {annotations: {"+key+": x}}\n", 1)
		if hasPod(t, "kubernetes", cl, docs) {
			t.Errorf("%s on both: the pod kept its findings", key)
		}
	}
}

// A controller's label is let through only under the controller that writes it.
func TestControllerLabelsOnlyUnderTheirController(t *testing.T) {
	writes := map[string][]string{
		"DaemonSet":   {"controller-revision-hash", "pod-template-generation"},
		"Deployment":  {"pod-template-hash"},
		"StatefulSet": {"controller-revision-hash", "statefulset.kubernetes.io/pod-name", "apps.kubernetes.io/pod-index"},
		"CronJob": {"controller-uid", "job-name", "batch.kubernetes.io/job-name", "batch.kubernetes.io/controller-uid",
			"batch.kubernetes.io/job-completion-index"},
	}
	all := []string{"deployment", "deploymentconfig"}
	for _, labels := range writes {
		all = append(all, labels...)
	}
	for kind, cl := range clusters(false) {
		for _, label := range all {
			docs := changed(t, cl, "  namespace: t\n", "  namespace: t\n  labels: {"+label+": x}\n")
			if got := hasPod(t, "kubernetes", cl, docs); got == slices.Contains(writes[kind], label) {
				t.Errorf("%s, %s: keeps %v", kind, label, got)
			}
		}
	}
}

// Annotations that no rule or runtime reads do not stop a merge, but the note
// names every one that is not known to be written by the cluster.
func TestAnnotationLevels(t *testing.T) {
	cl := clusters(false)["DaemonSet"]
	annotated := func(annotations string) []string {
		return changed(t, cl, "  namespace: t\n", "  namespace: t\n  annotations: {"+annotations+"}\n")
	}
	for _, key := range []string{"kubernetes.io/limit-ranger", "k8s.v1.cni.cncf.io/network-status", "k8s.ovn.org/pod-networks",
		"cni.projectcalico.org/containerID", "openshift.io/scc", "security.openshift.io/validated-scc-subject-type"} {
		got, note := merged(t, "kubernetes", cl.top, annotated(key+": x")...)
		if slices.Contains(got, "Pod/ds-abcde") || note != "" {
			t.Errorf("%s: %v, note %q", key, got, note)
		}
	}
	for _, key := range []string{"example.com/anything", "cni.projectcalico.org/ipAddrs", "openshift.io/deployment.name",
		"kubernetes.io/config.source", "kubernetes.io/config.hash", "kubernetes.io/config.seen", "kubernetes.io/config.mirror"} {
		got, note := merged(t, "kubernetes", cl.top, annotated(key+": SECRETVALUE")...)
		if want := "1: ds-abcde metadata.annotations[" + key + "]"; slices.Contains(got, "Pod/ds-abcde") || note != want {
			t.Errorf("%s: %v, note %q", key, got, note)
		}
	}
	// An address a network plugin notes has to be one the pod has.
	for _, c := range []struct {
		key, value string
		silent     bool
	}{
		{"cni.projectcalico.org/podIP", "10.1.0.7/32", true},
		{"cni.projectcalico.org/podIPs", "'10.1.0.7/32,fd00::7/128'", true},
		{"vpc.amazonaws.com/pod-ips", "10.1.0.7", true},
		{"cni.projectcalico.org/podIP", "10.1.0.8/32", false},
		{"cni.projectcalico.org/podIPs", "'10.1.0.7/32,10.1.0.8/32'", false},
		{"cni.projectcalico.org/podIP", "10.1.0.0/24", false},
		{"vpc.amazonaws.com/pod-ips", "SECRETVALUE", false},
		{"cni.projectcalico.org/podIP", "''", false},
	} {
		docs := annotated(c.key + ": " + c.value)
		docs[1] += "status: {podIP: 10.1.0.7, podIPs: [{ip: 10.1.0.7}, {ip: 'fd00:0:0::7'}]}\n"
		want := "1: ds-abcde metadata.annotations[" + c.key + "]"
		if c.silent {
			want = ""
		}
		if _, note := merged(t, "kubernetes", cl.top, docs...); note != want {
			t.Errorf("%s: %s: note %q", c.key, c.value, note)
		}
	}
	// Set otherwise than the template says, or missing from the pod.
	docs := annotated("example.com/a: two")
	docs[0] = strings.Replace(docs[0], "  template:\n", "  template:\n    metadata: {annotations: {example.com/a: one, example.com/b: one}}\n", 1)
	if _, note := merged(t, "kubernetes", cl.top, docs...); note != "1: ds-abcde metadata.annotations[example.com/a] metadata.annotations[example.com/b]" {
		t.Errorf("template: note %q", note)
	}
	// A key cannot write into the note, and is cut.
	_, note := merged(t, "kubernetes", cl.top, annotated(`"a), b (spec\n`+strings.Repeat("k", 500)+`": x`)...)
	if want := "1: ds-abcde metadata.annotations[a???b??spec?" + strings.Repeat("k", 80-len("a), b (spec\n")) + "...]"; note != want {
		t.Errorf("long key: note %q", note)
	}
	// The controllers of a DeploymentConfig and of an indexed Job write theirs.
	job := clusters(false)["CronJob"]
	docs = changed(t, job, "  namespace: t\n", "  namespace: t\n  annotations: {batch.kubernetes.io/job-completion-index: '0'}\n")
	if _, note := merged(t, "kubernetes", job.top, docs...); note != "" {
		t.Errorf("completion index: note %q", note)
	}
}

// Only a Pod, ReplicaSet, Job or ReplicationController is a replica of a
// workload. Anything else that names a controller keeps its findings.
func TestOnlyReplicasMergeIntoAnOwner(t *testing.T) {
	workload := func(kind, name, owners string) string {
		spec := "{template: {spec: {hostPID: true, containers: [{name: c}]}}}"
		if kind == "CronJob" {
			spec = "{jobTemplate: {spec: " + spec + "}}"
		}
		return fmt.Sprintf("---\nkind: %s\nmetadata: {name: %s, namespace: t, uid: %s%s}\nspec: %s\n", kind, name, name, owners, spec)
	}
	for _, kind := range []string{"Deployment", "DaemonSet", "StatefulSet", "CronJob", "DeploymentConfig", "ReplicaSet", "Job", "ReplicationController"} {
		top := workload(kind, "top", "")
		claim := ", ownerReferences: " + ref(kind, "top", "top")
		want := []string{kind + "/child", kind + "/top"}
		if kind == "ReplicaSet" || kind == "Job" || kind == "ReplicationController" {
			want = []string{kind + "/top"}
		}
		if got := mergedNames(t, top, workload(kind, "child", claim)); !slices.Equal(got, want) {
			t.Errorf("%s: %v", kind, got)
		}
	}
}
