// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// merged runs the manifests and returns the kept objects and, for the owner
// named top, what its findings say about pods that differ.
func merged(t *testing.T, platform, top string, docs ...string) ([]string, string) {
	t.Helper()
	found := evalOpts(t, strings.Join(docs, ""), rules.Options{FromCluster: true, Platform: platform})
	got := names(found)
	slices.Sort(got)
	note := ""
	for _, f := range found {
		if f.Kind+"/"+f.Name != top || f.Differing == nil {
			continue
		}
		var pods []string
		for _, p := range f.Differing.Pods {
			pods = append(pods, p.Name+" "+strings.Join(p.Fields, " "))
		}
		note = fmt.Sprintf("%d: %s", f.Differing.Count, strings.Join(pods, ", "))
	}
	return slices.DeleteFunc(slices.Compact(got), isNamespace), note
}

// changed replaces old in the pod of a cluster, the last document.
func changed(t *testing.T, c cluster, old, replacement string) []string {
	t.Helper()
	docs := slices.Clone(c.docs)
	if !strings.Contains(docs[len(docs)-1], old) {
		t.Fatalf("%q is not in the pod", old)
	}
	docs[len(docs)-1] = strings.Replace(docs[len(docs)-1], old, replacement, 1)
	return docs
}

func isNamespace(name string) bool {
	return strings.HasPrefix(name, "Namespace/") || strings.HasPrefix(name, "Project/")
}

func podName(c cluster) string {
	pod := c.docs[len(c.docs)-1]
	_, rest, _ := strings.Cut(pod, "name: ")
	name, _, _ := strings.Cut(rest, "\n")
	return name
}

const (
	nodeLine      = "  nodeName: node-1"
	commandLine   = "    command: [serve]"
	resourcesLine = `resources: {limits: {cpu: "1"}, requests: {cpu: "1"}}`
)

// What clusters do to pods is in the note, not in repeated findings: placement,
// resources and variables that only add.
func TestDifferencesThatAreNotCodeAreNoted(t *testing.T) {
	for what, c := range map[string]struct{ old, new, field string }{
		"node selector": {nodeLine, nodeLine + "\n  nodeSelector: {pool: a}", "spec.nodeSelector"},
		"toleration":    {"  tolerations:", "  tolerations:\n  - {operator: Exists}", "spec.tolerations"},
		"spread":        {nodeLine, nodeLine + "\n  topologySpreadConstraints: [{maxSkew: 1}]", "spec.topologySpreadConstraints"},
		"resources":     {resourcesLine, `resources: {limits: {cpu: "2"}}`, "spec.containers[0].resources"},
		"overhead":      {nodeLine, nodeLine + "\n  overhead: {cpu: 1}", "spec.overhead"},
	} {
		for platform, openshift := range map[string]bool{"kubernetes": false, "openshift": true} {
			for name, cl := range clusters(openshift) {
				got, note := merged(t, platform, cl.top, changed(t, cl, c.old, c.new)...)
				if want := "1: " + podName(cl) + " " + c.field; !slices.Equal(got, []string{cl.top}) || note != want {
					t.Errorf("%s %s, %s: %v, note %q, want %q", platform, name, what, got, note, want)
				}
			}
		}
	}
}

// completionIndex is the variable the Job controller adds to the containers of
// an Indexed Job.
const completionIndex = "{name: JOB_COMPLETION_INDEX, valueFrom: {fieldRef: {fieldPath: \"metadata.labels['batch.kubernetes.io/job-completion-index']\"}}}"

// It is the one variable a pod may have beyond its template, and only on a pod
// of an Indexed Job, written as the controller writes it and reading a number
// below the completions. The same pods get the host name of their index.
func TestCompletionIndex(t *testing.T) {
	const byAnnotation = "{name: JOB_COMPLETION_INDEX, valueFrom: {fieldRef: {fieldPath: \"metadata.annotations['batch.kubernetes.io/job-completion-index']\"}}}"
	pod := func(c cluster, job, meta, env, more string) []string {
		docs := slices.Clone(c.docs)
		docs[1] = strings.Replace(docs[1], "spec:\n", "spec:\n  "+job+"\n", 1)
		last := len(docs) - 1
		docs[last] = strings.Replace(docs[last], "  namespace: t\n", "  namespace: t\n  "+meta+"\n", 1)
		docs[last] = strings.Replace(docs[last], commandLine, commandLine+"\n    env: ["+env+"]", 1)
		docs[last] = strings.Replace(docs[last], nodeLine, nodeLine+more, 1)
		return docs
	}
	const job = "completionMode: Indexed\n  completions: 4"
	const three = "labels: {batch.kubernetes.io/job-completion-index: '3'}"
	cl := clusters(false)["CronJob"]
	for what, c := range map[string]struct {
		job, meta, env, more string
		keeps                bool
	}{
		"indexed":        {job, three, completionIndex, "", false},
		"host name":      {job, three, completionIndex, "\n  hostname: nightly-29-3", false},
		"old clusters":   {job, "annotations: {batch.kubernetes.io/job-completion-index: '0'}", byAnnotation, "", false},
		"not indexed":    {"completions: 4", three, completionIndex, "", true},
		"no completions": {"completionMode: Indexed", three, completionIndex, "", true},
		"past the end":   {job, "labels: {batch.kubernetes.io/job-completion-index: '4'}", completionIndex, "", true},
		"text":           {job, "labels: {batch.kubernetes.io/job-completion-index: '--evil'}", completionIndex, "", true},
		"leading zero":   {job, "labels: {batch.kubernetes.io/job-completion-index: '01'}", completionIndex, "", true},
		"no label":       {job, "labels: {}", completionIndex, "", true},
		"other source":   {job, three, byAnnotation, "", true},
		"a value":        {job, three, "{name: JOB_COMPLETION_INDEX, value: '1'}", "", true},
		"another field":  {job, three, strings.Replace(completionIndex, "job-completion-index", "other", 1), "", true},
		"another name":   {job, three, strings.Replace(completionIndex, "JOB_COMPLETION_INDEX", "LD_PRELOAD", 1), "", true},
		"and one more":   {job, three, completionIndex + ", {name: Z, value: x}", "", true},
		"another host":   {job, three, completionIndex, "\n  hostname: other-3", true},
	} {
		got, _ := merged(t, "kubernetes", cl.top, pod(cl, c.job, c.meta, c.env, c.more)...)
		if slices.Contains(got, "Pod/"+podName(cl)) != c.keeps {
			t.Errorf("%s: %v", what, got)
		}
	}
}

// A difference in what runs keeps the findings of the pod.
func TestDifferencesInCodeKeepFindings(t *testing.T) {
	env := func(list string) [2]string { return [2]string{commandLine, commandLine + "\n    env: " + list} }
	more := func(line string) [2]string { return [2]string{commandLine, commandLine + "\n    " + line} }
	changes := map[string][2]string{
		"image":             {"reg.example/app:1", "reg.example/evil:1"},
		"command":           {commandLine, "    command: [mine]"},
		"args":              more("args: [x]"),
		"working dir":       more("workingDir: /tmp"),
		"env from":          more("envFrom: [{configMapRef: {name: x}}]"),
		"lifecycle":         more("lifecycle: {postStart: {exec: {command: [x]}}}"),
		"exec probe":        more("livenessProbe: {exec: {command: [x]}}"),
		"volume":            {"  volumes:", "  volumes:\n  - {name: x, emptyDir: {}}"},
		"mount":             {"- {name: cfg, mountPath: /etc/app, subPath: app}", "- {name: cfg, mountPath: /usr/bin, subPath: app}"},
		"runtime class":     {nodeLine, nodeLine + "\n  runtimeClassName: other"},
		"env no name":       env("[{value: x}]"),
		"http probe":        more("readinessProbe: {httpGet: {port: 15020, path: /app-health}}"),
		"host aliases":      {nodeLine, nodeLine + "\n  hostAliases: [{ip: 192.0.2.1}]"},
		"another container": {"  volumes:", "  - {name: proxy, image: p:1}\n  volumes:"},
		"init container":    {"  volumes:", "  initContainers: [{name: proxy, image: p:1}]\n  volumes:"},
		"ephemeral":         {"  volumes:", "  ephemeralContainers: [{name: proxy, image: p:1}]\n  volumes:"},
		"a device":          {resourcesLine, `resources: {limits: {cpu: "1", nvidia.com/gpu: 1}}`},
		"a claim":           {resourcesLine, `resources: {limits: {cpu: "1"}, claims: [{name: gpu}]}`},
		"a new label":       {"  namespace: t\n", "  namespace: t\n  labels: {team: x}\n"},
		"a network":         {"  namespace: t\n", "  namespace: t\n  annotations: {k8s.v1.cni.cncf.io/networks: other/net}\n"},
		"a queue":           {"  namespace: t\n", "  namespace: t\n  annotations: {kueue.x-k8s.io/queue-name: q}\n"},
		"a kata setting":    {"  namespace: t\n", "  namespace: t\n  annotations: {io.katacontainers.config.hypervisor.kernel_params: x}\n"},
	}
	for _, v := range []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PATH", "PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME",
		"NODE_OPTIONS", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB", "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS",
		"GIT_SSH_COMMAND", "REGION", "SOMETHING_INVENTED"} {
		changes["variable "+v] = env("[{name: '" + v + "', value: x}]")
	}
	for platform, openshift := range map[string]bool{"kubernetes": false, "openshift": true} {
		for name, cl := range clusters(openshift) {
			for what, c := range changes {
				got, _ := merged(t, platform, cl.top, changed(t, cl, c[0], c[1])...)
				if !slices.Contains(got, "Pod/"+podName(cl)) {
					t.Errorf("%s %s, %s: %v", platform, name, what, got)
				}
			}
		}
	}
}

// Any added or changed variable changes what may run, whatever its name.
func TestVariablesAreCode(t *testing.T) {
	const template = "containers: [{name: c, image: app:1, env: [{name: A, value: '1'}, {name: B, value: '2'}]}]"
	ds := with(object("DaemonSet", "ds", "d", ""), template)
	pod := with(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), template)
	for what, env := range map[string]string{
		"one more":     "env: [{name: A, value: '1'}, {name: B, value: '2'}, {name: Z, value: x}]",
		"one before":   "env: [{name: Z, value: x}, {name: A, value: '1'}, {name: B, value: '2'}]",
		"NODE_OPTIONS": "env: [{name: A, value: '1'}, {name: B, value: '2'}, {name: NODE_OPTIONS, value: x}]",
		"changed":      "env: [{name: A, value: '9'}, {name: B, value: '2'}]",
		"set again":    "env: [{name: A, value: '1'}, {name: B, value: '2'}, {name: A, value: '9'}]",
		"removed":      "env: [{name: A, value: '1'}]",
		"reordered":    "env: [{name: B, value: '2'}, {name: A, value: '1'}]",
	} {
		got := mergedNames(t, ds, strings.Replace(pod, "env: [{name: A, value: '1'}, {name: B, value: '2'}]", env, 1))
		if !slices.Contains(got, "Pod/p") {
			t.Errorf("%s: %v", what, got)
		}
	}
}

// A mesh puts a container into every pod. Nobody can list all that it gets
// from the pod, so such a pod keeps all its findings, as if it had no owner.
func TestPodWithASidecarKeepsEverything(t *testing.T) {
	const app = "{name: c, image: app:1, securityContext: {privileged: true}}"
	ds := with(object("DaemonSet", "ds", "d", ""), "containers: ["+app+"]")
	for what, spec := range map[string]string{
		"sidecar": "containers: [" + app + ", {name: proxy, image: p:1}]",
		"first":   "containers: [{name: proxy, image: p:1}, " + app + "]",
		"init":    "containers: [" + app + "], initContainers: [{name: proxy, image: p:1}]",
	} {
		pod := func(owners string) string { return with(object("Pod", "p", "p", owners), spec) }
		var onPod int
		for _, f := range decode(t, ds+pod(ref("DaemonSet", "ds", "d"))) {
			if f.Kind == "Pod" {
				onPod++
			}
			if f.Differing != nil {
				t.Errorf("%s: %+v", what, f.Differing)
			}
		}
		if alone := len(decode(t, pod(""))); onPod != alone || alone < 2 {
			t.Errorf("%s: %d findings on the pod, %d with no owner", what, onPod, alone)
		}
	}
}

// A pod that attaches to a network of another namespace does so whatever the
// template attaches to.
func TestOtherNetworkAttachmentKeepsFindings(t *testing.T) {
	net := func(manifest, ref string) string {
		return strings.Replace(manifest, "namespace: t", "namespace: t, annotations: {k8s.v1.cni.cncf.io/networks: "+ref+"}", 1)
	}
	ds := func(ref string) string {
		d := object("DaemonSet", "ds", "d", "")
		if ref != "" {
			d = strings.Replace(d, "{template: {spec:", "{template: {metadata: {annotations: {k8s.v1.cni.cncf.io/networks: "+ref+"}}, spec:", 1)
		}
		return d
	}
	pod := object("Pod", "p", "p", ref("DaemonSet", "ds", "d"))
	for what, c := range map[string]struct {
		template, pod string
		keeps         bool
	}{
		"added":           {"", "other/net", true},
		"another one":     {"other/a", "other/b", true},
		"one more":        {"other/a", "other/a, third/b", true},
		"as the template": {"other/a", "other/a", false},
	} {
		got := mergedNames(t, ds(c.template), net(pod, "'"+c.pod+"'"))
		if slices.Contains(got, "Pod/p") != c.keeps {
			t.Errorf("%s: %v", what, got)
		}
	}
}

// Five pods are named and all are counted. Pods with other resources come
// first, then the others, by name.
func TestDifferingPodsAreCountedAndOrdered(t *testing.T) {
	docs := []string{object("DaemonSet", "ds", "d", "")}
	pod := func(n, spec string) {
		docs = append(docs, with(object("Pod", n, "uid-"+n, ref("DaemonSet", "ds", "d")), spec))
	}
	for _, n := range []string{"e", "c", "a", "b", "d", "f"} {
		pod(n, "nodeSelector: {a: b}, containers: [{name: c}]")
	}
	pod("z", "nodeSelector: {a: b}, containers: [{name: c, resources: {limits: {cpu: 1}}}]")
	_, note := merged(t, "", "DaemonSet/ds", docs...)
	want := "7: z spec.containers[0].resources spec.nodeSelector, a spec.nodeSelector, b spec.nodeSelector, c spec.nodeSelector, d spec.nodeSelector"
	if note != want {
		t.Errorf("note %q", note)
	}
}

// The fields of one pod are capped, and the rest are counted.
func TestDifferingFieldsAreCapped(t *testing.T) {
	ds := object("DaemonSet", "ds", "d", "")
	pod := with(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), "nodeSelector: {a: b}, affinity: {podAffinity: {a: b}}, tolerations: [{operator: Exists}], nodeName: n, schedulerName: s, priorityClassName: p, priority: 1, preemptionPolicy: Never, topologySpreadConstraints: [{maxSkew: 1}], schedulingGates: [{name: g}], overhead: {cpu: 1}, resources: {limits: {cpu: 1}}, containers: [{name: c}]")
	for _, f := range decode(t, ds+pod) {
		if f.Kind == "DaemonSet" && f.Differing != nil {
			p := f.Differing.Pods[0]
			if len(p.Fields) != 8 || p.Omitted < 1 {
				t.Errorf("%+v", p)
			}
			if s := f.Differing.String(); !strings.Contains(s, "more fields") {
				t.Errorf("%s", s)
			}
			return
		}
	}
	t.Fatal("no note")
}

// The note does not change the message, and a name cannot forge a line.
func TestNoteLeavesTheMessageAlone(t *testing.T) {
	ds := object("DaemonSet", "ds", "d", "")
	pod := with(object("Pod", `"a\nHIGH\u202e"`, "p", ref("DaemonSet", "ds", "d")), "nodeSelector: {a: b}, containers: [{name: c}]")
	alone, both := decode(t, ds), decode(t, ds+pod)
	if len(both) != len(alone) || both[0].Message != alone[0].Message || both[0].Differing == nil {
		t.Fatalf("%+v", both)
	}
	if got := both[0].Differing.Pods[0].Name; got != "a?HIGH?" {
		t.Errorf("name %q", got)
	}
}

// A ReplicaSet that differs is not a pod: it keeps its findings, and its own
// pods merge into it without a note.
func TestOwnedWorkloadIsNotNotedAsAPod(t *testing.T) {
	dep := object("Deployment", "dep", "d", "")
	rs := with(object("ReplicaSet", "rs", "r", ref("Deployment", "dep", "d")), "nodeSelector: {a: b}, containers: [{name: c}]")
	pod := with(object("Pod", "p", "p", ref("ReplicaSet", "rs", "r")), "nodeSelector: {a: b}, containers: [{name: c}]")
	got, note := merged(t, "", "ReplicaSet/rs", dep, rs, pod)
	if !slices.Equal(got, []string{"Deployment/dep", "ReplicaSet/rs"}) || note != "" {
		t.Errorf("%v, note %q", got, note)
	}
}

// A field of the wrong type is a difference that nobody can read.
func TestFieldOfTheWrongTypeKeepsFindings(t *testing.T) {
	ds := object("DaemonSet", "ds", "d", "")
	for _, spec := range []string{
		"initContainers: x, containers: [{name: c}]",
		"volumes: x, containers: [{name: c}]",
		"containers: [{name: c, env: x}]",
		"containers: [{name: c}, x]",
	} {
		got := mergedNames(t, ds, with(object("Pod", "p", "p", ref("DaemonSet", "ds", "d")), spec))
		if !slices.Contains(got, "Pod/p") {
			t.Errorf("%s: %v", spec, got)
		}
	}
}
