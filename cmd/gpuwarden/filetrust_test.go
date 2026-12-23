// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hostPod(ns string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: evil, namespace: " + ns + "}\n" +
		"spec:\n  hostPID: true\n  containers:\n  - {name: c, image: busybox, securityContext: {privileged: true}}\n"
}

const (
	forgedPolicy = "apiVersion: nvidia.com/v1\nkind: ClusterPolicy\nmetadata: {name: p}\nstatus: {namespace: tenant-a}\n"
	forgedSCC    = "apiVersion: security.openshift.io/v1\nkind: SecurityContextConstraints\nmetadata: {name: x}\n"
	tenantAdmin  = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: grant}\n" +
		"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\n" +
		"subjects: [{kind: ServiceAccount, name: default, namespace: tenant-a}]\n"
)

func forgedDaemonSet(ns, name string) string {
	return "apiVersion: apps/v1\nkind: DaemonSet\nmetadata: {name: " + name + ", namespace: " + ns + "}\n" +
		"spec: {template: {spec: {containers: [{name: c, image: busybox}]}}}\n"
}

type fileScan struct {
	code        int
	out, errOut string
	report      struct {
		Platform, PlatformSource string
		Findings                 []struct {
			RuleID   string
			Resource struct{ Name string }
		}
		SkippedNamespaces *struct {
			Resources  int
			Namespaces []string
		}
		SkippedInputs []struct{ Path, Reason string }
		IgnoredFiles  *struct {
			Count    int
			Examples []string
		}
		Scope struct{ SystemNamespaces []string }
	}
}

func (s fileScan) has(rule, name string) bool {
	for _, f := range s.report.Findings {
		if f.RuleID == rule && f.Resource.Name == name {
			return true
		}
	}
	return false
}

// scanFiles scans a folder with one file per document.
func scanFiles(t *testing.T, docs []string, args ...string) fileScan {
	t.Helper()
	dir := t.TempDir()
	for i, d := range docs {
		writeFile(t, dir, string(rune('a'+i))+".yaml", d)
	}
	jsonPath := filepath.Join(t.TempDir(), "r.json")
	var s fileScan
	s.code, s.out, s.errOut = capture(t, func() int { return scan(append([]string{"--dir", dir, "--json", jsonPath}, args...)) })
	if data, err := os.ReadFile(jsonPath); err == nil {
		if err := json.Unmarshal(data, &s.report); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// Whoever can add a file to the scanned folder must not be able to hide
// another file from the scan.
func TestFilesCannotDeclareANamespaceSystem(t *testing.T) {
	cases := map[string]struct{ ns, extra string }{
		"alone":                    {"tenant-a", ""},
		"ClusterPolicy status":     {"tenant-a", forgedPolicy},
		"flannel DaemonSet":        {"kube-flannel", forgedDaemonSet("kube-flannel", "kube-flannel-x")},
		"device plugin DaemonSet":  {"gpu-operator", forgedDaemonSet("gpu-operator", "nvidia-device-plugin-x")},
		"SCC and openshift prefix": {"openshift-foo", forgedSCC},
		"kube-system":              {"kube-system", ""},
		"kube-public":              {"kube-public", ""},
		"kube-node-lease":          {"kube-node-lease", ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			docs := []string{hostPod(c.ns)}
			if c.extra != "" {
				docs = append(docs, c.extra)
			}
			s := scanFiles(t, docs)
			if s.code != 1 || !s.has("GPW-002", "evil") || !s.has("GPW-004", "evil") {
				t.Errorf("exit %d, findings %+v\n%s", s.code, s.report.Findings, s.errOut)
			}
		})
	}
}

func TestFilesCannotHideAGrant(t *testing.T) {
	for name, docs := range map[string][]string{
		"alone":                {tenantAdmin},
		"ClusterPolicy status": {tenantAdmin, forgedPolicy},
	} {
		if s := scanFiles(t, docs); s.code != 1 || !s.has("GPW-042", "grant") {
			t.Errorf("%s: exit %d, findings %+v", name, s.code, s.report.Findings)
		}
	}
}

func TestAnSCCInFilesDoesNotChooseThePlatform(t *testing.T) {
	ns := "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n"
	s := scanFiles(t, []string{ns, forgedSCC})
	if !s.has("GPW-022", "tenant-a") || s.report.Platform != "unknown" || s.report.PlatformSource != "undetermined" {
		t.Errorf("platform %s (%s), findings %+v", s.report.Platform, s.report.PlatformSource, s.report.Findings)
	}
	if !strings.Contains(s.errOut, "--platform openshift") {
		t.Errorf("no hint about --platform: %q", s.errOut)
	}
	s = scanFiles(t, []string{ns, forgedSCC}, "--platform", "openshift")
	if s.has("GPW-022", "tenant-a") || s.report.PlatformSource != "flag" {
		t.Errorf("declared platform: %s, findings %+v", s.report.PlatformSource, s.report.Findings)
	}
	// The declared platform reserves openshift-* but does not hide files.
	if s = scanFiles(t, []string{hostPod("openshift-foo")}, "--platform", "openshift"); s.code != 1 {
		t.Errorf("privileged pod in openshift-foo: exit %d", s.code)
	}
}

// status in a file is ignored when the file is applied, so it cannot say that
// a pod has ended.
func TestPodStatusInAFileHidesNothing(t *testing.T) {
	ns := "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n"
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: tenant-a}\nstatus: {phase: Succeeded}\n" +
		"spec: {containers: [{name: c, image: busybox, resources: {limits: {nvidia.com/gpu: 1}}}]}\n"
	if s := scanFiles(t, []string{ns, pod}); !s.has("GPW-045", "tenant-a") {
		t.Errorf("GPU use without a quota not reported: %+v", s.report.Findings)
	}
}

// The user can still leave out the namespaces of the platform. The output says
// so in every form.
func TestDeclaredSystemNamespaces(t *testing.T) {
	docs := []string{hostPod("gpu-operator"), hostPod("kube-system"), strings.ReplaceAll(tenantAdmin, "tenant-a", "gpu-operator")}
	s := scanFiles(t, docs, "--system-namespaces", "gpu-*,kube-system")
	if s.code != 0 || len(s.report.Findings) != 0 {
		t.Fatalf("exit %d, findings %+v", s.code, s.report.Findings)
	}
	if !strings.Contains(s.out, "NOT CHECKED: 2 resources in system namespaces gpu-operator, kube-system") ||
		!strings.Contains(s.out, "No findings in what was checked") {
		t.Errorf("stdout:\n%s", s.out)
	}
	if n := s.report.SkippedNamespaces; n == nil || n.Resources != 2 || strings.Join(n.Namespaces, ",") != "gpu-operator,kube-system" {
		t.Errorf("skippedNamespaces = %+v", n)
	}
	if got := strings.Join(s.report.Scope.SystemNamespaces, " "); got != "gpu-* kube-system" {
		t.Errorf("scope.systemNamespaces = %q", got)
	}
	if s = scanFiles(t, docs, "--system-namespaces", "gpu-*,kube-system", "--include-system"); s.code != 1 {
		t.Errorf("--include-system: exit %d", s.code)
	}
	if s = scanFiles(t, docs, "--system-namespaces", "[a"); s.code != 2 {
		t.Errorf("bad pattern: exit %d", s.code)
	}
	// Declaring a platform namespace does not skip it.
	if s = scanFiles(t, docs[:1], "--platform-namespaces", "gpu-operator"); s.code != 1 {
		t.Errorf("--platform-namespaces: exit %d", s.code)
	}
}

func TestNamespaceThatMatchesNothingIsNotClean(t *testing.T) {
	docs := []string{okPod, hostPod("tenant-a")}
	for _, args := range [][]string{{"--namespace", "typo"}, {"--namespace", "typo", "--allow-skipped"}} {
		s := scanFiles(t, docs, args...)
		if s.code != 3 || !strings.Contains(s.errOut, "namespace typo") || len(s.report.SkippedInputs) != 1 {
			t.Errorf("%v: exit %d, skipped %+v, %q", args, s.code, s.report.SkippedInputs, s.errOut)
		}
	}
	if s := scanFiles(t, docs, "--namespace", "team-a"); s.code != 0 {
		t.Errorf("a namespace with a clean pod: exit %d\n%s", s.code, s.errOut)
	}
	if s := scanFiles(t, append(docs, tenantAdmin), "--namespace", "tenant-a"); s.code != 1 {
		t.Errorf("a namespace with a bad pod: exit %d", s.code)
	}
}

// What kubectl accepts and yaml.v3 reads as something else.
func TestYAMLThatHidesASetting(t *testing.T) {
	head := "apiVersion: v1\nkind: Pod\nmetadata: {name: evil, namespace: tenant-a}\nspec:\n"
	for name, spec := range map[string]string{
		"yes":           "  hostPID: yes\n  containers: [{name: c, securityContext: {privileged: yes}}]\n",
		"On":            "  hostPID: On\n  containers: [{name: c, securityContext: {privileged: ON}}]\n",
		"y":             "  hostPID: y\n  containers: [{name: c, securityContext: {privileged: Y}}]\n",
		"int key":       "  hostPID: true\n  containers: [{name: c, securityContext: {privileged: true, 1: x}}]\n",
		"bool key":      "  hostPID: true\n  true: x\n  containers: [{name: c, no: x, securityContext: {privileged: true}}]\n",
		"date key":      "  hostPID: true\n  containers: [{name: c, securityContext: {privileged: true, 2024-01-01: x}}]\n",
		"merge":         "  hostPID: true\n  containers: [{name: c, securityContext: {<<: {privileged: true, 1: x}}}]\n",
		"anchored bool": "  hostPID: &b yes\n  containers: [{name: c, securityContext: {privileged: *b}}]\n",
	} {
		if s := scanFiles(t, []string{okPod, head + spec}); s.code != 1 || !s.has("GPW-002", "evil") || !s.has("GPW-004", "evil") {
			t.Errorf("%s: exit %d, findings %+v\n%s", name, s.code, s.report.Findings, s.errOut)
		}
	}
	// No single reading: the file is not read, and the scan says so.
	for name, spec := range map[string]string{
		"repeated key":         "  containers: [{name: c, securityContext: {privileged: true, privileged: false}}]\n",
		"repeated after 1":     "  containers: [{name: c, securityContext: {1: a, \"1\": b, privileged: true}}]\n",
		"own tag on a key":     "  containers: [{name: c, securityContext: {!x privileged: true}}]\n",
		"lone tag on a merge":  "  containers: [{name: c, securityContext: {! <<: {privileged: true}}}]\n",
		"anchored lone tag":    "  containers: [{name: c, securityContext: {&k ! <<: {privileged: true}}}]\n",
		"verbatim tag":         "  hostPID: !<!> true\n  containers: [{name: c}]\n",
		"escaped verbatim tag": "  hostPID: !<%21> true\n  containers: [{name: c}]\n",
		"tag, line separator":  "  hostPID: !\u2028  true\n  containers: [{name: c}]\n",
		"null key":             "  containers: [{name: c, securityContext: {~: a, privileged: true}}]\n",
		"map as key":           "  containers: [{name: c, securityContext: {{a: b}: a, privileged: true}}]\n",
		"late merge":           "  containers: [{name: c, securityContext: {privileged: false, <<: {privileged: true}}}]\n",
		"quoted yes":           "  containers: [{name: c, securityContext: {privileged: \"yes\"}}]\n",
		"other case":           "  containers: [{name: c, securityContext: {privileged: yEs}}]\n",
		"string hostPID":       "  hostPID: \"true\"\n  containers: [{name: c}]\n",
		"string UID":           "  containers: [{name: c, securityContext: {runAsUser: \"0\"}}]\n",
		"securityContext list": "  containers: [{name: c, securityContext: [{privileged: true}]}]\n",
	} {
		if s := scanFiles(t, []string{okPod, head + spec}); s.code != 3 || len(s.report.SkippedInputs) != 1 {
			t.Errorf("%s: exit %d, skipped %+v", name, s.code, s.report.SkippedInputs)
		}
	}
}

func TestListItemsDoNotDisappear(t *testing.T) {
	pod := `{"metadata": {"name": "evil", "namespace": "tenant-a"}, "spec": {"hostPID": true, "containers": [{"name": "c"}]}}`
	full := strings.Replace(pod, "{", `{"apiVersion": "v1", "kind": "Pod", `, 1)
	for name, doc := range map[string]string{
		"typed list":       `{"apiVersion": "v1", "kind": "PodList", "items": [` + pod + `]}`,
		"list by any name": `{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}, "items": [` + full + `]}`,
	} {
		if s := scanFiles(t, []string{okPod, doc}); s.code != 1 || !s.has("GPW-002", "evil") {
			t.Errorf("%s: exit %d, findings %+v", name, s.code, s.report.Findings)
		}
	}
	for name, doc := range map[string]string{
		"string item": `{"apiVersion": "v1", "kind": "List", "items": ["x"]}`,
		"null item":   `{"apiVersion": "v1", "kind": "List", "items": [null]}`,
		"list item":   `{"apiVersion": "v1", "kind": "List", "items": [[` + full + `]]}`,
		"map items":   `{"apiVersion": "v1", "kind": "List", "items": {"a": ` + full + `}}`,
	} {
		if s := scanFiles(t, []string{okPod, doc}); s.code != 3 || len(s.report.SkippedInputs) != 1 {
			t.Errorf("%s: exit %d, skipped %+v", name, s.code, s.report.SkippedInputs)
		}
	}
}

// kubectl cuts a file at every line that starts with ---, also where a YAML
// parser sees a key and a block of text.
func TestPodBehindASeparatorOnlyKubectlSees(t *testing.T) {
	cm := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: x}\n"
	pod := " " + strings.ReplaceAll(strings.TrimSpace(hostPod("tenant-a")), "\n", "\n ") + "\n"
	for _, eol := range []string{"\n", "\r\n"} {
		s := scanFiles(t, []string{okPod, strings.ReplaceAll(cm+"---#x: |\n"+pod, "\n", eol)})
		if s.code != 1 || !s.has("GPW-002", "evil") || !s.has("GPW-004", "evil") {
			t.Errorf("%q: exit %d, findings %+v", eol, s.code, s.report.Findings)
		}
	}
	// kubectl does not read past the end of a document, other tools do.
	if s := scanFiles(t, []string{okPod, cm + "...\n" + hostPod("tenant-a")}); s.code != 3 {
		t.Errorf("object after an end mark: exit %d", s.code)
	}
}

func TestObjectWithoutAKindIsNotClean(t *testing.T) {
	item := "- kind: \"\"\n  apiVersion: \"\"\n  metadata: {name: evil, namespace: tenant-a}\n  spec: {hostPID: true, containers: [{name: c}]}\n"
	if s := scanFiles(t, []string{okPod, "apiVersion: v1\nkind: PodList\nitems:\n" + item}); s.code != 1 || !s.has("GPW-002", "evil") {
		t.Errorf("PodList item with an empty kind: exit %d, findings %+v", s.code, s.report.Findings)
	}
	for name, doc := range map[string]string{
		"List":          "apiVersion: v1\nkind: List\nitems:\n" + item,
		"no kind":       strings.Replace(hostPod("tenant-a"), "kind: Pod\n", "", 1),
		"no apiVersion": strings.Replace(hostPod("tenant-a"), "apiVersion: v1\n", "", 1),
		"other case":    strings.Replace(hostPod("tenant-a"), "kind: Pod\n", "Kind: Pod\n", 1),
	} {
		if s := scanFiles(t, []string{okPod, doc}); s.code != 3 || len(s.report.SkippedInputs) != 1 {
			t.Errorf("%s: exit %d, skipped %+v", name, s.code, s.report.SkippedInputs)
		}
	}
}

const (
	kueueInFiles = "apiVersion: kueue.x-k8s.io/v1beta1\nkind: ClusterQueue\nmetadata: {name: q}\nspec:\n" +
		"  namespaceSelector: {matchLabels: {team: a}}\n  resourceGroups:\n  - coveredResources: [nvidia.com/gpu]\n" +
		"    flavors: [{name: f, resources: [{name: nvidia.com/gpu, nominalQuota: 8}]}]\n" +
		"---\napiVersion: kueue.x-k8s.io/v1beta1\nkind: LocalQueue\nmetadata: {name: lq, namespace: tenant-a}\nspec: {clusterQueue: q}\n" +
		"---\napiVersion: scheduling.volcano.sh/v1beta1\nkind: Queue\nmetadata: {name: v}\n"
	queuedPod = "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a, labels: {team: a}}\n---\n" +
		"apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: tenant-a, labels: {kueue.x-k8s.io/queue-name: lq}}\n" +
		"spec: {schedulerName: volcano, containers: [{name: c, resources: {limits: {nvidia.com/gpu: 1}}}]}\n"
	gpuQuota = "apiVersion: v1\nkind: ResourceQuota\nmetadata: {name: q, namespace: tenant-a}\nspec: {hard: {requests.nvidia.com/gpu: 2}}\n"
)

// Queues in files can add findings and not remove them.
func TestQueuesInFilesExcuseNothing(t *testing.T) {
	if s := scanFiles(t, []string{queuedPod}); !s.has("GPW-045", "tenant-a") {
		t.Fatalf("setup: %+v", s.report.Findings)
	}
	s := scanFiles(t, []string{queuedPod, kueueInFiles})
	if s.code != 1 || !s.has("GPW-045", "tenant-a") || !s.has("GPW-052", "p") {
		t.Errorf("exit %d, findings %+v", s.code, s.report.Findings)
	}
	s = scanFiles(t, []string{queuedPod, kueueInFiles, gpuQuota})
	if s.has("GPW-045", "tenant-a") || s.has("GPW-052", "p") {
		t.Errorf("with a quota: %+v", s.report.Findings)
	}
}

// Nothing of the platform runs under a service account of these two.
func TestGrantToAnEmptySystemNamespace(t *testing.T) {
	for _, ns := range []string{"kube-public", "kube-node-lease"} {
		for _, args := range [][]string{nil, {"--system-namespaces", ns}, {"--platform-namespaces", ns}} {
			if s := scanFiles(t, []string{strings.ReplaceAll(tenantAdmin, "tenant-a", ns)}, args...); s.code != 1 || !s.has("GPW-042", "grant") {
				t.Errorf("%s %v: exit %d, findings %+v", ns, args, s.code, s.report.Findings)
			}
		}
	}
}

func TestByteOrderMarkAfterASeparator(t *testing.T) {
	for _, doc := range []string{okPod + "---\n\ufeff" + hostPod("tenant-a"), "\ufeff" + okPod + "---\r\n\ufeff" + hostPod("tenant-a")} {
		if s := scanFiles(t, []string{doc}); s.code != 1 || !s.has("GPW-004", "evil") {
			t.Errorf("%q: exit %d, findings %+v", doc, s.code, s.report.Findings)
		}
	}
}

func TestMessagesOfAFileScan(t *testing.T) {
	const note = "--system-namespaces"
	if s := scanFiles(t, []string{hostPod("kube-system")}); strings.Count(s.errOut, note) != 1 {
		t.Errorf("findings in kube-system are not explained once: %q", s.errOut)
	}
	if s := scanFiles(t, []string{hostPod("tenant-a")}); strings.Contains(s.errOut, note) {
		t.Errorf("a note without need: %q", s.errOut)
	}
	s := scanFiles(t, []string{okPod, "apiVersion: v1\nkind: Pod\nmetadata: {name: {{ .Values.name }}}\n"})
	if s.code != 3 || !strings.Contains(s.errOut, "template that was not rendered") {
		t.Errorf("template: exit %d, %q", s.code, s.errOut)
	}
	if s := scanFiles(t, nil, "--system-namespaces", "x"); s.code == 0 {
		t.Error("empty folder is clean")
	}
	code, _, errOut := capture(t, func() int {
		return scan([]string{"--slurm-dir", "../../test/fixtures/slurm/good", "--system-namespaces", "x"})
	})
	if code != 2 || !strings.Contains(errOut, note) {
		t.Errorf("with --slurm-dir: exit %d, %q", code, errOut)
	}
}

// A repository holds values files, CI config and patches next to manifests.
// They are counted and do not make the scan incomplete.
func TestFilesThatAreNotObjectsAreIgnored(t *testing.T) {
	docs := []string{okPod}
	for range 7 {
		docs = append(docs, "replicas: 3\nimage: {repository: x}\n")
	}
	s := scanFiles(t, docs)
	if s.code != 0 || len(s.report.SkippedInputs) != 0 {
		t.Errorf("exit %d, skipped %+v", s.code, s.report.SkippedInputs)
	}
	if n := s.report.IgnoredFiles; n == nil || n.Count != 7 || len(n.Examples) != 5 || n.Examples[0] != "b.yaml" {
		t.Errorf("ignoredFiles = %+v", n)
	}
	if !strings.Contains(s.errOut, "in 7 files") || !strings.Contains(s.errOut, "f.yaml and 2 more") {
		t.Errorf("stderr: %q", s.errOut)
	}
	// The rest of such a file is still read.
	s = scanFiles(t, []string{okPod, "replicas: 3\n---\n" + hostPod("tenant-a")})
	if s.code != 1 || !s.has("GPW-002", "evil") || s.report.IgnoredFiles == nil {
		t.Errorf("values and a pod: exit %d, %+v", s.code, s.report)
	}
	if s = scanFiles(t, []string{okPod}); s.report.IgnoredFiles != nil {
		t.Errorf("nothing to ignore: %+v", s.report.IgnoredFiles)
	}
	// Nothing but such files is not a clean scan.
	if s = scanFiles(t, docs[1:]); s.code != 3 {
		t.Errorf("no object at all: exit %d", s.code)
	}
	bare := "metadata: {name: evil, namespace: tenant-a}\nspec: {hostPID: true}\n"
	for _, head := range []string{"kind: Pod\n", "apiVersion: v1\n", "Kind: Pod\nAPIVersion: v1\n", "\"ki\\u200bnd\": Pod\n", "kind: \"\"\n", "kind: 1\napiVersion: 2\n"} {
		if s = scanFiles(t, []string{okPod, head + bare}); s.code != 3 || s.report.IgnoredFiles != nil {
			t.Errorf("%q: exit %d, ignored %+v", head, s.code, s.report.IgnoredFiles)
		}
	}
}

// Files of Helm and Kustomize next to manifests are ignored by name and shape.
func TestToolFilesAreIgnored(t *testing.T) {
	const chart = "apiVersion: v2\nname: web\nversion: 1.0.0\n"
	for _, c := range []struct {
		file, text string
		code       int
	}{
		{"Chart.yaml", chart, 0},
		{"Chart.yaml", hostPod("tenant-a") + "name: web\nversion: 1.0.0\n", 1},
		{"Chart.yaml", chart + "Kind: Pod\n", 3},
		{"Chart.yaml", chart + "spec: {hostPID: true}\n", 3},
		{"pod.yaml", chart, 3},
		{"index.yaml", "apiVersion: v1\nentries: {web: []}\n", 0},
		{"index.yaml", "apiVersion: v1\nentries: {web: []}\nspec: {hostPID: true}\n", 3},
		// Kustomize fills in the field that is missing. An API server has no
		// such kind, so kubectl cannot apply the file.
		{"kustomization.yaml", "kind: Kustomization\nresources: [a.yaml]\n", 0},
		{"kustomization.yml", "kind: Component\nresources: [a.yaml]\n", 0},
		{"kustomization.yaml", "apiVersion: kustomize.config.k8s.io/v1beta1\nresources: [a.yaml]\n", 0},
		{"kustomization.yaml", "kind: Kustomization\nspec: {hostPID: true}\n", 3},
		{"kustomization.yaml", "kind: Pod\nmetadata: {name: a}\n", 3},
		{"other.yaml", "kind: Kustomization\nresources: [a.yaml]\n", 3},
	} {
		dir := t.TempDir()
		writeFile(t, dir, "ok.yaml", okPod)
		writeFile(t, dir, c.file, c.text)
		code, _, _ := capture(t, func() int { return scan([]string{"--dir", dir}) })
		if code != c.code {
			t.Errorf("%s %q: exit %d, want %d", c.file, c.text, code, c.code)
		}
	}
}

// A JSON patch changes what Kustomize applies, so a scan that leaves it out is
// not complete.
func TestJSONPatchIsNotIgnored(t *testing.T) {
	for _, patch := range []string{"- op: add\n  path: /spec/hostPID\n  value: true\n", `[{"op": "add", "path": "/spec/hostPID", "value": true}]`} {
		s := scanFiles(t, []string{okPod, patch})
		if s.code != 3 || s.report.IgnoredFiles != nil || !strings.Contains(s.errOut, "JSON patch") {
			t.Errorf("%q: exit %d, %q", patch, s.code, s.errOut)
		}
	}
}

// Names come from whoever wrote the files. One with a line end could start a
// workflow command in a CI log.
func TestNamesCannotForgeLines(t *testing.T) {
	const evil = "x\n::error::forged\x1b[31m\u202e##vso[x]##[error]##teamcity[x]"
	dir := t.TempDir()
	writeFile(t, dir, "ok.yaml", okPod)
	writeFile(t, dir, evil+"-values.yaml", "replicas: 1\n")
	writeFile(t, dir, evil+"-bad.yaml", "a: [\n")
	writeFile(t, dir, "pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: \"x\\n::error::forged\\e[31m\\u202e##VSO[x]##[error]##teamcity[x]\"\n  namespace: \"n\\n::error::forged\"\n"+
		"spec:\n  hostPID: true\n  containers: [{name: \"c\\n::error::forged\", securityContext: {privileged: true}}]\n")
	for _, args := range [][]string{{"--dir", dir}, {"--dir", dir, "--system-namespaces", "n*"}} {
		_, out, errOut := capture(t, func() int { return scan(args) })
		for name, text := range map[string]string{"stdout": out, "stderr": errOut} {
			if !strings.Contains(text, "::error::") {
				t.Errorf("%v: %s does not name the input: %q", args, name, text)
			}
			if strings.Contains(text, "\n::error::") || strings.ContainsAny(text, "\x1b\u202e") || strings.Contains(text, "##") {
				t.Errorf("%v: %s passes a name through: %q", args, name, text)
			}
		}
	}
}
