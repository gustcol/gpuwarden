// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fakeCluster answers `get <kind> ...` calls from a table. A value starting
// with "ERR:" makes the call fail with that text on stderr.
type fakeCluster struct {
	answers map[string]string
	calls   [][]string
}

func (f *fakeCluster) run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) >= 2 && args[0] == "get" && args[1] == "--raw=/version" {
		if a, ok := f.answers["version"]; ok && strings.HasPrefix(a, "ERR:") {
			return nil, []byte(a[4:]), errors.New("exit status 1")
		}
		return []byte(`{"major":"1","minor":"31","gitVersion":"v1.31.2"}`), nil, nil
	}
	if len(args) >= 2 && args[0] == "get" && args[1] == "--raw=/apis/security.openshift.io" {
		if a, ok := f.answers["openshift"]; ok && strings.HasPrefix(a, "ERR:") {
			return nil, []byte(a[4:]), errors.New("exit status 1")
		}
		if f.answers["openshift"] == "yes" {
			return []byte(`{"kind":"APIGroup"}`), nil, nil
		}
		return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), errors.New("exit status 1")
	}
	if len(args) < 2 || args[0] != "get" {
		return nil, []byte("unexpected call"), errors.New("exit status 1")
	}
	// Key: the resource, plus "/<name>" when a single object is requested.
	key := args[1]
	if len(args) > 2 && !strings.HasPrefix(args[2], "-") {
		key += "/" + args[2]
	}
	a, ok := f.answers[key]
	// "<key>@all" answers a cluster-wide read, "<key>" the others.
	if wide, has := f.answers[key+"@all"]; has && strings.Contains(strings.Join(args, " "), "--all-namespaces") {
		a, ok = wide, true
	}
	if !ok {
		a = `{"kind":"List","items":[]}`
	}
	if strings.HasPrefix(a, "ERR:") {
		return nil, []byte(a[4:]), errors.New("exit status 1")
	}
	return []byte(a), nil, nil
}

func (f *fakeCluster) has(sub string) bool {
	for _, c := range f.calls {
		if strings.Contains(strings.Join(c, " "), sub) {
			return true
		}
	}
	return false
}

func live(t *testing.T, f *fakeCluster, ns string) (*Result, string, error) {
	t.Helper()
	var warn strings.Builder
	res, err := Live(Options{CLI: "kubectl", Namespace: ns, Run: f.run, Warn: &warn})
	return res, warn.String(), err
}

const podList = `{"kind":"List","items":[
 {"kind":"Pod","metadata":{"name":"run","namespace":"t"},"status":{"phase":"Running"}},
 {"kind":"Pod","metadata":{"name":"done","namespace":"t"},"status":{"phase":"Succeeded"}},
 {"kind":"Pod","metadata":{"name":"dead","namespace":"t"},"status":{"phase":"Failed"}},
 {"kind":"Pod","metadata":{"name":"new","namespace":"t"}}]}`

func TestLiveSkipsFinishedPods(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{"pods": podList}}
	res, _, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range res.Resources {
		names = append(names, r.Name())
	}
	if strings.Join(names, ",") != "run,new" {
		t.Fatalf("got %v", names)
	}
}

func TestLiveAsksForEachKindSeparatelyWithTimeout(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{}}
	if _, _, err := live(t, f, ""); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"pods", "namespaces", "networkpolicies", "resourcequotas",
		"deployments", "statefulsets", "daemonsets", "jobs", "cronjobs", "deploymentconfigs",
		"replicasets", "replicationcontrollers",
		"serviceaccounts", "roles", "rolebindings", "clusterroles", "clusterrolebindings", "securitycontextconstraints.security.openshift.io"} {
		if !f.has("get " + kind + " ") {
			t.Errorf("no separate get for %s", kind)
		}
	}
	for _, c := range f.calls {
		if c[1] == "get" && !contains(c, "--request-timeout=60s") && !contains(c, "--raw=/version") {
			t.Errorf("missing --request-timeout: %v", c)
		}
		if strings.Contains(c[2], ",") {
			t.Errorf("combined get: %v", c)
		}
	}
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func TestForbiddenNetworkPoliciesAreWarnedAndMarkedNotCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"networkpolicies": `ERR:Error from server (Forbidden): networkpolicies is forbidden`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected["NetworkPolicy"] || res.NotCollected["ResourceQuota"] {
		t.Fatalf("NotCollected = %v", res.NotCollected)
	}
	if !strings.Contains(warn, "networkpolicies") {
		t.Errorf("warning should name the kind: %q", warn)
	}
}

func TestForbiddenPodsIsAnErrorNamingTheKind(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{"pods": `ERR:Error from server (Forbidden): pods is forbidden`}}
	_, _, err := live(t, f, "")
	if err == nil || !strings.Contains(err.Error(), "pods") {
		t.Fatalf("want an error naming pods, got %v", err)
	}
}

// `get projects` lists only what this login can see, so it must not pass for
// the list of namespaces.
func TestNamespacesForbiddenFallsBackToProjects(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces": `ERR:Error from server (Forbidden): namespaces is forbidden`,
		"projects": `{"kind":"List","items":[{"apiVersion":"project.openshift.io/v1","kind":"Project",
		  "metadata":{"name":"mine","labels":{"a":"b"}}}]}`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	if res.NotCollected["Namespace"] || !res.PartlyRead["Namespace"] {
		t.Fatalf("want Namespace read in part: %v %v", res.NotCollected, res.PartlyRead)
	}
	if !strings.Contains(warn, "list on namespaces") {
		t.Errorf("the warning must name the missing permission: %q", warn)
	}
	// A finding must be the same whichever API the namespace came from.
	if len(res.Resources) != 1 || res.Resources[0].Kind() != "Namespace" || res.Resources[0].APIVersion() != "v1" ||
		res.Resources[0].Name() != "mine" {
		t.Fatalf("want the project as a Namespace: %v", res.Resources)
	}
}

// With --namespace the one namespace asked for is all there is to read.
func TestOneProjectIsTheWholeNamespaceScope(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/mine": `ERR:Error from server (Forbidden): namespaces is forbidden`,
		"projects/mine":   `{"apiVersion":"project.openshift.io/v1","kind":"Project","metadata":{"name":"mine"}}`,
	}}
	res, warn, err := live(t, f, "mine")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.PartlyRead) != 0 || len(res.NotCollected) != 0 || warn != "" || res.Resources[0].Kind() != "Namespace" {
		t.Fatalf("partly=%v notCollected=%v warn=%q", res.PartlyRead, res.NotCollected, warn)
	}
}

func TestNeitherNamespacesNorProjectsMarksNamespaceNotCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces": `ERR:Error from server (Forbidden): namespaces is forbidden`,
		"projects":   `ERR:error: the server doesn't have a resource type "projects"`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.NotCollected["Namespace"] {
		t.Fatal("Namespace should be marked not collected")
	}
	if !strings.Contains(warn, "namespaces") {
		t.Errorf("warning should name namespaces: %q", warn)
	}
}

func TestNamespaceFlagScopesTheGets(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/tenant-a": `{"kind":"Namespace","metadata":{"name":"tenant-a"}}`,
	}}
	res, _, err := live(t, f, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	// ConfigMaps, the key broker objects and KubeVirt's are read everywhere:
	// the device plugin config, the broker and KubeVirt live outside the
	// tenant namespace.
	// Everything else stays scoped.
	for _, c := range f.calls {
		line := strings.Join(c, " ")
		if strings.Contains(line, "--all-namespaces") && !strings.Contains(line, "get configmaps ") &&
			!strings.Contains(line, "get kbsconfigs.") && !strings.Contains(line, "get kubevirts.") && !strings.Contains(line, "get trusteeconfigs.") {
			t.Errorf("--all-namespaces used with a namespace set: %s", line)
		}
	}
	if !f.has("get pods -n tenant-a ") {
		t.Errorf("pods not scoped with -n: %v", f.calls)
	}
	if !f.has("get kbsconfigs.confidentialcontainers.org --all-namespaces") ||
		!f.has("get trusteeconfigs.confidentialcontainers.org --all-namespaces") {
		t.Errorf("key broker objects not read everywhere: %v", f.calls)
	}
	if !f.has("get namespaces tenant-a") {
		t.Errorf("namespace not fetched by name: %v", f.calls)
	}
	if len(res.Resources) != 1 || res.Resources[0].Kind() != "Namespace" {
		t.Fatalf("got %+v", res.Resources)
	}
}

func TestMissingNamespaceIsAnError(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/nope": `ERR:Error from server (NotFound): namespaces "nope" not found`,
	}}
	_, _, err := live(t, f, "nope")
	if err == nil || !strings.Contains(err.Error(), `namespace "nope" not found`) {
		t.Fatalf("got %v", err)
	}
}

func TestMissingDeploymentConfigsAPIIsSilent(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"deploymentconfigs": `ERR:error: the server doesn't have a resource type "deploymentconfigs"`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	if warn != "" || len(res.NotCollected) != 0 {
		t.Fatalf("expected silence, warn=%q notCollected=%v", warn, res.NotCollected)
	}
}

func TestForbiddenWorkloadKindWarnsButContinues(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"cronjobs": `ERR:Error from server (Forbidden): cronjobs is forbidden`,
	}}
	_, warn, err := live(t, f, "")
	if err != nil || !strings.Contains(warn, "cronjobs") {
		t.Fatalf("err=%v warn=%q", err, warn)
	}
}

func TestPrecheckGivesClearError(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{"version": "ERR:Unable to connect to the server"}}
	err := Precheck(Options{CLI: "kubectl", Run: f.run})
	if err == nil || !strings.Contains(err.Error(), "kubectl") || !strings.Contains(err.Error(), "Unable to connect") {
		t.Fatalf("got %v", err)
	}
}

func lookOnly(names ...string) func(string) (string, error) {
	return func(n string) (string, error) {
		for _, x := range names {
			if x == n {
				return "/bin/" + n, nil
			}
		}
		return "", exec.ErrNotFound
	}
}

func TestResolveCLIAutoDetectWorksWithEitherBinary(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{}}
	for _, only := range []string{"oc", "kubectl"} {
		got, err := ResolveCLI("", lookOnly(only), f.run)
		if err != nil || got != only {
			t.Errorf("only %s installed: got %q, %v", only, got, err)
		}
	}
	if _, err := ResolveCLI("", lookOnly(), f.run); err == nil {
		t.Error("expected an error when neither CLI is installed")
	}
}

func TestResolveCLIFallsBackWhenFirstCannotReachCluster(t *testing.T) {
	run := func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		if name == "oc" {
			return nil, []byte("Unable to connect"), errors.New("exit status 1")
		}
		return []byte("{}"), nil, nil
	}
	got, err := ResolveCLI("", lookOnly("oc", "kubectl"), run)
	if err != nil || got != "kubectl" {
		t.Fatalf("got %q, %v", got, err)
	}
	_, err = ResolveCLI("oc", lookOnly("oc", "kubectl"), run)
	if err == nil || !strings.Contains(err.Error(), "oc") {
		t.Fatalf("explicit oc should fail clearly, got %v", err)
	}
}

func TestExecRunnerHonorsTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := execRunner(ctx, "sleep", "5")
	if err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("sleep was not cut short: %v after %v", err, time.Since(start))
	}
}

func TestOwnerKindsAreContextOnlyAndScaledDownOnesDropped(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"replicasets": `{"kind":"List","items":[
		  {"kind":"ReplicaSet","metadata":{"name":"live"},"spec":{"replicas":2}},
		  {"kind":"ReplicaSet","metadata":{"name":"old"},"spec":{"replicas":0}}]}`,
		"replicationcontrollers": `ERR:Error from server (Forbidden): replicationcontrollers is forbidden`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range res.Resources {
		got = append(got, r.Name())
	}
	if strings.Join(got, ",") != "live" {
		t.Fatalf("got %v", got)
	}
	if !res.NotCollected["ReplicationController"] {
		t.Fatalf("the rules read its templates, so a refused list is a gap: %v", res.NotCollected)
	}
	if !strings.Contains(warn, "replicationcontrollers") || !strings.Contains(warn, "not be merged") {
		t.Fatalf("warning: %q", warn)
	}
}

func TestLiveDetectsOpenShiftByItsAPI(t *testing.T) {
	res, _, err := live(t, &fakeCluster{answers: map[string]string{"openshift": "yes"}}, "")
	if err != nil || !res.OpenShift {
		t.Fatalf("openshift API present: got %v, %v", res, err)
	}
	res, _, err = live(t, &fakeCluster{answers: map[string]string{}}, "")
	if err != nil || res.OpenShift {
		t.Fatalf("no openshift API: got %v, %v", res, err)
	}
}

func TestRBACKindsAreScopedCorrectly(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"namespaces/tenant-a": `{"kind":"Namespace","metadata":{"name":"tenant-a"}}`,
	}}
	if _, _, err := live(t, f, "tenant-a"); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls {
		line := strings.Join(c, " ")
		switch {
		case strings.Contains(line, "get rolebindings") && !strings.Contains(line, "-n tenant-a"):
			t.Errorf("rolebindings must be scoped: %s", line)
		case strings.Contains(line, "get clusterrolebindings") && strings.Contains(line, "-n "):
			t.Errorf("cluster-scoped kinds take no -n: %s", line)
		}
	}
}

func TestForbiddenRBACAndSCCKindsAreNotFatalAndNamedNotCollected(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"clusterrolebindings":                              `ERR:Error from server (Forbidden): clusterrolebindings is forbidden`,
		"securitycontextconstraints.security.openshift.io": `ERR:Error from server (Forbidden): securitycontextconstraints is forbidden`,
		"roles": `ERR:Error from server (Forbidden): roles is forbidden`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"ClusterRoleBinding", "SecurityContextConstraints", "Role"} {
		if !res.NotCollected[kind] {
			t.Errorf("%s should be not collected: %v", kind, res.NotCollected)
		}
	}
	if res.NotCollected["RoleBinding"] || !strings.Contains(warn, "clusterrolebindings") {
		t.Errorf("notCollected=%v warn=%q", res.NotCollected, warn)
	}
}

func TestMissingSCCAPIIsSilent(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"securitycontextconstraints.security.openshift.io": `ERR:error: the server doesn't have a resource type "securitycontextconstraints"`,
	}}
	res, warn, err := live(t, f, "")
	if err != nil || warn != "" || res.NotCollected["SecurityContextConstraints"] {
		t.Fatalf("err=%v warn=%q notCollected=%v", err, warn, res.NotCollected)
	}
}

func TestLiveRecordsServerVersion(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{}}
	res, _, err := live(t, f, "")
	if err != nil || res.ServerVersion != "v1.31.2" {
		t.Fatalf("err=%v version=%q", err, res.ServerVersion)
	}
	// A failing version call must not stop the scan.
	f = &fakeCluster{answers: map[string]string{"version": "ERR:forbidden"}}
	res, _, err = live(t, f, "")
	if err != nil || res.ServerVersion != "" {
		t.Fatalf("err=%v version=%q", err, res.ServerVersion)
	}
}

// On OpenShift the SCC list must not come back empty without a word: while
// the openshift-apiserver starts, the read can look like an absent API.
func TestOpenShiftWithoutSCCsIsIncomplete(t *testing.T) {
	cases := map[string]string{
		"API looks absent": "ERR:the server could not find the requested resource",
		"empty list":       `{"kind":"List","items":[]}`,
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeCluster{answers: map[string]string{
				"openshift": "yes",
				"securitycontextconstraints.security.openshift.io": answer,
			}}
			res, warn, err := live(t, f, "")
			if err != nil {
				t.Fatal(err)
			}
			if !res.NotCollected["SecurityContextConstraints"] || !strings.Contains(warn, "no SecurityContextConstraints") {
				t.Fatalf("SCCs not marked as not collected: %v, warn %q", res.NotCollected, warn)
			}
		})
	}
	// A plain Kubernetes cluster has no SCCs and that is fine.
	res, _, err := live(t, &fakeCluster{answers: map[string]string{}}, "")
	if err != nil || res.NotCollected["SecurityContextConstraints"] {
		t.Fatalf("kubernetes: %v %v", res.NotCollected, err)
	}
	// With SCCs present nothing is said.
	f := &fakeCluster{answers: map[string]string{
		"openshift": "yes",
		"securitycontextconstraints.security.openshift.io": `{"kind":"List","items":[{"apiVersion":"security.openshift.io/v1","kind":"SecurityContextConstraints","metadata":{"name":"restricted-v2"}}]}`,
	}}
	if res, _, err := live(t, f, ""); err != nil || res.NotCollected["SecurityContextConstraints"] {
		t.Fatalf("with SCCs: %v %v", res.NotCollected, err)
	}
}

func TestLiveReducesReferencedConfigMaps(t *testing.T) {
	f := &fakeCluster{answers: map[string]string{
		"pods": `{"kind":"List","items":[{"kind":"Pod","metadata":{"name":"a","namespace":"t"},"spec":{"containers":[{"name":"c","envFrom":[{"configMapRef":{"name":"x"}}]}]}}]}`,
		"configmaps": `{"kind":"List","items":[
 {"kind":"ConfigMap","metadata":{"name":"x","namespace":"t"},"data":{"NVIDIA_VISIBLE_DEVICES":"GPU-secret","password":"hunter2"}},
 {"kind":"ConfigMap","metadata":{"name":"unused","namespace":"t"},"data":{"NVIDIA_VISIBLE_DEVICES":"all"}}]}`,
	}}
	res, _, err := live(t, f, "")
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, r := range res.Resources {
		if r.Kind() == "ConfigMap" {
			kept = append(kept, fmt.Sprint(r))
		}
	}
	if len(kept) != 1 || !strings.Contains(kept[0], "NVIDIA_VISIBLE_DEVICES:all") || strings.Contains(kept[0], "hunter2") || strings.Contains(kept[0], "secret") {
		t.Errorf("kept = %v", kept)
	}
}
