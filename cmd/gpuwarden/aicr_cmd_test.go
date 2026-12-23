// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

// These tests run the validator the way the Job does: the test binary is the
// container entrypoint, and a second copy of it on PATH plays kubectl, serving
// manifest files. No cluster is involved.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
)

const fakeServer = "https://192.0.2.7:6443"

func TestMain(m *testing.M) {
	switch {
	case os.Getenv("GPUWARDEN_TEST_AS_COMMAND") == "1": // see embedding_test.go
		os.Exit(run(os.Args[1:]))
	case filepath.Base(os.Args[0]) == "kubectl":
		os.Exit(aicrFakeKubectl(os.Args[1:]))
	case os.Getenv("FAKE_ENTRYPOINT") == "1":
		if p := os.Getenv("FAKE_TERMLOG"); p != "" {
			aicrTerminationLog = p
		}
		if len(os.Args) > 1 && os.Args[1] == aicrScanCommand {
			switch os.Getenv("FAKE_CHILD") {
			case "panic":
				panic("boom in zz-object")
			case "exit0":
				os.Exit(0)
			}
		}
		os.Exit(run(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func aicrFakeKubectl(args []string) int {
	fail := func(msg string) int {
		fmt.Fprintln(os.Stderr, msg)
		return 1
	}
	if os.Getenv("AICR_RESULT_NONCE") != "" {
		return fail("the nonce reached kubectl")
	}
	if os.Getenv("FAKE_DOWN") != "" {
		return fail("Unable to connect to the server " + fakeServer)
	}
	if len(args) < 2 || args[0] != "get" {
		return fail("unexpected command")
	}
	switch {
	case args[1] == "--raw=/version":
		fmt.Println(`{"gitVersion":"v1.35.0"}`)
		return 0
	case strings.HasPrefix(args[1], "--raw="):
		if msg := os.Getenv("FAKE_DISCOVERY"); msg != "" {
			return fail(msg)
		}
		return fail("Error from server (NotFound)")
	}
	plural, _, _ := strings.Cut(args[1], ".")
	if plural == os.Getenv("FAKE_FORBID") {
		return fail("Error from server (Forbidden): user at " + fakeServer)
	}
	if plural == os.Getenv("FAKE_HANG") {
		time.Sleep(time.Minute)
	}
	items := []model.Resource{}
	for _, dir := range filepath.SplitList(os.Getenv("FAKE_DIRS")) {
		dr, err := collect.ScanDir(dir)
		if err != nil {
			return fail(err.Error())
		}
		for _, r := range dr.Resources {
			k := strings.ToLower(r.Kind())
			if plural == k+"s" || plural == k+"es" || plural == strings.TrimSuffix(k, "y")+"ies" || plural == k {
				items = append(items, r)
			}
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{"apiVersion": "v1", "kind": "List", "items": items}); err != nil {
		return fail(err.Error())
	}
	return 0
}

type validatorRun struct {
	code      int
	out, term string
}

// startValidator prepares the "container" without starting it.
func startValidator(t *testing.T, args []string, env ...string) (*exec.Cmd, func(error) validatorRun) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Symlink(self, filepath.Join(bin, "kubectl")); err != nil {
		t.Fatal(err)
	}
	term := filepath.Join(t.TempDir(), "termination-log")
	cmd := exec.Command(self, args...)
	cmd.Env = append([]string{
		// A race build sleeps a second at every exit, and each kubectl call is
		// a process.
		"GORACE=atexit_sleep_ms=0",
		"PATH=" + bin, "FAKE_ENTRYPOINT=1", "FAKE_TERMLOG=" + term,
		"AICR_VALIDATOR_NAME=gpuwarden-tenant-isolation", "AICR_NAMESPACE=aicr-validation",
		"AICR_RUN_ID=zz-run", "AICR_CHECK_TIMEOUT=2m0s", "AICR_RESULT_NONCE=zz-nonce",
	}, env...)
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	return cmd, func(err error) validatorRun {
		r := validatorRun{out: out.String()}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			r.code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if errOut.Len() > 0 {
			t.Errorf("stderr becomes evidence and must be empty, got: %s", errOut.String())
		}
		b, _ := os.ReadFile(term)
		r.term = string(b)
		return r
	}
}

func runValidator(t *testing.T, args []string, env ...string) validatorRun {
	t.Helper()
	cmd, done := startValidator(t, args, env...)
	return done(cmd.Run())
}

func manifests(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "objects.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const tenantObjects = `
apiVersion: v1
kind: Namespace
metadata: {name: zz-tenant}
---
apiVersion: v1
kind: Pod
metadata: {name: zz-pod, namespace: zz-tenant}
spec:
  nodeName: zz-node
  containers:
    - name: zz-container
      image: zz.example.com/zz-image:1
      securityContext: {privileged: true}
`

// A tenant with nothing to report.
const cleanTenant = `
apiVersion: v1
kind: Namespace
metadata: {name: zz-clean, labels: {pod-security.kubernetes.io/enforce: restricted}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: zz-deny, namespace: zz-clean}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
---
apiVersion: v1
kind: ResourceQuota
metadata: {name: zz-quota, namespace: zz-clean}
spec: {hard: {pods: "10"}}
`

// What AI Cluster Runtime v1.5.0 creates for a run: the namespace with its
// labels only (pkg/validator/validator.go, ensureNamespace), the grant, and a
// validator Job and pod with no securityContext (pkg/validator/v1/job_plan.go).
const runObjects = `
apiVersion: v1
kind: Namespace
metadata:
  name: aicr-validation
  labels: {app.kubernetes.io/name: aicr, app.kubernetes.io/component: validation, app.kubernetes.io/managed-by: aicr}
---
apiVersion: batch/v1
kind: Job
metadata: {name: aicr-check, namespace: aicr-validation}
spec:
  template:
    spec:
      serviceAccountName: aicr-validator-zz-run
      restartPolicy: Never
      tolerations: [{operator: Exists}]
      containers: [{name: validator, image: "ghcr.io/nvidia/aicr-validators/conformance:v1.5.0"}]
---
apiVersion: v1
kind: Pod
metadata: {name: aicr-check-zz, namespace: aicr-validation}
spec:
  serviceAccountName: aicr-validator-zz-run
  restartPolicy: Never
  tolerations: [{operator: Exists}]
  containers: [{name: validator, image: "ghcr.io/nvidia/aicr-validators/conformance:v1.5.0"}]
status: {phase: Running}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: aicr-validator-zz-run, namespace: aicr-validation}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: cluster-admin}
rules: [{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: aicr-validator-zz-run}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: aicr-validator-zz-run, namespace: aicr-validation}]
`

func TestAICRContract(t *testing.T) {
	good, bad := "../../test/fixtures/good", "../../test/fixtures/bad"
	aicr := []string{"aicr"}
	cases := []struct {
		name string
		args []string
		env  []string
		code int
		want string
	}{
		{"clean cluster passes", aicr, []string{"FAKE_DIRS=" + good}, 0, "result: passed"},
		{"findings fail", aicr, []string{"FAKE_DIRS=" + bad}, 1, "result: failed"},
		{"one unreadable kind is not a pass", aicr, []string{"FAKE_DIRS=" + good, "FAKE_FORBID=networkpolicies"}, 3, "input not readable"},
		{"unreadable pods", aicr, []string{"FAKE_DIRS=" + good, "FAKE_FORBID=pods"}, 3, "could not be read"},
		{"no API server", aicr, []string{"FAKE_DOWN=1"}, 3, "cannot reach the API server"},
		{"no objects at all", aicr, nil, 3, "returned no objects"},
		{"tenant pattern matching nothing", []string{"aicr", "--tenant-namespaces=nobody-*"}, []string{"FAKE_DIRS=" + good}, 3, "matches no tenant namespace"},
		{"bad flag", []string{"aicr", "--no-such-flag"}, nil, 3, "not valid"},
		{"help is not a pass", []string{"aicr", "-h"}, nil, 3, "not valid"},
		{"stray argument", []string{"aicr", "x", "--fail-on=low"}, nil, 3, "flags only"},
		{"unknown severity", []string{"aicr", "--fail-on=severe"}, nil, 3, "severity"},
		{"unknown profile", []string{"aicr", "--profile=x"}, nil, 3, "profile"},
		{"version is not a pass", []string{"version"}, nil, 3, "must start with aicr"},
		{"typo is not a skip", []string{"aicrr"}, nil, 3, "must start with aicr"},
		{"no arguments", nil, nil, 3, "must start with aicr"},
		{"a panic is not a skip", aicr, []string{"FAKE_CHILD=panic"}, 4, "crashed"},
		{"exit 0 without a verdict", aicr, []string{"FAKE_CHILD=exit0"}, 4, "crashed"},
		{"out of time", aicr, []string{"FAKE_DIRS=" + good, "FAKE_HANG=pods", "AICR_CHECK_TIMEOUT=3s"}, 3, "time limit"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runValidator(t, c.args, c.env...)
			if r.code != c.code || !strings.Contains(r.out, c.want) {
				t.Fatalf("exit %d, want %d with %q. Output:\n%s", r.code, c.code, c.want, r.out)
			}
			if (r.term != "") != (c.code != 0) {
				t.Errorf("termination message for exit %d: %q", c.code, r.term)
			}
			for _, secret := range []string{"zz-", fakeServer} {
				if strings.Contains(r.out+r.term, secret) {
					t.Errorf("output holds %q:\n%s", secret, r.out)
				}
			}
		})
	}
}

func TestAICRInterrupted(t *testing.T) {
	cmd, done := startValidator(t, []string{"aicr"}, "FAKE_DIRS=../../test/fixtures/good", "FAKE_HANG=pods")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second) // long enough for the signal handler
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	r := done(cmd.Wait())
	if r.code != 3 || !strings.Contains(r.out, "interrupted") {
		t.Fatalf("exit %d, want 3. Output:\n%s", r.code, r.out)
	}
}

func TestAICREvidence(t *testing.T) {
	dirs := "FAKE_DIRS=" + manifests(t, tenantObjects) + string(os.PathListSeparator) + manifests(t, runObjects)
	r := runValidator(t, []string{"aicr", "--platform-namespaces=zz-platform"}, dirs)
	if r.code != 1 {
		t.Fatalf("exit %d, want 1. Output:\n%s", r.code, r.out)
	}
	for _, want := range []string{
		"gpuwarden " + version, "platform: kubernetes", "1 platform namespaces declared", "1 tenant namespaces",
		"rules: ", "  run: GPW-", "findings: critical=", "not run: active isolation probes",
	} {
		if !strings.Contains(r.out, want) {
			t.Errorf("evidence lacks %q:\n%s", want, r.out)
		}
	}
	if strings.Contains(r.out, "zz-") {
		t.Errorf("evidence names an object:\n%s", r.out)
	}
	lines := strings.Split(r.out, "\n")
	if len(lines) > 300 {
		t.Errorf("%d lines of evidence", len(lines))
	}
	for _, l := range lines {
		if len(l) > 512 || strings.HasPrefix(l, "##AICR-") {
			t.Errorf("AI Cluster Runtime would cut or parse this line: %q", l)
		}
	}
}

const leftoverGrant = `
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: aicr-validator-zz-old}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: aicr-validator-zz-old, namespace: aicr-validation}]
`

const privilegedRunPod = `
apiVersion: v1
kind: Pod
metadata: {name: zz-priv, namespace: aicr-validation}
spec:
  containers: [{name: c, image: zz, securityContext: {privileged: true}}]
`

const kubeSystemPod = `
apiVersion: v1
kind: Namespace
metadata: {name: kube-system}
---
apiVersion: v1
kind: Pod
metadata: {name: zz-proxy, namespace: kube-system}
spec:
  hostNetwork: true
  containers: [{name: c, image: zz, securityContext: {privileged: true}}]
`

func fakeDirs(dirs ...string) string {
	return "FAKE_DIRS=" + strings.Join(dirs, string(os.PathListSeparator))
}

func TestAICRClusterCases(t *testing.T) {
	clean, run := manifests(t, cleanTenant), manifests(t, runObjects)
	unavailable := "Error from server (ServiceUnavailable): try again"
	cases := []struct {
		name      string
		args, env []string
		code      int
		want      []string
	}{
		{"an ordinary cluster passes during a run", nil,
			[]string{fakeDirs(clean, run, manifests(t, kubeSystemPod))}, 0,
			[]string{"1 tenant namespaces", "aicr-validation namespace, not counted: GPW-010 GPW-011 GPW-022\n",
				"GPW-012 medium x2", "result: passed"}},
		{"a grant left by an earlier run fails", nil,
			[]string{fakeDirs(clean, run, manifests(t, leftoverGrant))}, 1, []string{"  GPW-042 critical"}},
		{"a grant left by an earlier run fails with tenant patterns", []string{"--tenant-namespaces=zz-*"},
			[]string{fakeDirs(clean, run, manifests(t, leftoverGrant))}, 1,
			[]string{"  GPW-042 critical", "1 tenant namespaces"}},
		{"a privileged pod in the run namespace fails", nil,
			[]string{fakeDirs(clean, run, manifests(t, privilegedRunPod))}, 1, []string{"  GPW-004 critical"}},
		{"OpenShift or not is unknown", nil,
			[]string{fakeDirs(clean, run), "FAKE_DISCOVERY=" + unavailable}, 3, []string{"platform: unknown"}},
		{"no tenant namespace", nil,
			[]string{fakeDirs(run, manifests(t, kubeSystemPod))}, 3, []string{"no tenant namespace"}},
		{"every tenant declared platform", []string{"--platform-namespaces=zz-clean"},
			[]string{fakeDirs(clean, run)}, 3, []string{"no tenant namespace"}},
		{"one pattern of two matches nothing", []string{"--tenant-namespaces=zz-clean,taem-*"},
			[]string{fakeDirs(clean, run)}, 3, []string{`"taem-*" matches no`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runValidator(t, append([]string{"aicr"}, c.args...), c.env...)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d. Output:\n%s", r.code, c.code, r.out)
			}
			for _, want := range c.want {
				if !strings.Contains(r.out, want) {
					t.Errorf("output lacks %q:\n%s", want, r.out)
				}
			}
		})
	}
}

// The run's own cluster-admin binding must not fail every run, and a binding
// left behind by another run must still be reported.
func TestWithoutRunGrant(t *testing.T) {
	dr, err := collect.ScanDir(manifests(t, runObjects))
	if err != nil {
		t.Fatal(err)
	}
	names := func(ns, id string) []string {
		var out []string
		for _, r := range withoutRunGrant(dr.Resources, ns, id) {
			out = append(out, r.Kind())
		}
		slices.Sort(out)
		return out
	}
	if got := names("aicr-validation", "zz-run"); !slices.Equal(got, []string{"ClusterRole", "Job", "Namespace", "Pod"}) {
		t.Errorf("own run: %v", got)
	}
	for _, c := range [][2]string{{"aicr-validation", "other-run"}, {"other-namespace", "zz-run"}, {"", ""}} {
		if got := names(c[0], c[1]); len(got) != 6 {
			t.Errorf("%v must keep everything, got %v", c, got)
		}
	}
}

func TestAICRCatalogExample(t *testing.T) {
	data, err := os.ReadFile("../../deploy/aicr/validators/catalog.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		APIVersion string `yaml:"apiVersion"`
		Kind       string `yaml:"kind"`
		Validators []struct {
			Name, Phase, Image string
			Timeout            time.Duration
			Args               []string
			Resources          struct{ CPU, Memory string }
		} `yaml:"validators"`
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	if c.APIVersion != "validator.nvidia.com/v1alpha1" || c.Kind != "ValidatorCatalog" || len(c.Validators) != 1 {
		t.Fatalf("catalog header: %+v", c)
	}
	v := c.Validators[0]
	if v.Name == "" || v.Phase != "conformance" || v.Timeout <= 0 || len(v.Args) == 0 || v.Args[0] != "aicr" {
		t.Fatalf("entry: %+v", v)
	}
	if strings.HasSuffix(v.Image, ":latest") {
		t.Errorf("AI Cluster Runtime rewrites :latest to its own version: %s", v.Image)
	}
	if v.Resources.CPU == "" || v.Resources.Memory == "" {
		t.Errorf("AI Cluster Runtime wants cpu and memory together: %+v", v.Resources)
	}
	if _, err := parseAICRArgs(v.Args[1:]); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat("../../deploy/aicr/registry.yaml"); err != nil {
		t.Error("--data needs registry.yaml:", err)
	}
}
