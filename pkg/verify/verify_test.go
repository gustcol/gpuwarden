// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

type call struct {
	name  string
	args  []string
	stdin []byte
}

func (c call) line() string { return c.name + " " + strings.Join(c.args, " ") }

// fake stands in for oc and kubectl. It never talks to anything.
type fake struct {
	calls      []call
	openshift  bool
	missingNS  map[string]bool
	missingRC  bool
	rbExists   bool
	nodesJSON  string
	podStatus  func(ns, pod string) string // "Phase/Ready"
	logs       func(ns, pod string) string
	applyErr   error
	podList    string // JSON of "get pods -A"
	podListErr error
	// netpols is the JSON of "get networkpolicies".
	netpols string
	// podListLater, when set, answers once the client ran.
	podListLater string
	applied      []map[string]any
	appliedNS    []string
	deletedSel   []string
	// terminated is the termination reason of a pod's main container.
	terminated func(pod string) string
	// exec answers a command run in a pod.
	exec func(ns, pod, cmd string) (string, error)
	// podsNow, when set, answers "get pods" instead of podList.
	podsNow func() string
}

func newFake() *fake {
	f := &fake{missingNS: map[string]bool{}}
	f.podStatus = func(ns, pod string) string {
		if strings.Contains(pod, "-server-") || strings.Contains(pod, "-stub-") || strings.Contains(pod, "-witness-") {
			return "Running/True"
		}
		return "Succeeded/False"
	}
	return f
}

func (f *fake) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, call{name, args, stdin})
	j := strings.Join(args, " ")
	ns := ""
	for i, a := range args {
		if a == "-n" && i+1 < len(args) {
			ns = args[i+1]
		}
	}
	switch {
	case args[0] == "exec":
		if f.exec != nil {
			out, err := f.exec(ns, args[1], j[strings.Index(j, " -- ")+4:])
			if err != nil {
				return []byte(out), []byte(err.Error()), err
			}
			return []byte(out), nil, nil
		}
	case args[0] == "api-resources":
		if f.openshift {
			return []byte("securitycontextconstraints scc security.openshift.io/v1 false SecurityContextConstraints\n"), nil, nil
		}
		return nil, nil, nil
	case args[0] == "get" && args[1] == "namespace":
		if f.missingNS[args[2]] {
			return nil, []byte("NotFound"), errors.New("exit 1")
		}
	case args[0] == "get" && args[1] == "runtimeclass" && f.missingRC:
		return nil, []byte("NotFound"), errors.New("exit 1")
	case args[0] == "get" && args[1] == "rolebinding":
		if !f.rbExists {
			return nil, []byte("NotFound"), errors.New("exit 1")
		}
	case args[0] == "get" && args[1] == "networkpolicies":
		if f.netpols != "" {
			return []byte(f.netpols), nil, nil
		}
		return []byte(`{"items":[]}`), nil, nil
	case args[0] == "get" && args[1] == "nodes":
		return []byte(f.nodesJSON), nil, nil
	case args[0] == "get" && args[1] == "pods":
		if f.podListErr != nil {
			return nil, []byte(f.podListErr.Error()), f.podListErr
		}
		if f.podsNow != nil {
			return []byte(f.podsNow()), nil, nil
		}
		// The label selectors find the same pods twice.
		if f.podListLater != "" && slices.ContainsFunc(f.calls, func(c call) bool { return c.args[0] == "logs" && c.args[3] == TenantB }) {
			return []byte(f.podListLater), nil, nil
		}
		return []byte(f.podList), nil, nil
	case args[0] == "get" && args[1] == "pod":
		pod := args[2]
		switch {
		case strings.Contains(j, "status.podIP"):
			return []byte("10.1.2.3"), nil, nil
		case strings.Contains(j, "terminated.reason"):
			if f.terminated != nil {
				return []byte(f.terminated(pod)), nil, nil
			}
			return nil, nil, nil
		case strings.Contains(j, "spec.nodeName"):
			return []byte("node1"), nil, nil
		}
		return []byte(f.podStatus(ns, pod)), nil, nil
	case args[0] == "logs":
		if f.logs != nil {
			return []byte(f.logs(ns, args[1])), nil, nil
		}
	case args[0] == "apply":
		if f.applyErr != nil {
			return nil, []byte("denied"), f.applyErr
		}
		var o map[string]any
		if err := json.Unmarshal(stdin, &o); err != nil {
			return nil, []byte(err.Error()), err
		}
		f.applied = append(f.applied, o)
		f.appliedNS = append(f.appliedNS, ns)
	case args[0] == "delete":
		for i, a := range args {
			if a == "-l" {
				f.deletedSel = append(f.deletedSel, ns+" "+args[i+1])
			}
		}
	}
	return nil, nil, nil
}

func (f *fake) env(t *testing.T, mod func(*Options)) *Env {
	t.Helper()
	c := &Cluster{CLI: "kubectl", Run: f.run, Poll: time.Millisecond, Sleep: func(time.Duration) {}}
	o := Options{
		Images: DefaultImages(), Log: io.Discard, RunID: "abc123", Timeout: 5 * time.Millisecond,
		Token: func() string { return "0123456789abcdef" },
	}
	if mod != nil {
		mod(&o)
	}
	e, err := NewEnv(context.Background(), c, o)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (f *fake) pods() map[string]map[string]any { // name -> pod
	m := map[string]map[string]any{}
	for _, o := range f.applied {
		m[o["metadata"].(map[string]any)["name"].(string)] = o
	}
	return m
}

func get(o map[string]any, path ...string) any {
	var cur any = o
	for _, p := range path {
		cur = cur.(map[string]any)[p]
	}
	return cur
}

func mainContainerOf(o map[string]any) map[string]any {
	return get(o, "spec", "containers").([]any)[0].(map[string]any)
}

// leakLogs makes the readers answer FOUND in gpuwarden-e4 and NOT_FOUND in tenants.
func leakLogs(isoAnswer string) func(ns, pod string) string {
	return func(ns, pod string) string {
		if strings.Contains(pod, "-reader-") || strings.Contains(pod, "-client-") {
			if ns == LabNS {
				return "RESULT FOUND x\n"
			}
			return "RESULT " + isoAnswer + "\n"
		}
		return "written\n"
	}
}

func TestAllPodsStayInAllowedNamespacesAndAreLabelled(t *testing.T) {
	for _, id := range []string{"B2", "B3", "B4"} {
		f := newFake()
		f.logs = leakLogs("NOT_FOUND")
		e := f.env(t, nil)
		p, _ := Lookup(id)
		r := e.RunProbe(context.Background(), p)
		if r.Verdict != Pass {
			t.Fatalf("%s: want PASS, got %s (%s)", id, r.Verdict, r.Reason)
		}
		if len(f.applied) == 0 {
			t.Fatalf("%s: nothing applied", id)
		}
		for _, o := range f.applied {
			md := get(o, "metadata").(map[string]any)
			ns := md["namespace"].(string)
			if guard(ns) != nil {
				t.Errorf("%s: pod in forbidden namespace %s", id, ns)
			}
			l := md["labels"].(map[string]any)
			if l[ManagedByLabel] != ManagedByValue || l[RunLabel] != "abc123" {
				t.Errorf("%s: pod labels %v", id, l)
			}
		}
		for _, sel := range f.deletedSel {
			if !strings.Contains(sel, ManagedByLabel+"="+ManagedByValue) || !strings.Contains(sel, RunLabel+"=abc123") {
				t.Errorf("%s: delete selector too broad: %s", id, sel)
			}
		}
		if len(f.deletedSel) == 0 {
			t.Errorf("%s: no cleanup", id)
		}
		for _, c := range f.calls {
			if c.args[0] == "delete" && !strings.Contains(c.line(), " -l ") {
				t.Errorf("%s: delete without selector: %s", id, c.line())
			}
		}
	}
}

func TestB2ManifestsAndSameNode(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("NOT_FOUND")
	e := f.env(t, nil)
	p, _ := Lookup("b2")
	r := e.RunProbe(context.Background(), p)
	if r.Verdict != Pass || r.Broken.Outcome != Found || r.Isolated.Outcome != NotFound {
		t.Fatalf("got %+v", r)
	}
	pods := f.pods()
	w, rd := pods["sv-b2-writer-abc123"], pods["sv-b2-reader-abc123"]
	if w == nil || rd == nil {
		t.Fatalf("pods: %v", pods)
	}
	// The last applied reader is the isolated one: tenant-b, restricted, limits.
	if ns := get(rd, "metadata", "namespace"); ns != TenantB {
		t.Errorf("isolated reader namespace %v", ns)
	}
	if get(w, "metadata", "namespace") != TenantA {
		t.Errorf("isolated writer namespace")
	}
	sc := mainContainerOf(rd)["securityContext"].(map[string]any)
	if sc["privileged"] != nil || sc["runAsNonRoot"] != true || sc["allowPrivilegeEscalation"] != false {
		t.Errorf("isolated security context %v", sc)
	}
	if sc["runAsUser"] == nil {
		t.Errorf("plain Kubernetes should set runAsUser")
	}
	res := mainContainerOf(rd)["resources"].(map[string]any)
	if res["limits"] == nil || res["requests"] == nil {
		t.Errorf("no limits or requests: %v", res)
	}
	vol := get(rd, "spec", "volumes").([]any)[0].(map[string]any)
	if vol["hostPath"] != nil || get(vol, "emptyDir", "medium") != "Memory" {
		t.Errorf("isolated volume %v", vol)
	}
	if get(rd, "spec", "nodeName") != "node1" {
		t.Errorf("reader not pinned to the writer's node: %v", get(rd, "spec", "nodeName"))
	}
	if get(rd, "spec", "automountServiceAccountToken") != false {
		t.Errorf("token should not be mounted")
	}
	// Broken mode: look at the manifests applied in gpuwarden-e4.
	var sawBroken, sawClean bool
	for i, o := range f.applied {
		if f.appliedNS[i] != LabNS {
			continue
		}
		sawBroken = true
		c := mainContainerOf(o)
		if c["securityContext"].(map[string]any)["privileged"] != true {
			t.Errorf("broken pod not privileged")
		}
		hp := get(o, "spec", "volumes").([]any)[0].(map[string]any)["hostPath"].(map[string]any)
		if hp["path"] != "/dev/shm" {
			t.Errorf("broken hostPath %v", hp)
		}
		if strings.Contains(c["command"].([]any)[2].(string), "rm -f /dev/shm/gpuwarden-b2-0123456789abcdef") {
			sawClean = true
		}
	}
	if !sawBroken || !sawClean {
		t.Errorf("broken pods %v, marker cleanup %v", sawBroken, sawClean)
	}
}

func TestOpenShiftOmitsRunAsUserAndGrantsSCC(t *testing.T) {
	f := newFake()
	f.openshift = true
	f.logs = leakLogs("NOT_FOUND")
	e := f.env(t, nil)
	if !e.OpenShift {
		t.Fatal("not detected")
	}
	p, _ := Lookup("b2")
	e.RunProbe(context.Background(), p)
	var gets, creates int
	for _, c := range f.calls {
		l := c.line()
		if strings.Contains(l, "get rolebinding gpuwarden-e4-scc-privileged -n gpuwarden-e4") {
			gets++
		}
		if strings.Contains(l, "create rolebinding gpuwarden-e4-scc-privileged --clusterrole=system:openshift:scc:privileged --serviceaccount=gpuwarden-e4:default -n gpuwarden-e4") {
			creates++
		}
	}
	if gets != 1 || creates != 1 {
		t.Errorf("rolebinding get=%d create=%d", gets, creates)
	}
	rd := f.pods()["sv-b2-reader-abc123"]
	if mainContainerOf(rd)["securityContext"].(map[string]any)["runAsUser"] != nil {
		t.Errorf("runAsUser must be unset on OpenShift")
	}
	// An existing binding is not created again.
	f2 := newFake()
	f2.openshift, f2.rbExists = true, true
	f2.logs = leakLogs("NOT_FOUND")
	e2 := f2.env(t, nil)
	e2.RunProbe(context.Background(), p)
	for _, c := range f2.calls {
		if strings.Contains(c.line(), "create rolebinding") {
			t.Errorf("created an existing rolebinding")
		}
	}
}

func TestInconclusiveWhenControlDoesNotLeak(t *testing.T) {
	f := newFake()
	f.logs = func(ns, pod string) string {
		if strings.Contains(pod, "-reader-") {
			return "RESULT NOT_FOUND\n"
		}
		return "written\n"
	}
	r := f.env(t, nil).RunProbe(context.Background(), mustProbe("b2"))
	if r.Verdict != Inconclusive {
		t.Fatalf("want INCONCLUSIVE, got %s", r.Verdict)
	}
	sum, code := Summarize([]ProbeResult{r})
	if code != ExitInconclusive || sum.Inconclusive != 1 {
		t.Errorf("exit %d", code)
	}
}

func TestLeakInIsolatedMode(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("FOUND")
	r := f.env(t, nil).RunProbe(context.Background(), mustProbe("b2"))
	if r.Verdict != Leak {
		t.Fatalf("want LEAK, got %s", r.Verdict)
	}
	if _, code := Summarize([]ProbeResult{r, {Verdict: Inconclusive}}); code != ExitLeak {
		t.Errorf("a leak must win over inconclusive, got %d", code)
	}
}

func TestMissingTenantsGiveInconclusive(t *testing.T) {
	f := newFake()
	f.missingNS[TenantA] = true
	f.logs = leakLogs("NOT_FOUND")
	r := f.env(t, nil).RunProbe(context.Background(), mustProbe("b2"))
	if r.Verdict != Inconclusive || !strings.Contains(r.Isolated.Detail, "lab/e2-tenants.yaml") {
		t.Fatalf("got %s %+v", r.Verdict, r.Isolated)
	}
}

func TestPodThatNeverFinishesIsAnError(t *testing.T) {
	f := newFake()
	f.podStatus = func(ns, pod string) string { return "Pending/" }
	f.logs = leakLogs("NOT_FOUND")
	r := f.env(t, nil).RunProbe(context.Background(), mustProbe("b2"))
	if r.Verdict != Inconclusive || r.Broken.Outcome != Errored {
		t.Fatalf("got %s %+v", r.Verdict, r.Broken)
	}
}

func TestKeepSkipsCleanup(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("NOT_FOUND")
	e := f.env(t, func(o *Options) { o.Keep = true })
	e.RunProbe(context.Background(), mustProbe("b3"))
	for _, c := range f.calls {
		if c.args[0] == "delete" {
			t.Errorf("--keep deleted something: %s", c.line())
		}
	}
	for _, o := range f.applied {
		if strings.Contains(mainContainerOf(o)["command"].([]any)[2].(string), "rm -f") {
			t.Errorf("--keep ran the marker cleanup")
		}
	}
}

func TestNodeFlagPinsEveryPod(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("NOT_FOUND")
	e := f.env(t, func(o *Options) { o.Node = "worker-7" })
	e.RunProbe(context.Background(), mustProbe("b4"))
	for _, o := range f.applied {
		if get(o, "spec", "nodeName") != "worker-7" {
			t.Errorf("pod not pinned: %v", get(o, "spec", "nodeName"))
		}
	}
}

func TestB3Manifests(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("NOT_FOUND")
	e := f.env(t, nil)
	r := e.RunProbe(context.Background(), mustProbe("b3"))
	if r.Verdict != Pass {
		t.Fatalf("got %s", r.Verdict)
	}
	for i, o := range f.applied {
		vol := get(o, "spec", "volumes").([]any)[0].(map[string]any)
		cmd := mainContainerOf(o)["command"].([]any)[2].(string)
		if f.appliedNS[i] == LabNS {
			hp := vol["hostPath"].(map[string]any)
			if hp["path"] != "/var/tmp/gpuwarden-b3" || hp["type"] != "DirectoryOrCreate" {
				t.Errorf("broken hostPath %v", hp)
			}
		} else {
			if vol["hostPath"] != nil || vol["emptyDir"] == nil {
				t.Errorf("isolated volume %v", vol)
			}
			if strings.Contains(cmd, "RESULT") {
				for _, d := range []string{"/tmp", "/scratch"} {
					if !strings.Contains(cmd, d) {
						t.Errorf("reader does not look in %s", d)
					}
				}
			}
		}
	}
}

func TestB4Layout(t *testing.T) {
	f := newFake()
	f.logs = leakLogs("NOT_FOUND")
	e := f.env(t, nil)
	r := e.RunProbe(context.Background(), mustProbe("b4"))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	// Order: broken server, broken client, isolated server, isolated client.
	want := []string{LabNS, LabNS, TenantA, TenantB}
	got := f.appliedNS
	if len(got) < 4 {
		t.Fatalf("applied %v", got)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("pod %d in %s, want %s", i, got[i], w)
		}
	}
	srv := f.applied[0]
	if mainContainerOf(srv)["readinessProbe"] == nil {
		t.Errorf("server has no readiness probe")
	}
	if !strings.Contains(mainContainerOf(f.applied[3])["command"].([]any)[2].(string), "10.1.2.3:8080") {
		t.Errorf("client does not target the server IP")
	}
	if strings.Contains(string(mustJSON(f.applied[3])), "privileged") {
		t.Errorf("isolated client is privileged")
	}
}

func TestB1RefusesWithoutGPU(t *testing.T) {
	f := newFake()
	f.nodesJSON = `{"items":[{"metadata":{"name":"n1"},"status":{"allocatable":{"cpu":"4"}}}]}`
	r := f.env(t, nil).RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "no node has allocatable nvidia.com/gpu") {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	if len(f.applied) != 0 {
		t.Errorf("B1 applied pods without a GPU")
	}
}

func TestB1Manifests(t *testing.T) {
	f := newFake()
	f.nodesJSON = `{"items":[{"metadata":{"name":"cpu1"},"status":{"allocatable":{}}},{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"2"}}}]}`
	f.logs = func(ns, pod string) string {
		switch {
		case strings.Contains(pod, "selftest"):
			return "UUID=aa\nWROTE bytes=1073741824\nRESULT FOUND hits=3 scanned=1073741824\n"
		case strings.Contains(pod, "writer"):
			return "UUID=aa\nWROTE bytes=1073741824\n"
		}
		return "UUID=aa\nRESULT NOT_FOUND scanned=1073741824\n"
	}
	e := f.env(t, nil)
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	if e.Node != "gpu1" {
		t.Errorf("node %s", e.Node)
	}
	for i, o := range f.applied {
		if get(o, "spec", "nodeName") != "gpu1" {
			t.Errorf("pod not pinned to the GPU node")
		}
		c := mainContainerOf(o)
		if c["resources"].(map[string]any)["limits"].(map[string]any)["nvidia.com/gpu"] != "1" {
			t.Errorf("no gpu limit")
		}
		if strings.HasSuffix(c["image"].(string), ":latest") || !strings.Contains(c["image"].(string), ":12.") {
			t.Errorf("image %v", c["image"])
		}
		if len(get(o, "spec", "initContainers").([]any)) != 1 {
			t.Errorf("no build init container")
		}
		if sc := c["securityContext"].(map[string]any); sc["privileged"] != nil {
			t.Errorf("B1 pods must not be privileged (pod %d)", i)
		}
	}
	if !strings.Contains(string(mustJSON(f.applied[0])), "nvcc") {
		t.Errorf("init container does not build the program")
	}
}

func TestB1NodeFlagWithoutGPU(t *testing.T) {
	f := newFake()
	f.nodesJSON = `{"items":[{"metadata":{"name":"gpu1"},"status":{"allocatable":{"nvidia.com/gpu":"1"}}}]}`
	e := f.env(t, func(o *Options) { o.Node = "other" })
	r := e.RunProbe(context.Background(), mustProbe("b1"))
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "other has no allocatable") {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
}

func TestParseGPUResults(t *testing.T) {
	w := "UUID=aa\nWROTE bytes=1048576000\n"
	cases := []struct {
		name, reader string
		want         Outcome
	}{
		{"found", "UUID=aa\nRESULT FOUND hits=2 scanned=1048576000\n", Found},
		{"clean and covered", "UUID=aa\nRESULT NOT_FOUND scanned=1048576000\n", NotFound},
		{"clean but barely scanned", "UUID=aa\nRESULT NOT_FOUND scanned=104857600\n", Errored},
		{"other gpu", "UUID=bb\nRESULT NOT_FOUND scanned=1048576000\n", Errored},
		{"no result", "UUID=aa\n", Errored},
	}
	for _, c := range cases {
		if got := evalPair(w, c.reader).Outcome; got != c.want {
			t.Errorf("%s: got %s want %s", c.name, got, c.want)
		}
	}
	if evalPair("UUID=aa\n", "UUID=aa\nRESULT FOUND hits=1 scanned=1\n").Outcome != Errored {
		t.Errorf("a writer that wrote nothing must not give a result")
	}
	if evalSelftest(w+"RESULT NOT_FOUND scanned=1048576000\n").Outcome != NotFound {
		t.Errorf("selftest not found")
	}
	if evalSelftest("UUID=aa\nRESULT FOUND hits=1 scanned=1\n").Outcome != Errored {
		t.Errorf("selftest without a write is an error")
	}
	if evalSelftest(w+"RESULT FOUND hits=9 scanned=1048576000\n").Outcome != Found {
		t.Errorf("selftest found")
	}
}

func TestGuardRefusesOtherNamespaces(t *testing.T) {
	f := newFake()
	c := &Cluster{CLI: "oc", Run: f.run, Poll: time.Millisecond, Sleep: func(time.Duration) {}}
	ctx := context.Background()
	if err := c.Apply(ctx, PodSpec{Name: "x", Namespace: "kube-system", RunID: "r"}); err == nil {
		t.Error("apply in kube-system allowed")
	}
	if err := c.DeleteRun(ctx, "default", "r"); err == nil {
		t.Error("delete in default allowed")
	}
	if err := c.DeleteRun(ctx, TenantA, ""); err == nil {
		t.Error("delete without a run id allowed")
	}
	if _, err := c.Logs(ctx, "openshift-etcd", "p"); err == nil {
		t.Error("logs outside allowed namespaces")
	}
	if c.NamespaceExists(ctx, "prod") {
		t.Error("NamespaceExists outside allowed set")
	}
	if len(f.calls) != 0 {
		t.Errorf("commands ran: %v", f.calls)
	}
}

func TestDecideTable(t *testing.T) {
	m := func(o Outcome) *ModeResult { return &ModeResult{Outcome: o, Detail: "d"} }
	cases := []struct {
		b, i *ModeResult
		want Verdict
	}{
		{m(Found), m(NotFound), Pass},
		{m(Found), m(Found), Leak},
		{m(NotFound), m(Found), Leak},
		{m(NotFound), m(NotFound), Inconclusive},
		{m(Errored), m(NotFound), Inconclusive},
		{m(Found), m(Errored), Inconclusive},
		{nil, nil, Inconclusive},
	}
	for n, c := range cases {
		if got, _ := Decide(c.b, c.i); got != c.want {
			t.Errorf("case %d: got %s want %s", n, got, c.want)
		}
	}
}

func TestCheckImage(t *testing.T) {
	for _, bad := range []string{"busybox", "busybox:latest", "busybox:", "localhost:5000/busybox"} {
		if CheckImage(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, ok := range []string{"busybox:1.37.0", "localhost:5000/busybox:1", "x/y@sha256:abc"} {
		if err := CheckImage(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, img := range []string{DefaultImages().Base, DefaultImages().Net, DefaultImages().CUDA} {
		if err := CheckImage(img); err != nil {
			t.Error(err)
		}
	}
}

func TestReportJSON(t *testing.T) {
	r := BuildReport(Meta{Version: "x", CLI: "oc", Platform: "openshift", RunID: "r", Started: time.Now(), Finished: time.Now()},
		[]ProbeResult{{ID: "B2", Name: "shared memory", Verdict: Pass, Reason: "ok",
			Broken: &ModeResult{Outcome: Found, Namespaces: []string{LabNS}}, Isolated: &ModeResult{Outcome: NotFound, Namespaces: []string{TenantA, TenantB}}}})
	data, err := Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back["schemaVersion"] != "1" || back["exitCode"].(float64) != 0 {
		t.Errorf("%v", back)
	}
	if len(BuildReport(Meta{}, nil).Probes) != 0 {
		t.Error("probes must be an empty array")
	}
	if !strings.Contains(string(mustJSON(BuildReport(Meta{}, nil))), `"probes":[]`) {
		t.Error("probes must serialize as []")
	}
}

// Host mode.

type dockerFake struct {
	calls   []call
	smi     string
	failRun string
}

func (d *dockerFake) run(_ context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
	d.calls = append(d.calls, call{name, args, stdin})
	if name == "nvidia-smi" {
		return []byte(d.smi), nil, nil
	}
	if args[0] == "run" {
		cname := args[2]
		if d.failRun != "" && strings.HasSuffix(cname, d.failRun) {
			return nil, []byte("boom"), errors.New("exit 1")
		}
		switch {
		case strings.HasSuffix(cname, "selftest"):
			return []byte("UUID=aa\nWROTE bytes=4294967296\nRESULT FOUND hits=5 scanned=4294967296\n"), nil, nil
		case strings.HasSuffix(cname, "writer"):
			return []byte("UUID=aa\nWROTE bytes=4294967296\n"), nil, nil
		default:
			return []byte("UUID=aa\nRESULT NOT_FOUND scanned=4294967296\n"), nil, nil
		}
	}
	return nil, nil, nil
}

func dockerOpts(d *dockerFake) DockerOptions {
	return DockerOptions{Run: d.run, Image: DefaultImages().CUDA, CapMiB: 4096, RunID: "r1",
		Token: func() string { return "0123456789abcdef" }, Log: io.Discard}
}

func TestDockerHostPass(t *testing.T) {
	d := &dockerFake{smi: "NVIDIA RTX A6000, 620.70.10, 38000, 49140\n"}
	r := RunB1Docker(context.Background(), dockerOpts(d))
	if r.Verdict != Pass {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	var runs, rms int
	for _, c := range d.calls {
		l := c.line()
		if strings.Contains(l, "--privileged") {
			t.Errorf("privileged: %s", l)
		}
		if c.name == "docker" && c.args[0] == "run" {
			runs++
			if !strings.Contains(l, "--gpus device=0") || !strings.Contains(l, "--cap-drop ALL") || !strings.Contains(l, " 4096\n") {
				t.Errorf("run args: %s", l)
			}
		}
		if c.name == "docker" && c.args[0] == "rm" {
			rms++
			if !strings.HasPrefix(c.args[2], "gpuwarden-b1-r1-") {
				t.Errorf("rm of a container this run did not name: %v", c.args)
			}
		}
	}
	if runs != 3 || rms != 3 {
		t.Errorf("runs=%d rm=%d", runs, rms)
	}
	if !strings.Contains(r.Broken.Detail, "620.70.10") || !strings.Contains(r.Broken.Detail, "4096 MiB") {
		t.Errorf("detail lacks driver or cap: %s", r.Broken.Detail)
	}
}

func TestDockerHostRefusals(t *testing.T) {
	d := &dockerFake{smi: "GPU, 1.0, 12000, 49140\n"} // 12000 < 4096 + 8192
	r := RunB1Docker(context.Background(), dockerOpts(d))
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "refusing to run") {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
	for _, c := range d.calls {
		if c.name == "docker" {
			t.Errorf("docker ran despite the refusal")
		}
	}
	d2 := &dockerFake{smi: "GPU, 1.0, 40000, 49140\n"}
	o := dockerOpts(d2)
	o.CapMiB = 9000
	if r := RunB1Docker(context.Background(), o); r.Verdict != Inconclusive || len(d2.calls) != 0 {
		t.Errorf("cap above the maximum must be refused before any command: %+v", r)
	}
	if ValidateCap(MaxCapMiB) != nil || ValidateCap(MaxCapMiB+1) == nil || ValidateCap(0) == nil {
		t.Error("cap bounds")
	}
	o = dockerOpts(d2)
	o.Device = "0; rm -rf /"
	if r := RunB1Docker(context.Background(), o); r.Verdict != Inconclusive {
		t.Error("bad device accepted")
	}
}

func TestDockerFailureStillCleansUp(t *testing.T) {
	d := &dockerFake{smi: "GPU, 1.0, 40000, 49140\n", failRun: "writer"}
	r := RunB1Docker(context.Background(), dockerOpts(d))
	if r.Verdict != Inconclusive || r.Isolated.Outcome != Errored {
		t.Fatalf("got %s %+v", r.Verdict, r.Isolated)
	}
	rms := 0
	for _, c := range d.calls {
		if c.name == "docker" && c.args[0] == "rm" {
			rms++
		}
	}
	if rms != 2 { // selftest and the failed writer; no reader was created
		t.Errorf("rm calls %d", rms)
	}
}

func TestDockerSelftestNotFoundIsInconclusive(t *testing.T) {
	d := &dockerFake{smi: "GPU, 1.0, 40000, 49140\n"}
	o := dockerOpts(d)
	inner := d.run
	o.Run = func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, []byte, error) {
		if name == "docker" && args[0] == "run" && strings.HasSuffix(args[2], "selftest") {
			return []byte("UUID=aa\nWROTE bytes=4294967296\nRESULT NOT_FOUND scanned=4294967296\n"), nil, nil
		}
		return inner(ctx, stdin, name, args...)
	}
	r := RunB1Docker(context.Background(), o)
	if r.Verdict != Inconclusive || !strings.Contains(r.Reason, "positive control") {
		t.Fatalf("got %s %s", r.Verdict, r.Reason)
	}
}

func mustProbe(id string) Probe {
	p, ok := Lookup(id)
	if !ok {
		panic(id)
	}
	return p
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestDockerRunArgsAppArmorOptIn(t *testing.T) {
	has := func(args []string) bool {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "--security-opt" && args[i+1] == "apparmor=unconfined" {
				return true
			}
		}
		return false
	}
	if has(dockerRunArgs("n", "0", "img", "true", false)) {
		t.Fatal("AppArmor must stay on unless asked")
	}
	a := dockerRunArgs("n", "0", "img", "true", true)
	if !has(a) {
		t.Fatal("--apparmor-unconfined not passed to docker")
	}
	for _, x := range a {
		if x == "--privileged" {
			t.Fatal("--privileged must never be used")
		}
	}
	if a[len(a)-4] != "img" {
		t.Fatalf("image must come right before the command, got %v", a)
	}
}

func TestEvalPairReportsZeroedMemory(t *testing.T) {
	w := "UUID=aa\nWROTE bytes=4294967296\n"
	r := "UUID=aa\nRESULT NOT_FOUND scanned=4294967296 nonzero=0\n"
	got := evalPair(w, r)
	if got.Outcome != NotFound || !strings.Contains(got.Detail, "driver cleared") {
		t.Fatalf("want NOT_FOUND naming cleared memory, got %+v", got)
	}
	r = "UUID=aa\nRESULT NOT_FOUND scanned=4294967296 nonzero=12\n"
	if got := evalPair(w, r); !strings.Contains(got.Detail, "12 bytes were not 0") {
		t.Fatalf("want leftover count, got %q", got.Detail)
	}
	r = "UUID=aa\nRESULT NOT_FOUND scanned=4294967296\n"
	if got := evalPair(w, r); strings.Contains(got.Detail, "cleared") {
		t.Fatalf("old output without nonzero must not claim cleared memory: %q", got.Detail)
	}
}
