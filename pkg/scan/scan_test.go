// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scan_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/scan"
)

const (
	badDir  = "../../test/fixtures/bad"
	goodDir = "../../test/fixtures/good"
)

// manifests reads a fixture directory the way a caller would.
func manifests(t testing.TB, dir string) []scan.Manifest {
	t.Helper()
	var out []scan.Manifest
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p)
		out = append(out, scan.Manifest{Name: d.Name(), Data: data})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func objects(t testing.TB, dir string) []map[string]any {
	t.Helper()
	res, err := collect.FromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]map[string]any, len(res))
	for i, r := range res {
		out[i] = r
	}
	return out
}

func pod(name, ns string, spec map[string]any) map[string]any {
	if spec != nil && spec["containers"] == nil {
		spec["containers"] = []any{map[string]any{"name": "c"}}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "namespace": ns}, "spec": spec}
}

func fingerprints(r *scan.Result) []string {
	out := make([]string, len(r.Findings))
	for i, f := range r.Findings {
		out[i] = f.Fingerprint
	}
	sort.Strings(out)
	return out
}

func mustRun(t testing.TB, in scan.Input, o scan.Options) *scan.Result {
	t.Helper()
	r, err := scan.Run(context.Background(), in, o)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEveryInputFormGivesTheSameResult(t *testing.T) {
	for _, dir := range []string{badDir, goodDir} {
		want := mustRun(t, scan.Input{Dir: dir}, scan.Options{})
		if !want.Complete || want.Objects == 0 || len(want.Gaps) != 0 {
			t.Fatalf("%s: %+v", dir, want.Gaps)
		}
		for name, in := range map[string]scan.Input{
			"manifests": {Manifests: manifests(t, dir)},
			"objects":   {Objects: objects(t, dir)},
		} {
			if got := mustRun(t, in, scan.Options{}); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s differ from the directory scan", dir, name)
			}
		}
	}
}

func TestFingerprintsDoNotDependOnOrder(t *testing.T) {
	want := fingerprints(mustRun(t, scan.Input{Dir: badDir}, scan.Options{}))
	if len(want) < 50 {
		t.Fatalf("only %d findings", len(want))
	}
	for i := 1; i < len(want); i++ {
		if want[i] == want[i-1] {
			t.Errorf("two findings share fingerprint %s", want[i])
		}
	}
	for seed := int64(1); seed <= 20; seed++ {
		objs := objects(t, badDir)
		rand.New(rand.NewSource(seed)).Shuffle(len(objs), func(i, j int) { objs[i], objs[j] = objs[j], objs[i] })
		if got := fingerprints(mustRun(t, scan.Input{Objects: objs}, scan.Options{})); !reflect.DeepEqual(got, want) {
			t.Errorf("seed %d: fingerprints changed with the order of the objects", seed)
		}
	}
}

func TestConcurrentRunsShareTheirInput(t *testing.T) {
	in := scan.Input{Objects: objects(t, badDir), Manifests: manifests(t, goodDir)}
	before := objects(t, badDir)
	opts := scan.Options{PlatformNamespaces: []string{"tenant-bad"}}
	want := mustRun(t, in, opts)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := scan.Run(context.Background(), in, opts)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("a concurrent run differs (err %v)", err)
			}
		}()
	}
	wg.Wait()
	if !reflect.DeepEqual(in.Objects, before) {
		t.Error("Run changed the caller's objects")
	}
}

func TestRunWritesNothing(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	func() {
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		_, _ = scan.Run(context.Background(), scan.Input{Dir: badDir}, scan.Options{})
		_, _ = scan.Run(context.Background(), scan.Input{Dir: "no-such-dir"}, scan.Options{})
		_, _ = scan.Run(context.Background(), scan.Input{Manifests: []scan.Manifest{{Data: []byte("a: [")}},
			NotCollected: []string{"Node"}}, scan.Options{Platform: "openshift"})
	}()
	if st, err := f.Stat(); err != nil || st.Size() != 0 {
		t.Errorf("Run wrote %d bytes to stdout or stderr (%v)", st.Size(), err)
	}
}

func TestCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, err := scan.Run(ctx, scan.Input{Dir: badDir}, scan.Options{}); r != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, %v", r, err)
	}
	// A deadline in the middle of a large scan.
	objs := make([]map[string]any, 100000)
	for i := range objs {
		objs[i] = pod("p", "a", map[string]any{"containers": []any{map[string]any{"name": "c"}}})
	}
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	r, err := scan.Run(ctx, scan.Input{Objects: objs}, scan.Options{})
	if r != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, %v", r, err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("Run needed %s to stop", d)
	}
}

// Everything here would look clean to a caller who only counts findings.
func TestIncompleteInputIsAnError(t *testing.T) {
	ok := pod("p", "a", map[string]any{"automountServiceAccountToken": false})
	typed := pod("p", "a", nil)
	typed["spec"] = map[string]any{"containers": []any{map[string]any{"name": "c",
		"securityContext": map[string]any{"capabilities": map[string]any{"add": []string{"SYS_ADMIN"}}}}}}
	noKind := pod("p", "a", nil)
	delete(noKind, "kind")
	loop := map[string]any{"apiVersion": "v1", "kind": "Pod"}
	loop["self"] = loop
	inDir := func(data string) scan.Input {
		return scan.Input{Dir: dirOf(t, map[string]string{"ok.yaml": service, "x.yaml": data})}
	}
	cases := map[string]struct {
		in   scan.Input
		opts scan.Options
		want string // in the detail or input of a gap
	}{
		"nothing given":                  {want: "no Kubernetes objects"},
		"empty list":                     {in: scan.Input{Objects: []map[string]any{{"kind": "PodList", "items": nil}}}, want: "no Kubernetes objects"},
		"not Kubernetes":                 {in: scan.Input{Manifests: []scan.Manifest{{Name: "values.yaml", Data: []byte("a: b")}}}, want: "no kind"},
		"broken manifest":                {in: scan.Input{Manifests: []scan.Manifest{{Name: "x.yaml", Data: []byte("a: [SECRET")}}, Objects: []map[string]any{ok}}, want: "x.yaml"},
		"unnamed broken manifest":        {in: scan.Input{Manifests: []scan.Manifest{{Data: []byte("a: [SECRET")}}}, want: "manifest 1"},
		"malformed object":               {in: scan.Input{Objects: []map[string]any{ok, {"kind": "Pod", "metadata": "SECRET"}}}, want: "object 2"},
		"nil object":                     {in: scan.Input{Objects: []map[string]any{ok, nil}}, want: "object 2"},
		"object without kind":            {in: scan.Input{Objects: []map[string]any{ok, noKind}}, want: "no kind"},
		"Go types, not JSON types":       {in: scan.Input{Objects: []map[string]any{typed}}, want: "is not a list"},
		"other Go types":                 {in: scan.Input{Objects: []map[string]any{pod("p", "a", map[string]any{"containers": []any{map[string]any{"name": "c", "command": []string{"SECRET"}}}})}}, want: "[]string"},
		"JSON patch":                     {in: inDir("- {op: add, path: /spec/hostIPC, value: SECRET}\n"), want: "was not checked"},
		"object that holds itself":       {in: scan.Input{Objects: []map[string]any{ok, loop}}, want: "nested"},
		"list that is no list":           {in: scan.Input{Objects: []map[string]any{ok, {"kind": "PodList", "items": "SECRET"}}}, want: "list"},
		"kind the caller could not read": {in: scan.Input{Objects: []map[string]any{ok}, NotCollected: []string{"NetworkPolicy"}}, want: "NetworkPolicy"},
		"namespace that is not there":    {in: scan.Input{Objects: []map[string]any{ok}}, opts: scan.Options{Namespaces: []string{"a", "typo"}}, want: "typo"},
		"tenants that are not there":     {in: scan.Input{Objects: []map[string]any{ok}}, opts: scan.Options{TenantNamespaces: []string{"typo-*"}}, want: "tenant"},
		"one tenant that is not there":   {in: scan.Input{Objects: []map[string]any{ok}}, opts: scan.Options{TenantNamespaces: []string{"a", "typo"}}, want: "typo"},
		"kind that no rule reads":        {in: scan.Input{Objects: []map[string]any{ok}, NotCollected: []string{"NetworkPolcy"}}, want: "NetworkPolcy"},
		"no apiVersion":                  {in: text(service, "kind: Service\nmetadata: {name: s, namespace: a}\n"), want: "m2.yaml"},
		"empty manifest":                 {in: text(service, "# nothing\n"), want: "m2.yaml"},
		"list without items":             {in: text(service, "apiVersion: v1\nkind: PodList\n"), want: "m2.yaml"},
		"list with an item that is text": {in: text(service, "apiVersion: v1\nkind: List\nitems: [SECRET]\n"), want: "m2.yaml"},
		"pod without spec":               {in: text(service, "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\n"), want: "m2.yaml"},
		"pod without containers":         {in: text(service, "apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\nspec: {}\n"), want: "m2.yaml"},
		"job without a pod template":     {in: text(service, "apiVersion: batch/v1\nkind: Job\nmetadata: {name: p, namespace: a}\nspec: {}\n"), want: "m2.yaml"},
		"dir, items that are a map":      {in: inDir("apiVersion: v1\nkind: PodList\nitems: {a: SECRET}\n"), want: "x.yaml"},
		"dir, no apiVersion":             {in: inDir("kind: Service\nmetadata: {name: s, namespace: a}\n"), want: "x.yaml"},
		"dir, pod without spec":          {in: inDir("apiVersion: v1\nkind: Pod\nmetadata: {name: p, namespace: a}\n"), want: "x.yaml"},
		"dir, Kind with a capital":       {in: inDir("Kind: Pod\nmetadata: {name: p}\n"), want: "x.yaml"},
		"dir, chart under another name":  {in: inDir(chart), want: "x.yaml"},
		"dir, chart with a spec":         {in: scan.Input{Dir: dirOf(t, map[string]string{"ok.yaml": service, "Chart.yaml": chart + "spec: {hostIPC: true}\n"})}, want: "Chart.yaml"},
		"dir, list item without a kind":  {in: inDir("apiVersion: v1\nkind: List\nitems: [{metadata: {name: p}}]\n"), want: "x.yaml"},
		"dir, object with too many keys": {in: inDir(service + "data:\n" + manyKeys(1200)), want: "x.yaml"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r, err := scan.Run(context.Background(), c.in, c.opts)
			if !errors.Is(err, scan.ErrIncomplete) {
				t.Fatalf("err = %v, want ErrIncomplete", err)
			}
			if r == nil || r.Complete || len(r.Gaps) == 0 {
				t.Fatalf("result does not say it is incomplete: %+v", r)
			}
			var all strings.Builder
			for _, g := range r.Gaps {
				all.WriteString(g.RuleID + " " + g.Input + ": " + g.Detail + "\n")
			}
			if !strings.Contains(all.String(), c.want) {
				t.Errorf("gaps lack %q:\n%s", c.want, all.String())
			}
			if strings.Contains(all.String()+err.Error(), "SECRET") {
				t.Errorf("a gap quotes the input:\n%s", all.String())
			}
		})
	}
	// The zero Result says incomplete too.
	if (scan.Result{}).Complete {
		t.Error("the zero Result is complete")
	}
}

const chart = "apiVersion: v2\nname: web\nversion: 1.0.0\n"

// lockFile is what npm writes: one map with a key for every package.
func lockFile(n int) string {
	var b strings.Builder
	b.WriteString(`{"lockfileVersion": 3, "packages": {"": {}`)
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, `, "node_modules/p%d": {"version": "1.0.0"}`, i)
	}
	return b.String() + "}}"
}

// A platform namespace that is not there only means that nothing is exempt.
func TestPlatformNamespaceThatIsNotThere(t *testing.T) {
	mustRun(t, text(service), scan.Options{PlatformNamespaces: []string{"cert-manager", "kyverno"}})
}

// Every gap says in one word what kind of gap it is.
func TestGapReasons(t *testing.T) {
	for name, c := range map[string]struct {
		in   scan.Input
		opts scan.Options
		want string
	}{
		"broken text":       {in: text(service, "a: ["), want: "unreadable"},
		"too many keys":     {in: text(service, service+"data:\n"+manyKeys(1200)), want: "unreadable"},
		"malformed":         {in: text(service, "apiVersion: v1\nkind: Pod\nmetadata: x\n"), want: "unreadable"},
		"no apiVersion":     {in: text(service, "kind: Service\nmetadata: {name: s}\n"), want: "unreadable"},
		"pod without spec":  {in: text(service, "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"), want: "not-whole"},
		"empty manifest":    {in: text(service, ""), want: "empty"},
		"nothing":           {want: "empty"},
		"not collected":     {in: scan.Input{Manifests: text(service).Manifests, NotCollected: []string{"nodes"}}, want: "not-collected"},
		"unknown kind":      {in: scan.Input{Manifests: text(service).Manifests, NotCollected: []string{"Secret"}}, want: "unknown-kind"},
		"partly read":       {in: scan.Input{Manifests: text(service).Manifests, PartlyRead: []string{"nodes"}}, want: "not-collected"},
		"unknown part":      {in: scan.Input{Manifests: text(service).Manifests, PartlyRead: []string{"Secret"}}, want: "unknown-kind"},
		"unknown namespace": {in: text(service), opts: scan.Options{Namespaces: []string{"typo"}}, want: "unknown-namespace"},
		"unknown tenant":    {in: text(service), opts: scan.Options{TenantNamespaces: []string{"typo-*"}}, want: "unknown-namespace"},
	} {
		r, err := scan.Run(context.Background(), c.in, c.opts)
		if !errors.Is(err, scan.ErrIncomplete) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		data, err := json.Marshal(r.Gaps)
		if err != nil {
			t.Fatal(err)
		}
		var gaps []map[string]string
		if err := json.Unmarshal(data, &gaps); err != nil {
			t.Fatal(err)
		}
		for _, g := range gaps {
			if g["reason"] != c.want {
				t.Errorf("%s: reason %q, want %q: %v", name, g["reason"], c.want, g)
			}
		}
	}
}

// None of this is a Kubernetes object, or a sign of a missing one.
func TestInputThatIsFine(t *testing.T) {
	inDirs := func(name, data string) scan.Input {
		return scan.Input{Dir: dirOf(t, map[string]string{"ok.yaml": service, name: data})}
	}
	for name, in := range map[string]scan.Input{
		"Helm values":                   {Dir: dirOf(t, map[string]string{"ok.yaml": service, "values.yaml": "ports: {80: web}\n", "empty.yaml": "# nothing\n"})},
		"values next to an object":      inDirs("x.yaml", service+"---\n{80: web}\n"),
		"a chart":                       inDirs("Chart.yaml", chart),
		"a large lock file":             inDirs("package-lock.json", lockFile(1200)),
		"a JSON list":                   inDirs("list.json", "[1, 2]"),
		"a kustomization":               inDirs("kustomization.yaml", "resources: [ok.yaml]\n"),
		"a Volcano job":                 text("apiVersion: batch.volcano.sh/v1alpha1\nkind: Job\nmetadata: {name: j, namespace: a}\nspec: {tasks: [{name: w, template: {spec: {containers: [{name: c}]}}}]}\n"),
		"empty lists":                   text(service, "apiVersion: v1\nkind: PodList\nitems: []\n", "apiVersion: v1\nkind: PodList\nitems: null\n"),
		"a kind that ends in List":      text("apiVersion: example.com/v1\nkind: AllowList\nmetadata: {name: l, namespace: a}\n"),
		"an empty document between two": text(service + "---\n---\n" + service),
	} {
		if r, err := scan.Run(context.Background(), in, scan.Options{}); err != nil {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
}

func TestIncompleteScanStillReturnsFindings(t *testing.T) {
	r, err := scan.Run(context.Background(), scan.Input{Dir: badDir, NotCollected: []string{"NetworkPolicy"}}, scan.Options{})
	if !errors.Is(err, scan.ErrIncomplete) || len(r.Findings) == 0 {
		t.Fatalf("err %v, result %v", err, r)
	}
	for _, rule := range r.Rules {
		if rule.ID == "GPW-010" && (rule.Status != scan.RuleSkipped || !strings.Contains(rule.Detail, "NetworkPolicy")) {
			t.Errorf("GPW-010 = %+v", rule)
		}
	}
}

func TestRuleStatus(t *testing.T) {
	r, err := scan.Run(context.Background(),
		scan.Input{Dir: badDir, NotCollected: []string{"ServiceAccount"}},
		scan.Options{Platform: "kubernetes", Rules: []string{"GPW-001", "GPW-017", "GPW-025"}})
	if !errors.Is(err, scan.ErrIncomplete) {
		t.Fatal(err)
	}
	want := map[string]scan.RuleStatus{"GPW-001": scan.RuleRan, "GPW-017": scan.RulePartial,
		"GPW-025": scan.RuleNotApplicable, "GPW-002": scan.RuleNotSelected}
	for _, rule := range r.Rules {
		if w, ok := want[rule.ID]; ok && rule.Status != w {
			t.Errorf("%s = %s, want %s", rule.ID, rule.Status, w)
		}
		if rule.Status != scan.RuleRan && rule.Detail == "" {
			t.Errorf("%s has no reason", rule.ID)
		}
		if rule.Title == "" || rule.Severity == "" {
			t.Errorf("%s lacks title or severity", rule.ID)
		}
	}
	for _, f := range r.Findings {
		if _, ok := want[f.RuleID]; !ok || f.RuleID == "GPW-002" {
			t.Errorf("finding from %s, which was not selected", f.RuleID)
		}
	}
	if len(r.Rules) < 40 || r.Platform != "kubernetes" {
		t.Errorf("%d rules on %s", len(r.Rules), r.Platform)
	}
}

func TestNamespacesAndSystemNamespaces(t *testing.T) {
	bad := map[string]any{"hostIPC": true}
	in := scan.Input{Objects: []map[string]any{pod("p", "a", bad), pod("p", "b", bad), pod("p", "kube-system", bad)}}
	seen := func(o scan.Options) (string, *scan.Result) {
		o.Rules = []string{"GPW-001"}
		r := mustRun(t, in, o)
		var ns []string
		for _, f := range r.Findings {
			ns = append(ns, f.Namespace)
		}
		return strings.Join(ns, ","), r
	}
	// Whoever writes the input could put a pod into kube-system.
	if got, r := seen(scan.Options{}); got != "a,b,kube-system" || len(r.SkippedNamespaces) != 0 {
		t.Errorf("default: %s, skipped %v", got, r.SkippedNamespaces)
	}
	for name, o := range map[string]scan.Options{"named": {SystemNamespaces: []string{"kube-*"}}, "from a cluster": {FromCluster: true}} {
		if got, r := seen(o); got != "a,b" || !reflect.DeepEqual(r.SkippedNamespaces, []string{"kube-system"}) {
			t.Errorf("%s: %s, skipped %v", name, got, r.SkippedNamespaces)
		}
	}
	if got, _ := seen(scan.Options{FromCluster: true, Namespaces: []string{"b", "kube-system"}}); got != "b,kube-system" {
		t.Errorf("two namespaces: %s", got)
	}
	if got, r := seen(scan.Options{FromCluster: true, IncludeSystem: true}); got != "a,b,kube-system" || len(r.SkippedNamespaces) != 0 {
		t.Errorf("include system: %s", got)
	}
}

func TestWrongOptionsAreRefused(t *testing.T) {
	for name, o := range map[string]scan.Options{
		"platform":       {Platform: "Kubernetes"},
		"slurm":          {Platform: "slurm"},
		"rule":           {Rules: []string{"GPW-999"}},
		"tenant pattern": {TenantNamespaces: []string{"["}},
		"system pattern": {SystemNamespaces: []string{"["}},
		"cluster files":  {FromCluster: true},
		"empty name":     {Namespaces: []string{""}},
		"max bytes":      {MaxBytes: -1},
		"max objects":    {MaxObjects: -1},
	} {
		if r, err := scan.Run(context.Background(), scan.Input{Dir: goodDir}, o); r != nil || err == nil || errors.Is(err, scan.ErrIncomplete) {
			t.Errorf("%s: got %v, %v", name, r, err)
		}
	}
	if r, err := scan.Run(context.Background(), scan.Input{Dir: "no-such-dir"}, scan.Options{}); r != nil || err == nil {
		t.Errorf("missing directory: %v, %v", r, err)
	}
}

func TestLimits(t *testing.T) {
	for name, c := range map[string]struct {
		in   scan.Input
		opts scan.Options
	}{
		"bytes, dir":         {scan.Input{Dir: badDir}, scan.Options{MaxBytes: 100}},
		"bytes, manifests":   {scan.Input{Manifests: manifests(t, badDir)}, scan.Options{MaxBytes: 100}},
		"objects, manifests": {scan.Input{Manifests: manifests(t, badDir)}, scan.Options{MaxObjects: 3}},
		"objects, objects":   {scan.Input{Objects: objects(t, badDir)}, scan.Options{MaxObjects: 3}},
	} {
		r, err := scan.Run(context.Background(), c.in, c.opts)
		if r != nil || !errors.Is(err, scan.ErrTooLarge) {
			t.Errorf("%s: got %v, %v", name, r, err)
		}
	}
}

func TestSeverityAtLeast(t *testing.T) {
	order := []scan.Severity{scan.SeverityLow, scan.SeverityMedium, scan.SeverityHigh, scan.SeverityCritical}
	for i, a := range order {
		for j, b := range order {
			if a.AtLeast(b) != (i >= j) {
				t.Errorf("%s at least %s = %v", a, b, a.AtLeast(b))
			}
		}
	}
	// A typo must not silence the caller's gate.
	if !scan.SeverityLow.AtLeast("hihg") {
		t.Error("an unknown threshold hides findings")
	}
}

// What a rule could not judge is there to read, and the scan is complete.
func TestNotJudgedIsANote(t *testing.T) {
	in := text(strings.Replace(nets, "macvlan", "some-vendor-cni", 1) + netPod("p", "b"))
	r, err := scan.Run(context.Background(), in, scan.Options{Platform: "kubernetes"})
	if err != nil || !r.Complete {
		t.Fatalf("%+v, %v", r, err)
	}
	for _, n := range r.Notes {
		if n.Reason == "not-judged" && strings.Contains(n.Detail, "some-vendor-cni") {
			return
		}
	}
	t.Errorf("notes: %+v", r.Notes)
}
