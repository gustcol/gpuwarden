// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package policies_test evaluates the CEL of deploy/policies the way each
// form would, and compares the answers with the scanner. It uses the CEL
// standard library only, which is all the Compliance Operator has.
package policies_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/operators"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	policyDir  = "../../deploy/policies/"
	fixtureDir = "../fixtures/policies/"
	tenant     = "gpwt-team"
	// The API server stops one expression at 1,000,000 cost units. The
	// largest object has to stay well below that.
	costMargin = 500_000
)

var (
	packRules = []string{"GPW-001", "GPW-007", "GPW-008", "GPW-009", "GPW-047"}
	forms     = []string{"vap", "kyverno", "custom"}
)

type object = map[string]any

type named struct {
	Name       string `yaml:"name"`
	Expression string `yaml:"expression"`
}

type selector struct {
	MatchExpressions []struct {
		Key      string   `yaml:"key"`
		Operator string   `yaml:"operator"`
		Values   []string `yaml:"values"`
	} `yaml:"matchExpressions"`
}

type constraints struct {
	NamespaceSelector selector `yaml:"namespaceSelector"`
	ResourceRules     []struct {
		APIGroups   []string `yaml:"apiGroups"`
		APIVersions []string `yaml:"apiVersions"`
		Operations  []string `yaml:"operations"`
		Resources   []string `yaml:"resources"`
	} `yaml:"resourceRules"`
}

type document struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Annotations map[string]string `yaml:"annotations"`
	} `yaml:"metadata"`
	Spec struct {
		ID               string      `yaml:"id"`
		PolicyName       string      `yaml:"policyName"`
		Variables        []named     `yaml:"variables"`
		Validations      []named     `yaml:"validations"`
		MatchConstraints constraints `yaml:"matchConstraints"`
		MatchResources   constraints `yaml:"matchResources"`
		Expression       string      `yaml:"expression"`
		Inputs           []struct {
			Name string `yaml:"name"`
			Spec struct {
				Group    string `yaml:"group"`
				Version  string `yaml:"apiVersion"`
				Resource string `yaml:"resource"`
			} `yaml:"kubernetesInputSpec"`
		} `yaml:"inputs"`
	} `yaml:"spec"`
}

func documents(t testing.TB, file, kind string) map[string]document {
	t.Helper()
	data, err := os.ReadFile(policyDir + file)
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	out := map[string]document{}
	for {
		var d document
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if d.Kind == kind {
			out[d.Metadata.Annotations["gpuwarden.io/rule"]] = d
		}
	}
	if len(out) != len(packRules) {
		t.Fatalf("%s: %d documents of kind %s", file, len(out), kind)
	}
	return out
}

// lookups prices `key in map` the way Kyverno 1.20.0 does: by the size of the
// whole map, which for a pod spec is over the limit as soon as it is big. The
// API server charges 1. No expression may rely on the difference.
type lookups struct{}

func (lookups) CallCost(function, _ string, args []ref.Val, _ ref.Val) *uint64 {
	if function != operators.In || len(args) != 2 {
		return nil
	}
	if _, ok := args[1].(traits.Mapper); !ok {
		return nil
	}
	cost := uint64(2 * costMargin)
	return &cost
}

// program compiles one expression over the given variables.
func program(t testing.TB, expression string, names ...string) cel.Program {
	t.Helper()
	opts := make([]cel.EnvOption, 0, len(names))
	for _, n := range names {
		opts = append(opts, cel.Variable(n, cel.DynType))
	}
	env, err := cel.NewEnv(opts...)
	if err != nil {
		t.Fatal(err)
	}
	ast, issues := env.Compile(expression)
	if issues.Err() != nil {
		t.Fatalf("compile: %v\n%s", issues.Err(), expression)
	}
	p, err := env.Program(ast, cel.EvalOptions(cel.OptTrackCost), cel.CostTracking(lookups{}))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func eval(t testing.TB, p cel.Program, vars map[string]any) (any, uint64) {
	t.Helper()
	out, details, err := p.Eval(vars)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	return out, *details.ActualCost()
}

// admission is one of the two forms that judge a request.
type admission struct {
	match     map[string]constraints
	variables map[string][]struct {
		name string
		p    cel.Program
	}
	validation map[string][]cel.Program
}

type pack struct {
	admission map[string]admission
	custom    map[string]struct {
		p      cel.Program
		inputs map[string]string // apiVersion/resource to input name
		names  []string
	}
}

func load(t testing.TB) *pack {
	t.Helper()
	vap := documents(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicy")
	bindings := documents(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicyBinding")
	kyverno := documents(t, "kyverno.yaml", "ValidatingPolicy")
	p := &pack{admission: map[string]admission{}}
	for form, docs := range map[string]map[string]document{"vap": vap, "kyverno": kyverno} {
		a := admission{match: map[string]constraints{}, validation: map[string][]cel.Program{}, variables: map[string][]struct {
			name string
			p    cel.Program
		}{}}
		for id, d := range docs {
			m := d.Spec.MatchConstraints
			if form == "vap" {
				m.NamespaceSelector = bindings[id].Spec.MatchResources.NamespaceSelector
			}
			a.match[id] = m
			for _, v := range d.Spec.Variables {
				a.variables[id] = append(a.variables[id], struct {
					name string
					p    cel.Program
				}{v.Name, program(t, v.Expression, "object", "oldObject", "request", "variables")})
			}
			if len(d.Spec.Validations) == 0 {
				t.Fatalf("%s %s: no validation", form, id)
			}
			for _, v := range d.Spec.Validations {
				a.validation[id] = append(a.validation[id], program(t, v.Expression, "object", "oldObject", "request", "variables"))
			}
		}
		p.admission[form] = a
	}
	p.custom = map[string]struct {
		p      cel.Program
		inputs map[string]string
		names  []string
	}{}
	for id, d := range documents(t, "compliance-operator.yaml", "CustomRule") {
		c := p.custom[id]
		c.inputs = map[string]string{}
		for _, in := range d.Spec.Inputs {
			apiVersion := strings.TrimPrefix(in.Spec.Group+"/"+in.Spec.Version, "/")
			c.inputs[apiVersion+"/"+in.Spec.Resource] = in.Name
			c.names = append(c.names, in.Name)
		}
		c.p = program(t, d.Spec.Expression, c.names...)
		p.custom[id] = c
	}
	return p
}

func str(o object, path ...string) string {
	for _, k := range path[:len(path)-1] {
		o, _ = o[k].(object)
	}
	s, _ := o[path[len(path)-1]].(string)
	return s
}

func resourceOf(o object) string {
	kind := strings.ToLower(str(o, "kind"))
	return str(o, "apiVersion") + "/" + kind + "s"
}

func (c constraints) selects(o object) bool {
	for _, e := range c.NamespaceSelector.MatchExpressions {
		if e.Key != "kubernetes.io/metadata.name" || e.Operator != "NotIn" {
			panic("unknown selector " + e.Key + " " + e.Operator)
		}
		if slices.Contains(e.Values, str(o, "metadata", "namespace")) {
			return false
		}
	}
	return true
}

func (c constraints) matches(o object, operation, subresource string) bool {
	group, version, ok := strings.Cut(str(o, "apiVersion"), "/")
	if !ok {
		group, version = "", group
	}
	resource := strings.ToLower(str(o, "kind")) + "s" + subresource
	return c.selects(o) && slices.ContainsFunc(c.ResourceRules, func(r struct {
		APIGroups   []string `yaml:"apiGroups"`
		APIVersions []string `yaml:"apiVersions"`
		Operations  []string `yaml:"operations"`
		Resources   []string `yaml:"resources"`
	}) bool {
		return slices.Contains(r.APIGroups, group) && slices.Contains(r.APIVersions, version) &&
			slices.Contains(r.Operations, operation) && slices.Contains(r.Resources, resource)
	})
}

// admit returns the rules one admission form reports for a request, and the
// largest cost of a rule. old is nil for a create.
func (p *pack) admit(t testing.TB, form string, o, old object, subresource string) ([]string, uint64) {
	t.Helper()
	return p.review(t, form, o, old, subresource, "tenant")
}

// review is admit with the name of who asks. A Kyverno background scan has
// none: it shows every object as a create.
func (p *pack) review(t testing.TB, form string, o, old object, subresource, username string) ([]string, uint64) {
	t.Helper()
	a := p.admission[form]
	operation := "CREATE"
	var oldValue any
	if old != nil {
		operation, oldValue = "UPDATE", old
	} else if form == "kyverno" {
		// On a create Kyverno hands the expressions an empty old object,
		// where the API server hands them null.
		oldValue = object{}
	}
	var out []string
	var most uint64
	for _, id := range packRules {
		if !a.match[id].matches(o, operation, subresource) {
			continue
		}
		variables := map[string]any{}
		userInfo := object{}
		if username != "" {
			userInfo["username"] = username
		}
		vars := map[string]any{"object": o, "oldObject": oldValue, "variables": variables,
			"request": object{"operation": operation, "userInfo": userInfo}}
		var total uint64
		for _, v := range a.variables[id] {
			value, cost := eval(t, v.p, vars)
			variables[v.name], total = value, total+cost
		}
		// The limit is per expression.
		for _, v := range a.validation[id] {
			value, cost := eval(t, v, vars)
			if fmt.Sprint(value) != "true" && !slices.Contains(out, id) {
				out = append(out, id)
			}
			most = max(most, total+cost)
		}
	}
	return out, most
}

// scanned returns the rules whose CustomRule fails on a cluster that holds
// these objects.
func (p *pack) scanned(t testing.TB, objects ...object) []string {
	t.Helper()
	var out []string
	for _, id := range packRules {
		c := p.custom[id]
		vars := map[string]any{}
		for _, n := range c.names {
			vars[n] = object{"items": []any{}}
		}
		for _, o := range objects {
			if n, ok := c.inputs[resourceOf(o)]; ok {
				list := vars[n].(object)
				list["items"] = append(list["items"].([]any), any(o))
			}
		}
		if value, _ := eval(t, c.p, vars); fmt.Sprint(value) != "true" {
			out = append(out, id)
		}
	}
	return out
}

// judge returns what one form says about creating an object.
func (p *pack) judge(t testing.TB, form string, o object) []string {
	t.Helper()
	if form == "custom" {
		return p.scanned(t, o)
	}
	out, _ := p.admit(t, form, o, nil, "")
	return out
}

var supporting = []string{"Namespace", "RuntimeClass", "DeviceClass", "ResourceClaimTemplate"}

func fixture(t testing.TB, file string) (support, workloads []object) {
	t.Helper()
	data, err := os.ReadFile(fixtureDir + file)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var o object
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(supporting, str(o, "kind")) {
			support = append(support, o)
		} else {
			workloads = append(workloads, o)
		}
	}
	if len(workloads) == 0 {
		t.Fatalf("%s holds no workload", file)
	}
	return support, workloads
}

// scanner returns what gpuwarden scan says about each workload of a fixture.
func scanner(t testing.TB, file string) map[string][]string {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(fixtureDir + file)
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res, rules.Options{})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	for _, f := range out.Findings {
		key := f.Kind + " " + f.Name
		if slices.Contains(packRules, f.RuleID) && !slices.Contains(found[key], f.RuleID) {
			found[key] = append(found[key], f.RuleID)
			slices.Sort(found[key])
		}
	}
	return found
}

func key(o object) string { return str(o, "kind") + " " + str(o, "metadata", "name") }

func TestEveryFormAgreesWithTheScannerOnTheFixtures(t *testing.T) {
	p := load(t)
	reported := map[string]bool{}
	for _, file := range []string{"caught.yaml", "pass.yaml", "dra.yaml"} {
		want := scanner(t, file)
		// Admission cannot resolve a claim, see the guide.
		if file == "dra.yaml" {
			want["Pod dra-env"] = []string{"GPW-009"}
			want["Pod dra-runtime"] = []string{"GPW-047"}
		}
		_, workloads := fixture(t, file)
		for _, o := range workloads {
			for _, form := range forms {
				w := want[key(o)]
				// The CustomRules read these two through their pods.
				if kind := str(o, "kind"); form == "custom" && (kind == "ReplicaSet" || kind == "ReplicationController") {
					w = nil
				}
				got := p.judge(t, form, o)
				if !slices.Equal(got, w) {
					t.Errorf("%s %s %s: %v, want %v", file, form, key(o), got, w)
				}
				if file == "caught.yaml" {
					for _, id := range got {
						reported[form+id] = true
					}
					if len(want[key(o)]) == 0 {
						t.Errorf("caught.yaml %s: the scanner reports nothing", key(o))
					}
				}
				if file == "pass.yaml" && len(want[key(o)]) != 0 {
					t.Errorf("pass.yaml %s: the scanner reports %v", key(o), want[key(o)])
				}
			}
		}
	}
	for _, form := range forms {
		for _, id := range packRules {
			if !reported[form+id] {
				t.Errorf("%s: no fixture breaks %s", form, id)
			}
		}
	}
}

func clone(o object) object {
	b, err := json.Marshal(o)
	if err != nil {
		panic(err)
	}
	var out object
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func in(o object, namespace string) object {
	c := clone(o)
	c["metadata"].(object)["namespace"] = namespace
	return c
}

func TestOnlyThePlatformNamespacesAreLeftOut(t *testing.T) {
	p := load(t)
	_, workloads := fixture(t, "caught.yaml")
	for _, o := range workloads {
		for _, form := range forms {
			want := p.judge(t, form, o)
			for _, ns := range []string{"default", "ops", "team-a", "kube-team", "openshiftx", "gpu-operator-team", "o"} {
				if got := p.judge(t, form, in(o, ns)); !slices.Equal(got, want) {
					t.Errorf("%s %s in %s: %v, want %v", form, key(o), ns, got, want)
				}
			}
			for _, ns := range []string{"kube-system", "kube-public", "kube-node-lease"} {
				if got := p.judge(t, form, in(o, ns)); len(got) != 0 {
					t.Errorf("%s %s in %s: %v, want nothing", form, key(o), ns, got)
				}
			}
			for _, ns := range []string{"openshift", "openshift-monitoring"} {
				w := want
				if form == "custom" {
					w = nil
				}
				if got := p.judge(t, form, in(o, ns)); !slices.Equal(got, w) {
					t.Errorf("%s %s in %s: %v, want %v", form, key(o), ns, got, w)
				}
			}
		}
	}
}

// wrap puts a pod spec into a workload of the given kind.
func wrap(kind string, spec object) object {
	template := object{"spec": clone(spec)}
	o := object{"apiVersion": "apps/v1", "kind": kind, "metadata": object{"name": "w", "namespace": tenant},
		"spec": object{"template": template}}
	switch kind {
	case "Pod":
		o["apiVersion"], o["spec"] = "v1", clone(spec)
	case "ReplicationController":
		o["apiVersion"] = "v1"
	case "Job":
		o["apiVersion"] = "batch/v1"
	case "CronJob":
		o["apiVersion"] = "batch/v1"
		o["spec"] = object{"jobTemplate": object{"spec": object{"template": template}}}
	}
	return o
}

// The fixtures don't break every rule with every kind, and each CustomRule has
// its own list of filters.
func TestEveryRuleReadsEveryKind(t *testing.T) {
	p := load(t)
	want := scanner(t, "caught.yaml")
	_, workloads := fixture(t, "caught.yaml")
	broken := map[string]object{}
	for _, o := range workloads {
		if ids := want[key(o)]; len(ids) == 1 && broken[ids[0]] == nil {
			broken[ids[0]] = podSpec(o)
		}
	}
	kinds := []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob"}
	for _, id := range packRules {
		if broken[id] == nil {
			t.Fatalf("no fixture breaks only %s", id)
		}
		for _, kind := range kinds {
			for _, form := range forms {
				// The CustomRules read these two through their pods.
				if form == "custom" && (kind == "ReplicaSet" || kind == "ReplicationController") {
					continue
				}
				o := wrap(kind, broken[id])
				if got := p.judge(t, form, o); !slices.Equal(got, []string{id}) {
					t.Errorf("%s %s: %v, want %s", form, kind, got, id)
				}
				if got := p.judge(t, form, in(o, "kube-system")); len(got) != 0 {
					t.Errorf("%s %s in kube-system: %v, want nothing", form, kind, got)
				}
			}
		}
	}
}

// podSpec is the pod spec inside a workload.
func podSpec(o object) object {
	spec := o["spec"].(object)
	switch str(o, "kind") {
	case "Pod":
		return spec
	case "CronJob":
		spec = spec["jobTemplate"].(object)["spec"].(object)
	}
	return spec["template"].(object)["spec"].(object)
}

// An update that changes no pod spec is let through, or a namespace with a
// job in it could never be deleted under Deny. A changed spec is judged, on
// an object that is being deleted too.
func TestUpdatesAreJudgedOnlyWhenThePodSpecChanges(t *testing.T) {
	p := load(t)
	_, workloads := fixture(t, "caught.yaml")
	for _, o := range workloads {
		for _, form := range []string{"vap", "kyverno"} {
			created := p.judge(t, form, o)
			old := clone(o)
			old["metadata"].(object)["finalizers"] = []any{"batch.kubernetes.io/job-tracking"}

			same := clone(o)
			same["metadata"].(object)["labels"] = object{"changed": "yes"}
			ending := clone(same)
			ending["metadata"].(object)["deletionTimestamp"] = "2026-01-01T00:00:00Z"
			for name, update := range map[string]object{"metadata": same, "deleting": ending} {
				if got, _ := p.admit(t, form, update, old, ""); len(got) != 0 {
					t.Errorf("%s %s, %s update: %v, want nothing", form, key(o), name, got)
				}
			}
			for name, update := range map[string]object{"image": clone(o), "image while deleting": clone(ending)} {
				podSpec(update)["containers"].([]any)[0].(object)["image"] = "registry.example/other"
				if got, _ := p.admit(t, form, update, old, ""); !slices.Equal(got, created) {
					t.Errorf("%s %s, %s update: %v, want %v", form, key(o), name, got, created)
				}
			}
		}
	}
	// An ephemeral container is a change to the spec.
	for _, form := range []string{"vap", "kyverno"} {
		old := object{"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": "p", "namespace": tenant},
			"spec": object{"containers": []any{object{"name": "c"}}}}
		debug := clone(old)
		debug["spec"].(object)["ephemeralContainers"] = []any{object{"name": "d",
			"env": []any{object{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}}}}
		if got, _ := p.admit(t, form, debug, old, "/ephemeralcontainers"); !slices.Equal(got, []string{"GPW-009"}) {
			t.Errorf("%s: ephemeral container: %v", form, got)
		}
	}
}

func TestEmptyObjectsDoNotFail(t *testing.T) {
	p := load(t)
	for _, o := range []object{
		{"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": "p", "namespace": tenant}, "spec": object{}},
		{"apiVersion": "v1", "kind": "ReplicationController", "metadata": object{"name": "r", "namespace": tenant}, "spec": object{}},
		{"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": "p", "namespace": tenant}, "spec": object{
			"containers": []any{object{"name": "c", "env": []any{}, "resources": object{}}}, "volumes": []any{}}},
	} {
		for _, form := range forms {
			if got := p.judge(t, form, o); len(got) != 0 {
				t.Errorf("%s %s: %v", form, key(o), got)
			}
		}
	}
}

// repeat builds a list of n items.
func repeat(n int, item func(int) any) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = item(i)
	}
	return out
}

func pod(spec object) object {
	return object{"apiVersion": "v1", "kind": "Pod", "metadata": object{"name": "big", "namespace": tenant}, "spec": spec}
}

func hostPath(path string) func(int) any {
	return func(i int) any { return object{"name": fmt.Sprint("v", i), "hostPath": object{"path": path}} }
}

// padded spells a path with "/./" until it is about n characters long.
func padded(n int, end string) string { return strings.Repeat("/.", (n-len(end))/2) + end }

// migKeys are names the pattern is tried on and that don't match it.
func migKeys(n int) object {
	out := object{}
	for i := range n {
		out[fmt.Sprintf("nvidia.com/mig-%055d", i)] = "1"
	}
	return out
}

func keys(n int) object {
	out := object{}
	for i := range n {
		out[fmt.Sprintf("example.com/r%d", i)] = "1"
	}
	return out
}

// Objects over each bound, the largest ones the policies still look into, and
// long lists where the cost grows with the length.
func worstCases() map[string]struct {
	pod  object
	want []string
} {
	visible := object{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}
	other := func(i int) any { return object{"name": "A"} }
	full := func(env []any, resources int) func(int) any {
		return func(i int) any {
			return object{"name": fmt.Sprint("c", i), "env": env,
				"resources": object{"limits": keys(resources), "requests": keys(resources)}}
		}
	}
	// Every list at its bound, the variable last.
	bounded := func(env, resources int) object {
		spec := object{"runtimeClassName": "nvidia"}
		for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
			c := repeat(64, full(repeat(env, other), resources))
			spec[list] = c
		}
		last := repeat(env, other)
		last[env-1] = visible
		spec["ephemeralContainers"].([]any)[63] = object{"name": "last", "env": last}
		return pod(spec)
	}
	gpu := func(i int) any {
		return object{"name": "c", "env": []any{visible}, "resources": object{"limits": object{"nvidia.com/gpu": "1"}}}
	}
	device := hostPath("/dev/nvidia0")(0)
	type c = struct {
		pod  object
		want []string
	}
	// Every container at the bounds of the mount check, nothing under the root.
	near := func(n, length int) []any {
		return repeat(n, func(int) any {
			return object{"name": "h", "mountPath": "/x" + padded(length-2, "/nvidia-container-devices/a")}
		})
	}
	mounts := func(perContainer, matching, length int) object {
		m := append(near(matching, length), repeat(perContainer-matching, func(int) any {
			return object{"name": "h", "mountPath": "/data"}
		})...)
		spec := object{"volumes": []any{hostPath("/srv")(0), object{"name": "h", "hostPath": object{"path": "/srv"}}}}
		for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
			spec[list] = repeat(64, func(int) any { return object{"name": "c", "volumeMounts": m} })
		}
		return pod(spec)
	}
	names := func(n int) object {
		spec := object{"runtimeClassName": "nvidia"}
		for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
			spec[list] = repeat(64, func(int) any {
				return object{"name": "c", "env": []any{visible}, "resources": object{"limits": migKeys(n)}}
			})
		}
		return pod(spec)
	}
	return map[string]c{
		"every mount at its bound": {mounts(64, 4, 128), nil},
		"every name at its bound":  {names(4), []string{"GPW-009", "GPW-047"}},
		"long paths before the device": {pod(object{"volumes": append(repeat(30, hostPath(padded(4000, "/x"))), device)}),
			[]string{"GPW-007", "GPW-008"}},
		"as much path as fits": {pod(object{"volumes": repeat(300, hostPath(padded(4000, "/x")))}), []string{"GPW-007", "GPW-008"}},
		"one huge path":        {pod(object{"volumes": []any{hostPath(padded(20_000, "/x"))(0)}}), []string{"GPW-007", "GPW-008"}},
		"longest judged paths": {pod(object{"volumes": append(repeat(63, hostPath(padded(512, "/x"))), device)}), []string{"GPW-008"}},
		"volumes without a host path": {pod(object{"volumes": append(repeat(40_000, func(i int) any {
			return object{"name": "e", "emptyDir": object{}}
		}), device)}), []string{"GPW-007", "GPW-008"}},
		"every list at its bound": {bounded(256, 16), []string{"GPW-009", "GPW-047"}},
		"one long env list": {pod(object{"runtimeClassName": "nvidia",
			"containers": []any{object{"name": "c", "env": append(repeat(1_000, other), visible)}}}),
			[]string{"GPW-009", "GPW-047"}},
		"many resource names": {pod(object{"runtimeClassName": "nvidia",
			"containers": []any{object{"name": "c", "env": []any{visible}, "resources": object{"limits": keys(1_000)}}}}),
			[]string{"GPW-009", "GPW-047"}},
		"many containers": {pod(object{"runtimeClassName": "nvidia",
			"containers": append(repeat(10_000, gpu), object{"name": "bad", "env": []any{visible}})}),
			[]string{"GPW-009", "GPW-047"}},
		"as many annotations as are read": {func() object {
			a := object{}
			for i := range 240 {
				a[fmt.Sprintf("example.com/%d", i)] = "x"
			}
			for i := range 16 {
				a[fmt.Sprintf("nvidia.cdi.k8s.io/container.z%d", i)] = strings.Repeat("v", 2048)
			}
			o := pod(object{"containers": repeat(64, func(int) any { return object{"name": "c"} }),
				"initContainers":      repeat(64, func(int) any { return object{"name": "c"} }),
				"ephemeralContainers": repeat(64, func(int) any { return object{"name": "c"} })})
			o["metadata"].(object)["annotations"] = a
			return o
		}(), nil},
		"the largest device values": {func() object {
			a := object{}
			for i := range 16 {
				a[fmt.Sprintf("cdi.k8s.io/%d", i)] = strings.Repeat("v", 2048)
			}
			return annotated(a)
		}(), nil},
		"very many annotations": {func() object {
			a := object{}
			for i := range 20_000 {
				a[fmt.Sprint(i)] = ""
			}
			return annotated(a)
		}(), []string{"GPW-009"}},
		"many containers without env": {pod(object{"runtimeClassName": "nvidia",
			"containers": repeat(50_000, func(int) any { return object{"name": "c"} })}), []string{"GPW-047"}},
	}
}

func TestTheLargestObjectsStayWithinTheCostLimit(t *testing.T) {
	p := load(t)
	for name, c := range worstCases() {
		for _, form := range []string{"vap", "kyverno"} {
			got, cost := p.admit(t, form, c.pod, nil, "")
			if !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: %v, want %v", form, name, got, c.want)
			}
			if cost > costMargin {
				t.Errorf("%s, %s: cost %d, want at most %d", form, name, cost, costMargin)
			}
			// An update compares the two specs before anything else.
			old := clone(c.pod)
			old["spec"].(object)["priority"] = float64(1)
			if got, cost := p.admit(t, form, c.pod, old, ""); !slices.Equal(got, c.want) || cost > costMargin {
				t.Errorf("%s, %s, update: %v, cost %d", form, name, got, cost)
			}
			if form == "vap" {
				t.Logf("%s: cost %d", name, cost)
			}
		}
	}
}

// expect fails when a form says something else than the scanner does about one
// pod, unless the case says what the form should say.
func (p *pack) expect(t *testing.T, name string, o object, forms []string, want []string) {
	t.Helper()
	for _, form := range forms {
		if got := p.judge(t, form, o); !slices.Equal(got, want) {
			t.Errorf("%s, %s: %v, want %v", name, form, got, want)
		}
	}
}

// scanAll returns what the scanner says about each pod, by name.
func scanAll(t *testing.T, pods []object) map[string][]string {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	var doc strings.Builder
	for _, o := range pods {
		b, err := json.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		doc.WriteString("---\n" + string(b) + "\n")
	}
	res, err := collect.Decode([]byte(doc.String()))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string][]string{}
	for _, f := range rules.Evaluate(rs, res) {
		if slices.Contains(packRules, f.RuleID) && !slices.Contains(found[f.Name], f.RuleID) {
			found[f.Name] = append(found[f.Name], f.RuleID)
			slices.Sort(found[f.Name])
		}
	}
	return found
}

func TestRequestNamesAgreeWithTheScanner(t *testing.T) {
	p := load(t)
	names := []string{"amd.com/gpu", "gpu.intel.com/i915", "nvidia.com/", "nvidia.com/rdma_shared", "example.com/gpu",
		"nvidia.com/vgpu", "nvidia.com/pgpu", "nvidia.com/a100", "nvidia.com/gpu1", "nvidia.com/gpu.xyz",
		"deviceclass.resource.kubernetes.io/other", "deviceclass.resource.kubernetes.io/gpu.nvidia.com.x"}
	for _, class := range []string{"gpu.nvidia.com", "mig.nvidia.com", "vfio.gpu.nvidia.com"} {
		names = append(names, "deviceclass.resource.kubernetes.io/"+class)
	}
	for _, base := range []string{"gpu", "mig-1g.5gb", "mig-2c.3g.20gb", "mig-7g.79gb", "mig-none", "mig-", "mig-1g.5gbx"} {
		for _, end := range []string{"", ".shared", ".me", ".me.all", "-me", ".gfx", ".sharedx"} {
			names = append(names, "nvidia.com/"+base+end, "x/nvidia.com/"+base+end)
		}
	}
	var pods []object
	for i, n := range names {
		o := pod(object{"runtimeClassName": "nvidia", "containers": []any{object{"name": "c",
			"env":       []any{object{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}},
			"resources": object{"limits": object{n: "1"}}}}})
		o["metadata"].(object)["name"] = fmt.Sprint("p", i)
		pods = append(pods, o)
	}
	// The scanner reads the RuntimeClass, the policies go by its name.
	found := scanAll(t, append(pods, object{"apiVersion": "node.k8s.io/v1", "kind": "RuntimeClass",
		"metadata": object{"name": "nvidia"}, "handler": "nvidia"}))
	for i, o := range pods {
		p.expect(t, names[i], o, forms, found[fmt.Sprint("p", i)])
	}
}

func TestEveryReferenceIsReported(t *testing.T) {
	p := load(t)
	for _, from := range []string{"secretKeyRef", "configMapKeyRef", "fieldRef", "resourceFieldRef"} {
		c := object{"name": "c", "env": []any{object{"name": "NVIDIA_VISIBLE_DEVICES", "valueFrom": object{from: object{}}}}}
		p.expect(t, from, pod(object{"containers": []any{c}}), forms, []string{"GPW-009"})
		c["resources"] = object{"limits": object{"nvidia.com/gpu": "1"}}
		p.expect(t, from+" with a request", pod(object{"containers": []any{c}}), forms, nil)
	}
}

func TestARequestDoesNotCountWhereNodeNameSkipsTheScheduler(t *testing.T) {
	p := load(t)
	spec := object{"nodeName": "n1", "runtimeClassName": "nvidia", "containers": []any{object{"name": "c", "image": "i",
		"env":       []any{object{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}},
		"resources": object{"limits": object{"nvidia.com/gpu": "1"}}}}}
	both := []string{"GPW-009", "GPW-047"}
	p.expect(t, "new pod", wrap("Pod", spec), []string{"vap", "kyverno"}, both)
	for _, kind := range []string{"Deployment", "Job", "CronJob"} {
		p.expect(t, kind, wrap(kind, spec), forms, both)
	}
	// A pod that exists has a nodeName, however it got it.
	p.expect(t, "custom pod", wrap("Pod", spec), []string{"custom"}, nil)
	// On a create the API server refuses only a resourceVersion that reads as
	// a positive number, and after admission. Whatever a tenant sends there,
	// the pod is new.
	for _, version := range []string{"", "0", "00", "x", "+1", "-1", " 1", "1 ", "01", "1.0", "1e3", "7",
		"9223372036854775808", "9999999999999999999", "18446744073709551616", "99999999999999999999"} {
		sent := wrap("Pod", spec)
		sent["metadata"].(object)["resourceVersion"] = version
		p.expect(t, "create with resourceVersion "+strconv.Quote(version), sent, []string{"vap", "kyverno"}, both)
	}
	// A background scan has no user, and what it reads has a real version.
	existing := wrap("Pod", spec)
	for _, version := range []string{"1", "7", "9223372036854775807"} {
		existing["metadata"].(object)["resourceVersion"] = version
		if got, _ := p.review(t, "kyverno", existing, nil, "", ""); len(got) != 0 {
			t.Errorf("background scan at resourceVersion %s: %v", version, got)
		}
	}
	// Without a user and without a real version nothing says it exists.
	for _, version := range []string{"0", "x", "+1", "99999999999999999999"} {
		existing["metadata"].(object)["resourceVersion"] = version
		if got, _ := p.review(t, "kyverno", existing, nil, "", ""); !slices.Equal(got, both) {
			t.Errorf("no user, resourceVersion %q: %v", version, got)
		}
	}
	for _, form := range []string{"vap", "kyverno"} {
		changed := clone(existing)
		podSpec(changed)["containers"].([]any)[0].(object)["image"] = "other"
		if got, _ := p.admit(t, form, changed, existing, ""); len(got) != 0 {
			t.Errorf("%s, pod update: %v", form, got)
		}
		// A template is judged on updates too.
		d := wrap("Deployment", spec)
		old := clone(d)
		podSpec(old)["containers"].([]any)[0].(object)["image"] = "other"
		if got, _ := p.admit(t, form, d, old, ""); !slices.Equal(got, both) {
			t.Errorf("%s, template update: %v", form, got)
		}
	}
}

// mounting is a pod that mounts a volume of the given source at each path.
func mounting(name string, volume object, resources object, mounts ...object) object {
	volume["name"] = "d"
	var m []any
	for _, one := range mounts {
		one["name"] = "d"
		m = append(m, one)
	}
	o := pod(object{"volumes": []any{volume}, "containers": []any{object{"name": "c", "volumeMounts": m, "resources": resources}}})
	o["metadata"].(object)["name"] = name
	return o
}

func TestDeviceListMountsAgreeWithTheScanner(t *testing.T) {
	p := load(t)
	const root = "/var/run/nvidia-container-devices"
	roots := []string{root, "var/run/nvidia-container-devices", "//var//run/nvidia-container-devices",
		"/./var/./run/./nvidia-container-devices", "./var/run/nvidia-container-devices", "/run/nvidia-container-devices",
		"/var/run/nvidia-container-device", "/data/var/run/nvidia-container-devices", "/var/run/x/nvidia-container-devices",
		"/var/x/run/nvidia-container-devices", "/VAR/run/nvidia-container-devices"}
	ends := []string{"", "/", "//", "/.", "/./", "/./.", "/all", "all", "x", ".", "..x", "/.x", "/..x", "//cdi/a", "/./0",
		"/a\nb", "/imex/0", " ", "/é"}
	host := func() object { return object{"hostPath": object{"path": "/dev/null"}} }
	var pods []object
	var paths []string
	for _, r := range roots {
		for _, e := range ends {
			paths = append(paths, r+e)
			pods = append(pods, mounting(fmt.Sprint("p", len(pods)), host(), object{}, object{"mountPath": r + e}))
		}
	}
	found := scanAll(t, pods)
	for i, o := range pods {
		p.expect(t, strconv.Quote(paths[i]), o, forms, found[fmt.Sprint("p", i)])
	}

	// With ".." the CEL can't resolve the path, so it may report more.
	var up []object
	paths = nil
	for _, path := range []string{root + "/..", root + "/../x", root + "/all/..", "/var/run/x/../nvidia-container-devices/all",
		"/var/x/../run/nvidia-container-devices/all", "/a/../var/run/nvidia-container-devices/0", "../var/run/nvidia-container-devices/0"} {
		paths = append(paths, path)
		up = append(up, mounting(fmt.Sprint("u", len(up)), host(), object{}, object{"mountPath": path}))
	}
	found = scanAll(t, up)
	for i, o := range up {
		for _, form := range forms {
			if got := p.judge(t, form, o); len(found[fmt.Sprint("u", i)]) != 0 && !slices.Contains(got, "GPW-009") {
				t.Errorf("%q, %s: %v, the scanner reports it", paths[i], form, got)
			}
		}
	}

	all := object{"mountPath": root + "/all"}
	gpu := object{"limits": object{"nvidia.com/gpu": "1"}}
	want := []string{"GPW-009"}
	p.expect(t, "with a request", mounting("a", host(), gpu, clone(all)), forms, want)
	for name, o := range map[string]object{
		"subPath":     mounting("a", host(), object{}, object{"mountPath": root + "/all", "subPath": "x"}),
		"subPathExpr": mounting("a", host(), object{}, object{"mountPath": root + "/all", "subPathExpr": "x"}),
		"emptyDir":    mounting("a", object{"emptyDir": object{}}, object{}, clone(all)),
		"no mounts":   mounting("a", host(), object{}),
	} {
		p.expect(t, name, o, forms, nil)
	}
	// A mount of another volume than the host path.
	other := mounting("a", object{"emptyDir": object{}}, object{}, clone(all))
	other["spec"].(object)["volumes"] = append(other["spec"].(object)["volumes"].([]any),
		object{"name": "h", "hostPath": object{"path": "/srv"}})
	p.expect(t, "another volume", other, forms, nil)

	// What is over a bound is reported without being read.
	harmless := func() object { return object{"mountPath": "/data"} }
	many := func(n int, one func() object) []object {
		out := make([]object, n)
		for i := range out {
			out[i] = one()
		}
		return out
	}
	near := func() object { return object{"mountPath": "/data/nvidia-container-devices"} }
	p.expect(t, "65 mounts", mounting("a", host(), object{}, many(65, harmless)...), forms, want)
	p.expect(t, "64 mounts", mounting("a", host(), object{}, many(64, harmless)...), forms, nil)
	p.expect(t, "5 near mounts", mounting("a", host(), object{}, many(5, near)...), forms, want)
	p.expect(t, "a long near path", mounting("a", host(), object{}, object{"mountPath": padded(200, "/x/nvidia-container-devices")}), forms, want)
	p.expect(t, "a long other path", mounting("a", host(), object{}, object{"mountPath": padded(200, "/x/y")}), forms, nil)
	crowded := mounting("a", host(), object{}, clone(all))
	for i := range 70 {
		crowded["spec"].(object)["volumes"] = append(crowded["spec"].(object)["volumes"].([]any),
			object{"name": fmt.Sprint("e", i), "emptyDir": object{}})
	}
	// GPW-007 and 008 report a host path among that many volumes too.
	p.expect(t, "over 64 volumes", crowded, forms, []string{"GPW-007", "GPW-008", "GPW-009"})
}

// annotated is a pod with one container, c, and the given annotations.
func annotated(annotations object) object {
	o := pod(object{"containers": []any{object{"name": "c"}}})
	o["metadata"].(object)["annotations"] = annotations
	return o
}

func TestDeviceAnnotationsAgreeWithTheScanner(t *testing.T) {
	p := load(t)
	keys := []string{"cdi.k8s.io/x", "cdi.k8s.io", "x.cdi.k8s.io/y", "nvidia.cdi.k8s.io", "nvidia.cdi.k8s.io/pod",
		"nvidia.cdi.k8s.io/container.c", "nvidia.cdi.k8s.io/container.z", "nvidia.cdi.k8s.io/other"}
	values := []string{"all", "0", "1:0", "GPU-0f1", "MIG-0f1", "0a", "GPU-", "", ",", "nvidia.com/gpu=all", "nvidia.com/gpu=0",
		"nvidia.com/gpu=", "nvidia.com/gpu", "vendor.example/dev=a", "vendor.example/dev=a,nvidia.com/gpu=1",
		"nvidia.com/gpu=1,vendor.example/dev=a", " nvidia.com/gpu=1", "xnvidia.com/gpu=1", "nvidia.com/imex-channel=0",
		"runtime.nvidia.com/gpu=0", "management.nvidia.com/gpu=all", "k8s.device-plugin.nvidia.com/gpu=GPU-1",
		"k8s.device-plugin.nvidia.com/imex-channel=1", "k8s.gpu.nvidia.com/device=gpu-0", "k8s.gpu.nvidia.com/claim=a",
		"nvidia.com/pgpu=1"}
	var pods []object
	var names []string
	for _, k := range keys {
		for _, v := range values {
			names = append(names, k+": "+strconv.Quote(v))
			o := annotated(object{k: v})
			o["metadata"].(object)["name"] = fmt.Sprint("p", len(pods))
			pods = append(pods, o)
		}
	}
	// The NRI plugin reads the most specific key of a container and no other.
	for _, a := range []object{
		{"nvidia.cdi.k8s.io/container.c": "vendor.example/dev=a", "nvidia.cdi.k8s.io/pod": "nvidia.com/gpu=all"},
		{"nvidia.cdi.k8s.io/pod": "vendor.example/dev=a", "nvidia.cdi.k8s.io": "nvidia.com/gpu=all"},
		{"nvidia.cdi.k8s.io/container.z": "vendor.example/dev=a", "nvidia.cdi.k8s.io": "nvidia.com/gpu=all"},
	} {
		names = append(names, fmt.Sprint(a))
		o := annotated(a)
		o["metadata"].(object)["name"] = fmt.Sprint("p", len(pods))
		pods = append(pods, o)
	}
	found := scanAll(t, pods)
	for i, o := range pods {
		p.expect(t, names[i], o, forms, found[fmt.Sprint("p", i)])
	}

	// Over a bound nothing is read.
	want := []string{"GPW-009"}
	many := object{}
	for i := range 17 {
		many[fmt.Sprint("cdi.k8s.io/", i)] = "vendor.example/dev=a"
	}
	p.expect(t, "17 device annotations", annotated(many), forms, want)
	delete(many, "cdi.k8s.io/0")
	p.expect(t, "16 device annotations", annotated(many), forms, nil)
	p.expect(t, "a long value", annotated(object{"cdi.k8s.io/x": strings.Repeat("v", 2049)}), forms, want)
	other := object{}
	for i := range 257 {
		other[fmt.Sprint("example.com/", i)] = "x"
	}
	p.expect(t, "257 annotations", annotated(other), forms, want)
	delete(other, "example.com/0")
	p.expect(t, "256 annotations", annotated(other), forms, nil)
}

// An annotation can be added to a pod that runs.
func TestAnAddedDeviceAnnotationIsJudged(t *testing.T) {
	p := load(t)
	device := object{"cdi.k8s.io/x": "nvidia.com/gpu=all"}
	plain := annotated(object{"example.com/a": "1"})
	added := annotated(object{"example.com/a": "1", "cdi.k8s.io/x": "nvidia.com/gpu=all"})
	changed := annotated(object{"cdi.k8s.io/x": "nvidia.com/gpu=0"})
	for _, form := range []string{"vap", "kyverno"} {
		for name, c := range map[string]struct {
			new, old object
			want     []string
		}{
			"added":              {added, plain, []string{"GPW-009"}},
			"changed":            {changed, annotated(device), []string{"GPW-009"}},
			"another annotation": {added, annotated(device), nil},
			"removed":            {plain, added, nil},
		} {
			if got, _ := p.admit(t, form, c.new, c.old, ""); !slices.Equal(got, c.want) {
				t.Errorf("%s, %s: %v, want %v", form, name, got, c.want)
			}
		}
		d := wrap("Deployment", object{"containers": []any{object{"name": "c"}}})
		with := clone(d)
		with["spec"].(object)["template"].(object)["metadata"] = object{"annotations": clone(device)}
		if got, _ := p.admit(t, form, with, d, ""); !slices.Equal(got, []string{"GPW-009"}) {
			t.Errorf("%s, added to a template: %v", form, got)
		}
	}
}

// More than four nvidia.com/ limits in one container are not read, so none of
// them counts, unlike in the scan.
func TestMoreThanFourNvidiaNamesCountAsNoRequest(t *testing.T) {
	p := load(t)
	limits := object{"nvidia.com/gpu": "1", "nvidia.com/rdma_a": "1", "nvidia.com/rdma_b": "1", "nvidia.com/rdma_c": "1"}
	spec := object{"runtimeClassName": "nvidia", "containers": []any{object{"name": "c",
		"env":       []any{object{"name": "NVIDIA_VISIBLE_DEVICES", "value": "all"}},
		"resources": object{"limits": limits}}}}
	p.expect(t, "four names", pod(spec), forms, nil)
	limits["nvidia.com/rdma_d"] = "1"
	p.expect(t, "five names", pod(spec), forms, []string{"GPW-009", "GPW-047"})
}
