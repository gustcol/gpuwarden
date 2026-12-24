// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The policy pack in deploy/policies writes each check once in CEL and ships
// it three ways. There is no CEL library here, so these tests check the
// structure, that the three forms carry the same expression, and that the
// path patterns agree with the scanner.

const policyDir = "../../deploy/policies/"

var packRules = []string{"GPW-001", "GPW-007", "GPW-008", "GPW-009", "GPW-047"}

type policyDoc struct {
	Kind     string
	Metadata struct {
		Name, Namespace string
		Annotations     map[string]string
	}
	Spec map[string]any
}

func policyDocs(t *testing.T, file string) []policyDoc {
	t.Helper()
	data, err := os.ReadFile(policyDir + file)
	if err != nil {
		t.Fatal(err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var out []policyDoc
	for {
		var d policyDoc
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			return out
		} else if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		out = append(out, d)
	}
}

// byRule returns the documents of one kind by the rule ID they name.
func byRule(t *testing.T, file, kind string) map[string]policyDoc {
	t.Helper()
	out := map[string]policyDoc{}
	for _, d := range policyDocs(t, file) {
		if d.Kind != kind {
			continue
		}
		id := d.Metadata.Annotations["gpuwarden.io/rule"]
		if _, twice := out[id]; twice {
			t.Errorf("%s: two %s for %q", file, kind, id)
		}
		if !strings.HasPrefix(d.Metadata.Name, "gpuwarden-"+strings.ToLower(id)+"-") {
			t.Errorf("%s: %s %q does not carry rule %q in its name", file, kind, d.Metadata.Name, id)
		}
		out[id] = d
	}
	ids := make([]string, 0, len(out))
	for id := range out {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if !slices.Equal(ids, packRules) {
		t.Fatalf("%s: %s cover %v, want %v", file, kind, ids, packRules)
	}
	return out
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func expressionsOf(t *testing.T, d policyDoc) []string {
	t.Helper()
	v, _ := d.Spec["validations"].([]any)
	if len(v) == 0 {
		t.Fatalf("%s: no validation", d.Metadata.Name)
	}
	var out []string
	for _, one := range v {
		m, _ := one.(map[string]any)
		msg, _ := m["message"].(string)
		if !strings.HasPrefix(msg, d.Metadata.Annotations["gpuwarden.io/rule"]+":") {
			t.Errorf("%s: the message does not start with the rule ID", d.Metadata.Name)
		}
		e, _ := m["expression"].(string)
		out = append(out, e)
	}
	return out
}

var spaces = regexp.MustCompile(`\s+`)

func squash(s string) string { return spaces.ReplaceAllString(s, "") }

// coreOf is the check itself: what stands inside exists(s, ...).
func coreOf(t *testing.T, expression string) string {
	t.Helper()
	_, rest, ok := strings.Cut(squash(expression), ".exists(s,")
	if !ok {
		t.Fatalf("no exists(s, in %q", expression)
	}
	depth, quoted := 1, false
	for i, c := range rest {
		switch {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			if depth--; depth == 0 {
				return rest[:i]
			}
		}
	}
	t.Fatalf("unbalanced expression %q", expression)
	return ""
}

func TestPolicyRulesAreInTheCatalogue(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	title := map[string]string{}
	severity := map[string]string{}
	for _, r := range rs {
		title[r.ID], severity[r.ID] = r.Title, r.Severity
	}
	custom := byRule(t, "compliance-operator.yaml", "CustomRule")
	for id, d := range byRule(t, "kyverno.yaml", "ValidatingPolicy") {
		if title[id] == "" {
			t.Fatalf("%s is not in the catalogue", id)
		}
		c := custom[id]
		if c.Spec["id"] != id || c.Spec["title"] != title[id] || d.Metadata.Annotations["policies.kyverno.io/title"] != title[id] {
			t.Errorf("%s: id or title differs from the catalogue", id)
		}
		// The Compliance Operator has no critical severity.
		want := strings.Replace(severity[id], "critical", "high", 1)
		if c.Spec["severity"] != want {
			t.Errorf("%s: severity %v, want %s", id, c.Spec["severity"], want)
		}
	}
}

func TestPoliciesOnlyReportByDefault(t *testing.T) {
	for id, d := range byRule(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicy") {
		// With Fail, a configuration error rejects requests under Warn too.
		if d.Spec["failurePolicy"] != "Ignore" {
			t.Errorf("%s: failurePolicy %v", id, d.Spec["failurePolicy"])
		}
	}
	for id, d := range byRule(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicyBinding") {
		if got := asJSON(t, d.Spec["validationActions"]); got != `["Warn","Audit"]` {
			t.Errorf("%s: binding actions %s", id, got)
		}
		if d.Spec["policyName"] != d.Metadata.Name {
			t.Errorf("%s: binding names another policy", id)
		}
	}
	for id, d := range byRule(t, "kyverno.yaml", "ValidatingPolicy") {
		if got := asJSON(t, d.Spec["validationActions"]); got != `["Warn","Audit"]` {
			t.Errorf("%s: actions %s", id, got)
		}
		if d.Spec["failurePolicy"] != "Ignore" {
			t.Errorf("%s: a webhook that only reports must not block pods when Kyverno is down", id)
		}
		if got := asJSON(t, d.Spec["webhookConfiguration"]); got != `{"timeoutSeconds":2}` {
			t.Errorf("%s: webhookConfiguration %s", id, got)
		}
	}
}

// The role Kyverno needs for its reports may only read.
func TestKyvernoReportsRoleOnlyReads(t *testing.T) {
	data, err := os.ReadFile(policyDir + "kyverno.yaml")
	if err != nil {
		t.Fatal(err)
	}
	roles := 0
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var d struct {
			Kind  string
			Rules []struct{ Resources, Verbs []string }
		}
		if err := dec.Decode(&d); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if d.Kind != "ClusterRole" {
			continue
		}
		roles++
		for _, r := range d.Rules {
			if !slices.Equal(r.Verbs, []string{"get", "list", "watch"}) || slices.Contains(r.Resources, "secrets") || slices.Contains(r.Resources, "*") {
				t.Errorf("role rule %v %v", r.Resources, r.Verbs)
			}
		}
	}
	if roles != 1 {
		t.Errorf("want one ClusterRole, got %d", roles)
	}
}

// Only the namespace name label, which the API server owns, may take a
// namespace out of a policy.
func TestPolicyExclusionsAreNotTenantWritable(t *testing.T) {
	const want = `{"matchExpressions":[{"key":"kubernetes.io/metadata.name","operator":"NotIn",` +
		`"values":["kube-system","kube-public","kube-node-lease"]}]}`
	for _, d := range byRule(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicyBinding") {
		match, _ := d.Spec["matchResources"].(map[string]any)
		if got := asJSON(t, match["namespaceSelector"]); got != want || len(match) != 1 {
			t.Errorf("%s: matchResources %s", d.Metadata.Name, asJSON(t, match))
		}
	}
	for _, d := range byRule(t, "kyverno.yaml", "ValidatingPolicy") {
		match, _ := d.Spec["matchConstraints"].(map[string]any)
		if got := asJSON(t, match["namespaceSelector"]); got != want {
			t.Errorf("%s: namespaceSelector %s", d.Metadata.Name, got)
		}
		if match["objectSelector"] != nil || d.Spec["matchConditions"] != nil {
			t.Errorf("%s: an object may not select itself out", d.Metadata.Name)
		}
	}
}

func TestPolicyFormsShareTheirExpressions(t *testing.T) {
	vap := byRule(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicy")
	kyverno := byRule(t, "kyverno.yaml", "ValidatingPolicy")
	custom := byRule(t, "compliance-operator.yaml", "CustomRule")
	for _, id := range packRules {
		e := expressionsOf(t, vap[id])
		if got := expressionsOf(t, kyverno[id]); !slices.Equal(got, e) {
			t.Errorf("%s: the Kyverno expressions differ", id)
		}
		if asJSON(t, vap[id].Spec["variables"]) != asJSON(t, kyverno[id].Spec["variables"]) {
			t.Errorf("%s: the Kyverno variables differ", id)
		}
		if asJSON(t, vap[id].Spec["matchConstraints"].(map[string]any)["resourceRules"]) !=
			asJSON(t, kyverno[id].Spec["matchConstraints"].(map[string]any)["resourceRules"]) {
			t.Errorf("%s: the Kyverno resource rules differ", id)
		}
		c, _ := custom[id].Spec["expression"].(string)
		// A CustomRule has one expression, so it takes the checks together.
		want := coreOf(t, e[0])
		if len(e) > 1 {
			var all []string
			for _, one := range e {
				all = append(all, "("+coreOf(t, one)+")")
			}
			want = strings.Join(all, "||")
		}
		if coreOf(t, c) != want {
			t.Errorf("%s: the CustomRule checks something else:\n%s\n%s", id, coreOf(t, c), want)
		}
		// The lists an operator may extend start out the same.
		variables, _ := vap[id].Spec["variables"].([]any)
		for _, v := range variables {
			m, _ := v.(map[string]any)
			if m["name"] != "spec" && m["name"] != "annotations" && m["name"] != "unchanged" && m["name"] != "pinned" && !strings.Contains(squash(c), squash("["+m["expression"].(string)+"].exists(")) {
				t.Errorf("%s: the CustomRule lacks the list of %v", id, m["name"])
			}
		}
	}
}

func TestTailoredProfileEnablesTheCustomRules(t *testing.T) {
	var profiles []policyDoc
	names := map[string]bool{}
	for _, d := range policyDocs(t, "compliance-operator.yaml") {
		if d.Metadata.Namespace != "openshift-compliance" {
			t.Errorf("%s: namespace %q", d.Metadata.Name, d.Metadata.Namespace)
		}
		switch d.Kind {
		case "CustomRule":
			names[d.Metadata.Name] = true
		case "TailoredProfile":
			profiles = append(profiles, d)
		}
	}
	if len(profiles) != 1 {
		t.Fatalf("want one TailoredProfile, got %d", len(profiles))
	}
	enabled, _ := profiles[0].Spec["enableRules"].([]any)
	if len(enabled) != len(names) {
		t.Errorf("profile enables %d rules, the file has %d", len(enabled), len(names))
	}
	for _, e := range enabled {
		m, _ := e.(map[string]any)
		if name, _ := m["name"].(string); m["kind"] != "CustomRule" || !names[name] || m["rationale"] == nil {
			t.Errorf("enableRules entry %v", m)
		}
	}
}

// pathPattern is the pattern a hostPath rule matches against.
func pathPattern(t *testing.T, id string) *regexp.Regexp {
	t.Helper()
	d := byRule(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicy")[id]
	m := regexp.MustCompile(`matches\(r'([^']*)'\)`).FindStringSubmatch(expressionsOf(t, d)[0])
	if m == nil {
		t.Fatalf("%s: no pattern", id)
	}
	return regexp.MustCompile(m[1])
}

// The API server refuses ".." in a hostPath, so it is left out. Everything
// else a tenant can spell must match the pattern exactly when the scanner
// reports it.
func TestPolicyPathPatternsAgreeWithTheScanner(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	patterns := map[string]*regexp.Regexp{"GPW-007": pathPattern(t, "GPW-007"), "GPW-008": pathPattern(t, "GPW-008")}

	segments := []string{"dev", "var", "run", "lib", "kubelet", "proc", "driver", "nvidia", "shm", "infiniband",
		"device-plugins", "pod-resources", "nvidia-container-devices", "nvidia0", "nvidiactl", "nvidia-caps-imex-channels",
		"dri", "driX", "card0", "ipmi", "ipmi0", "ipmidev", "ipmi0x", "shm2", "infinibandx", ".hidden", "data", "a\nb", "é"}
	paths := []string{"/", "//", "/.", "/./", "dev/nvidia0", "dev/shm", "", "/var", "/var/run", "/var/run/", "/run",
		"/var/lib", "/var/lib/kubelet", "/var/lib/kubelet/pods", "/proc", "/proc/driver", "/proc/driver/nvidia",
		"/var/lib/kubelet/device-plugins/kubelet.sock", "/var/var/run/nvidia", "/DEV/nvidia0", "/mnt/dev/shm",
		"/var/run/nvidia-container-devices/all", "/var/lib/kubelet/pod-resources"}
	// Every directory of the scanner's own list, its parents, what is under
	// and next to it, and its names as segments.
	for _, dir := range rules.GPUHostDirs {
		spellings := []string{dir}
		if rest, ok := strings.CutPrefix(dir, "/var/run/"); ok {
			spellings = append(spellings, "/run/"+rest)
		} else if rest, ok := strings.CutPrefix(dir, "/run/"); ok {
			spellings = append(spellings, "/var/run/"+rest)
		}
		for _, d := range spellings {
			paths = append(paths, d, d+"/x", d+"x", d+"/", "/"+strings.ReplaceAll(d, "/", "/./"))
			for p := path.Dir(d); p != "/"; p = path.Dir(p) {
				paths = append(paths, p, p+"/", p+"/x")
			}
			for _, s := range strings.Split(strings.TrimPrefix(d, "/"), "/") {
				if !slices.Contains(segments, s) {
					segments = append(segments, s)
				}
			}
		}
	}
	// Every path of up to three segments from the list.
	level := []string{""}
	for range 3 {
		var next []string
		for _, p := range level {
			for _, s := range segments {
				next = append(next, p+"/"+s)
			}
		}
		paths = append(paths, next...)
		level = next
	}
	// Spellings that mean the same directory.
	for _, p := range slices.Clone(paths) {
		if strings.Count(p, "/") > 2 || p == "" {
			continue
		}
		paths = append(paths, p+"/", p+"/.", p+"//", "/."+p, "/"+p, strings.ReplaceAll(p, "/", "/./"))
	}

	// One scan per batch keeps the test fast; the volume names the path.
	const batch = 500
	for start := 0; start < len(paths); start += batch {
		part := paths[start:min(start+batch, len(paths))]
		var doc strings.Builder
		for i, p := range part {
			quoted, _ := json.Marshal(p)
			doc.WriteString("---\napiVersion: v1\nkind: Pod\nmetadata: {name: p" + strconv.Itoa(i) +
				", namespace: t}\nspec: {containers: [{name: c}], volumes: [{name: v, hostPath: {path: " + string(quoted) + "}}]}\n")
		}
		res, err := collect.Decode([]byte(doc.String()))
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]bool{}
		for _, f := range rules.Evaluate(rs, res) {
			found[f.RuleID+" "+f.Name] = true
		}
		for i, p := range part {
			for id, re := range patterns {
				if scanner, policy := found[id+" p"+strconv.Itoa(i)], re.MatchString(p); scanner != policy {
					t.Errorf("%s on %q: scanner %v, policy %v", id, p, scanner, policy)
				}
			}
		}
		if t.Failed() {
			t.FailNow()
		}
	}
}

// The CEL holds copies of the scanner's GPU names. They must not drift.
func TestPolicyGPUNamesAreTheScanners(t *testing.T) {
	src, err := os.ReadFile("../model/gpunames.go")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("pluginResourceName = regexp.MustCompile\\(`([^`]*)`\\)").FindSubmatch(src)
	if m == nil {
		t.Fatal("pluginResourceName not found")
	}
	var classes []string
	for _, c := range rules.GPUDriverClasses {
		classes = append(classes, "'"+rules.DRAClassPrefix+c+"'")
	}
	for _, id := range []string{"GPW-009", "GPW-047"} {
		e := expressionsOf(t, byRule(t, "validatingadmissionpolicy.yaml", "ValidatingAdmissionPolicy")[id])[0]
		if !strings.Contains(e, "k.matches(r'"+string(m[1])+"')") {
			t.Errorf("%s: the name pattern is not the scanner's %s", id, m[1])
		}
		if !strings.Contains(e, "["+strings.Join(classes, ", ")+"]") {
			t.Errorf("%s: the DeviceClass names are not the scanner's %v", id, classes)
		}
	}
}
