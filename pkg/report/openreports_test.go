// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// strict checks doc against an openAPIV3Schema of a CRD: types, required,
// enum, and no field the schema does not name (the API server would drop or
// refuse it).
func strict(schema map[string]any, doc any, path string) []string {
	var errs []string
	if enum, ok := schema["enum"].([]any); ok && !slices.Contains(enum, doc) {
		errs = append(errs, fmt.Sprintf("%s: %v is not one of %v", path, doc, enum))
	}
	ok := true
	switch schema["type"] {
	case "string":
		_, ok = doc.(string)
	case "integer":
		_, ok = doc.(int)
	case "boolean":
		_, ok = doc.(bool)
	case "array":
		var list []any
		if list, ok = doc.([]any); ok {
			for i, v := range list {
				errs = append(errs, strict(schema["items"].(map[string]any), v, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	case "object":
		var m map[string]any
		if m, ok = doc.(map[string]any); ok {
			props, _ := schema["properties"].(map[string]any)
			extra, _ := schema["additionalProperties"].(map[string]any)
			req, _ := schema["required"].([]any)
			for _, k := range req {
				if _, have := m[k.(string)]; !have {
					errs = append(errs, path+": missing "+k.(string))
				}
			}
			for k, v := range m {
				switch {
				case props[k] != nil:
					errs = append(errs, strict(props[k].(map[string]any), v, path+"."+k)...)
				case extra != nil:
					errs = append(errs, strict(extra, v, path+"."+k)...)
				case path == "$.metadata":
				default:
					errs = append(errs, path+": unknown field "+k)
				}
			}
		}
	}
	if !ok {
		errs = append(errs, fmt.Sprintf("%s: want %v, got %T", path, schema["type"], doc))
	}
	return errs
}

// crdSchema reads the schema of one version from the CRD in testdata.
func crdSchema(t *testing.T, group, plural, version string) map[string]any {
	t.Helper()
	data, err := os.ReadFile("testdata/" + group + "/" + group + ".io_" + plural + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Name   string
				Schema struct {
					OpenAPIV3Schema map[string]any `yaml:"openAPIV3Schema"`
				}
			}
		}
	}
	if err := yaml.Unmarshal(data, &crd); err != nil {
		t.Fatal("crd", err)
	}
	for _, v := range crd.Spec.Versions {
		if v.Name == version {
			return v.Schema.OpenAPIV3Schema
		}
	}
	t.Fatalf("no version %s in the CRD of %s", version, plural)
	return nil
}

type orResult struct {
	Policy, Result, Severity, Message, Source string
	Properties                                map[string]string
	Resources                                 []struct{ Kind, Namespace, Name, APIVersion string }
}

type orDoc struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string
	Metadata   struct {
		Name, Namespace string
		Labels          map[string]string
	}
	Summary map[string]int
	Results []orResult
	size    int
}

func openReports(t *testing.T, r report.Report, o report.OpenReportsOptions) []orDoc {
	t.Helper()
	data, err := report.OpenReports(r, o)
	if err != nil {
		t.Fatal(err)
	}
	return readReports(t, data, "openreports.io/v1alpha1", map[string]map[string]any{
		"Report":        crdSchema(t, "openreports", "reports", "v1alpha1"),
		"ClusterReport": crdSchema(t, "openreports", "clusterreports", "v1alpha1"),
	})
}

// readReports checks every object of data against the schema of its kind and
// returns them.
func readReports(t *testing.T, data []byte, apiVersion string, schemas map[string]map[string]any) []orDoc {
	t.Helper()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []orDoc
	seen := map[string]bool{}
	for {
		var n yaml.Node
		if err := dec.Decode(&n); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		var d orDoc
		if err := n.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		if err := n.Decode(&d); err != nil {
			t.Fatal(err)
		}
		if schemas[d.Kind] == nil {
			t.Fatalf("kind %q", d.Kind)
		}
		out, _ := yaml.Marshal(&n)
		d.size = len(out)
		if e := strict(schemas[d.Kind], raw, "$"); len(e) > 0 {
			t.Fatalf("%s %s: %v", d.Kind, d.Metadata.Name, e[:1])
		}
		if d.APIVersion != apiVersion || d.Metadata.Labels["app.kubernetes.io/managed-by"] != "gpuwarden" {
			t.Fatalf("apiVersion %q labels %v", d.APIVersion, d.Metadata.Labels)
		}
		key := d.Kind + "/" + d.Metadata.Namespace + "/" + d.Metadata.Name
		if seen[key] || strings.HasPrefix(d.Kind, "Cluster") != (d.Metadata.Namespace == "") {
			t.Fatalf("object %s", key)
		}
		seen[key] = true
		counts := map[string]int{}
		for _, res := range d.Results {
			counts[res.Result]++
		}
		for _, k := range []string{"pass", "fail", "warn", "error", "skip"} {
			if counts[k] != d.Summary[k] {
				t.Fatalf("%s summary %v, results %v", key, d.Summary, counts)
			}
		}
		docs = append(docs, d)
	}
	return docs
}

func statuses(docs []orDoc, policy, namespace string) []string {
	var out []string
	for _, d := range docs {
		for _, r := range d.Results {
			if r.Policy == policy && d.Metadata.Namespace == namespace {
				out = append(out, r.Result)
			}
		}
	}
	return out
}

func TestOpenReportsForBadFixtures(t *testing.T) {
	r := build(t, "../../test/fixtures/bad")
	docs := openReports(t, r, report.OpenReportsOptions{})
	got := map[string]string{}
	for _, d := range docs {
		for _, res := range d.Results {
			if res.Source != "gpuwarden" {
				t.Fatalf("source %q", res.Source)
			}
			if res.Result == "fail" {
				got[res.Properties["resultID"]] = res.Severity
				if len(res.Resources) != 1 || res.Resources[0].Name == "" {
					t.Fatalf("resources %+v", res.Resources)
				}
			}
		}
	}
	for _, f := range r.Findings {
		if got[f.Fingerprint] != f.Severity {
			t.Fatalf("finding %s %s missing", f.RuleID, f.Resource.Name)
		}
	}
	// Every rule of the catalogue is visible somewhere.
	for _, rule := range r.Catalogue.Rules {
		found := false
		for _, d := range docs {
			for _, res := range d.Results {
				found = found || res.Policy == rule.ID
			}
		}
		if !found {
			t.Errorf("%s does not appear", rule.ID)
		}
	}
	a, _ := report.OpenReports(r, report.OpenReportsOptions{})
	b, _ := report.OpenReports(r, report.OpenReportsOptions{})
	if !bytes.Equal(a, b) {
		t.Error("not deterministic")
	}
}

func TestOpenReportsShowsWhatWasNotJudged(t *testing.T) {
	r := one(sampleFinding())
	r.Catalogue.Rules = []report.RuleInfo{
		{ID: "GPW-001"}, {ID: "GPW-002"}, {ID: "GPW-010"}, {ID: "GPW-011"}, {ID: "GPW-025"},
	}
	r.SkippedRules = []report.SkippedRule{
		{RuleID: "GPW-002", Reason: "not-collected", Detail: "could not read Pod"},
		{RuleID: "GPW-025", Reason: "platform", Detail: "applies to openshift only"},
	}
	r.Notes = []report.Note{{RuleID: "GPW-010", Reason: "cilium-not-evaluated", Namespaces: []string{"b"}, Detail: "d"}}
	docs := openReports(t, r, report.OpenReportsOptions{})
	for policy, want := range map[string]string{"GPW-002": "error", "GPW-025": "skip", "GPW-010": "skip", "GPW-011": "pass"} {
		if got := statuses(docs, policy, ""); len(got) != 1 || got[0] != want {
			t.Errorf("%s: %v, want %s", policy, got, want)
		}
	}
	if got := statuses(docs, "GPW-010", "b"); len(got) != 1 || got[0] != "skip" {
		t.Errorf("namespace b: %v", got)
	}
	if got := statuses(docs, "GPW-001", ""); len(got) != 0 {
		t.Errorf("a rule with findings must not pass: %v", got)
	}
	// Narrowed to a namespace, the cluster report cannot claim a pass.
	docs = openReports(t, r, report.OpenReportsOptions{Namespace: "a"})
	if got := statuses(docs, "GPW-011", ""); len(got) != 0 {
		t.Errorf("narrowed scan passed: %v", got)
	}
	// Unread files leave every rule unproven.
	r.SkippedInputs = []report.SkippedInput{{Path: "x.yaml", Reason: "not valid YAML"}}
	docs = openReports(t, r, report.OpenReportsOptions{})
	if got := statuses(docs, "GPW-011", ""); len(got) != 0 {
		t.Errorf("passed with unread files: %v", got)
	}
	if got := statuses(docs, "input-files", ""); len(got) != 1 || got[0] != "error" {
		t.Errorf("unread files: %v", got)
	}
}

func TestOpenReportsHostileTextAndNames(t *testing.T) {
	evil := "on\n---\nkind: Secret\n\t\"'\u202e\x00: {}"
	f := sampleFinding(func(f *rules.Finding) {
		f.Namespace, f.AffectedNamespace = "Not A Namespace\n", "Not A Namespace\n"
		f.Name, f.Message = evil, evil+strings.Repeat("\u00e9", 100000)
	})
	docs := openReports(t, one(f), report.OpenReportsOptions{})
	if len(docs) != 1 || docs[0].Kind != "ClusterReport" {
		t.Fatalf("an invalid namespace cannot hold a Report: %d docs", len(docs))
	}
	res := docs[0].Results[0]
	if len(res.Message) > 4096 || strings.ContainsAny(res.Message+res.Resources[0].Name, "\n\t\x00\u202e") {
		t.Errorf("message %d bytes, name %q", len(res.Message), res.Resources[0].Name)
	}
	for _, v := range []string{"yes", "on", "null", "0777", "1:20"} {
		f := sampleFinding(func(f *rules.Finding) { f.Message = v })
		data, _ := report.OpenReports(one(f), report.OpenReportsOptions{})
		if !strings.Contains(string(data), `message: "`+v+`"`) {
			t.Errorf("%s must be quoted for YAML 1.1 readers", v)
		}
	}
}

func TestOpenReportsSplitsLargeObjects(t *testing.T) {
	r := one(sampleFinding())
	r.Findings = nil
	for i := range 5000 {
		f := sampleFinding(func(f *rules.Finding) { f.Name = fmt.Sprintf("p%05d", i) })
		r.Findings = append(r.Findings, f)
	}
	docs := openReports(t, r, report.OpenReportsOptions{})
	total, names := 0, regexp.MustCompile(`^gpuwarden(-[0-9]+)?$`)
	reports := 0
	for _, d := range docs {
		if d.size > 700*1024 {
			t.Errorf("%s is %d bytes", d.Metadata.Name, d.size)
		}
		if d.Kind == "Report" {
			reports++
			total += len(d.Results)
			if !names.MatchString(d.Metadata.Name) {
				t.Errorf("name %q", d.Metadata.Name)
			}
		}
	}
	if reports < 2 || total != 5000 {
		t.Errorf("%d reports, %d results", reports, total)
	}
}

// Over the real catalogue and every kind the rules read: whatever could not be
// read, no rule that lacked it is written as passed.
func TestOpenReportsNeverPassesARuleWithAGap(t *testing.T) {
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"Namespace", "Pod", "NetworkPolicy", "ResourceQuota", "CiliumNetworkPolicy",
		"CiliumClusterwideNetworkPolicy", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
		"ReplicationController", "Job", "CronJob", "DeploymentConfig", "ServiceAccount", "Role", "RoleBinding",
		"ClusterRole", "ClusterRoleBinding", "SecurityContextConstraints", "ValidatingWebhookConfiguration",
		"MutatingWebhookConfiguration", "Node", "ClusterPolicy", "ConfigMap", "RuntimeClass", "ClusterQueue",
		"LocalQueue", "Queue", "RayCluster", "DeviceClass", "ResourceSlice", "ResourceClaim", "ResourceClaimTemplate"} {
		skips := rules.Skips(rs, rules.Options{Platform: rules.PlatformOpenShift, NotCollected: map[string]bool{kind: true}})
		if !rules.Incomplete(skips) {
			t.Errorf("%s: no rule has a gap", kind)
		}
		r := report.Build(report.Input{Rules: rs, Skips: skips, Resources: 1, Platform: rules.PlatformOpenShift})
		docs := openReports(t, r, report.OpenReportsOptions{})
		for _, s := range skips {
			if got := statuses(docs, s.RuleID, ""); len(got) != 1 || got[0] == "pass" {
				t.Errorf("without %s, %s is written as %v", kind, s.RuleID, got)
			}
		}
	}
}

func TestIsOpenReportsExport(t *testing.T) {
	data, err := report.OpenReports(build(t, "../../test/fixtures/bad"), report.OpenReportsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.IsOpenReportsExport(data) {
		t.Fatal("our own file not recognized")
	}
	for name, other := range map[string]string{
		"nothing":       "",
		"another tool":  strings.Replace(string(data), `source: "gpuwarden"`, `source: "other"`, 1),
		"unknown field": string(data) + "extra: 1\n",
		"more YAML":     string(data) + "---\nkind: Secret\n",
		"not YAML":      string(data) + "---\n\t{",
	} {
		if report.IsOpenReportsExport([]byte(other)) {
			t.Errorf("%s: taken for our own file", name)
		}
	}
}
