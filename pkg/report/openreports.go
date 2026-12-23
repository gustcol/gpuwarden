// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// The OpenReports export is a YAML stream of openreports.io/v1alpha1 objects
// (openreports/reports-api v0.2.1): one Report per namespace a finding affects
// and one ClusterReport for cluster scoped findings and the state of each
// rule. A narrowed scan writes the Report of its namespace only. The scanner only writes the file, the operator applies it.
//
// PolicyReports writes the same results as wgpolicyk8s.io/v1alpha2 objects
// (kubernetes-sigs/wg-policy-prototypes), for viewers that do not read
// OpenReports.

const (
	openReportsAPI = "openreports.io/v1alpha1"
	reportName     = "gpuwarden"
	sourceName     = "gpuwarden"
	// An object must stay well under the 1.5 MiB the API server and etcd
	// take, with room for what server side apply adds.
	maxObjectBytes   = 512 << 10
	maxObjectResults = 1000
	maxInputsListed  = 20
)

// reportFormat is what differs between the two report formats.
type reportFormat struct {
	apiVersion, kind, clusterKind string
	// PolicyReport v1alpha2 has no source outside the results.
	source string
}

var (
	openReports   = reportFormat{openReportsAPI, "Report", "ClusterReport", sourceName}
	policyReports = reportFormat{"wgpolicyk8s.io/v1alpha2", "PolicyReport", "ClusterPolicyReport", ""}
)

// OpenReportsOptions changes what OpenReports and PolicyReports write.
type OpenReportsOptions struct {
	// Namespace is the namespace the scan was narrowed to. Only the object of
	// that namespace is written: applying an object replaces its results, and a
	// narrowed scan has only part of what belongs in any other. The rules say
	// nothing about the rest of the cluster, so no rule is reported as passed.
	Namespace string
}

type orObject struct {
	APIVersion string     `yaml:"apiVersion" json:"apiVersion"`
	Kind       string     `yaml:"kind" json:"kind"`
	Metadata   orMeta     `yaml:"metadata" json:"metadata"`
	Source     string     `yaml:"source,omitempty" json:"source,omitempty"`
	Summary    orSummary  `yaml:"summary" json:"summary"`
	Results    []orResult `yaml:"results" json:"results"`
}

type orMeta struct {
	Name      string            `yaml:"name" json:"name"`
	Namespace string            `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	Labels    map[string]string `yaml:"labels" json:"labels"`
}

type orSummary struct {
	Pass  int `yaml:"pass" json:"pass"`
	Fail  int `yaml:"fail" json:"fail"`
	Warn  int `yaml:"warn" json:"warn"`
	Error int `yaml:"error" json:"error"`
	Skip  int `yaml:"skip" json:"skip"`
}

type orResult struct {
	Source     string            `yaml:"source" json:"source"`
	Policy     string            `yaml:"policy" json:"policy"`
	Category   string            `yaml:"category,omitempty" json:"category,omitempty"`
	Severity   string            `yaml:"severity,omitempty" json:"severity,omitempty"`
	Result     string            `yaml:"result" json:"result"`
	Scored     bool              `yaml:"scored" json:"scored"`
	Timestamp  orTime            `yaml:"timestamp" json:"timestamp"`
	Message    string            `yaml:"message" json:"message"`
	Resources  []orRef           `yaml:"resources,omitempty" json:"resources,omitempty"`
	Properties map[string]string `yaml:"properties" json:"properties"`
}

type orTime struct {
	Seconds int64 `yaml:"seconds" json:"seconds"`
	Nanos   int32 `yaml:"nanos" json:"nanos"`
}

type orRef struct {
	APIVersion string `yaml:"apiVersion,omitempty" json:"apiVersion,omitempty"`
	Kind       string `yaml:"kind" json:"kind"`
	Namespace  string `yaml:"namespace,omitempty" json:"namespace,omitempty"`
	Name       string `yaml:"name" json:"name"`
}

// The names the writer gives its objects.
var ownName = regexp.MustCompile("^" + reportName + "(-[0-9]+)?$")

// A namespace name is a DNS label. Manifests can say anything else.
var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// IsOpenReportsExport says whether data is a file OpenReports wrote, so the
// command only ever replaces its own: every document is one of its objects,
// with no field it does not write.
func IsOpenReportsExport(data []byte) bool { return openReports.wrote(data) }

// IsPolicyReportExport is IsOpenReportsExport for PolicyReports.
func IsPolicyReportExport(data []byte) bool { return policyReports.wrote(data) }

func (f reportFormat) wrote(data []byte) bool {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	for n := 0; ; n++ {
		var o orObject
		err := dec.Decode(&o)
		if errors.Is(err, io.EOF) {
			return n > 0
		}
		if err != nil || o.APIVersion != f.apiVersion || (o.Kind != f.kind && o.Kind != f.clusterKind) ||
			o.Source != f.source || o.Metadata.Labels["app.kubernetes.io/managed-by"] != reportName {
			return false
		}
		// Without a top level source, the name and the results have to say
		// whose file it is. A narrowed scan can have an object with no result.
		if f.source == "" && (!ownName.MatchString(o.Metadata.Name) ||
			slices.ContainsFunc(o.Results, func(r orResult) bool { return r.Source != sourceName })) {
			return false
		}
	}
}

// OpenReports renders the report as OpenReports objects.
func OpenReports(r Report, o OpenReportsOptions) ([]byte, error) { return openReports.render(r, o) }

// PolicyReports renders the report as wgpolicyk8s.io/v1alpha2 objects.
func PolicyReports(r Report, o OpenReportsOptions) ([]byte, error) {
	return policyReports.render(r, o)
}

func (format reportFormat) render(r Report, o OpenReportsOptions) ([]byte, error) {
	at := orTime{}
	if t, err := time.Parse(time.RFC3339, r.StartedAt); err == nil {
		at.Seconds = t.Unix()
	}
	only := o.Namespace
	if only != "" && !namespaceName.MatchString(only) {
		return nil, fmt.Errorf("%q is not a namespace name, so no %s can be written for it", clean(only, maxName), format.kind)
	}
	byNamespace := map[string][]orResult{} // "" is the ClusterReport
	add := func(ns string, res orResult) {
		if !namespaceName.MatchString(ns) {
			ns = ""
		}
		res.Source, res.Timestamp = sourceName, at
		byNamespace[ns] = append(byNamespace[ns], res)
	}

	failed := map[string]bool{}
	seen := map[string]bool{}
	outside := 0 // findings a narrowed scan has no object for
	for _, f := range r.Findings {
		id := f.Fingerprint
		failed[f.RuleID] = true
		if seen[id] {
			continue
		}
		seen[id] = true
		if only != "" && f.Namespace != only {
			outside++
			continue
		}
		props := map[string]string{"resultID": id, "title": clean(f.Title, maxText)}
		if f.Remediation != "" {
			props["remediation"] = clean(f.Remediation, maxText)
		}
		if f.Evidence != "" {
			props["evidence"] = clean(f.Evidence, maxName)
		}
		if f.Unconfirmed {
			props["unconfirmed"] = "true"
		}
		category := "tenant-isolation"
		if len(f.Controls) > 0 {
			category = clean(f.Controls[0], maxName)
		}
		add(f.Namespace, orResult{
			Policy: clean(f.RuleID, maxName), Category: category, Severity: f.Severity,
			Result: "fail", Scored: true, Message: clean(f.Message, maxText),
			Resources: []orRef{{
				APIVersion: clean(f.Resource.APIVersion, maxName), Kind: clean(f.Resource.Kind, maxName),
				Namespace: clean(f.Resource.Namespace, maxName), Name: clean(f.Resource.Name, maxName),
			}},
			Properties: props,
		})
	}

	// What each rule did. A rule is "passed" only when nothing about it, or
	// about the input, was left unjudged.
	// One status for each rule, result and namespace, so that result ids stay
	// unique when a rule says several things.
	type key struct{ ns, rule, result string }
	var order []key
	messages := map[key][]string{}
	status := func(ns, rule, result, message string) {
		if only != "" {
			ns = only // there is no cluster object to hold it
		}
		k := key{ns, rule, result}
		if messages[k] == nil {
			order = append(order, k)
		}
		if !slices.Contains(messages[k], message) {
			messages[k] = append(messages[k], message)
		}
	}
	unjudged := map[string]bool{}
	for _, s := range r.SkippedRules {
		unjudged[s.RuleID] = true
		if s.Reason == rules.SkipPlatform || s.Reason == rules.SkipNoClaim {
			status("", s.RuleID, "skip", "not applicable: "+s.Detail)
		} else {
			status("", s.RuleID, "error", "not judged, input not readable: "+s.Detail)
		}
	}
	for _, n := range r.Notes {
		unjudged[n.RuleID] = true
		said := "not fully judged: "
		if n.Reason == rules.SkipNotCovered {
			said = "does not cover: "
		}
		status("", n.RuleID, "skip", said+n.Detail)
		for _, ns := range n.Namespaces {
			if namespaceName.MatchString(ns) && (only == "" || ns == only) {
				status(ns, n.RuleID, "skip", "not judged in this namespace ("+n.Reason+")")
			}
		}
	}
	if len(r.SkippedInputs) > 0 {
		var paths []string
		for _, s := range r.SkippedInputs[:min(len(r.SkippedInputs), maxInputsListed)] {
			paths = append(paths, s.Path)
		}
		status("", "input-files", "error", fmt.Sprintf("%d inputs were not read, so no rule is reported as passed: %s",
			len(r.SkippedInputs), strings.Join(paths, ", ")))
	}
	if outside > 0 {
		status("", "outside-namespace", "skip", fmt.Sprintf("%d findings this scan reported on cluster scoped objects or in other namespaces are not in this file; a full scan may find more", outside))
	}
	if s := r.SkippedNamespaces; s != nil && s.Resources > 0 {
		status("", "system-namespaces", "skip", fmt.Sprintf("%d resources in system namespaces were not checked: %s",
			s.Resources, strings.Join(s.Namespaces, ", ")))
	}
	if r.Summary.Resources == 0 {
		status("", "input-objects", "error", "no objects were read, so nothing was checked")
	}
	if o.Namespace == "" && len(r.SkippedInputs) == 0 && r.Summary.Resources > 0 {
		for _, rule := range r.Catalogue.Rules {
			if !failed[rule.ID] && !unjudged[rule.ID] {
				status("", rule.ID, "pass", "no finding in the objects this scan judged")
			}
		}
	}

	for _, k := range order {
		id := "gpuwarden/" + k.result + "/" + k.rule
		if k.ns != "" {
			id += "/" + k.ns
		}
		add(k.ns, orResult{
			Policy: clean(k.rule, maxName), Category: "rule-status", Result: k.result,
			Message:    clean(strings.Join(messages[k], "; "), maxText),
			Properties: map[string]string{"resultID": clean(id, maxName)},
		})
	}

	namespaces := []string{""} // the ClusterReport is always written
	for ns := range byNamespace {
		if ns != "" {
			namespaces = append(namespaces, ns)
		}
	}
	slices.Sort(namespaces)
	if only != "" {
		namespaces = []string{only}
	}

	var buf bytes.Buffer
	for _, ns := range namespaces {
		parts, err := splitResults(byNamespace[ns])
		if err != nil {
			return nil, err
		}
		for i, part := range parts {
			obj := orObject{
				APIVersion: format.apiVersion, Kind: format.kind, Source: format.source, Results: part,
				Metadata: orMeta{Name: reportName, Namespace: ns,
					Labels: map[string]string{"app.kubernetes.io/managed-by": reportName}},
			}
			if ns == "" {
				obj.Kind = format.clusterKind
			}
			if i > 0 {
				obj.Metadata.Name = fmt.Sprintf("%s-%d", reportName, i+1)
			}
			for _, res := range part {
				obj.Summary.count(res.Result)
			}
			data, err := quotedYAML(obj)
			if err != nil {
				return nil, err
			}
			buf.WriteString("---\n")
			buf.Write(data)
		}
	}
	return buf.Bytes(), nil
}

func (s *orSummary) count(result string) {
	switch result {
	case "pass":
		s.Pass++
	case "fail":
		s.Fail++
	case "error":
		s.Error++
	case "skip":
		s.Skip++
	}
}

// splitResults cuts the results of one namespace into objects of a bounded
// size. Nothing is dropped. It always returns at least one part.
func splitResults(results []orResult) ([][]orResult, error) {
	parts := [][]orResult{{}}
	size := 0
	for _, res := range results {
		data, err := json.Marshal(res)
		if err != nil {
			return nil, err
		}
		last := len(parts) - 1
		if len(parts[last]) > 0 && (size+len(data) > maxObjectBytes || len(parts[last]) == maxObjectResults) {
			parts = append(parts, []orResult{})
			last, size = last+1, 0
		}
		parts[last] = append(parts[last], res)
		size += len(data)
	}
	return parts, nil
}

// quotedYAML marshals v with every string value in double quotes, so a reader
// of YAML 1.1 (kubectl) cannot take "on" or "0777" for something else.
func quotedYAML(v any) ([]byte, error) {
	var n yaml.Node
	if err := n.Encode(v); err != nil {
		return nil, err
	}
	var quote func(*yaml.Node)
	quote = func(n *yaml.Node) {
		if n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
			n.Style = yaml.DoubleQuotedStyle
		}
		for i, c := range n.Content {
			if n.Kind != yaml.MappingNode || i%2 == 1 {
				quote(c)
			}
		}
	}
	quote(&n)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&n); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}
