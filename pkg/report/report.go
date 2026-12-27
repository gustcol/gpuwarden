// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package report builds the versioned JSON report. The layout is documented
// in docs/report-schema.md and described by docs/report.schema.json. Changing
// a field name or meaning needs a new SchemaVersion.
package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// SchemaVersion is the version of the report layout.
const SchemaVersion = "1"

// Severities in the order they are reported, most severe first.
var severities = []string{"critical", "high", "medium", "low"}

// Report is the top level JSON document.
type Report struct {
	SchemaVersion string `json:"schemaVersion"`
	Tool          Tool   `json:"tool"`
	Source        Source `json:"source"`
	Platform      string `json:"platform"`
	// PlatformSource says how the platform was decided: flag, api-discovery,
	// scc-objects, no-scc-api or undetermined.
	PlatformSource string `json:"platformSource"`
	// SkippedRules lists the rules that did not run, each with a reason:
	// "platform" (the rule is for the other platform, informational) or
	// "not-collected" (an input could not be read, so the scan is incomplete).
	// A rule that ran but skipped some namespaces is in Notes, not here.
	SkippedRules []SkippedRule `json:"skippedRules"`
	// Notes are things the scan ran but did not fully judge, for example
	// namespaces guarded by Cilium policies that GPUWarden does not evaluate.
	// They are not skips: the rule ran, so the scan is not incomplete.
	// Optional, left out when empty.
	Notes []Note `json:"notes,omitempty"`
	// SkippedInputs lists manifest files of a --dir scan that were not read
	// (dangling or outside symlink, unreadable, not valid YAML), and a
	// --namespace that no object in the files is in. Any entry makes the scan
	// incomplete. Optional, left out when empty.
	SkippedInputs []SkippedInput `json:"skippedInputs,omitempty"`
	// IgnoredFiles says how many files of a --dir scan hold something that is
	// not a Kubernetes object. It is information: the scan stays complete.
	// Optional, left out when there are none.
	IgnoredFiles *IgnoredFiles `json:"ignoredFiles,omitempty"`
	// SkippedNamespaces says what was left out because it is in a system
	// namespace. Optional, left out when nothing was.
	SkippedNamespaces *SkippedNamespaces `json:"skippedNamespaces,omitempty"`
	StartedAt         string             `json:"startedAt"`
	FinishedAt        string             `json:"finishedAt"`
	Catalogue         Catalogue          `json:"catalogue"`
	Summary           Summary            `json:"summary"`
	Findings          []Finding          `json:"findings"`
	// Scope is present when the operator declared platform namespaces.
	Scope *Scope `json:"scope,omitempty"`
	// SlurmQuieted lists what --slurm-namespaces kept out of Findings.
	SlurmQuieted []Quieted `json:"slurmQuieted,omitempty"`
	// Cluster and Inventory are present when the scan could read them: a
	// Kubernetes or OpenShift scan, and only when there are GPU nodes for the
	// inventory. Slurm scans have neither.
	Cluster   *Cluster   `json:"cluster,omitempty"`
	Inventory *Inventory `json:"inventory,omitempty"`
}

// Quieted is a finding that a declaration keeps out of the findings.
type Quieted struct {
	RuleID    string `json:"ruleId"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	Message   string `json:"message"`
}

// Scope records what the operator told the scanner, so a reviewer can see
// what was exempted from the tenant rules.
type Scope struct {
	// Namespace is the value of --namespace, empty when the scan was not
	// limited. A Kubernetes or OpenShift scan always records it, so that a
	// report without it can be told apart.
	Namespace          *string  `json:"namespace,omitempty"`
	PlatformNamespaces []string `json:"platformNamespaces,omitempty"`
	// PlatformSubjects are the users and groups declared to be the platform's.
	PlatformSubjects []string `json:"platformSubjects,omitempty"`
	// SlurmNamespaces are those of --slurm-namespaces.
	SlurmNamespaces []string `json:"slurmNamespaces,omitempty"`
	// SystemNamespaces are the names and globs of --system-namespaces.
	SystemNamespaces []string `json:"systemNamespaces,omitempty"`
	// TenantNamespaces, GPUDrivers, FailOn and Profile are the effective
	// values of the scan config (file, profile and flags combined).
	TenantNamespaces []string `json:"tenantNamespaces,omitempty"`
	// TenantGrouping says which namespaces the rules counted as one tenant.
	// Only present when a tenant label or map was given.
	TenantGrouping *rules.Grouping `json:"tenantGrouping,omitempty"`
	GPUDrivers     []string        `json:"gpuDrivers,omitempty"`
	// ConfidentialNamespaces and ConfidentialHandlers are what the scan
	// config claims about confidential computing.
	ConfidentialNamespaces []string `json:"confidentialNamespaces,omitempty"`
	ConfidentialHandlers   []string `json:"confidentialHandlers,omitempty"`
	OrdinaryHandlers       []string `json:"ordinaryHandlers,omitempty"`
	FailOn                 string   `json:"failOn,omitempty"`
	Profile                string   `json:"profile,omitempty"`
	// Cluster is the cluster a live scan used.
	Cluster *ClusterScope `json:"cluster,omitempty"`
}

// ClusterScope names the cluster of a live scan.
type ClusterScope struct {
	Server  string `json:"server,omitempty"`
	Context string `json:"context,omitempty"`
}

// SkippedRule is one rule that did not run.
type SkippedRule struct {
	RuleID string `json:"ruleId"`
	Reason string `json:"reason"`
	Detail string `json:"detail"`
}

// SkippedInput is a file that was not read, with a reason that quotes no
// file content.
type SkippedInput struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// IgnoredFiles counts files with a document that is not a Kubernetes object
// (see kubeyaml.NotAnObject), and names a few of them.
type IgnoredFiles struct {
	Count    int      `json:"count"`
	Examples []string `json:"examples"`
}

// BuildIgnored returns nil when there are no paths.
func BuildIgnored(paths []string) *IgnoredFiles {
	if len(paths) == 0 {
		return nil
	}
	return &IgnoredFiles{Count: len(paths), Examples: paths[:min(len(paths), 5)]}
}

// SkippedNamespaces are system namespaces that no rule looked at.
type SkippedNamespaces struct {
	Resources  int      `json:"resources"`
	Namespaces []string `json:"namespaces"`
}

// Note says a rule ran but did not judge some namespaces.
type Note struct {
	RuleID     string   `json:"ruleId"`
	Reason     string   `json:"reason"`
	Namespaces []string `json:"namespaces"`
	Detail     string   `json:"detail"`
}

// Tool names the program and its version.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Source says where the resources came from: "dir" with a path, or "live"
// with the CLI that was used.
type Source struct {
	Type     string `json:"type"`
	Location string `json:"location"`
}

// Catalogue summarizes the rules the scan ran with.
type Catalogue struct {
	RuleCount  int            `json:"ruleCount"`
	BySeverity map[string]int `json:"bySeverity"`
	Rules      []RuleInfo     `json:"rules"`
}

// RuleInfo is one catalogue entry, without the long text.
type RuleInfo struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Severity  string   `json:"severity"`
	Platforms []string `json:"platforms"`
	Applied   bool     `json:"applied"`
	// Check is the built-in check the rule ran. An id and a title do not say
	// which one: a catalogue of the user's own may pair them with another.
	Check string `json:"check,omitempty"`
}

// Summary counts what was scanned and found.
type Summary struct {
	Resources  int            `json:"resources"`
	Findings   int            `json:"findings"`
	BySeverity map[string]int `json:"bySeverity"`
}

// Resource identifies the object a finding is about. Namespace is an empty
// string for cluster scoped objects.
type Resource struct {
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	APIVersion string `json:"apiVersion"`
}

// Finding is one rule violation on one resource.
type Finding struct {
	RuleID   string `json:"ruleId"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	// Namespace is the tenant namespace the finding affects, so consumers can
	// group by tenant: the namespace of a namespaced object, the object's own
	// name for a Namespace or Project, and empty for other cluster scoped
	// objects (ClusterRoleBinding, SCC).
	Namespace   string   `json:"namespace"`
	Resource    Resource `json:"resource"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
	Controls    []string `json:"controls"`
	// Evidence says what the finding rests on, for the rules that state it:
	// configured or node-reported.
	Evidence string `json:"evidence,omitempty"`
	// Fingerprint names the finding across scans, see fingerprint.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Unconfirmed is true when the finding says that something is missing and it
	// may be in input that was not read. Optional, left out when false.
	Unconfirmed bool `json:"unconfirmed,omitempty"`
	// DifferingPods names the pods whose copy of this finding was merged into
	// it although they differ from the template.
	DifferingPods *rules.Differing `json:"differingPods,omitempty"`
	// NoObject marks a finding about the whole cluster; Resource is then only
	// the object that showed the problem first.
	NoObject bool `json:"-"`
	// Affected is the namespace the rule named, for the title of a finding
	// without an object.
	Affected string `json:"-"`
}

// Input is everything Build needs. Times are passed in so tests can fix them.
type Input struct {
	Version        string
	SourceType     string
	SourceLoc      string
	Platform       string // kubernetes, openshift, or "" when unknown
	PlatformSource string
	Skips          []rules.Skip // rules that did not run, and why
	SkippedInputs  []SkippedInput
	IgnoredFiles   *IgnoredFiles
	Started        time.Time
	Finished       time.Time
	Rules          []rules.Rule
	Resources      int
	Findings       []rules.Finding
	// PlatformNamespaces are the namespaces declared with --platform-namespaces.
	PlatformNamespaces []string
	// PlatformSubjects are the users and groups of --platform-subjects.
	PlatformSubjects []string
	// SlurmQuieted are the findings that SlurmNamespaces keeps out of Findings.
	SlurmQuieted []rules.Finding
	// SlurmNamespaces are the namespaces declared with --slurm-namespaces.
	SlurmNamespaces []string
	// SystemNamespaces are the ones declared with --system-namespaces.
	// SkippedResources and SkippedNamespaces are what rules.SkippedSystem said.
	SystemNamespaces  []string
	SkippedResources  int
	SkippedNamespaces []string
	// Effective scan config, recorded under scope. All optional.
	TenantNamespaces []string
	TenantGrouping   *rules.Grouping
	GPUDrivers       []string
	// ConfidentialNamespaces and ConfidentialHandlers come from the scan config.
	ConfidentialNamespaces []string
	ConfidentialHandlers   []string
	OrdinaryHandlers       []string
	FailOn                 string
	Profile                string
	ClusterServer          string
	ClusterContext         string
	// Namespace is Scope.Namespace. Leave it nil where there are none to
	// limit, as for Slurm.
	Namespace *string

	// Cluster and Inventory come from BuildCluster and BuildInventory. Both
	// may be nil.
	Cluster   *Cluster
	Inventory *Inventory
}

// Build turns scan results into a report with a deterministic order.
func Build(in Input) Report {
	platform := in.Platform
	if platform == "" {
		platform = "unknown"
	}
	skippedSet := map[string]bool{}
	for _, sk := range in.Skips {
		if !sk.Partial {
			skippedSet[sk.RuleID] = true // a partial rule still ran
		}
	}
	cat := Catalogue{RuleCount: len(in.Rules), BySeverity: zeroCounts(), Rules: make([]RuleInfo, 0, len(in.Rules))}
	for _, r := range in.Rules {
		cat.BySeverity[lower(r.Severity)]++
		plats := append([]string{}, r.Platforms...)
		if len(plats) == 0 {
			plats = []string{rules.PlatformKubernetes, rules.PlatformOpenShift}
		}
		sort.Strings(plats)
		cat.Rules = append(cat.Rules, RuleInfo{
			ID: r.ID, Title: r.Title, Severity: lower(r.Severity), Platforms: plats,
			Applied: !skippedSet[r.ID], Check: r.Check,
		})
	}
	sort.SliceStable(cat.Rules, func(i, j int) bool { return cat.Rules[i].ID < cat.Rules[j].ID })

	sum := Summary{Resources: in.Resources, Findings: len(in.Findings), BySeverity: zeroCounts()}
	findings := make([]Finding, 0, len(in.Findings))
	for _, f := range in.Findings {
		sum.BySeverity[lower(f.Severity)]++
		controls := f.Controls
		if controls == nil {
			controls = []string{}
		}
		findings = append(findings, Finding{
			RuleID: f.RuleID, Severity: lower(f.Severity), Title: f.Title,
			Namespace: AffectedNamespace(f),
			Resource:  Resource{Kind: f.Kind, Namespace: f.Namespace, Name: f.Name, APIVersion: f.APIVersion},
			Message:   f.Message, Remediation: f.Remediation, Controls: controls,
			Evidence:    f.Evidence,
			Fingerprint: fingerprint(f), Unconfirmed: f.Unconfirmed, NoObject: f.NoObject, Affected: f.AffectedNamespace,
			DifferingPods: f.Differing,
		})
	}
	sortFindings(findings)

	skipped := make([]SkippedRule, 0, len(in.Skips))
	var notes []Note
	for _, sk := range in.Skips {
		if sk.Reason == rules.SkipVersion || sk.Reason == rules.SkipSetting || sk.Reason == rules.SkipRelease ||
			sk.Reason == rules.SkipPartitionFile || sk.Reason == rules.SkipNotCovered || sk.Reason == rules.SkipNotJudged {
			notes = append(notes, Note{RuleID: sk.RuleID, Reason: sk.Reason, Namespaces: []string{}, Detail: sk.Detail})
			continue
		}
		if sk.Reason == rules.SkipCilium {
			notes = append(notes, noteFromSkip(sk))
			continue
		}
		skipped = append(skipped, SkippedRule{RuleID: sk.RuleID, Reason: sk.Reason, Detail: sk.Detail})
	}
	sort.SliceStable(skipped, func(i, j int) bool { return skipped[i].RuleID < skipped[j].RuleID })
	sort.SliceStable(notes, func(i, j int) bool { return notes[i].RuleID < notes[j].RuleID })
	psrc := in.PlatformSource
	if psrc == "" {
		psrc = "undetermined"
	}
	scope := buildScope(in)
	var notChecked *SkippedNamespaces
	if in.SkippedResources > 0 {
		notChecked = &SkippedNamespaces{Resources: in.SkippedResources, Namespaces: in.SkippedNamespaces}
	}
	return Report{
		SkippedNamespaces: notChecked,
		Scope:             scope,
		SlurmQuieted:      quieted(in.SlurmQuieted),
		Cluster:           in.Cluster,
		Inventory:         in.Inventory,
		PlatformSource:    psrc,
		SkippedRules:      skipped,
		Notes:             notes,
		SkippedInputs:     in.SkippedInputs,
		IgnoredFiles:      in.IgnoredFiles,
		SchemaVersion:     SchemaVersion,
		Tool:              Tool{Name: "gpuwarden", Version: in.Version},
		Source:            Source{Type: in.SourceType, Location: in.SourceLoc},
		Platform:          platform,
		StartedAt:         in.Started.UTC().Format(time.RFC3339),
		FinishedAt:        in.Finished.UTC().Format(time.RFC3339),
		Catalogue:         cat,
		Summary:           sum,
		Findings:          findings,
	}
}

// noteFromSkip turns a "not evaluated" skip into a note. The skip carries the
// namespaces only inside its detail text ("...: ns1, ns2"), so they are read
// from after the last ": ".
func noteFromSkip(sk rules.Skip) Note {
	names := []string{}
	if i := strings.LastIndex(sk.Detail, ": "); i >= 0 {
		for _, n := range strings.Split(sk.Detail[i+2:], ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	return Note{RuleID: sk.RuleID, Reason: sk.Reason, Namespaces: names, Detail: sk.Detail}
}

// buildScope returns the scope block, or nil when nothing was declared.
func quieted(findings []rules.Finding) []Quieted {
	var out []Quieted
	for _, f := range findings {
		out = append(out, Quieted{RuleID: f.RuleID, Kind: f.Kind, Namespace: f.Namespace, Name: f.Name, Message: f.Message})
	}
	return out
}

func buildScope(in Input) *Scope {
	sorted := func(l []string) []string {
		if len(l) == 0 {
			return nil
		}
		out := append([]string{}, l...)
		sort.Strings(out)
		return out
	}
	s := Scope{
		Namespace:          in.Namespace,
		PlatformNamespaces: sorted(in.PlatformNamespaces),
		PlatformSubjects:   sorted(in.PlatformSubjects),
		SlurmNamespaces:    sorted(in.SlurmNamespaces),
		SystemNamespaces:   sorted(in.SystemNamespaces),
		TenantNamespaces:   sorted(in.TenantNamespaces),
		GPUDrivers:         sorted(in.GPUDrivers),
		TenantGrouping:     in.TenantGrouping,
		FailOn:             in.FailOn,
		Profile:            in.Profile,

		ConfidentialNamespaces: sorted(in.ConfidentialNamespaces),
		ConfidentialHandlers:   sorted(in.ConfidentialHandlers),
		OrdinaryHandlers:       sorted(in.OrdinaryHandlers),
	}
	if in.ClusterServer != "" || in.ClusterContext != "" {
		s.Cluster = &ClusterScope{Server: in.ClusterServer, Context: in.ClusterContext}
	}
	if s.Namespace == nil && s.PlatformNamespaces == nil && s.PlatformSubjects == nil && s.SlurmNamespaces == nil && s.SystemNamespaces == nil && s.TenantNamespaces == nil && s.GPUDrivers == nil &&
		s.TenantGrouping == nil &&
		s.ConfidentialNamespaces == nil && s.ConfidentialHandlers == nil && s.OrdinaryHandlers == nil &&
		s.FailOn == "" && s.Profile == "" && s.Cluster == nil {
		return nil
	}
	return &s
}

// sortFindings orders by severity (worst first), rule id, affected namespace, kind,
// name, then message so two runs on the same input give the same bytes.
func sortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if ra, rb := rules.SeverityRank(a.Severity), rules.SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		switch {
		case a.RuleID != b.RuleID:
			return a.RuleID < b.RuleID
		case a.Namespace != b.Namespace:
			return a.Namespace < b.Namespace
		case a.Resource.Namespace != b.Resource.Namespace:
			return a.Resource.Namespace < b.Resource.Namespace
		case a.Resource.Kind != b.Resource.Kind:
			return a.Resource.Kind < b.Resource.Kind
		case a.Resource.Name != b.Resource.Name:
			return a.Resource.Name < b.Resource.Name
		}
		return a.Message < b.Message
	})
}

// AffectedNamespace is the tenant namespace a finding is about.
func AffectedNamespace(f rules.Finding) string {
	if f.AffectedNamespace != "" {
		return f.AffectedNamespace
	}
	if f.Kind == "Namespace" || f.Kind == "Project" {
		return f.Name
	}
	return f.Namespace
}

func zeroCounts() map[string]int {
	m := make(map[string]int, len(severities))
	for _, s := range severities {
		m[s] = 0
	}
	return m
}

func lower(s string) string {
	for _, known := range severities {
		if rules.SeverityRank(s) == rules.SeverityRank(known) {
			return known
		}
	}
	return s
}

// Marshal renders the report as indented JSON with a trailing newline.
func Marshal(r Report) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(escapeUnseen(data), '\n'), nil
}

// escapeUnseen writes DEL, the C1 controls and the bidirectional controls of
// an encoded document as \uXXXX, since people read the file in a terminal and
// encoding/json leaves them as they are. They can only stand inside a string,
// so a reader decodes the same values.
func escapeUnseen(data []byte) []byte {
	unseen := func(r rune) bool { return r >= 0x7f && r <= 0x9f || unicode.Is(unicode.Bidi_Control, r) }
	if bytes.IndexFunc(data, unseen) < 0 {
		return data
	}
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)
		if unseen(r) {
			out = fmt.Appendf(out, `\u%04x`, r)
		} else {
			out = append(out, data[:n]...)
		}
		data = data[n:]
	}
	return out
}
