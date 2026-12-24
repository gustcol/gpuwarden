// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package scan checks Kubernetes and OpenShift objects for settings that
// weaken isolation between the tenants of a shared GPU cluster. It is the
// package to import when you build GPUWarden into another program, and the only
// one in this module with a compatibility promise (see docs/EMBEDDING.md).
//
// Run writes nothing to stdout or stderr, never exits the process, keeps no
// state between calls and may be called from several goroutines at once. It
// reads no environment variables, and no files unless Input.Dir is set.
//
// A scan that could not look at everything returns ErrIncomplete together with
// its result, so the usual "if err != nil" stops a caller from taking it for a
// clean one.
package scan

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"sort"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

var (
	// ErrIncomplete means that something was not read or not checked. It is
	// the only error that comes with a Result. A problem that is missing from
	// that result may still exist, and a finding marked Unconfirmed may be
	// wrong. Result.Gaps says why.
	ErrIncomplete = errors.New("scan is incomplete")
	// ErrTooLarge means that a limit in Options was reached, or that there were
	// more than 500,000 findings or 256 MiB of finding messages.
	ErrTooLarge = errors.New("scan is too large")
)

const (
	defaultMaxBytes   = 8 << 20
	defaultMaxObjects = 250000
	maxFindings       = 500000
	maxMessageBytes   = 256 << 20
)

// Input is what to scan. The fields can be combined; everything in them is
// treated as one cluster.
type Input struct {
	// Manifests holds YAML or JSON text. Every document in it should be a
	// Kubernetes object or a List of them.
	Manifests []Manifest
	// Objects holds decoded objects, for example the Object field of an
	// unstructured.Unstructured. The values must be of the types encoding/json
	// decodes to (map[string]any, []any, string, bool, numbers, nil), and kind
	// and apiVersion must be set. Run does not change them; neither may the
	// caller while Run is working.
	Objects []map[string]any
	// Dir is a directory to read .yaml, .yml and .json files from, with the
	// same rules as "gpuwarden scan --dir". A document in it that is no
	// Kubernetes object is ignored: one with no kind and no apiVersion, such as
	// Helm values, and the files that belong to Helm and Kustomize themselves.
	Dir string
	// NotCollected names the kinds you tried to read and could not, such as
	// "NetworkPolicy" or "networkpolicies". Without it a rule would take "I
	// could not look" for "there is none". Any entry makes the scan incomplete,
	// also a name that no rule knows. Leave out kinds whose API the cluster does
	// not have.
	NotCollected []string
	// PartlyRead names the kinds of which the input holds only some objects, for
	// example because you may list them in some namespaces only. The rules still
	// run on what is there, unlike with NotCollected, and the scan is incomplete.
	PartlyRead []string
}

// Manifest is one piece of YAML or JSON text.
type Manifest struct {
	Name string // used in Gap.Input, for example a file name
	Data []byte
}

// Options tune a scan. The zero value is ready to use.
type Options struct {
	// Platform is "kubernetes" or "openshift". Set it when you know it. Empty
	// means unknown, and then every rule runs: a file cannot choose the
	// platform. With FromCluster, SecurityContextConstraints mean OpenShift.
	Platform string
	// Namespaces limits the findings to these namespaces and to cluster wide
	// problems that reach them. Pass the objects of the other namespaces too:
	// some rules compare tenants. A name that is not in the input makes the
	// scan incomplete.
	Namespaces []string
	// Rules limits the scan to these rule ids. Empty means all rules. An
	// unknown id is an error.
	Rules []string
	// PlatformNamespaces are namespaces with platform components, such as a
	// policy engine. The rules that compare tenants do not count them.
	PlatformNamespaces []string
	// PlatformSubjects are users and groups of the platform, as "User:name" or
	// "Group:name". Only the TenantLabel check reads them.
	PlatformSubjects []string
	// SlurmNamespaces are namespaces that hold a Slurm cluster and no
	// Kubernetes tenant, see rules.Options.SlurmNamespaces.
	SlurmNamespaces []string
	// TenantNamespaces, when set, are the only namespaces that count as
	// tenants. Names or path.Match patterns such as "team-*". One that matches
	// nothing in the input makes the scan incomplete.
	TenantNamespaces []string
	// TenantLabel is a namespace label key whose value names the tenant of a
	// namespace, such as "capsule.clastix.io/tenant". The rules that compare
	// tenants then count tenants, not namespaces. It is used only with
	// FromCluster, and only where the scan sees that tenants cannot write the
	// label. Result.TenantGrouping says what came of it.
	TenantLabel string
	// TenantMap names the tenant of a namespace. The same grouping as with
	// TenantLabel, also for files. A namespace where the two disagree is left
	// on its own.
	TenantMap map[string]string
	// GPUDrivers are the names of DRA drivers that hand out GPUs, next to the
	// built-in gpu.nvidia.com.
	GPUDrivers []string
	// ConfidentialNamespaces are the namespaces, names or path.Match patterns,
	// that you say run confidential workloads. The confidential computing rules
	// run when something in the input claims it, and this is one such claim.
	ConfidentialNamespaces []string
	// ConfidentialHandlers are RuntimeClass handlers that count as confidential
	// next to the built-in ones.
	ConfidentialHandlers []string
	// OrdinaryHandlers are RuntimeClass handlers that are not confidential, by
	// exact name. Without it an unknown handler leaves open whether
	// confidential computing is claimed.
	OrdinaryHandlers []string
	// SystemNamespaces are namespaces to leave out, names or path.Match
	// patterns. Their service accounts are not tenants.
	SystemNamespaces []string
	// FromCluster says that Input.Objects is what the API server returned.
	// Finished pods then hold nothing, and namespaces such as kube-system and
	// the one of the GPU operator are left out, as "gpuwarden scan --live"
	// does. Leave it false for anything from a file or from somebody else: a
	// pull request could switch checks off by what it writes there. It is an
	// error together with Manifests or Dir.
	FromCluster bool
	// IncludeSystem also checks the system namespaces that would be left out.
	IncludeSystem bool
	// MaxBytes bounds the text read from Manifests and Dir together, and with
	// it how far YAML aliases may expand. Zero means 8 MiB. A scan can need 160
	// times this much memory, see docs/EMBEDDING.md.
	MaxBytes int64
	// MaxObjects bounds the number of objects. Zero means 250,000.
	MaxObjects int
}

// Result is what a scan found. Look at Complete before you call it clean. The
// names in its JSON form are those of the command's report where both have the
// same thing.
type Result struct {
	// Complete is true when everything in the input was read and every selected
	// rule that applies had what it needs. When it is false, Gaps is not empty
	// and Run returned ErrIncomplete.
	Complete bool  `json:"complete"`
	Gaps     []Gap `json:"gaps"`
	// Findings are sorted by severity, worst first, then by rule and object.
	Findings []Finding `json:"findings"`
	// Rules lists every rule of the catalogue, by id, and what became of it.
	Rules []Rule `json:"rules"`
	// Notes say what a rule did look at but could not judge. They do not make
	// the scan incomplete.
	Notes []Note `json:"notes"`
	// Platform is "kubernetes", "openshift" or "unknown".
	Platform string `json:"platform"`
	// Objects is how many objects the scan covers.
	Objects int `json:"resources"`
	// SkippedNamespaces are the system namespaces in the input that were not
	// checked, see Options.IncludeSystem.
	SkippedNamespaces []string `json:"skippedNamespaces"`
	// TenantGrouping says which namespaces counted as one tenant. Nil unless
	// Options asked for it.
	TenantGrouping *rules.Grouping `json:"tenantGrouping,omitempty"`
	// SlurmQuieted lists the findings that Options.SlurmNamespaces keeps out
	// of Findings.
	SlurmQuieted []report.Quieted `json:"slurmQuieted,omitempty"`
}

// Gap is one reason why a scan is incomplete. It quotes no manifest content
// other than kinds and names of objects.
type Gap struct {
	RuleID string    `json:"ruleId"` // the rule that lacked something, or empty
	Input  string    `json:"input"`  // the manifest, file, object, kind or namespace, or empty
	Reason GapReason `json:"reason"` // for programs
	Detail string    `json:"detail"` // for people, the wording can change
}

// GapReason says what kind of gap it is.
type GapReason string

// The reasons. A later version can add one.
const (
	GapUnreadable       GapReason = "unreadable"        // a file, manifest or object could not be read
	GapNotWhole         GapReason = "not-whole"         // an object lacks a part that rules need
	GapEmpty            GapReason = "empty"             // a manifest, or the whole input, holds no object
	GapNotCollected     GapReason = "not-collected"     // from Input.NotCollected or PartlyRead, also for each rule that needs it
	GapUnknownKind      GapReason = "unknown-kind"      // a name in one of those two that no rule knows
	GapSettingUnknown   GapReason = "setting-unknown"   // a rule under a claim of confidential computing could not judge a setting, or a value has the wrong type
	GapUnknownNamespace GapReason = "unknown-namespace" // a namespace or pattern in Options that matches nothing
)

// Finding is one problem with one object.
type Finding struct {
	// Fingerprint names the finding across scans. See docs/EMBEDDING.md.
	Fingerprint string   `json:"fingerprint"`
	RuleID      string   `json:"ruleId"`
	Severity    Severity `json:"severity"`
	Title       string   `json:"title"`   // of the rule
	Message     string   `json:"message"` // what is wrong with this object
	// Namespace is the tenant namespace the finding affects. It can be set
	// when Object is cluster scoped, and is empty when no single tenant is
	// affected.
	Namespace   string   `json:"namespace"`
	Object      Object   `json:"resource"`
	Remediation string   `json:"remediation"`
	Controls    []string `json:"controls"`
	// Unconfirmed is true when the finding says that something is missing, such
	// as a NetworkPolicy, and one of the Gaps may be hiding it. It is always
	// false in a complete scan.
	Unconfirmed bool `json:"unconfirmed"`
	// Evidence says what a confidential computing or encryption finding rests
	// on: "configured" or "node-reported". Neither is attestation. Empty for the
	// other rules.
	Evidence string `json:"evidence"`
	// DifferingPods names the pods whose copy of this finding was merged into
	// it although they differ from the template. Nil when there
	// are none. Message and Fingerprint do not change with it.
	DifferingPods *DifferingPods `json:"differingPods,omitempty"`
}

// DifferingPods is how many pods differ from the template of a finding's
// object, and up to five of them, by name.
type DifferingPods struct {
	Count int            `json:"count"`
	Pods  []DifferingPod `json:"pods"`
}

// DifferingPod is one pod and the fields where it differs: paths, never
// values. Resources come first, then placement.
// Omitted counts the fields left out.
type DifferingPod struct {
	Name    string   `json:"name"`
	Fields  []string `json:"fields"`
	Omitted int      `json:"omitted,omitempty"`
}

// Object identifies a Kubernetes object.
type Object struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace"` // empty for cluster scoped objects
	Name       string `json:"name"`
}

// Severity is low, medium, high or critical. More levels are not planned.
type Severity string

// The severities, lowest first.
const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// AtLeast reports whether s is as severe as min or worse. Comparing the strings
// would order them by the alphabet. Everything is at least an unknown min.
func (s Severity) AtLeast(min Severity) bool {
	return rules.SeverityRank(string(s)) >= rules.SeverityRank(string(min))
}

// Rule is one rule of the catalogue and what became of it in this scan.
type Rule struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Severity Severity   `json:"severity"`
	Status   RuleStatus `json:"status"`
	Detail   string     `json:"detail"` // why, when Status is not RuleRan
}

// RuleStatus says whether a rule ran.
type RuleStatus string

// What can become of a rule. Only RuleSkipped and RulePartial make a scan
// incomplete.
const (
	RuleRan           RuleStatus = "ran"
	RulePartial       RuleStatus = "partial"        // ran, but lacked some input or could not judge a setting
	RuleSkipped       RuleStatus = "skipped"        // did not run, input was missing
	RuleNotApplicable RuleStatus = "not-applicable" // is for another platform, or for confidential computing that nothing claims
	RuleNotSelected   RuleStatus = "not-selected"   // left out by Options.Rules
)

// Note is something a rule could not judge, such as a namespace guarded by
// Cilium policies, a component without a readable version, or a secondary
// network of a kind the rules do not know (reason "not-judged"). Reason
// "not-covered" says what a setting that is on leaves open.
type Note struct {
	RuleID     string   `json:"ruleId"`
	Reason     string   `json:"reason"`     // for programs, the values are in docs/report-schema.md
	Namespaces []string `json:"namespaces"` // may be empty
	Detail     string   `json:"detail"`
}

// Run scans the input. The result is nil whenever the error is not nil, except
// with ErrIncomplete. When ctx ends, Run stops and returns its error.
func Run(ctx context.Context, in Input, opts Options) (result *Result, err error) {
	// Input can come from anyone. A bug that it triggers must not take the
	// caller's process down.
	defer func() {
		if p := recover(); p != nil {
			result, err = nil, fmt.Errorf("scan: internal error: %v", p)
		}
	}()
	if err := opts.check(); err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	if opts.FromCluster && (in.Dir != "" || len(in.Manifests) > 0) {
		return nil, errors.New("scan: FromCluster is only for Objects")
	}
	catalogue, err := rules.Default()
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	selected, err := selectRules(catalogue, opts.Rules)
	if err != nil {
		return nil, fmt.Errorf("scan: %w", err)
	}
	resources, gaps, err := load(ctx, in, opts)
	if err != nil {
		return nil, wrap(err)
	}
	notCollected, unknown := kinds(in.NotCollected)
	gaps = append(gaps, unknown...)
	partlyRead, unknown := kinds(in.PartlyRead)
	gaps = append(gaps, unknown...)
	// What is in these gaps could be of any kind.
	unread := len(gaps) > 0
	gaps = append(gaps, missingNamespaces(resources, opts)...)

	platform := opts.Platform
	if platform == "" && opts.FromCluster {
		platform = rules.DetectPlatform(resources)
	}
	o := rules.Options{
		Platform: platform, FromCluster: opts.FromCluster, SystemNamespaces: opts.SystemNamespaces,
		Namespaces: opts.Namespaces, IncludeSystem: opts.IncludeSystem,
		PlatformNamespaces: opts.PlatformNamespaces, PlatformSubjects: opts.PlatformSubjects, TenantNamespaces: opts.TenantNamespaces, GPUDrivers: opts.GPUDrivers,
		ConfidentialNamespaces: opts.ConfidentialNamespaces, ConfidentialHandlers: opts.ConfidentialHandlers,
		OrdinaryHandlers: opts.OrdinaryHandlers,
		TenantLabel:      opts.TenantLabel, TenantMap: opts.TenantMap,
		NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Unread: unread,
		MaxFindings: maxFindings, MaxMessageBytes: maxMessageBytes,
	}
	for _, kind := range notCollected {
		o.NotCollected[kind] = true
		gaps = append(gaps, Gap{Input: kind, Reason: GapNotCollected, Detail: "the caller could not read this kind"})
	}
	for _, kind := range partlyRead {
		if !o.NotCollected[kind] {
			o.PartlyRead[kind] = true
			gaps = append(gaps, Gap{Input: kind, Reason: GapNotCollected, Detail: "the caller could read only part of this kind"})
		}
	}
	o.SlurmNamespaces, o.SlurmClusters = opts.SlurmNamespaces, collect.SlurmClusters(resources)
	if len(opts.Rules) == 0 {
		if selected, err = rules.WithSlurmClusters(selected, o); err != nil {
			return nil, fmt.Errorf("scan: %w", err)
		}
		catalogue = selected
	}
	ran, err := rules.Run(ctx, selected, resources, o)
	if err != nil {
		return nil, wrap(err)
	}
	// The JSON report decides the order, the affected namespace and what is a
	// note, so the library says what the command says.
	rep := report.Build(report.Input{
		Platform: platform, Rules: selected, Skips: ran.Skips, Findings: ran.Findings,
		Resources: ran.Resources, SlurmQuieted: ran.Quieted,
	})
	res := newResult(rep, catalogue, ran, gaps, len(o.NotCollected)+len(o.PartlyRead) > 0)
	if !res.Complete {
		more := ""
		if n := len(res.Gaps) - 1; n > 0 {
			more = fmt.Sprintf(" (and %d more)", n)
		}
		return res, fmt.Errorf("%w: %s%s", ErrIncomplete, res.Gaps[0], more)
	}
	return res, nil
}

// String is a one line form for logs.
func (g Gap) String() string {
	switch {
	case g.RuleID != "":
		return g.RuleID + ": " + g.Detail
	case g.Input != "":
		return g.Input + ": " + g.Detail
	}
	return g.Detail
}

func wrap(err error) error {
	if errors.Is(err, collect.ErrLimit) || errors.Is(err, rules.ErrTooManyFindings) {
		return fmt.Errorf("%w: %w", ErrTooLarge, err)
	}
	return fmt.Errorf("scan: %w", err)
}

func (o Options) check() error {
	switch o.Platform {
	case "", rules.PlatformKubernetes, rules.PlatformOpenShift:
	default:
		return fmt.Errorf("unknown platform %q (kubernetes, openshift or empty)", o.Platform)
	}
	if o.MaxBytes < 0 || o.MaxObjects < 0 {
		return errors.New("a limit is negative")
	}
	for _, list := range [][]string{o.Namespaces, o.PlatformNamespaces, o.TenantNamespaces, o.GPUDrivers, o.SystemNamespaces,
		o.ConfidentialNamespaces, o.ConfidentialHandlers, o.OrdinaryHandlers, o.SlurmNamespaces} {
		for _, v := range list {
			if v == "" {
				return errors.New("an option holds an empty name")
			}
		}
	}
	for _, p := range slices.Concat(o.TenantNamespaces, o.SystemNamespaces, o.ConfidentialNamespaces) {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("namespace pattern %q: %w", p, err)
		}
	}
	if o.TenantLabel != "" && !rules.ValidLabelKey(o.TenantLabel) {
		return fmt.Errorf("TenantLabel: %q is not a label key", o.TenantLabel)
	}
	for ns, tenant := range o.TenantMap {
		if ns == "" || tenant == "" {
			return errors.New("TenantMap holds an empty name")
		}
	}
	for _, s := range o.PlatformSubjects {
		if err := rules.ValidPlatformSubject(s); err != nil {
			return fmt.Errorf("PlatformSubjects: %w", err)
		}
	}
	for _, h := range o.OrdinaryHandlers {
		if rules.ConfidentialByName(h) || slices.Contains(o.ConfidentialHandlers, h) {
			return fmt.Errorf("the handler %q is confidential and cannot be in OrdinaryHandlers", h)
		}
	}
	return nil
}

// kinds turns the names in Input.NotCollected or PartlyRead into kinds, without repeats. A
// name that no rule knows is a gap: it may be one of them spelled wrong.
func kinds(names []string) (known []string, unknown []Gap) {
	for _, name := range names {
		kind, ok := collect.KindOf(name)
		if !ok {
			unknown = append(unknown, Gap{Input: name, Reason: GapUnknownKind,
				Detail: "the caller could not read all of this kind, and no rule knows it by this name"})
		} else if !slices.Contains(known, kind) {
			known = append(known, kind)
		}
	}
	return known, unknown
}

func selectRules(catalogue []rules.Rule, ids []string) ([]rules.Rule, error) {
	if len(ids) == 0 {
		return catalogue, nil
	}
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	var out []rules.Rule
	for _, r := range catalogue {
		if want[r.ID] {
			out = append(out, r)
			delete(want, r.ID)
		}
	}
	for _, id := range ids {
		if want[id] {
			return nil, fmt.Errorf("unknown or retired rule %q", id)
		}
	}
	return out, nil
}

// missingNamespaces reports namespace settings that match nothing. A typo there
// would leave out findings without a trace. One in PlatformNamespaces only
// adds findings, so it is not reported.
func missingNamespaces(resources []model.Resource, opts Options) []Gap {
	seen := map[string]bool{}
	for _, r := range resources {
		ns := r.Namespace()
		if k := r.Kind(); k == "Namespace" || k == "Project" {
			ns = r.Name()
		}
		if ns != "" {
			seen[ns] = true
		}
	}
	var gaps []Gap
	for _, ns := range opts.Namespaces {
		if !seen[ns] {
			gaps = append(gaps, Gap{Input: ns, Reason: GapUnknownNamespace, Detail: "this namespace is not in the input"})
		}
	}
	for _, p := range opts.TenantNamespaces {
		found := false
		for ns := range seen {
			ok, _ := path.Match(p, ns)
			found = found || ok
		}
		if !found {
			gaps = append(gaps, Gap{Input: p, Reason: GapUnknownNamespace, Detail: "no namespace in the input matches this tenant namespace"})
		}
	}
	return gaps
}

func differingPods(d *rules.Differing) *DifferingPods {
	if d == nil {
		return nil
	}
	out := &DifferingPods{Count: d.Count, Pods: make([]DifferingPod, len(d.Pods))}
	for i, p := range d.Pods {
		out.Pods[i] = DifferingPod(p)
	}
	return out
}

func newResult(rep report.Report, catalogue []rules.Rule, ran rules.Outcome, gaps []Gap, kindsMissing bool) *Result {
	res := &Result{
		Notes: []Note{}, Gaps: []Gap{},
		Platform: rep.Platform, Objects: rep.Summary.Resources, SkippedNamespaces: ran.SkippedNamespaces,
		TenantGrouping: ran.Grouping, SlurmQuieted: rep.SlurmQuieted,
		Findings: make([]Finding, 0, len(rep.Findings)), Rules: make([]Rule, 0, len(catalogue)),
	}
	for _, f := range rep.Findings {
		res.Findings = append(res.Findings, Finding{
			Fingerprint: f.Fingerprint, RuleID: f.RuleID, Severity: Severity(f.Severity), Title: f.Title, Message: f.Message,
			Namespace: f.Namespace, Remediation: f.Remediation, Controls: f.Controls, Unconfirmed: f.Unconfirmed, Evidence: f.Evidence,
			Object:        Object{APIVersion: f.Resource.APIVersion, Kind: f.Resource.Kind, Namespace: f.Resource.Namespace, Name: f.Resource.Name},
			DifferingPods: differingPods(f.DifferingPods),
		})
	}
	unjudged := map[string]string{}
	for _, n := range rep.Notes {
		// The command exits 3 for these, so they are gaps here.
		if n.Reason == rules.SkipSetting {
			gaps = append(gaps, Gap{RuleID: n.RuleID, Reason: GapSettingUnknown, Detail: n.Detail})
			unjudged[n.RuleID] = n.Detail
			continue
		}
		res.Notes = append(res.Notes, Note{RuleID: n.RuleID, Reason: n.Reason, Namespaces: n.Namespaces, Detail: n.Detail})
	}
	skipped := map[string]report.SkippedRule{}
	for _, s := range rep.SkippedRules {
		skipped[s.RuleID] = s
		// With every kind there, what a rule lacks is in a gap already.
		if s.Reason == rules.SkipNotCollected && kindsMissing {
			gaps = append(gaps, Gap{RuleID: s.RuleID, Reason: GapNotCollected, Detail: s.Detail})
		}
	}
	selected := map[string]report.RuleInfo{}
	for _, r := range rep.Catalogue.Rules {
		selected[r.ID] = r
	}
	for _, r := range catalogue {
		out := Rule{ID: r.ID, Title: r.Title, Severity: Severity(r.Severity), Status: RuleRan}
		info, ok := selected[r.ID]
		s, notRun := skipped[r.ID]
		switch {
		case !ok:
			out.Status, out.Detail = RuleNotSelected, "left out by Options.Rules"
		case !notRun && unjudged[r.ID] != "":
			out.Status, out.Detail = RulePartial, unjudged[r.ID]
		case !notRun:
		case s.Reason == rules.SkipPlatform || s.Reason == rules.SkipNoClaim:
			out.Status, out.Detail = RuleNotApplicable, s.Detail
		case info.Applied:
			out.Status, out.Detail = RulePartial, s.Detail
		default:
			out.Status, out.Detail = RuleSkipped, s.Detail
		}
		res.Rules = append(res.Rules, out)
	}
	sort.Slice(res.Rules, func(i, j int) bool { return res.Rules[i].ID < res.Rules[j].ID })
	res.Gaps, res.Complete = append(res.Gaps, gaps...), len(gaps) == 0
	if res.SkippedNamespaces == nil {
		res.SkippedNamespaces = []string{}
	}
	return res
}
