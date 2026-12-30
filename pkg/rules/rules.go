// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package rules loads the rule catalogue and evaluates it against resources.
package rules

import (
	"context"
	_ "embed"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/model"
)

//go:embed catalogue.yaml
var defaultCatalogue []byte

// Rule is one entry of the catalogue. The check field names a built-in check.
type Rule struct {
	ID          string   `yaml:"id" json:"id"`
	Title       string   `yaml:"title" json:"title"`
	Severity    string   `yaml:"severity" json:"severity"`
	Check       string   `yaml:"check" json:"check"`
	Controls    []string `yaml:"controls" json:"controls,omitempty"`
	Remediation string   `yaml:"remediation" json:"remediation,omitempty"`
	// Platforms lists where the rule applies: kubernetes, openshift or both.
	// Empty means both.
	Platforms []string `yaml:"platforms" json:"platforms,omitempty"`
	// Evidence says what a finding of the rule rests on, for the rules that
	// state it: configured or node-reported. Empty for the other rules.
	Evidence string `yaml:"evidence" json:"evidence,omitempty"`
}

// Platform names used in the catalogue and by the scanner.
const (
	PlatformKubernetes = "kubernetes"
	PlatformOpenShift  = "openshift"
)

// AppliesTo reports whether the rule runs on the given platform. An empty
// platform means unknown, and every rule runs.
func (r Rule) AppliesTo(platform string) bool {
	if platform == "" {
		return true
	}
	if len(r.Platforms) == 0 {
		return platform != PlatformSlurm && platform != PlatformFabric && platform != PlatformNFS && platform != PlatformLustre && platform != PlatformNVLink && platform != PlatformBlueField && platform != PlatformKVM // unlisted means kubernetes and openshift
	}
	for _, p := range r.Platforms {
		if p == platform {
			return true
		}
	}
	return false
}

// PlatformLabel is the short form shown in listings: both, kubernetes or openshift.
func (r Rule) PlatformLabel() string {
	if len(r.Platforms) == 0 || len(r.Platforms) > 1 {
		return "both"
	}
	return r.Platforms[0]
}

// DetectPlatform returns openshift when SecurityContextConstraints objects
// are among the resources, and "" otherwise. Only SCCs count: labels,
// annotations and apiVersions on other objects are set by tenants and say
// nothing about the cluster. On a live cluster the SCCs come from the
// security.openshift.io API, which only OpenShift serves, and the built-in
// ones are always there. In files an SCC proves nothing, because anyone who can
// change a file can add one: do not use the answer as Options.Platform there.
func DetectPlatform(resources []model.Resource) string {
	for _, r := range resources {
		if r.Kind() == "SecurityContextConstraints" {
			return PlatformOpenShift
		}
	}
	return ""
}

// ResolvePlatform turns the --platform value (auto, kubernetes, openshift)
// into the platform the scan runs as, plus a short reason for the report.
// With auto, a live scan is kubernetes unless SCCs were found, and a scan of
// files stays unknown (every rule runs), whatever the files hold.
//
// discovered says a live cluster serves the security.openshift.io API. That is
// the strongest signal: it is a property of the API server, so it holds even
// when the login may not list SCCs.
func ResolvePlatform(flag string, live, discovered bool, resources []model.Resource) (platform, reason string) {
	switch flag {
	case PlatformKubernetes, PlatformOpenShift:
		return flag, "flag"
	}
	if !live {
		return "", "undetermined"
	}
	if discovered {
		return PlatformOpenShift, "api-discovery"
	}
	if p := DetectPlatform(resources); p != "" {
		return p, "scc-objects"
	}
	return PlatformKubernetes, "no-scc-api"
}

// SkippedForPlatform lists the rules that do not run on the platform.
func SkippedForPlatform(rs []Rule, platform string) []Rule {
	var out []Rule
	for _, r := range rs {
		if !r.AppliesTo(platform) {
			out = append(out, r)
		}
	}
	return out
}

// Finding is one rule violation on one resource.
type Finding struct {
	RuleID     string `json:"ruleId"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Kind       string `json:"kind"`
	APIVersion string `json:"apiVersion,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	// AffectedNamespace is the tenant namespace a finding on a cluster scoped
	// object is about, when the check can tell (a ServiceAccount or
	// system:serviceaccounts:<ns> group that holds the grant). Empty otherwise.
	AffectedNamespace string `json:"affectedNamespace,omitempty"`
	Name              string `json:"name"`
	Message           string `json:"message"`
	// ClusterWide marks a finding about the whole cluster that happens to be
	// reported on a namespaced object, so --namespace keeps it.
	ClusterWide bool `json:"-"`
	// NoObject is set when the object is only where the problem was seen
	// first. Fingerprints leave the object out then.
	NoObject bool `json:"-"`
	// Key says what the finding is about when Message also holds data that
	// changes while the problem stays the same. Fingerprints use it in place of
	// the message. Empty means that the message itself is stable.
	Key string `json:"-"`
	// Absent lists the kinds whose absence the finding rests on. If objects of
	// them were not read, the finding may be wrong.
	Absent []string `json:"-"`
	// Unconfirmed is set by Run when objects of one of those kinds were, or may
	// have been, in input that was not read.
	Unconfirmed bool     `json:"unconfirmed,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Controls    []string `json:"controls,omitempty"`
	Remediation string   `json:"remediation,omitempty"`
	// Differing names the pods whose copy of this finding was merged into it
	// although they differ from the template. It is in neither
	// the message nor the fingerprint, which have to stay the same from scan
	// to scan.
	Differing *Differing `json:"differingPods,omitempty"`
	// Subject is the object the finding is reported on, the same map as in the
	// input, so a caller can tell which file it came from.
	Subject model.Resource `json:"-"`
}

// Differing is how many pods differ from the template of their owner, and up
// to five of them, by name.
type Differing struct {
	Count int            `json:"count"`
	Pods  []DifferingPod `json:"pods"`
}

// String is the sentence that the text and HTML reports show.
func (d Differing) String() string {
	names := make([]string, len(d.Pods))
	for i, p := range d.Pods {
		fields := strings.Join(p.Fields, ", ")
		if p.Omitted > 0 {
			fields += fmt.Sprintf(", and %d more fields", p.Omitted)
		}
		names[i] = p.Name + " (" + fields + ")"
	}
	noun := "pods differ"
	if d.Count == 1 {
		noun = "pod differs"
	}
	out := fmt.Sprintf("%d %s from the template: %s", d.Count, noun, strings.Join(names, "; "))
	if more := d.Count - len(d.Pods); more > 0 {
		out += fmt.Sprintf("; and %d more", more)
	}
	return out
}

// DifferingPod is one pod and the fields where it differs: paths, never
// values. Resources come first, then placement.
// Omitted counts the fields left out.
type DifferingPod struct {
	Name    string   `json:"name"`
	Fields  []string `json:"fields"`
	Omitted int      `json:"omitted,omitempty"`
}

type catalogue struct {
	Rules []Rule `yaml:"rules"`
}

// Default returns the catalogue built into the binary.
func Default() ([]Rule, error) { return Load(defaultCatalogue) }

// Load parses a catalogue and rejects rules that name an unknown check.
func Load(data []byte) ([]Rule, error) {
	var c catalogue
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse catalogue: %w", err)
	}
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if r.ID == "" || r.Check == "" {
			return nil, fmt.Errorf("rule without id or check: %+v", r)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
		_, perObject := checks[r.Check]
		if _, perScan := scanChecks[r.Check]; !perObject && !perScan {
			return nil, fmt.Errorf("rule %s: unknown check %q", r.ID, r.Check)
		}
		for _, p := range r.Platforms {
			if p != PlatformKubernetes && p != PlatformOpenShift && p != PlatformSlurm && p != PlatformFabric && p != PlatformNFS && p != PlatformLustre && p != PlatformNVLink && p != PlatformBlueField && p != PlatformKVM {
				return nil, fmt.Errorf("rule %s: unknown platform %q", r.ID, p)
			}
		}
		if r.Evidence != "" && evidenceSuffix(r.Evidence) == "" {
			return nil, fmt.Errorf("rule %s: unknown evidence level %q", r.ID, r.Evidence)
		}
		if SeverityRank(r.Severity) == 0 {
			return nil, fmt.Errorf("rule %s: unknown severity %q", r.ID, r.Severity)
		}
	}
	return c.Rules, nil
}

// SeverityRank orders severities; 0 means the value is not a severity.
func SeverityRank(s string) int {
	switch strings.ToLower(s) {
	case "low":
		return 1
	case "medium":
		return 2
	case "high":
		return 3
	case "critical":
		return 4
	}
	return 0
}

// Evaluate runs every rule against every resource. Findings come back sorted
// by severity, then namespace, name and rule id, so output is stable.
func Evaluate(rs []Rule, resources []model.Resource) []Finding {
	return EvaluateWith(rs, resources, Options{})
}

// EvaluateFor is Evaluate limited to the rules that apply to a platform.
// An empty platform runs every rule.
func EvaluateFor(rs []Rule, resources []model.Resource, platform string) []Finding {
	return EvaluateWith(rs, resources, Options{Platform: platform})
}

// EvaluateWith is Evaluate with options. Context checks (a namespace and the
// policies inside it) still see every resource; only the objects that get
// reported on are filtered.
func EvaluateWith(rs []Rule, resources []model.Resource, opts Options) []Finding {
	opts.MaxFindings, opts.MaxMessageBytes = 0, 0
	out, _ := evaluate(context.Background(), rs, resources, opts) // nothing left that can fail
	return out
}

// evaluate is EvaluateWith that can be canceled between two objects and stops
// at the limits in opts.
// Checks that loop over many objects stop by themselves when ctx ends, see
// scope.stopped.
func evaluate(ctx context.Context, rs []Rule, resources []model.Resource, opts Options) ([]Finding, error) {
	var out []Finding
	messageBytes := 0
	var subjects []model.Resource // subjects[i] is the resource out[i] is about
	targets := inScope(resources, opts)
	// The sharing rules also read the standalone device plugin DaemonSet in a
	// platform namespace. It is not a target for any other rule.
	sharingTargets := append(append([]model.Resource(nil), targets...), sharingAnchors(resources, opts)...)
	if opts.IncludeSystem {
		sharingTargets = targets
	}
	// GPW-042 and GPW-054 read RoleBindings in platform namespaces too: that
	// is where a tenant service account holds the most dangerous grant.
	grantTargets := targets
	if !opts.IncludeSystem {
		grantTargets = append(append([]model.Resource(nil), targets...), systemRoleBindings(resources, opts)...)
	}
	owners := newOwnerIndex(resources)
	sc := newScope(resources, opts)
	sc.openRule = hasOpenServerRule(rs)
	sc.grouped, _ = sc.groupTenants(resources, opts)
	sc.owners = owners
	sc.ctx = ctx
	for _, rule := range rs {
		if s, skipped := opts.skip(rule); skipped && !s.Partial {
			continue
		}
		if scan, ok := scanChecks[rule.Check]; ok {
			hits := sc.runScan(scan, resources, targets)
			if err := ctx.Err(); err != nil {
				return nil, err // the check may have stopped halfway
			}
			for _, h := range hits {
				messageBytes += len(h.message)
				sev := rule.Severity
				if h.severity != "" {
					sev = h.severity
				}
				subjects = append(subjects, h.res)
				out = append(out, Finding{
					RuleID: rule.ID, Title: rule.Title, Severity: sev,
					Kind: h.res.Kind(), APIVersion: h.res.APIVersion(), Namespace: h.res.Namespace(), Name: h.res.Name(),
					AffectedNamespace: h.affected, ClusterWide: h.clusterWide, NoObject: h.noObject, Key: h.key, Absent: h.absent,
					Message: h.message + evidenceSuffix(rule.Evidence), Evidence: rule.Evidence,
					Controls: rule.Controls, Remediation: rule.Remediation, Subject: h.res,
				})
			}
			if opts.tooMany(len(out), messageBytes) {
				return nil, ErrTooManyFindings
			}
			continue
		}
		check := checks[rule.Check]
		ts := targets
		if sharingChecks[rule.Check] {
			ts = sharingTargets
		}
		if rule.Check == "tenant-cluster-grant" || rule.Check == "dra-write" {
			ts = grantTargets
		}
		if secnetChecks[rule.Check] && !opts.IncludeSystem {
			ts = append(append([]model.Resource(nil), targets...), secnetAnchors(resources, opts, sc)...)
		}
		if rule.Check == "gpu-metrics-open" && !opts.IncludeSystem {
			ts = append(append([]model.Resource(nil), targets...), metricsAnchors(resources, opts)...)
		}
		if sc.secnet != nil {
			clear(sc.secnet.reported) // one finding per network and rule
		}
		if rule.Check == "gpu-vulnerable-version" {
			// Reads platform namespaces and reports once for the cluster.
			sc.versions = buildVersionReport(resources, sc.looksPlatform, sc.provenPlatform(resources), sc.declared)
			ts = sc.versions.anchors
		}
		for _, res := range ts {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			sc.noted, sc.sevs, sc.keys, sc.gone, sc.local = nil, nil, nil, nil, nil
			msgs := check(res, resources, sc)
			if err := ctx.Err(); err != nil {
				return nil, err // the check may have stopped halfway
			}
			for _, msg := range msgs {
				messageBytes += len(msg)
				// A check can tie a message to tenant namespaces. One finding
				// per namespace keeps findings groupable by tenant; the message
				// stays the same, so the output is deterministic.
				nss := sc.noted[msg]
				if len(nss) == 0 {
					nss = []string{""}
				}
				sev := rule.Severity
				if o := sc.sevs[msg]; o != "" {
					sev = o
				}
				for _, ns := range nss {
					subjects = append(subjects, res)
					out = append(out, Finding{
						RuleID: rule.ID, Title: rule.Title, Severity: sev,
						Kind: res.Kind(), APIVersion: res.APIVersion(), Namespace: res.Namespace(), Name: res.Name(),
						AffectedNamespace: ns,
						Message:           msg + evidenceSuffix(rule.Evidence), Evidence: rule.Evidence,
						Controls: rule.Controls, Remediation: rule.Remediation,
						// An exporter names the pods of every tenant, whoever runs it.
						ClusterWide: rule.Check == "gpu-metrics-open" || rule.Check == "gpu-vulnerable-version" && !sc.local[msg], NoObject: rule.Check == "gpu-vulnerable-version",
						Key: sc.keys[msg], Absent: sc.gone[msg],
						Subject: res,
					})
				}
			}
			if opts.tooMany(len(out), messageBytes) {
				return nil, ErrTooManyFindings
			}
		}
	}
	out = mergeOwned(out, subjects, owners, opts)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := SeverityRank(a.Severity), SeverityRank(b.Severity); ra != rb {
			return ra > rb
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.AffectedNamespace != b.AffectedNamespace {
			return a.AffectedNamespace < b.AffectedNamespace
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Message < b.Message
	})
	return out, nil
}
