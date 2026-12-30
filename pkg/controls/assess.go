// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

// Rank orders what a control has to show, from worst to best.
type Rank int

const (
	RankAgainst   Rank = iota // a finding or a leak speaks against it
	RankNotJudged             // nothing was fully checked
	RankPartly                // nothing found, but not everything was checked
	RankNothing               // every mapped rule and probe ran and found nothing
)

// Hit is a rule or probe that speaks against a control.
type Hit struct {
	ID    string
	Count int // findings, or 1 for a probe that leaked
}

// Gap is a rule or probe that was skipped, partial or not run.
type Gap struct{ ID, Why string }

// Assessment is what the results say about one control. A rule with findings
// on partial input is in Against and in Gaps.
type Assessment struct {
	Control Control
	Against []Hit
	Clean   []string // ran in full and found nothing
	Gaps    []Gap
}

// Findings counts what speaks against the control.
func (a Assessment) Findings() int {
	n := 0
	for _, h := range a.Against {
		n += h.Count
	}
	return n
}

// Rank says how good the result looks. A gap never raises it.
func (a Assessment) Rank() Rank {
	switch {
	case a.Findings() > 0:
		return RankAgainst
	case len(a.Clean) == 0:
		return RankNotJudged
	case len(a.Gaps) > 0:
		return RankPartly
	}
	return RankNothing
}

// Unmapped is a rule or probe of the results that the map does not name.
type Unmapped struct {
	ID       string
	Findings int
}

// Result is the reading of one scan, and of a verify run when there is one.
type Result struct {
	Date       string          // day the scan started, UTC
	ProbeDate  string          // day the probes started, empty without a verify file
	Notes      []string        // what limits the reading as a whole
	Probed     map[string]bool // probes the verify file has a result of
	Controls   []Assessment
	Unmapped   []Unmapped
	Frameworks []string // whose the shown controls are, and whom they cover
}

type state struct {
	count int    // findings or leaks
	gap   string // why it was not fully judged, empty when it was
}

// Assess reads the results against the map. r and v should come from
// ParseScan and ParseVerify. v may be nil.
func Assess(m Map, r report.Report, v *verify.Report) Result {
	res := Result{Date: day(r.StartedAt)}
	ruleStates := scanStates(r)
	probeStates := map[string]state{}
	if v != nil {
		res.ProbeDate = day(v.StartedAt)
		probeStates = verifyStates(*v)
		if otherPlatform(r.Platform, v.Platform) {
			for id, s := range probeStates {
				if s.count == 0 && s.gap == "" {
					s.gap = "the probes ran on another platform than the scan"
					probeStates[id] = s
				}
			}
		}
		res.Probed = map[string]bool{}
		for id := range probeStates {
			res.Probed[id] = true
		}
	}
	res.Notes = notes(r, v)
	res.Frameworks = m.notes()

	probes := map[string]bool{}
	for _, p := range verify.All() {
		probes[p.ID] = true
	}
	for _, c := range m.Controls {
		a := Assessment{Control: c}
		for _, id := range c.IDs() {
			s, ok := ruleStates[id]
			if probes[id] {
				if s, ok = probeStates[id]; !ok {
					s.gap = "probe not run"
					if v == nil {
						s.gap = "probe not run: no verify file given"
					}
				}
				// A catalogue of the user's own may give a rule the id of a
				// probe. Its findings still count.
				s.count += ruleStates[id].count
			} else if !ok {
				s.gap = "not run: not in this scan's rules"
			}
			if s.count > 0 {
				a.Against = append(a.Against, Hit{ID: id, Count: s.count})
			}
			switch {
			case s.gap != "":
				a.Gaps = append(a.Gaps, Gap{ID: id, Why: s.gap})
			case s.count == 0:
				a.Clean = append(a.Clean, id)
			}
		}
		res.Controls = append(res.Controls, a)
	}

	mapped := m.mapped()
	rest := map[string]int{}
	for _, states := range []map[string]state{ruleStates, probeStates} {
		for id, s := range states {
			if !mapped[id] {
				rest[id] += s.count
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(rest)) {
		res.Unmapped = append(res.Unmapped, Unmapped{ID: id, Findings: rest[id]})
	}
	return res
}

// otherPlatform says whether probes of this platform cannot stand for a scan
// of that one. A Slurm cluster has no probes of its own, and a scan of files
// may not know its platform, but then a docker host is still not a cluster.
func otherPlatform(scan, probes string) bool {
	switch scan {
	case rules.PlatformSlurm:
		return false
	case "unknown":
		return probes == "host"
	}
	return scan != probes
}

// platformRules are the rules that do not judge a declared platform namespace
// as a tenant, in the words of docs/report.schema.json.
const platformRules = "GPW-034 to 039, 042, 048 to 054, 056 to 066, 068, 072, 078, 079, 081, 082, 091 and 092"

func skipsPlatformNamespaces(id string) bool {
	n, err := strconv.Atoi(strings.TrimPrefix(id, "GPW-"))
	return err == nil && (n >= 34 && n <= 39 || n == 42 || n >= 48 && n <= 54 || n >= 56 && n <= 66 || n == 68 || n == 72 || n == 78 || n == 79 || n == 81 || n == 82 || n == 91 || n == 92)
}

// slurmRules are the rules that do not judge a declared Slurm namespace as a
// tenant, in the words of docs/report.schema.json.
const slurmRules = "GPW-011 to 013, 034, 039, 041, 045 and 081"

func skipsSlurmNamespaces(id string) bool {
	return slices.Contains([]string{"GPW-011", "GPW-012", "GPW-013", "GPW-034", "GPW-039", "GPW-041", "GPW-045", "GPW-081"}, id)
}

// readsSharingNames lists the rules that fire on a missing GPU request, or per
// requested resource. A GPU sharing config in a declared namespace adds names
// that count as a GPU, so declaring the namespace can change their findings.
func readsSharingNames(id string) bool {
	return id == "GPW-009" || id == "GPW-045" || id == "GPW-047" || id == "GPW-081"
}

// comparesTenants lists the rules that count tenants. A tenant label or a
// tenant map lets several namespaces count as one, which takes findings out.
func comparesTenants(id string) bool {
	switch id {
	case "GPW-035", "GPW-036", "GPW-037", "GPW-038", "GPW-048", "GPW-058", "GPW-059", "GPW-065", "GPW-068", "GPW-091", "GPW-092":
		return true
	}
	return false
}

// scanStates says for each rule of the scan how many findings it has and
// whether it judged all of its input.
func scanStates(r report.Report) map[string]state {
	checks := map[string][]string{}
	all, _ := builtin() // embedded, checked by the tests
	// The Slurm rules have a second check for a cluster that runs in Kubernetes.
	inKubernetes, _ := rules.WithSlurmClusters(nil, rules.Options{SlurmClusters: make([]model.SlurmCluster, 1)})
	all = append(all, inKubernetes...)
	for _, rule := range all {
		checks[rule.ID] = append(checks[rule.ID], rule.Check)
	}
	skipped := map[string]string{}
	for _, s := range r.SkippedRules {
		switch {
		case s.Reason == rules.SkipNotCollected:
			skipped[s.RuleID] = "skipped or partial: input not collected"
		case skipped[s.RuleID] != "":
		case s.Reason == rules.SkipPlatform:
			skipped[s.RuleID] = "not run: the rule is for another platform"
		case s.Reason == rules.SkipNoClaim:
			skipped[s.RuleID] = "not run: no claim of confidential computing"
		default:
			skipped[s.RuleID] = "skipped or partial: " + safe(s.Reason)
		}
	}
	// A note means the rule ran and left something open, whatever the reason.
	for _, n := range r.Notes {
		if skipped[n.RuleID] == "" {
			skipped[n.RuleID] = "partial: " + safe(n.Reason)
		}
	}
	narrow := narrowed(r)
	states := map[string]state{}
	for _, rule := range r.Catalogue.Rules {
		s := state{gap: skipped[rule.ID]}
		switch {
		case s.gap != "":
		case !rule.Applied:
			s.gap = "not run"
		case r.Summary.Resources == 0:
			s.gap = "not run: no objects were read"
		case len(r.SkippedInputs) > 0:
			s.gap = "partial: some inputs were not read"
		case len(checks[rule.ID]) == 0: // not a built-in rule, so not mapped
		case rule.Check == "":
			s.gap = "not judged: the file does not say which check ran"
		case !slices.Contains(checks[rule.ID], rule.Check):
			s.gap = "not judged: the scan ran another check under this id"
		}
		if s.gap == "" {
			s.gap = narrow
		}
		// The scan reads platform namespaces, but some rules do not count them
		// as tenants, and nothing checks that the operator was right.
		if s.gap == "" && r.Scope != nil && len(r.Scope.PlatformNamespaces) > 0 && skipsPlatformNamespaces(rule.ID) {
			s.gap = "platform namespaces were declared, which this rule does not judge as tenants"
		}
		if s.gap == "" && r.Scope != nil && len(r.Scope.PlatformNamespaces) > 0 && readsSharingNames(rule.ID) {
			s.gap = "platform namespaces were declared, and a GPU sharing config in one changes what counts as a GPU request"
		}
		if s.gap == "" && r.Scope != nil && len(r.Scope.SlurmNamespaces) > 0 && skipsSlurmNamespaces(rule.ID) {
			s.gap = "Slurm namespaces were declared, which this rule does not judge as tenants"
		}
		// What was grouped rests on the operator's word, like a declared
		// platform namespace.
		if s.gap == "" && r.Scope != nil && r.Scope.TenantGrouping != nil && comparesTenants(rule.ID) {
			s.gap = "namespaces were grouped into tenants on the operator's word, and this rule compares tenants"
		}
		states[rule.ID] = s
	}
	// Findings are never dropped, listed rule or not.
	for _, f := range r.Findings {
		s, ok := states[f.RuleID]
		if !ok {
			s.gap = "not judged: the rule is not in the scan's list"
		}
		s.count++
		states[f.RuleID] = s
	}
	return states
}

// noNamespaceNote is printed for a report from before scope.namespace.
const noNamespaceNote = "This file does not say whether the scan was limited with --namespace."

// hasNamespaces says whether a scan of this kind can be limited by namespace.
func hasNamespaces(r report.Report) bool {
	return r.Platform != rules.PlatformSlurm && r.Platform != rules.PlatformFabric && r.Platform != rules.PlatformNFS && r.Platform != rules.PlatformLustre && r.Platform != rules.PlatformNVLink && r.Platform != rules.PlatformBlueField && r.Platform != rules.PlatformKVM
}

// narrowed says why the scan did not judge all it could have, when the
// operator limited it or the file cannot say. A rule that found nothing in
// part of a cluster is not a rule that found nothing.
func narrowed(r report.Report) string {
	var why []string
	s := r.Scope
	if s == nil {
		s = &report.Scope{}
	}
	switch {
	case s.Namespace == nil && hasNamespaces(r):
		why = append(why, "the file does not say whether --namespace was used")
	case s.Namespace != nil && *s.Namespace != "":
		why = append(why, "--namespace")
	}
	if len(s.SystemNamespaces) > 0 {
		why = append(why, "--system-namespaces")
	}
	if len(s.TenantNamespaces) > 0 {
		why = append(why, "tenantNamespaces")
	}
	if len(why) == 0 {
		return ""
	}
	return "scan narrowed: " + strings.Join(why, ", ")
}

// verifyStates reads each probe from its two runs, not from the verdict alone.
// Of several results for one probe the worst counts.
func verifyStates(v verify.Report) map[string]state {
	states := map[string]state{}
	for _, p := range v.Probes {
		s := states[p.ID]
		verdict, _ := verify.Decide(p.Broken, p.Isolated)
		switch {
		case p.Verdict == verify.Leak || verdict == verify.Leak:
			s.count = 1
		case p.Verdict != verify.Pass || verdict != verify.Pass:
			s.gap = "probe inconclusive"
		}
		states[p.ID] = s
	}
	return states
}

func notes(r report.Report, v *verify.Report) []string {
	var out []string
	incomplete := len(r.SkippedInputs) > 0 || r.Summary.Resources == 0 ||
		slices.ContainsFunc(r.SkippedRules, func(s report.SkippedRule) bool { return s.Reason == rules.SkipNotCollected }) ||
		slices.ContainsFunc(r.Notes, func(n report.Note) bool { return n.Reason == rules.SkipSetting })
	if incomplete {
		out = append(out, "The scan is incomplete: a finding that is absent may be in input that was not read.")
	}
	if r.Source.Type == "dir" {
		out = append(out, "The scan read files, not a running cluster.")
	}
	s := r.Scope
	if s == nil {
		s = &report.Scope{}
	}
	switch {
	case s.Namespace == nil && hasNamespaces(r):
		out = append(out, noNamespaceNote)
	case s.Namespace != nil && *s.Namespace != "":
		out = append(out, fmt.Sprintf("The scan was limited with --namespace %s.", safe(*s.Namespace)))
	}
	if n := len(s.SystemNamespaces); n > 0 {
		out = append(out, fmt.Sprintf("The operator left namespaces out with --system-namespaces (%d names or patterns).", n))
	}
	if n := len(s.TenantNamespaces); n > 0 {
		out = append(out, fmt.Sprintf("Only the namespaces in tenantNamespaces (%d names or patterns) counted as tenants.", n))
	}
	if n := len(s.PlatformNamespaces); n > 0 {
		out = append(out, fmt.Sprintf("%d namespaces were declared as platform namespaces, which some rules do not judge as tenants.", n))
	}
	if n := len(s.PlatformSubjects); n > 0 {
		out = append(out, fmt.Sprintf("%d users or groups were declared as the platform's, which the tenant label check trusts not to write the label.", n))
	}
	if n := len(s.SlurmNamespaces); n > 0 {
		out = append(out, fmt.Sprintf("%d namespaces were declared as Slurm namespaces, which some rules do not judge as tenants.", n))
	}
	if g := s.TenantGrouping; g != nil {
		out = append(out, fmt.Sprintf("The operator asked for namespaces to be grouped into tenants (%d counted with others), which the rules that compare tenants rely on.", g.JoinedNamespaces))
	}
	if r.SkippedNamespaces != nil {
		out = append(out, fmt.Sprintf("%d objects in system namespaces were left out.", r.SkippedNamespaces.Resources))
	}
	if v == nil {
		return out
	}
	out = append(out, "Probes use their own pods. Check that the verify run was on the same cluster as the scan.")
	if v.CLI == "docker" {
		out = append(out, "The probes ran with docker on one host, not in a cluster.")
	}
	// A scan of files may not know its platform. A Slurm site probes a GPU
	// node with docker.
	if r.Platform != "unknown" && v.Platform != r.Platform && !(r.Platform == rules.PlatformSlurm && v.Platform == "host") {
		out = append(out, fmt.Sprintf("The platforms differ: the scan was of %s, the probes ran on %s.", safe(r.Platform), safe(v.Platform)))
	}
	for _, p := range v.Probes {
		if p.Isolated != nil && p.Isolated.GPU != nil {
			out = append(out, fmt.Sprintf("%s ran on GPU %s, driver %s.", safe(p.ID), safe(p.Isolated.GPU.Name), safe(p.Isolated.GPU.DriverVersion)))
		}
	}
	return out
}

var plain = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// safe quotes text from an input file unless it is a plain word, so that it
// cannot start a line or move the cursor.
func safe(s string) string {
	if plain.MatchString(s) {
		return s
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return strconv.QuoteToASCII(s)
}

// day is the date of an RFC 3339 time, in UTC.
func day(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return "an unknown date"
	}
	return t.UTC().Format(time.DateOnly)
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

func headline(a Assessment) string {
	total := len(a.Control.IDs())
	open := fmt.Sprintf("%d of %d rules and probes not fully judged", len(a.Gaps), total)
	switch a.Rank() {
	case RankAgainst:
		h := count(a.Findings(), "finding speaks against it", "findings speak against it")
		if len(a.Gaps) > 0 {
			h += "; " + open
		}
		return h
	case RankNotJudged:
		return "not judged"
	case RankPartly:
		return "nothing found in the part that ran; " + open
	}
	return "nothing found by the mapped rules and probes"
}

// WriteResult prints the result, one block per control.
func WriteResult(w io.Writer, res Result) {
	if res.ProbeDate != "" {
		fmt.Fprintf(w, "Scan of %s, probes of %s.\n", res.Date, res.ProbeDate)
	}
	for _, n := range res.Notes {
		fmt.Fprintln(w, n)
	}
	fmt.Fprintln(w, "This is evidence for what was scanned, not a statement about a whole control.")
	fmt.Fprintln(w, "gpuwarden controls, without --results, says what each rule leaves open.")
	for _, n := range res.Frameworks {
		fmt.Fprintln(w, n)
	}
	for _, a := range res.Controls {
		fmt.Fprintf(w, "\n%s: %s\n", a.Control.Name(), a.Control.Title)
		fmt.Fprintf(w, "  evidence toward %s for the objects scanned on %s: %s\n", a.Control.Name(), res.Date, headline(a))
		// A probe carries the date of its own run, which is not the scan's.
		ran := "probe run " + res.ProbeDate
		label := func(id string) string {
			if res.Probed[id] {
				return safe(id) + " (" + ran + ")"
			}
			return safe(id)
		}
		for _, line := range a.Control.Crosswalks {
			fmt.Fprintf(w, "  %s\n", line)
		}
		if len(a.Against) > 0 {
			var l []string
			for _, h := range a.Against {
				what := count(h.Count, "finding", "findings")
				if res.Probed[h.ID] {
					what = "leak, " + ran
				}
				l = append(l, fmt.Sprintf("%s (%s)", safe(h.ID), what))
			}
			fmt.Fprintf(w, "  against:       %s\n", strings.Join(l, ", "))
		}
		if len(a.Clean) > 0 {
			var l []string
			for _, id := range a.Clean {
				l = append(l, label(id))
			}
			fmt.Fprintf(w, "  found nothing: %s\n", strings.Join(l, ", "))
		}
		// One line per reason, in the order the reasons first appear.
		var reasons []string
		byReason := map[string][]string{}
		for _, g := range a.Gaps {
			if byReason[g.Why] == nil {
				reasons = append(reasons, g.Why)
			}
			byReason[g.Why] = append(byReason[g.Why], label(g.ID))
		}
		for _, why := range reasons {
			fmt.Fprintf(w, "  not in full:   %s (%s)\n", strings.Join(byReason[why], ", "), why)
		}
	}
	var found, quiet []string
	for _, u := range res.Unmapped {
		if u.Findings > 0 {
			found = append(found, fmt.Sprintf("%s (%s)", safe(u.ID), count(u.Findings, "finding", "findings")))
		} else {
			quiet = append(quiet, safe(u.ID))
		}
	}
	if len(found) > 0 {
		fmt.Fprintf(w, "\nFindings of rules that are not in the map:\n  %s\n", strings.Join(found, ", "))
	}
	if len(quiet) > 0 {
		fmt.Fprintf(w, "\nNot in the map, no findings listed here:\n  %s\n", strings.Join(quiet, ", "))
	}
}
