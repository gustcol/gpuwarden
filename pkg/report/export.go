// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// What the exports to other products share: what the scan did not judge, and
// the handling of text that comes from scanned objects.

package report

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Unchecked says, one line per gap, what the scan did not judge. It is empty
// when a finding missing from the report means the scan looked and did not
// find it. Rules for another platform, and rules that need a claim the input
// does not make, are not a gap. The gaps that leave a run complete
// (not-judged, not-covered) are not listed either, see openRules.
func Unchecked(r Report) []string {
	var out []string
	for _, s := range r.SkippedRules {
		if s.Reason != rules.SkipPlatform && s.Reason != rules.SkipNoClaim {
			out = append(out, fmt.Sprintf("%s did not run or ran on partial input: %s", s.RuleID, clean(s.Detail, maxText)))
		}
	}
	for _, n := range r.Notes {
		if n.Reason == rules.SkipNotCovered || n.Reason == rules.SkipNotJudged {
			continue
		}
		out = append(out, fmt.Sprintf("%s did not judge everything: %s", n.RuleID, clean(n.Detail, maxText)))
	}
	if len(r.SkippedInputs) > 0 {
		out = append(out, fmt.Sprintf("%d inputs were not read", len(r.SkippedInputs)))
	}
	if r.Summary.Resources == 0 {
		out = append(out, "no objects were read")
	}
	return out
}

// openRules lists, once each, the rules that left something not judged or not
// covered although the scan counts as complete.
func openRules(r Report) []string {
	var out []string
	for _, n := range r.Notes { // sorted by rule
		if n.Reason == rules.SkipNotJudged || n.Reason == rules.SkipNotCovered {
			out = append(out, clean(n.RuleID, maxName))
		}
	}
	return slices.Compact(out)
}

// Limits on text taken from scanned objects, in characters.
const (
	maxName = 512
	maxText = 2000
)

// clean makes scanned text safe to place on one line: control, format (bidi,
// zero width) and line separator characters become spaces, invalid UTF-8
// becomes U+FFFD and the result is at most max characters.
func clean(s string, max int) string {
	runes := []rune(s)
	if len(runes) > max {
		runes = append(runes[:max-3], '.', '.', '.')
	}
	return strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return c
	}, string(runes))
}

// RuleState is what a rule, or a part of the input, has to say beside its
// findings. Result is pass, skip or error.
type RuleState struct {
	Namespace, Rule, Result, Message string
}

// RuleStates says what each rule did. A rule is "pass" only when nothing about
// it, or about the input, was left unjudged (a system namespace that was left
// out counts), no declaration made it look away (see declarations), it is not
// in failed and the scan was not narrowed to the namespace only. outside counts the findings a
// narrowed export leaves out. The exports share it, so that none of them can
// report as passed what another reports as not judged.
func RuleStates(r Report, only string, outside int, failed map[string]bool) []RuleState {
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
		status("", "system-namespaces", "skip", fmt.Sprintf("%d resources in system namespaces were not checked, so no rule is reported as passed: %s",
			s.Resources, strings.Join(s.Namespaces, ", ")))
	}
	if r.Summary.Resources == 0 {
		status("", "input-objects", "error", "no objects were read, so nothing was checked")
	}
	// What a declaration took out of the findings is listed for these two, so
	// only the rules concerned lose their pass.
	quieted := map[string]int{}
	for _, q := range r.SlurmQuieted {
		quieted[q.RuleID]++
	}
	for _, rule := range slices.Sorted(maps.Keys(quieted)) {
		unjudged[rule] = true
		status("", rule, "skip", fmt.Sprintf("%d findings are kept out by --slurm-namespaces", quieted[rule]))
	}
	if s := r.Scope; s != nil && s.TenantGrouping != nil {
		for _, rule := range slices.Sorted(maps.Keys(s.TenantGrouping.Removed)) {
			unjudged[rule] = true
			status("", rule, "skip", fmt.Sprintf("%d findings are not reported because --tenant-label or a tenant map puts namespaces together", s.TenantGrouping.Removed[rule]))
		}
	}
	// For the others there is no list of the rules they reach.
	declared := strings.Join(declarations(r.Scope), "; ")
	if declared != "" {
		status("", "declarations", "skip", "rules may have looked away, so no rule is reported as passed: "+declared)
	}
	leftOut := r.SkippedNamespaces != nil && r.SkippedNamespaces.Resources > 0
	if only == "" && len(r.SkippedInputs) == 0 && r.Summary.Resources > 0 {
		for _, rule := range r.Catalogue.Rules {
			switch {
			case failed[rule.ID] || unjudged[rule.ID]:
			case declared != "":
				status("", rule.ID, "skip", "no finding, but not reported as passed: "+declared)
			case !leftOut:
				status("", rule.ID, "pass", "no finding in the objects this scan judged")
			}
		}
	}

	out := make([]RuleState, len(order))
	for i, k := range order {
		out[i] = RuleState{k.ns, k.rule, k.result, strings.Join(messages[k], "; ")}
	}
	return out
}

// declarations says what the operator declared that makes rules look away
// without a list of which. Every field of Scope is either here, handled in
// RuleStates, or narrows nothing.
func declarations(s *Scope) []string {
	if s == nil {
		return nil
	}
	var out []string
	add := func(what string, values []string) {
		if len(values) > 0 {
			out = append(out, what+": "+strings.Join(values, ", "))
		}
	}
	add("--platform-namespaces, a profile, a config or a tenant map declare platform namespaces", s.PlatformNamespaces)
	add("tenantNamespaces of the config limits who is a tenant", s.TenantNamespaces)
	add("--system-namespaces declares namespaces the platform's", s.SystemNamespaces)
	add("confidentialHandlers of the config are taken as confidential", s.ConfidentialHandlers)
	add("ordinaryHandlers of the config are taken as not confidential", s.OrdinaryHandlers)
	if g := s.TenantGrouping; g != nil && g.Removed == nil {
		out = append(out, "--tenant-label or a tenant map puts namespaces together, and what that takes out is not known")
	}
	return out
}

// CleanText is clean for the exports that live outside this package.
func CleanText(s string, max int) string { return clean(s, max) }
