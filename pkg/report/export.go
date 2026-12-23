// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// What the exports to other products share: what the scan did not judge, and
// the handling of text that comes from scanned objects.

package report

import (
	"fmt"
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
