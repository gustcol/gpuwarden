// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package controls

import (
	"errors"
	"fmt"
	"time"

	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

// ParseScan reads a scan report and refuses one that is cut short. A missing
// part would read as "nothing found", so it is an error here, although
// "gpuwarden report" renders what is there.
func ParseScan(data []byte) (report.Report, error) {
	r, err := report.Parse(data)
	if err != nil {
		return r, err
	}
	bad := func(what string) (report.Report, error) {
		return report.Report{}, errors.New("not a whole gpuwarden scan report: " + what)
	}
	switch {
	case r.Tool.Name != "gpuwarden":
		return bad("tool.name is not gpuwarden")
	case len(r.Catalogue.Rules) == 0:
		return bad("catalogue.rules is missing")
	case r.Findings == nil || r.SkippedRules == nil:
		return bad("findings or skippedRules is missing")
	case r.Summary.Findings != len(r.Findings):
		return bad(fmt.Sprintf("summary.findings is %d and %d findings are listed", r.Summary.Findings, len(r.Findings)))
	}
	if _, err := time.Parse(time.RFC3339, r.StartedAt); err != nil {
		return bad("startedAt is not a time")
	}
	for _, rule := range r.Catalogue.Rules {
		if rule.ID == "" {
			return bad("a catalogue rule has no id")
		}
	}
	for _, f := range r.Findings {
		if f.RuleID == "" {
			return bad("a finding has no ruleId")
		}
	}
	for _, s := range r.SkippedRules {
		if s.RuleID == "" || s.Reason == "" {
			return bad("a skipped rule has no ruleId or reason")
		}
	}
	for _, n := range r.Notes {
		if n.RuleID == "" {
			return bad("a note has no ruleId")
		}
	}
	return r, nil
}

// ParseVerify is ParseScan for the file of "gpuwarden verify --json".
func ParseVerify(data []byte) (verify.Report, error) {
	v, err := report.ParseVerify(data)
	if err != nil {
		return v, err
	}
	bad := func(what string) (verify.Report, error) {
		return verify.Report{}, errors.New("not a whole gpuwarden verify report: " + what)
	}
	switch {
	case v.Tool.Name != "gpuwarden":
		return bad("tool.name is not gpuwarden")
	case v.Probes == nil:
		return bad("probes is missing")
	}
	if sum, _ := verify.Summarize(v.Probes); sum != v.Summary {
		return bad("summary does not count the probes that are listed")
	}
	if _, err := time.Parse(time.RFC3339, v.StartedAt); err != nil {
		return bad("startedAt is not a time")
	}
	for _, p := range v.Probes {
		if p.ID == "" {
			return bad("a probe has no id")
		}
		if p.Verdict != verify.Pass && p.Verdict != verify.Leak && p.Verdict != verify.Inconclusive {
			return bad("a probe has an unknown verdict")
		}
	}
	return v, nil
}
