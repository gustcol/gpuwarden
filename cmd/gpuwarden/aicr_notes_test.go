// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

func TestAICRRulesWithoutClaimAndNotCovered(t *testing.T) {
	var b strings.Builder
	writeAICRRules(&b, []rules.Rule{{ID: "GPW-300"}, {ID: "GPW-308"}, {ID: "GPW-322"}}, []rules.Skip{
		{RuleID: "GPW-300", Reason: rules.SkipNoClaim},
		{RuleID: "GPW-308", Reason: rules.SkipNoClaim},
		{RuleID: "GPW-322", Reason: rules.SkipNotCovered, Partial: true, Detail: "zz-name"},
	})
	out := b.String()
	for _, want := range []string{"3 in the catalogue, 1 run", "not run, no confidential computing claimed: GPW-300 GPW-308\n",
		"not covered: GPW-322, 1 case(s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not judged") || strings.Contains(out, "zz-") {
		t.Errorf("wrong lines:\n%s", out)
	}
}
