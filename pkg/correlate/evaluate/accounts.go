// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package evaluate

import (
	"fmt"
	"io"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
)

// AccountResult is how XLR-007 did on one case over all seeds.
type AccountResult struct {
	Case scenario.AccountCase
	// Got counts the seeds by the highest severity of a finding; "" is none.
	Got   map[string]int
	Seeds int
	// Other counts findings about anybody but the user of the case.
	Other int
}

// RunAccounts scores XLR-007 on its scenarios.
func RunAccounts(seeds []int64) ([]AccountResult, error) {
	var out []AccountResult
	for _, c := range scenario.AccountCases {
		res := AccountResult{Case: c, Got: map[string]int{}, Seeds: len(seeds)}
		for _, seed := range seeds {
			evs, err := scenario.Accounts(c.Name, seed)
			if err != nil {
				return nil, err
			}
			ds := correlate.NewDataset()
			ds.AddEvents("events.jsonl", evs)
			worst := ""
			for _, f := range correlate.Analyze(ds, correlate.DefaultConfig()).Findings {
				if f.Entities.User != scenario.AccountUser {
					res.Other++
					continue
				}
				if worst == "" || f.Severity.Rank() > severityRank(worst) {
					worst = string(f.Severity)
				}
			}
			res.Got[worst]++
		}
		out = append(out, res)
	}
	return out, nil
}

func severityRank(s string) int { return map[string]int{"low": 1, "medium": 2, "high": 3}[s] }

// WriteAccounts prints the table of docs/CORRELATE.md.
func WriteAccounts(w io.Writer, res []AccountResult) {
	fmt.Fprintln(w, "| Case | Kind | none | low | medium | high |")
	fmt.Fprintln(w, "| --- | --- | --- | --- | --- | --- |")
	for _, r := range res {
		kind := "honest"
		if r.Case.Attack {
			kind = "attack"
		}
		cells := []string{}
		for _, s := range []string{"", "low", "medium", "high"} {
			cells = append(cells, fmt.Sprintf("%d/%d", r.Got[s], r.Seeds))
		}
		fmt.Fprintf(w, "| %s | %s | %s |\n", r.Case.Name, kind, strings.Join(cells, " | "))
	}
}
