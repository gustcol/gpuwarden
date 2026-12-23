// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// fabricScan holds what scan() parsed that a fabric scan needs.
type fabricScan struct {
	dir          string // --fabric-dir
	otherSource  bool
	rulesPath    string
	jsonPath     string
	htmlPath     string
	failOn       string
	allowSkipped bool
	metrics      *metricsOut
	exports      exports
}

// scanFabric scans saved InfiniBand files. Text output, JSON report and exit
// codes are those of the other scans.
func scanFabric(s fabricScan) int {
	if s.otherSource {
		fmt.Fprintln(os.Stderr, "error: give exactly one of --dir, --live, --slurm, --slurm-dir, --fabric-dir or --ufm-dir")
		return 2
	}
	if flag := s.exports.reportObjects(); flag != "" {
		fmt.Fprintf(os.Stderr, "error: %s writes Kubernetes objects and does not take an InfiniBand scan\n", flag)
		return 2
	}
	threshold := rules.SeverityRank(s.failOn)
	if threshold == 0 {
		fmt.Fprintf(os.Stderr, "error: unknown severity %q\n", s.failOn)
		return 2
	}
	rs, err := rules.DefaultFabric()
	if s.rulesPath != "" {
		rs, err = loadRules(s.rulesPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}

	rs = withoutChecks(rs, ufmChecks)

	started := time.Now()
	res, err := collect.FabricFromDir(s.dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	opts := rules.Options{Platform: rules.PlatformFabric, NotCollected: res.NotCollected, Details: res.Details}
	findings := rules.EvaluateWith(rs, res.Resources, opts)
	skips := append(rules.Skips(rs, opts), rules.FabricNotes(res.Resources)...)
	rep := textReport{
		Version: version, Source: "fabric-dir:" + s.dir, Resources: len(res.Resources), Rules: len(rs),
		Counts: map[string]int{}, Findings: findings, Platform: rules.PlatformFabric, Skips: skips,
	}
	worst := 0
	for _, f := range findings {
		rep.Counts[strings.ToLower(f.Severity)]++
		if r := rules.SeverityRank(f.Severity); r > worst {
			worst = r
		}
	}
	printText(rep)
	s.metrics.set(scanRun(rs, findings, skips, true))
	refused := false
	if s.jsonPath != "" || s.htmlPath != "" || s.exports.wanted() {
		out := report.Build(report.Input{
			Version: version, SourceType: "dir", SourceLoc: s.dir,
			Platform: rules.PlatformFabric, PlatformSource: "flag", Skips: skips,
			Started: started, Finished: time.Now(),
			Rules: rs, Resources: len(res.Resources), Findings: findings,
		})
		err := writeReports(out, s.jsonPath, s.htmlPath)
		if err == nil {
			refused, err = s.exports.write(out)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
			return 2
		}
	}
	code := exitCode(worst, threshold, rules.Incomplete(skips), s.allowSkipped)
	if code == 3 {
		fmt.Fprintln(os.Stderr, "error: some input was missing or not understood, so a clean result proves nothing (use --allow-skipped to accept that)")
	}
	if refused && code == 0 {
		return 3
	}
	return code
}
