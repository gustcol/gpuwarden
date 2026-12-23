// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// nfsScan holds what scan() parsed that an NFS scan needs.
type nfsScan struct {
	dir          string // --nfs-dir
	otherSource  bool
	rulesPath    string
	jsonPath     string
	htmlPath     string
	failOn       string
	allowSkipped bool
	metrics      *metricsOut
	exports      exports
}

// scanNFS scans a saved NFS export list. Text output, JSON report and exit
// codes are those of the other scans.
func scanNFS(s nfsScan) int {
	if s.otherSource {
		fmt.Fprintln(os.Stderr, "error: --nfs-dir can't be combined with another source")
		return 2
	}
	if flag := s.exports.reportObjects(); flag != "" {
		fmt.Fprintf(os.Stderr, "error: %s writes Kubernetes objects and does not take an NFS scan\n", flag)
		return 2
	}
	threshold := rules.SeverityRank(s.failOn)
	if threshold == 0 {
		fmt.Fprintf(os.Stderr, "error: unknown severity %q\n", s.failOn)
		return 2
	}
	rs, err := rules.DefaultNFS()
	if s.rulesPath != "" {
		rs, err = loadRules(s.rulesPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}

	started := time.Now()
	res, err := collect.NFSFromDir(s.dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	opts := rules.Options{Platform: rules.PlatformNFS, NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details}
	run, err := rules.Run(context.Background(), rs, res.Resources, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	findings, skips := run.Findings, run.Skips
	rep := textReport{
		Version: version, Source: "nfs-dir:" + s.dir, Resources: len(res.Resources), Rules: len(rs),
		Counts: map[string]int{}, Findings: findings, Platform: rules.PlatformNFS, Skips: skips,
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
			Platform: rules.PlatformNFS, PlatformSource: "flag", Skips: skips,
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
