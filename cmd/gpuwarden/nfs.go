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

// savedScan holds what scan() parsed that a scan of saved server settings
// needs.
type savedScan struct {
	dir string // the folder of --nfs-dir, --lustre-dir, --nvlink-dir, --bluefield-dir,
	// --libvirt-dir or --proxmox-dir
	otherSource  bool
	rulesPath    string
	jsonPath     string
	htmlPath     string
	failOn       string
	allowSkipped bool
	metrics      *metricsOut
	exports      exports
}

// savedSource is what differs between those scans.
type savedSource struct {
	flag, source, of, platform string
	catalogue                  func() ([]rules.Rule, error)
	read                       func(dir string) (*collect.Result, error)
}

// scanNFS scans a saved NFS export list.
func scanNFS(s savedScan) int {
	return scanSaved(s, savedSource{flag: "--nfs-dir", source: "nfs-dir:", of: "an NFS", platform: rules.PlatformNFS,
		catalogue: rules.DefaultNFS, read: collect.NFSFromDir})
}

// scanSaved scans one folder of saved server settings. Text output, JSON report
// and exit codes are those of the other scans.
func scanSaved(s savedScan, src savedSource) int {
	if s.otherSource {
		fmt.Fprintln(os.Stderr, "error:", src.flag, "can't be combined with another source")
		return 2
	}
	if flag := s.exports.reportObjects(); flag != "" {
		fmt.Fprintf(os.Stderr, "error: %s writes Kubernetes objects and does not take %s scan\n", flag, src.of)
		return 2
	}
	threshold := rules.SeverityRank(s.failOn)
	if threshold == 0 {
		fmt.Fprintf(os.Stderr, "error: unknown severity %q\n", s.failOn)
		return 2
	}
	rs, err := src.catalogue()
	if s.rulesPath != "" {
		rs, err = loadRules(s.rulesPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}

	started := time.Now()
	res, err := src.read(s.dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	opts := rules.Options{Platform: src.platform, NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details}
	run, err := rules.Run(context.Background(), rs, res.Resources, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	findings, skips := run.Findings, run.Skips
	rep := textReport{
		Version: version, Source: src.source + s.dir, Resources: len(res.Resources), Rules: len(rs),
		Counts: map[string]int{}, Findings: findings, Platform: src.platform, Skips: skips,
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
			Platform: src.platform, PlatformSource: "flag", Skips: skips,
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
