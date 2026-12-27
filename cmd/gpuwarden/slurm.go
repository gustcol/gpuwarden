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

// slurmScan holds what scan() parsed that a Slurm scan needs.
type slurmScan struct {
	live         bool   // --slurm
	dir          string // --slurm-dir
	otherSource  bool   // --dir or --live was also given
	sshAdmins    nameList
	rulesPath    string
	jsonPath     string
	htmlPath     string
	failOn       string
	allowSkipped bool
	metrics      *metricsOut
	exports      exports
}

// scanSlurm runs a Slurm scan. It reuses the text output, the JSON report and
// the exit codes of the Kubernetes scan.
func scanSlurm(s slurmScan) int {
	if (s.live && s.dir != "") || s.otherSource {
		fmt.Fprintln(os.Stderr, "error: give exactly one of --dir, --live, --slurm or --slurm-dir")
		return 2
	}
	if flag := s.exports.reportObjects(); flag != "" {
		fmt.Fprintf(os.Stderr, "error: %s writes Kubernetes objects and does not take a Slurm scan\n", flag)
		return 2
	}
	threshold := rules.SeverityRank(s.failOn)
	if threshold == 0 {
		fmt.Fprintf(os.Stderr, "error: unknown severity %q\n", s.failOn)
		return 2
	}
	rs, err := rules.DefaultSlurm()
	if s.rulesPath != "" {
		rs, err = loadRules(s.rulesPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	started := time.Now()
	var res *collect.Result
	source, sourceType, sourceLoc := "slurm-dir:"+s.dir, "dir", s.dir
	if s.live {
		source, sourceType, sourceLoc = "slurm-live", "live", "scontrol"
		res, err = collect.Slurm(collect.SlurmOptions{})
	} else {
		res, err = collect.SlurmFromDir(s.dir)
		if err == nil {
			collect.SetSSHAdmins(res, s.sshAdmins)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	opts := rules.Options{Platform: rules.PlatformSlurm, NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details}
	run, err := rules.Run(context.Background(), rs, res.Resources, opts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	findings, skips := run.Findings, run.Skips
	rep := textReport{
		Version: version, Source: source, Resources: len(res.Resources), Rules: len(rs),
		Counts: map[string]int{}, Findings: findings, Platform: rules.PlatformSlurm, Skips: skips,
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
			Version: version, SourceType: sourceType, SourceLoc: sourceLoc,
			Platform: rules.PlatformSlurm, PlatformSource: "flag", Skips: skips,
			Started: started, Finished: time.Now(),
			Rules: rs, Resources: len(res.Resources), Findings: findings,
		})
		err := writeReports(out, s.jsonPath, s.htmlPath)
		if err == nil {
			refused, err = s.exports.write(out)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	code := exitCode(worst, threshold, rules.Incomplete(skips), s.allowSkipped)
	if code == 3 {
		fmt.Fprintln(os.Stderr, "error: some rules could not run or could not judge a setting, so a clean result proves nothing (use --allow-skipped to accept that)")
	}
	if refused && code == 0 {
		return 3
	}
	return code
}
