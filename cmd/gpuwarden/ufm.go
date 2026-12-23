// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

// collectUFM saves what a scan needs from NVIDIA UFM Enterprise. Exit codes:
// 0 everything was read, 3 part of it was not, 2 it could not run.
func collectUFM(args []string) int {
	fs := flag.NewFlagSet("collect-ufm", flag.ExitOnError)
	url := fs.String("url", "", "UFM address, https://host[:port]")
	out := fs.String("out", "", "folder for the saved answers")
	caFile := fs.String("ca-file", "", "PEM certificate authorities to trust for this UFM, instead of the system's")
	credFile := fs.String("credentials-file", "", "file (mode 600) with username= and password=, or token= (or set "+
		collect.UFMEnvUsername+" and "+collect.UFMEnvPassword+", or "+collect.UFMEnvToken+")")
	cert := fs.String("client-cert", "", "client certificate (PEM), with --client-key")
	key := fs.String("client-key", "", "client certificate key (PEM, mode 600)")
	timeout := fs.Duration("timeout", 30*time.Second, "time limit of one request")
	_ = fs.Parse(args)
	// Arguments are not echoed: one of them may be a secret typed by mistake.
	if fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "error: collect-ufm takes flags only")
		return 2
	}
	if *url == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "error: give --url https://host and --out <folder>")
		return 2
	}
	creds, err := collect.LoadUFMCredentials(*credFile, *cert, *key, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	got, err := collect.CollectUFM(context.Background(), collect.UFMOptions{
		URL: *url, CAFile: *caFile, Out: *out, Credentials: creds, Timeout: *timeout, Version: version,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	names := make([]string, 0, len(got.Inputs))
	for name := range got.Inputs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("%-8s %s\n", name, collect.Escaped(got.Inputs[name]))
	}
	fmt.Printf("\nSaved in %s. Add %s there, then run: gpuwarden scan --ufm-dir %s\n", *out, collect.FabricFileTenants, *out)
	if !got.Complete() {
		fmt.Fprintln(os.Stderr, "error: some of UFM could not be read, so a scan of this folder is incomplete")
		return 3
	}
	return 0
}

// ufmScan holds what scan() parsed that a UFM scan needs.
type ufmScan struct {
	dir          string // --ufm-dir
	otherSource  bool
	rulesPath    string
	jsonPath     string
	htmlPath     string
	failOn       string
	allowSkipped bool
	metrics      *metricsOut
	exports      exports
}

// scanUFM scans a saved UFM collection. Text output, JSON report and exit codes
// are those of the other scans.
func scanUFM(s ufmScan) int {
	if s.otherSource {
		fmt.Fprintln(os.Stderr, "error: --ufm-dir can't be combined with another source")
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
	rs, err := rules.DefaultUFM()
	if s.rulesPath != "" {
		rs, err = loadRules(s.rulesPath)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}

	rs = withoutChecks(rs, opensmChecks)

	started := time.Now()
	res, err := collect.UFMFromDir(s.dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	opts := rules.Options{Platform: rules.PlatformFabric, NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details}
	findings := rules.EvaluateWith(rs, res.Resources, opts)
	skips := rules.Skips(rs, opts)
	source := "ufm-dir:" + s.dir
	if res.CollectedAt != "" {
		source += "  collected=" + res.CollectedAt
	}
	rep := textReport{
		Version: version, Source: source, Resources: len(res.Resources), Rules: len(rs),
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

// addUnlisted appends the rules whose id is not listed yet. Rules that read the
// same thing from different sources share an id and are listed once.
func addUnlisted(rs, more []rules.Rule) []rules.Rule {
	seen := map[string]bool{}
	for _, r := range rs {
		seen[r.ID] = true
	}
	for _, r := range more {
		if !seen[r.ID] {
			rs = append(rs, r)
		}
	}
	return rs
}
