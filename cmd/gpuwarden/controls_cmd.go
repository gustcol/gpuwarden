// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/gustcol/gpuwarden/pkg/controls"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

const controlsUsage = `usage: gpuwarden controls [--framework <list>] [--results <scan.json> [--verify <verify.json>]]

Without --results it lists which rules and probes are evidence toward which
published control. With the file of scan --json, and optionally the one of
verify --json, it says for each control which findings speak against it, what
ran and found nothing, and what was skipped, partial or not run. It reads files
only. Exit 0 when it could read them, whatever they hold, else 2.

--framework <list>  nist, ai-conformance, nis2, c5, secnumcloud, dora, iso27001,
                    fedramp20x or all; comma list, repeatable. Without it:
                    nist,ai-conformance. iso27001 and fedramp20x add no result:
                    they show, under the SP 800-53 controls, the identifiers
                    NIST's crosswalk and FedRAMP's rules file relate to them.`

func runControls(args []string) int {
	fs := flag.NewFlagSet(prog+" controls", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	results := fs.String("results", "", "")
	verifyPath := fs.String("verify", "", "")
	var frameworks nameList
	fs.Var(&frameworks, "framework", "")
	err := fs.Parse(args)
	if err == flag.ErrHelp {
		fmt.Println(asProg(controlsUsage))
		return 0
	}
	if err != nil || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, asProg(controlsUsage))
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	// An empty value, such as from an unset shell variable, must not turn a
	// reading of results into the plain list.
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	if given["verify"] && !given["results"] {
		return fail(fmt.Errorf("--verify needs --results"))
	}
	if given["framework"] && len(frameworks) == 0 {
		return fail(fmt.Errorf("--framework needs a framework name"))
	}
	m, err := controls.Default()
	if err != nil {
		return fail(err)
	}
	if m, err = m.Select(frameworks); err != nil {
		return fail(err)
	}
	if !given["results"] {
		known, err := controls.KnownIDs()
		if err != nil {
			return fail(err)
		}
		controls.WriteMap(os.Stdout, m, known)
		return 0
	}
	data, err := os.ReadFile(*results)
	if err != nil {
		return fail(err)
	}
	scan, err := controls.ParseScan(data)
	if err != nil {
		return fail(fmt.Errorf("%s: %w", *results, err))
	}
	var probes *verify.Report
	if given["verify"] {
		data, err := os.ReadFile(*verifyPath)
		if err != nil {
			return fail(err)
		}
		v, err := controls.ParseVerify(data)
		if err != nil {
			return fail(fmt.Errorf("%s: %w", *verifyPath, err))
		}
		probes = &v
	}
	controls.WriteResult(os.Stdout, controls.Assess(m, scan, probes))
	return 0
}
