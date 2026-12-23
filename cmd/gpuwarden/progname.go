// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
)

// prog is the command a user types to run this binary. Help text and hints
// use it, so that under kubectl (installed by krew as kubectl-gpuwarden) they
// show "kubectl gpuwarden".
var prog = programName(os.Args[0])

func programName(argv0 string) string {
	if strings.HasPrefix(filepath.Base(argv0), "kubectl-") {
		return "kubectl gpuwarden"
	}
	return "gpuwarden"
}

// asProg rewrites text written for "gpuwarden <command>" to use prog. Lines
// indented to column 27 or further continue a column that starts after the
// command, so they move by the same width.
func asProg(s string) string {
	if prog == "gpuwarden" {
		return s
	}
	column := strings.Repeat(" ", 27)
	extra := strings.Repeat(" ", len(prog)-len("gpuwarden"))
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, column) {
			l = extra + l
		}
		lines[i] = strings.ReplaceAll(l, "gpuwarden ", prog+" ")
	}
	return strings.Join(lines, "\n")
}
