// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestProgramName(t *testing.T) {
	for argv0, want := range map[string]string{
		"gpuwarden":                           "gpuwarden",
		"/usr/local/bin/gpuwarden":            "gpuwarden",
		"bin/gpuwarden":                       "gpuwarden",
		"kubectl-gpuwarden":                   "kubectl gpuwarden",
		"/home/u/.krew/bin/kubectl-gpuwarden": "kubectl gpuwarden",
		"/opt/kubectl-tools/gpuwarden":        "gpuwarden",
	} {
		if got := programName(argv0); got != want {
			t.Errorf("programName(%q) = %q, want %q", argv0, got, want)
		}
	}
}

// As a kubectl plugin, no help text or hint may tell the user to type a bare
// "gpuwarden <command>".
func TestHelpAsKubectlPlugin(t *testing.T) {
	old := prog
	prog = "kubectl gpuwarden"
	defer func() { prog = old }()

	bare := regexp.MustCompile(`(^|[^ l]|[^l] )gpuwarden (scan|verify|report|rules|agent|anomaly|correlate|flows|version|help)\b`)
	for _, args := range [][]string{{"help"}, {"verify", "-h"}, {"correlate", "-h"}, {"flows", "-h"}, {"anomaly"}, {"verify", "b2", "--docker"}} {
		_, out, errOut := capture(t, func() int { return run(args) })
		text := out + errOut
		if !strings.Contains(text, "kubectl gpuwarden ") {
			t.Errorf("%v: no \"kubectl gpuwarden\" in:\n%s", args, text)
		}
		for _, l := range strings.Split(text, "\n") {
			if bare.MatchString(l) {
				t.Errorf("%v: bare command name in %q", args, l)
			}
		}
	}

	// Every description moves right by the same width, so the column stays as
	// it is in the plain help.
	_, plugin, _ := capture(t, func() int { return run([]string{"help"}) })
	prog = "gpuwarden"
	_, plain, _ := capture(t, func() int { return run([]string{"help"}) })
	column := func(text, sub string) int {
		for _, l := range strings.Split(text, "\n") {
			if i := strings.Index(l, sub); i >= 0 {
				return i
			}
		}
		t.Fatalf("help lacks %q", sub)
		return 0
	}
	for _, sub := range []string{"scan manifest files", "find anomalies in recorded", "join saved scheduler", "list the rule catalogue"} {
		if got, want := column(plugin, sub), column(plain, sub)+len("kubectl "); got != want {
			t.Errorf("%q starts at column %d, want %d", sub, got, want)
		}
	}
}
