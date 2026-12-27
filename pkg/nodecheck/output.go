// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package nodecheck

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gustcol/gpuwarden/internal/unseen"
)

// The output formats.
const (
	FormatNagios = "nagios"
	FormatJSON   = "json"
	FormatNPD    = "npd" // Kubernetes Node Problem Detector custom plugin
	FormatNHC    = "nhc" // LBNL Node Health Check
)

const (
	maxLine = 480
	npdLine = 80 // the default max_output_length of Node Problem Detector
)

// meets says whether a state is at or above the --fail-on level.
func meets(s State, failOn string) bool {
	switch failOn {
	case "never":
		return false
	case "warning":
		return s == Critical || s == Warning
	case "unknown":
		return s == Critical || s == Warning || s == Unknown
	}
	return s == Critical
}

// ExitCode is the exit code of a report in a format. failOn only applies to
// npd and nhc, which have no warning level of their own.
func ExitCode(rep Report, format, failOn string) int {
	problem := slices.ContainsFunc(rep.Checks, func(r Result) bool { return meets(r.State, failOn) })
	switch format {
	case FormatNPD: // 0 healthy, 1 problem, anything else unknown
		switch {
		case problem:
			return 1
		case slices.ContainsFunc(rep.Checks, func(r Result) bool { return r.State == Unknown }):
			return 3
		}
		return 0
	case FormatNHC: // 0 healthy, 1 failed; a failed check can drain the node
		if problem {
			return 1
		}
		return 0
	}
	switch rep.State { // Nagios plugin codes
	case OK:
		return 0
	case Warning:
		return 1
	case Critical:
		return 2
	}
	return 3
}

// Line is the one line output of the nagios, npd and nhc formats.
func Line(rep Report, format string) string {
	var bad []Result
	count := map[State]int{}
	for _, r := range rep.Checks {
		count[r.State]++
		if rank(r.State) > 0 {
			bad = append(bad, r)
		}
	}
	slices.SortStableFunc(bad, func(a, b Result) int { return rank(b.State) - rank(a.State) })
	state := strings.ToUpper(string(rep.State))
	var parts []string
	for _, r := range bad {
		if format == FormatNPD {
			parts = append(parts, r.ID)
		} else {
			parts = append(parts, r.ID+": "+r.Message)
		}
	}
	body := strings.Join(parts, "; ")
	if format == FormatNPD {
		body = strings.Join(parts, ",")
	}
	if len(bad) == 0 {
		body = fmt.Sprintf("%d ok, %d not applicable", count[OK], count[NotApplicable])
		if count[Skipped] > 0 {
			body += fmt.Sprintf(", %d skipped", count[Skipped])
		}
	}
	switch format {
	case FormatNPD:
		return clean(state+": "+body, npdLine)
	case FormatNHC:
		return clean("gpuwarden node-check "+state+" - "+body, maxLine)
	}
	return clean("GPUWARDEN "+state+" - "+body, maxLine)
}

// clean makes a string safe for a one line plugin output: no control
// characters, no "|" (Nagios reads what follows as performance data) and at
// most max bytes.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '|':
			return '/'
		case r == utf8.RuneError || !unicode.IsPrint(r):
			return ' '
		}
		return r
	}, s)
	if len(s) <= max {
		return s
	}
	cut := max - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// JSON is the json format.
func JSON(rep Report) ([]byte, error) {
	data, err := json.MarshalIndent(rep, "", "  ")
	return append(unseen.JSON(data), '\n'), err
}
