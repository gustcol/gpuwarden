// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package verify runs active isolation probes against a cluster. Each probe
// has a positive control (a deliberately broken setup that must leak) and an
// isolated run (two tenants that must not). A probe only passes when both
// behave.
package verify

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"

	"github.com/gustcol/gpuwarden/internal/unseen"
)

// SchemaVersion is the version of the JSON output, see docs/verify-schema.md.
const SchemaVersion = "1"

// Outcome is what one run of a probe saw.
type Outcome string

const (
	Found    Outcome = "FOUND"     // the reader saw the writer's data
	NotFound Outcome = "NOT_FOUND" // the reader looked properly and saw nothing
	Errored  Outcome = "ERROR"     // the run could not be completed or trusted
	NotRun   Outcome = "NOT_RUN"   // only in SharedGPU: the part was not asked for
)

// Verdict is the result for one probe.
type Verdict string

const (
	Pass         Verdict = "PASS"
	Leak         Verdict = "LEAK"
	Inconclusive Verdict = "INCONCLUSIVE"
)

// Exit codes of `gpuwarden verify`.
const (
	ExitPass         = 0
	ExitLeak         = 1
	ExitUsage        = 2
	ExitInconclusive = 4
)

// GPUInfo describes the GPU a B1 run used. Every field is optional.
type GPUInfo struct {
	Name              string `json:"name,omitempty"`
	DriverVersion     string `json:"driverVersion,omitempty"`     // from nvidia-smi
	CUDADriverVersion string `json:"cudaDriverVersion,omitempty"` // from the CUDA API, for example 12.6
	UUID              string `json:"uuid,omitempty"`
	MIGMode           string `json:"migMode,omitempty"` // enabled, disabled or unsupported
	// MIGDevice is the MIG device UUID, when exactly one was visible.
	MIGDevice string `json:"migDevice,omitempty"`
}

// ModeResult is the outcome of the broken or the isolated run.
type ModeResult struct {
	Outcome    Outcome  `json:"outcome"`
	Detail     string   `json:"detail"`
	Namespaces []string `json:"namespaces"`
	Node       string   `json:"node"`
	// B1 only: the GPU the reader (or the self-test) used, the UUID the writer
	// used, and how many readers were started to land on the writer's GPU.
	GPU           *GPUInfo `json:"gpu,omitempty"`
	WriterGPUUUID string   `json:"writerGpuUuid,omitempty"`
	// WriterMIGDevice is the MIG device the writer used, on a MIG GPU.
	WriterMIGDevice string `json:"writerMigDevice,omitempty"`
	ReaderAttempts  int    `json:"readerAttempts,omitempty"`
	// SharedGPU is B7 only: what each of its two parts saw.
	SharedGPU *SharedGPU `json:"sharedGpu,omitempty"`
	// Metadata is B8 only: which paths answered, never what they said.
	Metadata *Metadata `json:"metadata,omitempty"`
}

// SharedGPU holds the two parts of B7.
type SharedGPU struct {
	Memory Outcome `json:"memory"`
	Fault  Outcome `json:"fault"`
	// MPSMode is set when the holder was seen as an MPS client: single-user,
	// multi-user, unknown, or none when it was no MPS client. It is read from the node's process list, which
	// only the fault part looks at.
	MPSMode string `json:"mpsMode,omitempty"`
	// NonZero counts the bytes B read in new memory that were not 0.
	NonZero int64 `json:"nonzeroBytes,omitempty"`
}

// ProbeResult is the combined result of one probe.
type ProbeResult struct {
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	Verdict  Verdict     `json:"verdict"`
	Reason   string      `json:"reason"`
	Broken   *ModeResult `json:"broken,omitempty"`
	Isolated *ModeResult `json:"isolated,omitempty"`
}

// Decide combines the two runs. A leak in isolated mode is a leak whatever
// the control did: a random marker that shows up where it must not is real
// evidence. Without a working positive control, "not found" proves nothing,
// so the verdict is INCONCLUSIVE and never PASS.
func Decide(broken, isolated *ModeResult) (Verdict, string) {
	if isolated != nil && isolated.Outcome == Found {
		return Leak, "the reader in the isolated setup saw the writer's marker: " + isolated.Detail
	}
	if broken == nil || broken.Outcome != Found {
		why := "the positive control did not run"
		if broken != nil {
			why = fmt.Sprintf("the positive control reported %s: %s", broken.Outcome, broken.Detail)
		}
		return Inconclusive, why + "; the probe may be blind, so its isolated result proves nothing"
	}
	if isolated == nil || isolated.Outcome != NotFound {
		why := "the isolated run did not run"
		if isolated != nil {
			why = fmt.Sprintf("the isolated run reported %s: %s", isolated.Outcome, isolated.Detail)
		}
		return Inconclusive, why
	}
	return Pass, "the positive control leaked and the isolated setup did not"
}

// Summary counts verdicts.
type Summary struct {
	Pass         int `json:"pass"`
	Leak         int `json:"leak"`
	Inconclusive int `json:"inconclusive"`
}

// Tool names the program that wrote the report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Report is the JSON document written by --json.
type Report struct {
	SchemaVersion string        `json:"schemaVersion"`
	Tool          Tool          `json:"tool"`
	CLI           string        `json:"cli"`
	Platform      string        `json:"platform"`
	RunID         string        `json:"runId"`
	Node          string        `json:"node"`
	Kept          bool          `json:"kept"`
	StartedAt     string        `json:"startedAt"`
	FinishedAt    string        `json:"finishedAt"`
	Probes        []ProbeResult `json:"probes"`
	Summary       Summary       `json:"summary"`
	ExitCode      int           `json:"exitCode"`
}

// Meta is what BuildReport needs besides the probe results.
type Meta struct {
	Version, CLI, Platform, RunID, Node string
	Kept                                bool
	Started, Finished                   time.Time
}

// Summarize counts the verdicts and picks the exit code: 1 when any probe
// leaked, else 4 when any was inconclusive, else 0.
func Summarize(probes []ProbeResult) (Summary, int) {
	var s Summary
	for _, p := range probes {
		switch p.Verdict {
		case Pass:
			s.Pass++
		case Leak:
			s.Leak++
		default:
			s.Inconclusive++
		}
	}
	switch {
	case s.Leak > 0:
		return s, ExitLeak
	case s.Inconclusive > 0 || len(probes) == 0:
		return s, ExitInconclusive
	}
	return s, ExitPass
}

// BuildReport assembles the report.
func BuildReport(m Meta, probes []ProbeResult) Report {
	if probes == nil {
		probes = []ProbeResult{}
	}
	sum, code := Summarize(probes)
	return Report{
		SchemaVersion: SchemaVersion,
		Tool:          Tool{Name: "gpuwarden", Version: m.Version},
		CLI:           m.CLI, Platform: m.Platform, RunID: m.RunID, Node: m.Node, Kept: m.Kept,
		StartedAt:  m.Started.UTC().Format(time.RFC3339),
		FinishedAt: m.Finished.UTC().Format(time.RFC3339),
		Probes:     probes, Summary: sum, ExitCode: code,
	}
}

// Marshal renders the report as indented JSON.
func Marshal(r Report) ([]byte, error) {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(unseen.JSON(data), '\n'), nil
}

// WriteText prints a human readable summary.
func WriteText(w io.Writer, r Report) {
	fmt.Fprintf(w, "gpuwarden verify  cli=%s platform=%s run=%s\n\n", r.CLI, r.Platform, r.RunID)
	for _, p := range r.Probes {
		b, i := "-", "-"
		if p.Broken != nil {
			b = string(p.Broken.Outcome)
		}
		if p.Isolated != nil {
			i = string(p.Isolated.Outcome)
		}
		fmt.Fprintf(w, "%-3s %-14s %-13s broken=%s isolated=%s\n", p.ID, p.Name, p.Verdict, b, i)
		fmt.Fprintf(w, "    %s\n", printable(p.Reason))
		for _, m := range []struct {
			label string
			r     *ModeResult
		}{{"broken", p.Broken}, {"isolated", p.Isolated}} {
			if m.r != nil && m.r.Detail != "" {
				fmt.Fprintf(w, "    %s: %s\n", m.label, printable(strings.TrimSpace(m.r.Detail)))
			}
		}
	}
	fmt.Fprintf(w, "\npass=%d leak=%d inconclusive=%d  exit=%d\n",
		r.Summary.Pass, r.Summary.Leak, r.Summary.Inconclusive, r.ExitCode)
}

// printable makes text that came from a pod or the API server safe for a
// terminal, as the scan reports do: control, format and line separator
// characters become spaces. Line breaks stay, indented.
func printable(s string) string {
	s = strings.Map(func(c rune) rune {
		if c != '\n' && (unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp)) {
			return ' '
		}
		return c
	}, s)
	return strings.ReplaceAll(s, "\n", "\n      ")
}
