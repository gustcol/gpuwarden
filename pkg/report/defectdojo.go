// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// The DefectDojo export is the Generic Findings Import JSON format, checked
// against DefectDojo 3.6.200 (dojo/tools/generic/json_parser.py).
//
// DefectDojo matches the findings of a reimport by a hash of title, CWE, line,
// file path and description, not by unique_id_from_tool. So title and
// description hold only the rule id, the object and the fingerprint, none of
// which changes with the time of the scan, the severity or the wording of the
// catalogue. The message goes to impact, which is not compared. The
// fingerprint follows the finding's key, or its message when it has none; a
// rule sets a key when its message holds data that changes by itself, such as
// a list of tenants (see fingerprint.go).
//
// A reimport closes by default what the file no longer lists. That is why an
// incomplete scan gives no file unless the caller asks for one.

// The description of a file, which also marks it as ours.
const (
	dojoMarker     = "GPUWarden tenant isolation checks."
	dojoIncomplete = " Incomplete scan: upload with close_old_findings=false."
)

// dojoType becomes the DefectDojo test type
// "GPUWarden Scan (Generic Findings Import)".
const dojoType = "GPUWarden"

const (
	maxDojoFile = 100 << 20 // DD_SCAN_FILE_MAX_SIZE default
)

// DefectDojoOptions changes what DefectDojo writes.
type DefectDojoOptions struct {
	// AllowUnchecked writes the file of an incomplete scan. It must be
	// uploaded with close_old_findings=false.
	AllowUnchecked bool
}

// UncheckedError says why an incomplete scan gave no export.
type UncheckedError struct{ Reasons []string }

func (e *UncheckedError) Error() string {
	more := ""
	if len(e.Reasons) > 1 {
		more = fmt.Sprintf(" (and %d more)", len(e.Reasons)-1)
	}
	return "the scan is incomplete, so a DefectDojo reimport of it could close findings nobody checked: " +
		e.Reasons[0] + more
}

type dojoReport struct {
	Type        string        `json:"type"`
	Version     string        `json:"version"`
	Description string        `json:"description"`
	Findings    []dojoFinding `json:"findings"`
}

type dojoFinding struct {
	Title         string `json:"title"`
	Severity      string `json:"severity"`
	Description   string `json:"description"`
	Impact        string `json:"impact"`
	Date          string `json:"date,omitempty"`
	Mitigation    string `json:"mitigation,omitempty"`
	Justification string `json:"severity_justification"`
	UniqueID      string `json:"unique_id_from_tool"`
	RuleID        string `json:"vuln_id_from_tool"`
	Static        bool   `json:"static_finding"`
	Dynamic       bool   `json:"dynamic_finding"`
	Occurrences   int    `json:"nb_occurences"`
}

var dojoSeverity = map[string]string{"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}

// DefectDojo renders these fields as Markdown and then filters the HTML.
// Catalogue text only needs the characters that would become HTML escaped.
var htmlText = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// DefectDojo renders the report for a Generic Findings Import. It returns an
// *UncheckedError when the scan is incomplete and that was not allowed.
func DefectDojo(r Report, o DefectDojoOptions) ([]byte, error) {
	out := dojoReport{
		Type: dojoType, Version: r.Tool.Version,
		Description: dojoMarker,
		Findings:    []dojoFinding{},
	}
	if gaps := Unchecked(r); len(gaps) > 0 {
		if !o.AllowUnchecked {
			return nil, &UncheckedError{Reasons: gaps}
		}
		out.Description += dojoIncomplete
	}
	date, _, _ := strings.Cut(r.StartedAt, "T")
	at := map[string]int{}
	for _, f := range r.Findings {
		id := f.Fingerprint
		// DefectDojo drops an id that repeats within one file, so two equal
		// findings are one entry that counts two.
		if i, ok := at[id]; ok {
			out.Findings[i].Occurrences++
			continue
		}
		at[id] = len(out.Findings)
		sev, ok := dojoSeverity[f.Severity]
		if !ok {
			return nil, fmt.Errorf("unknown severity %q", f.Severity)
		}
		justification := "Rule " + f.RuleID + ": " + clean(f.Title, maxText)
		if len(f.Controls) > 0 {
			justification += ". Controls: " + clean(strings.Join(f.Controls, ", "), maxText)
		}
		out.Findings = append(out.Findings, dojoFinding{
			Title:         dojoTitle(f),
			Severity:      sev,
			Description:   dojoDescription(f, id),
			Impact:        dojoImpact(f),
			Date:          date,
			Mitigation:    htmlText.Replace(clean(f.Remediation, maxText)),
			Justification: htmlText.Replace(justification),
			UniqueID:      id,
			RuleID:        clean(f.RuleID, maxName),
			Static:        true,
			Occurrences:   1,
		})
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		return nil, err
	}
	if buf.Len() > maxDojoFile {
		return nil, fmt.Errorf("the DefectDojo file would be %d MB, over the %d MB DefectDojo accepts by default: scan one namespace at a time, each into its own test",
			buf.Len()>>20, maxDojoFile>>20)
	}
	return buf.Bytes(), nil
}

// IsDefectDojoExport says whether data is a file DefectDojo wrote, so the
// command only ever removes its own: the exact marker, no field it does not
// write and nothing after the document.
func IsDefectDojoExport(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var d dojoReport
	if dec.Decode(&d) != nil {
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		return false
	}
	return d.Type == dojoType && d.Findings != nil &&
		(d.Description == dojoMarker || d.Description == dojoMarker+dojoIncomplete)
}

// noTags keeps scanned text from reading as markup where a title is shown.
var noTags = strings.NewReplacer("<", "(", ">", ")")

// dojoTitle is "GPW-001 on Kind namespace/name".
func dojoTitle(f Finding) string {
	if f.ClusterWide {
		return noTags.Replace(clean(f.RuleID, 32) + " on the cluster")
	}
	name := f.Resource.Name
	if f.Resource.Namespace != "" {
		name = f.Resource.Namespace + "/" + name
	}
	return noTags.Replace(clean(f.RuleID, 32) + " on " + clean(f.Resource.Kind, 64) + " " + clean(name, 400))
}

// dojoImpact is the message. For a finding about the whole cluster it also
// names the object that showed it, which may be another one next time and so
// stays out of what DefectDojo compares.
func dojoImpact(f Finding) string {
	lines := [][2]string{{"message", f.Message}}
	if f.ClusterWide {
		lines = append(lines, [2]string{"seen on", f.Resource.Kind},
			[2]string{"namespace", f.Resource.Namespace}, [2]string{"name", f.Resource.Name})
	}
	return codeBlock(lines...)
}

// dojoDescription names the object and the finding.
func dojoDescription(f Finding, id string) string {
	if f.ClusterWide {
		return codeBlock([2]string{"rule", f.RuleID}, [2]string{"fingerprint", id})
	}
	group, _, found := strings.Cut(f.Resource.APIVersion, "/")
	if !found {
		group = ""
	}
	return codeBlock(
		[2]string{"rule", f.RuleID}, [2]string{"API group", group}, [2]string{"kind", f.Resource.Kind},
		[2]string{"namespace", f.Resource.Namespace}, [2]string{"name", f.Resource.Name},
		[2]string{"affected namespace", f.Namespace}, [2]string{"fingerprint", id},
	)
}

// codeBlock puts what was read from the scanned objects into an indented
// Markdown code block: Markdown and HTML in it are shown as text, and since
// each value is one line none can leave the block.
func codeBlock(lines ...[2]string) string {
	var b strings.Builder
	b.WriteString("Read from the scanned objects:\n\n")
	for _, l := range lines {
		if l[1] != "" {
			fmt.Fprintf(&b, "    %s: %s\n", l[0], clean(l[1], maxText))
		}
	}
	return b.String()
}
