// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"sort"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

// Parse reads a JSON report and checks its schemaVersion. Versions other than
// SchemaVersion are refused, because the HTML view only knows this layout.
func Parse(data []byte) (Report, error) {
	var head struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return Report{}, fmt.Errorf("not a gpuwarden JSON report: %w", err)
	}
	if head.SchemaVersion != SchemaVersion {
		if head.SchemaVersion == "" {
			return Report{}, fmt.Errorf("not a gpuwarden report: schemaVersion is missing (this build reads version %q)", SchemaVersion)
		}
		return Report{}, fmt.Errorf("unsupported schemaVersion %q: this build reads version %q only", clean(head.SchemaVersion, 32), SchemaVersion)
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return Report{}, fmt.Errorf("invalid gpuwarden report: %w", err)
	}
	return r, nil
}

// RenderHTML writes the report as one self-contained HTML page. The output
// depends only on r, so the same report gives the same bytes.
func RenderHTML(w io.Writer, r Report) error { return RenderHTMLWithVerify(w, r, nil) }

// ParseVerify reads a JSON report written by gpuwarden verify --json and
// checks its schemaVersion.
func ParseVerify(data []byte) (verify.Report, error) {
	var head struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return verify.Report{}, fmt.Errorf("not a gpuwarden verify report: %w", err)
	}
	if head.SchemaVersion != verify.SchemaVersion {
		return verify.Report{}, fmt.Errorf("unsupported verify schemaVersion %q: this build reads version %q only", clean(head.SchemaVersion, 32), verify.SchemaVersion)
	}
	var v verify.Report
	if err := json.Unmarshal(data, &v); err != nil {
		return verify.Report{}, fmt.Errorf("invalid gpuwarden verify report: %w", err)
	}
	return v, nil
}

// RenderHTMLWithVerify is RenderHTML plus a section with the probe results of
// a verify run. v may be nil.
func RenderHTMLWithVerify(w io.Writer, r Report, v *verify.Report) error {
	var buf bytes.Buffer
	vw := buildView(r)
	vw.Verify = v
	if err := htmlTmpl.Execute(&buf, vw); err != nil {
		return err
	}
	_, err := w.Write(visible(buf.Bytes()))
	return err
}

// visible writes out the characters of a page that a viewer does not show or
// that change the order of what it shows: controls, bidirectional overrides
// and other format characters, and line separators, each as \uXXXX. It works on
// the finished page, so no value can be left out. html/template passes them
// through, and none of them is markup. Line ends and tabs are the template's
// own. Some scripts and emoji need the zero width joiner and non-joiner,
// variation selectors and the like, and Hangul and braille have blank letters,
// so those stay where they can have that use: otherwise they only make one name
// look like another.
func visible(page []byte) []byte {
	var b bytes.Buffer
	b.Grow(len(page))
	runes := []rune(string(page))
	// next[i] is the first character after i that is not a mark, and past[i]
	// the first one that is not a filler of a Hangul syllable, or 0.
	next, past := make([]rune, len(runes)), make([]rune, len(runes))
	for i, after, vowel := len(runes)-1, rune(0), rune(0); i >= 0; i-- {
		next[i], past[i] = after, vowel
		if r := runes[i]; !unicode.Is(unicode.M, r) {
			after = r
		}
		if r := runes[i]; r != choseongFiller && r != jungseongFiller {
			vowel = r
		}
	}
	before := rune(0) // the last character that was not a mark
	cell := rune(0)   // the same, and not a braille blank either
	for i, r := range runes {
		hidden := false
		switch {
		case r == '\n' || r == '\t':
		case r == '\u200c' || r == '\u200d':
			// It joins two characters outside ASCII. Khmer also writes it
			// between a letter and a mark that shows, at the end of a name. Only
			// there: after other letters it would let "é", a joiner and an accent
			// look like a shorter name.
			hidden = !joinable(before) || !joinable(next[i]) &&
				!(unicode.Is(unicode.Khmer, before) && i+1 < len(runes) && showingMark(runes[i+1]))
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			hidden = true
		case r == brailleBlank:
			// Braille text has it between words, also twice in a row.
			hidden = !joinable(cell)
		case r == choseongFiller || r == jungseongFiller:
			// Old Hangul writes a syllable with a part missing with them.
			hidden = !joinable(before) && !conjoiningJamo(past[i])
		case unicode.Is(unicode.Variation_Selector, r) || r == combiningGraphemeJoiner || r == khmerAq || r == khmerAa || r == hangulFiller || r == halfwidthFiller:
			// It belongs to the character before it.
			hidden = !joinable(before)
		case setAside(r):
			hidden = true
		}
		switch {
		case !hidden:
			b.WriteRune(r)
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		if !unicode.Is(unicode.M, r) {
			before = r
			if r != brailleBlank {
				cell = r
			}
		}
	}
	return b.Bytes()
}

// None of these shows, though Unicode counts them as a mark, letters and a
// symbol.
const (
	combiningGraphemeJoiner = '\u034f'
	khmerAq                 = '\u17b4' // the two Khmer inherent vowels
	khmerAa                 = '\u17b5'
	choseongFiller          = '\u115f'
	jungseongFiller         = '\u1160'
	brailleBlank            = '\u2800'
	hangulFiller            = '\u3164'
	halfwidthFiller         = '\uffa0'
)

// joinable reports a character outside ASCII that takes room of its own and
// shows, so a joiner, a selector or a blank next to it can have a use.
func joinable(r rune) bool {
	switch r {
	case choseongFiller, jungseongFiller, brailleBlank, hangulFiller, halfwidthFiller:
		return false
	}
	return r > 0x7f && !unicode.In(r, unicode.C, unicode.Z) && !setAside(r)
}

// showingMark reports a mark of the Khmer script that can be seen.
func showingMark(r rune) bool {
	return unicode.Is(unicode.Khmer, r) && unicode.Is(unicode.M, r) && r != khmerAq && r != khmerAa
}

// setAside reports a code point that Unicode has made invisible by default and
// has not given to a character, so no text has a use for it. It is for the
// characters that are not handled before: the ranges hold some that are.
// https://www.unicode.org/Public/UCD/latest/ucd/DerivedCoreProperties.txt
// (Default_Ignorable_Code_Point)
func setAside(r rune) bool {
	return r == 0x2065 || r >= 0xfff0 && r <= 0xfff8 ||
		r >= 0xe0000 && r <= 0xe0fff && !unicode.Is(unicode.Variation_Selector, r)
}

// conjoiningJamo reports a Hangul vowel or final consonant that joins into a
// syllable.
func conjoiningJamo(r rune) bool {
	return r > jungseongFiller && r <= 0x11ff || r >= 0xd7b0 && r <= 0xd7ff
}

const (
	chartLabelW = 150
	chartBarMax = 360
	chartRowH   = 26
	chartTopN   = 15
)

type view struct {
	R         Report
	Cards     []card
	SevChart  chart
	NSChart   chart
	Groups    []nsGroup
	Skipped   []SkippedRule
	Missing   int
	Unjudged  int
	Inputs    []SkippedInput // files that were not read
	Catalogue []catRow
	Exit      []exitRow
	// Verify is the verify run to show, or nil.
	Verify *verify.Report
}

type card struct {
	Severity string
	Class    string
	Count    int
}

type chart struct {
	Label  string
	Width  int
	Height int
	Rows   []bar
}

type bar struct {
	Label  string
	Class  string
	Count  int
	Y      int
	TextY  int
	Width  int
	ValueX int
}

type nsGroup struct {
	Name       string // empty for cluster scoped findings
	Display    string
	Count      int
	Severities []sevGroup
}

type sevGroup struct {
	Severity string
	Class    string
	Findings []Finding
}

type catRow struct {
	RuleInfo
	Title    string
	Class    string
	Findings int
	Platform string
}

type exitRow struct{ Code, Meaning string }

func sevClass(s string) string {
	for _, k := range severities {
		if s == k {
			return "sev-" + k
		}
	}
	return "sev-unknown"
}

func nsDisplay(ns string) string {
	if ns == "" {
		return "(cluster scoped)"
	}
	return ns
}

func buildView(r Report) view {
	v := view{R: r}
	for _, s := range severities {
		v.Cards = append(v.Cards, card{Severity: s, Class: sevClass(s), Count: r.Summary.BySeverity[s]})
	}

	sc := chart{Label: "Findings by severity"}
	for _, s := range severities {
		sc.Rows = append(sc.Rows, bar{Label: s, Class: sevClass(s), Count: r.Summary.BySeverity[s]})
	}
	v.SevChart = layout(sc)

	// Severity first (worst first), then namespace order, cluster scoped last.
	// The namespace sort is stable, so inside a namespace severities stay in
	// order and each group is contiguous.
	fs := append([]Finding(nil), r.Findings...)
	sortFindings(fs)
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i].Namespace, fs[j].Namespace
		if (a == "") != (b == "") {
			return b == ""
		}
		return a < b
	})
	byNS := map[string]int{}
	for _, f := range fs {
		byNS[f.Namespace]++
		if n := len(v.Groups); n == 0 || v.Groups[n-1].Name != f.Namespace {
			v.Groups = append(v.Groups, nsGroup{Name: f.Namespace, Display: nsDisplay(f.Namespace)})
		}
		g := &v.Groups[len(v.Groups)-1]
		g.Count++
		if n := len(g.Severities); n == 0 || g.Severities[n-1].Severity != f.Severity {
			g.Severities = append(g.Severities, sevGroup{Severity: f.Severity, Class: sevClass(f.Severity)})
		}
		sg := &g.Severities[len(g.Severities)-1]
		sg.Findings = append(sg.Findings, f)
	}
	// The counts above are of all findings.
	for _, g := range v.Groups {
		for i := range g.Severities {
			g.Severities[i].Findings = rules.GroupNodes(g.Severities[i].Findings, 0,
				func(f Finding) (string, string) { return f.RuleID, f.Message },
				func(f Finding, msg string) Finding { f.Message = msg; return f })
		}
	}

	type nc struct {
		ns string
		n  int
	}
	var ncs []nc
	for ns, n := range byNS {
		ncs = append(ncs, nc{ns, n})
	}
	sort.Slice(ncs, func(i, j int) bool {
		if ncs[i].n != ncs[j].n {
			return ncs[i].n > ncs[j].n
		}
		return ncs[i].ns < ncs[j].ns
	})
	if len(ncs) > chartTopN {
		ncs = ncs[:chartTopN]
	}
	nsc := chart{Label: fmt.Sprintf("Findings by namespace (top %d)", chartTopN)}
	for _, e := range ncs {
		nsc.Rows = append(nsc.Rows, bar{Label: nsDisplay(e.ns), Class: "bar-ns", Count: e.n})
	}
	v.NSChart = layout(nsc)

	// Not-collected and unjudged first: those make the scan incomplete.
	sk := append([]SkippedRule(nil), r.SkippedRules...)
	// Notes (rules that ran but did not judge some namespaces) are shown
	// with the skipped rules, under their own tag.
	for _, n := range r.Notes {
		sk = append(sk, SkippedRule{RuleID: n.RuleID, Reason: n.Reason, Detail: n.Detail})
	}
	sort.SliceStable(sk, func(i, j int) bool {
		a := sk[i].Reason == rules.SkipNotCollected || sk[i].Reason == rules.SkipSetting
		b := sk[j].Reason == rules.SkipNotCollected || sk[j].Reason == rules.SkipSetting
		if a != b {
			return a
		}
		return sk[i].RuleID < sk[j].RuleID
	})
	v.Skipped = sk
	v.Inputs = r.SkippedInputs
	for _, s := range sk {
		switch s.Reason {
		case rules.SkipNotCollected:
			v.Missing++
		case rules.SkipSetting:
			v.Unjudged++
		}
	}

	// Older reports have no title in the catalogue: take it from a finding
	// where the rule fired.
	titles := map[string]string{}
	counts := map[string]int{}
	for _, f := range r.Findings {
		titles[f.RuleID] = f.Title
		counts[f.RuleID]++
	}
	cr := append([]RuleInfo(nil), r.Catalogue.Rules...)
	sort.SliceStable(cr, func(i, j int) bool { return cr[i].ID < cr[j].ID })
	for _, ri := range cr {
		v.Catalogue = append(v.Catalogue, catRow{
			RuleInfo: ri, Title: firstNonEmpty(ri.Title, titles[ri.ID]), Class: sevClass(ri.Severity),
			Findings: counts[ri.ID], Platform: strings.Join(ri.Platforms, ", "),
		})
	}

	v.Exit = []exitRow{
		{"0", "No finding at or above the --fail-on severity, and no rule was skipped for lack of input or left a setting unjudged."},
		{"1", "At least one finding at or above the --fail-on severity."},
		{"2", "Usage error, or the scan could not run."},
		{"3", "No failing finding, but the scan is incomplete: some rules were skipped because their input could not be read, some manifest files were not read, the input held no Kubernetes objects, or a rule could not judge a Slurm setting."},
	}
	return v
}

// layout fills in coordinates for a horizontal bar chart.
func layout(c chart) chart {
	max := 0
	for _, b := range c.Rows {
		if b.Count > max {
			max = b.Count
		}
	}
	c.Width = chartLabelW + chartBarMax + 60
	c.Height = len(c.Rows)*chartRowH + 8
	for i := range c.Rows {
		b := &c.Rows[i]
		b.Y = 4 + i*chartRowH
		b.TextY = b.Y + 16
		if max > 0 {
			b.Width = b.Count * chartBarMax / max
		}
		if b.Count > 0 && b.Width < 2 {
			b.Width = 2
		}
		b.ValueX = chartLabelW + b.Width + 6
	}
	return c
}

// WriteHTMLFile renders r to path.
func WriteHTMLFile(path string, r Report) error {
	var buf bytes.Buffer
	if err := RenderHTML(&buf, r); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ConvertFile reads the JSON report at from and writes its HTML view to to.
func ConvertFile(from, to string) error { return ConvertFileWithVerify(from, "", to) }

// ConvertFileWithVerify is ConvertFile with the probe results of the verify
// report at verifyPath added to the page. An empty verifyPath adds nothing.
func ConvertFileWithVerify(from, verifyPath, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	r, err := Parse(data)
	if err != nil {
		return fmt.Errorf("%s: %w", from, err)
	}
	var v *verify.Report
	if verifyPath != "" {
		vdata, err := os.ReadFile(verifyPath)
		if err != nil {
			return err
		}
		vr, err := ParseVerify(vdata)
		if err != nil {
			return fmt.Errorf("%s: %w", verifyPath, err)
		}
		v = &vr
	}
	var buf bytes.Buffer
	if err := RenderHTMLWithVerify(&buf, r, v); err != nil {
		return err
	}
	return os.WriteFile(to, buf.Bytes(), 0o644)
}

// chartAlt is the accessible description of a chart.
func chartAlt(c chart) string {
	if len(c.Rows) == 0 {
		return c.Label + ": no findings"
	}
	parts := make([]string, 0, len(c.Rows))
	for _, b := range c.Rows {
		parts = append(parts, fmt.Sprintf("%s %d", b.Label, b.Count))
	}
	return c.Label + ": " + strings.Join(parts, ", ")
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"alt": chartAlt,
}).Parse(htmlSrc))
