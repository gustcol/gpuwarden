// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package sarif writes scan results as SARIF 2.1.0 for GitHub code scanning.
// The mapping and its limits are described in docs/INTEGRATIONS.md.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/model"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	schemaURI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	// srcRoot stands for the repository root. It is never given a value, so no
	// local path ends up in the log.
	srcRoot = "%SRCROOT%"

	// uncheckedID is the rule for input that was not checked.
	uncheckedID = "GPW-000"

	// fingerprintKey is the only partial fingerprint GitHub reads.
	fingerprintKey = "primaryLocationLineHash"

	// MaxResults is the most results GitHub accepts in one run.
	MaxResults = 25000

	maxText        = 1024 // GitHub's limit for rule descriptions
	maxMessagePart = 1000
	maxTags        = 10 // GitHub shows no more
)

// Location is a place in the repository. Path is relative to the root, with
// forward slashes and not yet URI encoded. Line 0 means not known.
type Location struct {
	Path string
	Line int
	// Index is the position of the object among those of its file. It tells
	// one object read twice from two objects that look the same.
	Index int
}

// Unchecked is a file or object that was not checked. Path is like
// Location.Path, and Reason quotes no file content.
type Unchecked struct {
	Path   string
	Reason string
}

// Input is what Build needs.
type Input struct {
	// Incomplete is set when the scan did not check everything it should.
	Incomplete bool
	Version    string
	Rules      []rules.Rule
	Findings   []rules.Finding
	// Locate says where the object of a finding is.
	Locate func(rules.Finding) (Location, bool)
	// Fingerprint names a finding across scans, as "v1:" and a hash. When it is
	// nil or returns nothing, the name is made from the object and the message.
	Fingerprint func(rules.Finding) string
	Skips       []rules.Skip
	Unchecked   []Unchecked
	// NoObjects is set when the input held no Kubernetes object.
	NoObjects bool
	// NotChecked says what was not checked for a reason that is not one file.
	// Any entry makes the run incomplete.
	NotChecked []string
	// Notices say what the operator left out and which files were ignored,
	// without making the run incomplete.
	Notices  []string
	ExitCode int
}

// Log is a SARIF log file, limited to the properties this package writes.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is one run of the tool.
type Run struct {
	Tool               Tool                    `json:"tool"`
	OriginalURIBaseIDs map[string]ArtifactBase `json:"originalUriBaseIds"`
	Invocations        []Invocation            `json:"invocations"`
	Results            []Result                `json:"results"`
}

// Tool names the program.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver is the program and its rules.
type Driver struct {
	Name           string       `json:"name"`
	Version        string       `json:"version"`
	InformationURI string       `json:"informationUri"`
	Rules          []Descriptor `json:"rules"`
}

// Descriptor describes one rule.
type Descriptor struct {
	ID                   string         `json:"id"`
	ShortDescription     Message        `json:"shortDescription"`
	FullDescription      Message        `json:"fullDescription"`
	Help                 Message        `json:"help"`
	DefaultConfiguration Configuration  `json:"defaultConfiguration"`
	Properties           RuleProperties `json:"properties"`
}

// Configuration holds a rule's default level.
type Configuration struct {
	Level string `json:"level"`
}

// RuleProperties are the properties code scanning reads.
type RuleProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

// ArtifactBase describes a uriBaseId.
type ArtifactBase struct {
	Description Message `json:"description"`
}

// Message is plain text.
type Message struct {
	Text string `json:"text"`
}

// Invocation says whether the scan was complete.
type Invocation struct {
	ExecutionSuccessful            bool           `json:"executionSuccessful"`
	ExitCode                       int            `json:"exitCode"`
	ToolExecutionNotifications     []Notification `json:"toolExecutionNotifications,omitempty"`
	ToolConfigurationNotifications []Notification `json:"toolConfigurationNotifications,omitempty"`
}

// Notification is something the tool says about the run itself.
type Notification struct {
	Level          string         `json:"level"`
	Message        Message        `json:"message"`
	AssociatedRule *RuleReference `json:"associatedRule,omitempty"`
	Locations      []Place        `json:"locations,omitempty"`
}

// RuleReference points at a rule by id.
type RuleReference struct {
	ID string `json:"id"`
}

// Result is one alert.
type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Place           `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          *ResultProperties `json:"properties,omitempty"`
}

// ResultProperties is what a result says beside its message.
type ResultProperties struct {
	// DifferingPods names the pods merged into the finding although they differ
	// from the template. It is not in the message, so that the
	// alert stays the same.
	DifferingPods *rules.Differing `json:"differingPods"`
}

// Place is a location in SARIF form.
type Place struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation is a file and, when known, a line.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region,omitempty"`
}

// ArtifactLocation is a path relative to the repository root.
type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

// Region is the line a result starts on.
type Region struct {
	StartLine int `json:"startLine"`
}

func place(l Location) Place {
	// url.URL also puts "./" before a first segment that holds a colon, which
	// would otherwise read as a URI scheme.
	p := PhysicalLocation{ArtifactLocation: ArtifactLocation{URI: (&url.URL{Path: l.Path}).String(), URIBaseID: srcRoot}}
	if l.Line > 0 {
		p.Region = &Region{StartLine: l.Line}
	}
	return Place{PhysicalLocation: p}
}

// grade maps a severity to the SARIF level and to the score GitHub turns back
// into critical (over 9.0), high (7.0 to 8.9), medium (4.0 to 6.9) or low.
func grade(severity string) (level, score string) {
	switch rules.SeverityRank(severity) {
	case 4:
		return "error", "9.5"
	case 3:
		return "error", "8.0"
	case 2:
		return "warning", "5.5"
	}
	return "note", "2.0"
}

var uncheckedRule = rules.Rule{
	ID:       uncheckedID,
	Title:    "Manifest was not checked",
	Severity: "medium",
	Remediation: "GPUWarden could not read this file or one of its objects, so no rule ran on it. " +
		"Fix the file, or keep it out of the scanned directory if it is not a Kubernetes manifest.",
}

func descriptor(r rules.Rule) Descriptor {
	level, score := grade(r.Severity)
	help := r.Remediation
	if help == "" {
		help = r.Title
	}
	tags := append([]string{"security"}, r.Controls...)
	if len(tags) > maxTags {
		tags = tags[:maxTags]
	}
	return Descriptor{
		ID:                   r.ID,
		ShortDescription:     Message{clip(r.Title, maxText)},
		FullDescription:      Message{clip(help, maxText)},
		Help:                 Message{help},
		DefaultConfiguration: Configuration{level},
		Properties:           RuleProperties{Tags: tags, SecuritySeverity: score},
	}
}

// clip shortens s to n runes.
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-3]) + "..."
}

// clean makes text that holds names from manifests safe for a plain text
// message: control and format characters (newlines, bidi overrides) are shown
// as \uXXXX, and the characters SARIF reads as links or placeholders are
// escaped. The backslash is SARIF's escape character, so it is escaped too:
// left alone, one in a name would cancel the escape of the bracket after it.
// Code scanning also shows messages in pull request comments, where a bare
// address becomes a link and @name tells a user, so those are broken the same
// way.
func clean(s string) string {
	var b strings.Builder
	runes := []rune(clip(s, maxMessagePart))
	for i, r := range runes {
		switch {
		case startsLink(runes, i):
			fmt.Fprintf(&b, `\\u%04x`, r)
		case r == '\\' || r == '[' || r == ']':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '{' || r == '}':
			b.WriteRune(r)
			b.WriteRune(r)
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, `\\u%04x`, r) // an escaped backslash, then uXXXX
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// startsLink reports whether the character at i is a slash of "://", the dot of
// a "www." or an @ that does not follow a word.
func startsLink(s []rune, i int) bool {
	is := func(at int, r rune) bool { return at >= 0 && at < len(s) && s[at] == r }
	word := func(at int) bool {
		return at >= 0 && (unicode.IsLetter(s[at]) || unicode.IsDigit(s[at]) || s[at] == '_')
	}
	switch s[i] {
	case '/':
		return is(i-1, ':') && is(i+1, '/') || is(i-1, '/') && is(i-2, ':')
	case '.':
		return i >= 3 && strings.EqualFold(string(s[i-3:i]), "www") && !word(i-4)
	case '@':
		return !word(i - 1)
	}
	return false
}

// hash identifies a result without its line, so it keeps its identity when
// lines move. JSON keeps the parts apart whatever they contain.
func hash(parts ...string) string {
	data, _ := json.Marshal(parts) // a []string always marshals
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:16])
}

// Parts of a reason that change when something is added above the problem.
var (
	parserPlace  = regexp.MustCompile(` \(line \d+(, column \d+)?\)`)
	objectNumber = regexp.MustCompile(`^object \d+ `)
)

type entry struct {
	result Result
	rank   int
	path   string
	line   int
	index  int
	// problem includes the message, and hash is the identity of the alert. Two
	// problems can share a hash when the caller gives the fingerprint.
	problem string
	hash    string
	// fingerprint is the one the caller gave, if any.
	fingerprint string
}

// Build turns scan results into a log. The same input gives the same bytes.
func Build(in Input) (Log, error) {
	all := append([]rules.Rule{uncheckedRule}, in.Rules...)
	sort.SliceStable(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	descriptors := make([]Descriptor, len(all))
	index := map[string]int{}
	for i, r := range all {
		if _, ok := index[r.ID]; ok {
			return Log{}, fmt.Errorf("rule id %s is used twice (%s is reserved)", r.ID, uncheckedID)
		}
		descriptors[i] = descriptor(r)
		index[r.ID] = i
	}

	var entries []entry
	add := func(ruleID, severity, text string, l Location, problem, id, fingerprint string) error {
		i, ok := index[ruleID]
		if !ok {
			return fmt.Errorf("finding of unknown rule %s", ruleID)
		}
		level, _ := grade(severity)
		entries = append(entries, entry{rank: rules.SeverityRank(severity), path: l.Path, line: l.Line, index: l.Index, problem: problem, hash: id, fingerprint: fingerprint,
			result: Result{RuleID: ruleID, RuleIndex: i, Level: level, Message: Message{text}, Locations: []Place{place(l)}}})
		return nil
	}
	for _, f := range in.Findings {
		l, ok := in.Locate(f)
		if !ok {
			// GitHub drops a result without a file, so this must not pass.
			return Log{}, fmt.Errorf("no file is known for %s on %s %s", f.RuleID, f.Kind, f.Name)
		}
		group, _, found := strings.Cut(f.APIVersion, "/")
		if !found {
			group = ""
		}
		name := f.Name
		prefix := ""
		if g := model.Str(f.Subject, "metadata", "generateName"); name == "" && g != "" {
			prefix = g + "*"
			name = prefix
		}
		who := f.Kind + " " + name
		if f.Namespace != "" {
			who = f.Kind + " " + f.Namespace + "/" + name
		}
		text := clean(who) + ": " + clean(f.Message)
		if f.AffectedNamespace != "" && f.AffectedNamespace != f.Namespace {
			text += " (affects namespace " + clean(f.AffectedNamespace) + ")"
		}
		problem := hash(f.RuleID, l.Path, group, f.Kind, f.Namespace, name, f.AffectedNamespace, f.Message)
		id, fingerprint := problem, ""
		if in.Fingerprint != nil {
			fingerprint = in.Fingerprint(f)
		}
		if fingerprint != "" {
			// It does not know the file, nor a generateName.
			id = hash(fingerprint, l.Path, prefix)
			if f.NoObject {
				// The problem was only seen here first, so another file could
				// take its place. GitHub still opens a new alert for a new path.
				id = hash(fingerprint)
			}
		}
		if err := add(f.RuleID, f.Severity, text, l, problem, id, fingerprint); err != nil {
			return Log{}, err
		}
		if f.Differing != nil {
			entries[len(entries)-1].result.Properties = &ResultProperties{DifferingPods: f.Differing}
		}
	}

	inv := Invocation{ExecutionSuccessful: true, ExitCode: in.ExitCode}
	notify := func(n Notification) {
		if n.Level == "error" {
			inv.ExecutionSuccessful = false
		}
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications, n)
	}
	unchecked := append([]Unchecked(nil), in.Unchecked...)
	sort.SliceStable(unchecked, func(i, j int) bool {
		if unchecked[i].Path != unchecked[j].Path {
			return unchecked[i].Path < unchecked[j].Path
		}
		return unchecked[i].Reason < unchecked[j].Reason
	})
	for i, u := range unchecked {
		if i > 0 && u == unchecked[i-1] {
			continue // one file reached twice, through a link
		}
		text := "not checked: " + clean(u.Path) + " " + clean(u.Reason)
		l := Location{Path: u.Path, Index: i}
		notify(Notification{Level: "error", Message: Message{text}, Locations: []Place{place(l)},
			AssociatedRule: &RuleReference{uncheckedID}})
		reason := objectNumber.ReplaceAllString(parserPlace.ReplaceAllString(u.Reason, ""), "object ")
		id := hash(uncheckedID, u.Path, reason)
		if err := add(uncheckedID, uncheckedRule.Severity, text, l, id, id, ""); err != nil {
			return Log{}, err
		}
	}
	if in.NoObjects {
		notify(Notification{Level: "error", Message: Message{"no Kubernetes objects were found, so nothing was checked"}})
	}
	for _, s := range in.Skips {
		n := Notification{Message: Message{s.RuleID + ": " + clean(s.Detail)}, AssociatedRule: &RuleReference{s.RuleID}}
		switch {
		case rules.Incomplete([]rules.Skip{s}):
			n.Level = "error"
			notify(n)
		case s.Reason == rules.SkipPlatform, s.Reason == rules.SkipNoClaim: // does not apply
			n.Level = "note"
			inv.ToolConfigurationNotifications = append(inv.ToolConfigurationNotifications, n)
		case s.Reason == rules.SkipNotJudged, s.Reason == rules.SkipNotCovered:
			n.Level = "note"
			notify(n)
		default: // the rule ran and did not judge everything
			n.Level = "warning"
			notify(n)
		}
	}
	for _, text := range in.NotChecked {
		notify(Notification{Level: "error", Message: Message{clean(text)}})
	}
	for _, text := range in.Notices {
		notify(Notification{Level: "warning", Message: Message{clean(text)}})
	}

	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		switch {
		case a.rank != b.rank:
			return a.rank > b.rank
		case a.result.RuleID != b.result.RuleID:
			return a.result.RuleID < b.result.RuleID
		case a.path != b.path:
			return a.path < b.path
		case a.line != b.line:
			return a.line < b.line
		case a.index != b.index:
			return a.index < b.index
		}
		return a.result.Message.Text < b.result.Message.Text
	})
	results := []Result{}
	occurrence := map[string]int{}
	seen := map[string]bool{}
	for _, e := range entries {
		// A file reached twice (through a link) gives the same result twice:
		// same problem, and the same position in the file.
		same := fmt.Sprintf("%s:%d", e.problem, e.index)
		if seen[same] {
			continue
		}
		seen[same] = true
		// Twins (one object written twice in a file) are told apart by order.
		occurrence[e.hash]++
		e.result.PartialFingerprints = map[string]string{fingerprintKey: fmt.Sprintf("%s:%d", e.hash, occurrence[e.hash])}
		if version, sum, ok := strings.Cut(e.fingerprint, ":"); ok {
			e.result.PartialFingerprints["gpuwarden/"+version] = sum
		}
		results = append(results, e.result)
	}
	if len(results) > MaxResults {
		notify(Notification{Level: "error", Message: Message{fmt.Sprintf(
			"%d results, only the first %d are in this log", len(results), MaxResults)}})
		results = results[:MaxResults]
	}

	if (in.Incomplete || in.ExitCode > 1) && inv.ExecutionSuccessful {
		notify(Notification{Level: "error", Message: Message{"the scan is incomplete, so a missing result proves nothing"}})
	}

	return Log{Schema: schemaURI, Version: "2.1.0", Runs: []Run{{
		Tool: Tool{Driver{Name: "GPUWarden", Version: in.Version,
			InformationURI: "https://github.com/gustcol/gpuwarden", Rules: descriptors}},
		OriginalURIBaseIDs: map[string]ArtifactBase{srcRoot: {Message{"repository root"}}},
		Invocations:        []Invocation{inv},
		Results:            results,
	}}}, nil
}

// Marshal renders the log as indented JSON with a trailing newline.
func Marshal(log Log) ([]byte, error) {
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
