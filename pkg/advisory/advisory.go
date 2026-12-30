// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package advisory holds the known isolation flaws of the GPU stack, of Slurm,
// and of schedulers and inference servers that run on GPU clusters, as a dated
// snapshot built into the binary, and matches versions against it. Nothing here touches the network.
//
// The one rule that matters: a version that cannot be read or judged is
// Unknown. It is never reported as affected and never as fine.
package advisory

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed advisories.yaml
var defaultData []byte

// Component names used in the data file.
const (
	ContainerToolkit = "container-toolkit"
	GPUOperator      = "gpu-operator"
	GPUDriver        = "gpu-driver"
	VGPUManager      = "vgpu-manager"
	KAIScheduler     = "kai-scheduler"
	Slurm            = "slurm"
	VLLM             = "vllm"
	SGLang           = "sglang"
	Triton           = "triton"
	Dynamo           = "dynamo"
	YuniKorn         = "yunikorn"
	Volcano          = "volcano"
	ArgoWorkflows    = "argo-workflows"

	Containerd        = "containerd"
	CRIO              = "cri-o"
	DCGM              = "dcgm"
	DCGMExporter      = "dcgm-exporter"
	Ray               = "ray"
	KubeflowPipelines = "kubeflow-pipelines"
	ModelRegistry     = "kubeflow-model-registry"
	KubeVirt          = "kubevirt"
	NVSentinel        = "nvsentinel"
)

var components = []string{ContainerToolkit, GPUOperator, GPUDriver, KAIScheduler, Slurm,
	VLLM, SGLang, Triton, Dynamo, YuniKorn, Volcano, ArgoWorkflows,
	Containerd, CRIO, DCGM, DCGMExporter, Ray, KubeflowPipelines, ModelRegistry, KubeVirt, NVSentinel,
	VGPUManager}

// Advisory is one fix: the versions older than Fixed (on Branch, when set, or
// not older than From) have the flaws in CVEs. An id is a CVE id, or the
// vendor's GHSA id where the vendor's advisory names no CVE.
type Advisory struct {
	Component string   `yaml:"component"`
	Branch    string   `yaml:"branch"`
	From      string   `yaml:"from"` // oldest affected version; empty for all older
	CVEs      []string `yaml:"cves"`
	Fixed     string   `yaml:"fixed"`
	Affected  string   `yaml:"affected"` // the source's own wording
	Severity  string   `yaml:"severity"` // the source's rating; may be empty
	Condition string   `yaml:"condition"`
	Source    string   `yaml:"source"`
	Checked   string   `yaml:"checked"`
}

// Branches describes the release branches of a component.
type Branches struct {
	Parts   int      `yaml:"parts"`   // leading numbers that name a branch
	Current []string `yaml:"current"` // branches the newest advisories cover
}

// DB is the loaded advisory list.
type DB struct {
	Branches map[string]Branches `yaml:"branches"`
	// JudgedFrom is the oldest release of a component the list can speak
	// about. An older one that no entry matches is not judged.
	JudgedFrom map[string]string `yaml:"judged-from"`
	Advisories []Advisory        `yaml:"advisories"`
}

// Default returns the list built into the binary.
func Default() (*DB, error) { return Load(defaultData) }

var (
	idPattern     = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`)
	releaseFormat = regexp.MustCompile(`^\d{1,9}\.\d{1,9}\.\d{1,9}$`)
	// Triton releases are numbered year.month.
	calendarFormat = regexp.MustCompile(`^\d{2}\.\d{2}$`)
	fourParts      = regexp.MustCompile(`^(v?\d+\.\d+\.\d+)\.(\d+)`)
	branchFormat   = regexp.MustCompile(`^\d{1,9}(\.\d{1,9})?$`)
)

// Load parses and strictly validates an advisory list: unknown fields, a
// second document and anything half filled in are errors.
func Load(data []byte) (*DB, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var db DB
	if err := dec.Decode(&db); err != nil {
		return nil, fmt.Errorf("parse advisories: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("advisories: more than one YAML document")
	}
	if len(db.Advisories) == 0 {
		return nil, errors.New("advisories: the list is empty")
	}
	for name, b := range db.Branches {
		if !slices.Contains(components, name) || b.Parts < 1 || b.Parts > 2 || len(b.Current) == 0 {
			return nil, fmt.Errorf("advisories: bad branches entry %q", name)
		}
		for _, c := range b.Current {
			if !validBranch(c, b.Parts) {
				return nil, fmt.Errorf("advisories: %s: bad current branch %q", name, c)
			}
		}
	}
	for name, v := range db.JudgedFrom {
		if !slices.Contains(components, name) || !releaseFormat.MatchString(v) {
			return nil, fmt.Errorf("advisories: bad judged-from entry %q", name)
		}
	}
	seen := map[string]bool{}
	for i, a := range db.Advisories {
		if err := db.validate(a); err != nil {
			return nil, fmt.Errorf("advisories: entry %d (%s %s): %w", i+1, a.Component, a.Fixed, err)
		}
		key := a.Component + "|" + a.Fixed + "|" + a.Source
		if seen[key] {
			return nil, fmt.Errorf("advisories: entry %d (%s %s) is repeated", i+1, a.Component, a.Fixed)
		}
		seen[key] = true
	}
	return &db, nil
}

func validBranch(b string, parts int) bool {
	return branchFormat.MatchString(b) && strings.Count(b, ".")+1 == parts
}

func (db *DB) validate(a Advisory) error {
	if !slices.Contains(components, a.Component) {
		return fmt.Errorf("unknown component %q", a.Component)
	}
	if len(a.CVEs) == 0 {
		return errors.New("no CVE ids")
	}
	cves := map[string]bool{}
	for _, c := range a.CVEs {
		if !idPattern.MatchString(c) || cves[c] {
			return fmt.Errorf("bad or repeated CVE id %q", c)
		}
		cves[c] = true
	}
	v, ok := ParseVersion(a.Fixed)
	release := releaseFormat
	if a.Component == Triton {
		release = calendarFormat
	}
	if !ok || !release.MatchString(a.Fixed) {
		return fmt.Errorf("fixed %q is not a full release version", a.Fixed)
	}
	if a.From != "" && (!release.MatchString(a.From) || a.Branch != "" || compareParts(parts(a.From), v.Parts) >= 0) {
		return fmt.Errorf("from %q is not a release older than fixed %s", a.From, a.Fixed)
	}
	b, branched := db.Branches[a.Component]
	switch {
	case !branched && a.Branch != "":
		return errors.New("component has no release branches")
	case branched && !validBranch(a.Branch, b.Parts):
		return fmt.Errorf("bad branch %q", a.Branch)
	case branched && compareParts(v.Parts[:b.Parts], parts(a.Branch)) != 0:
		return fmt.Errorf("fixed %s is not on branch %s", a.Fixed, a.Branch)
	}
	if a.Affected == "" {
		return errors.New("no affected range")
	}
	if !strings.HasPrefix(a.Source, "https://") {
		return errors.New("source is not an https URL")
	}
	if _, err := time.Parse(time.DateOnly, a.Checked); err != nil {
		return fmt.Errorf("checked %q is not a date (YYYY-MM-DD)", a.Checked)
	}
	// One finding joins the conditions of several entries, so each says which
	// flaw it limits.
	if a.Condition != "" && !slices.ContainsFunc(a.CVEs, func(id string) bool { return strings.HasPrefix(a.Condition, id+" ") }) {
		return fmt.Errorf("condition %q does not start with an id of the entry", a.Condition)
	}
	// Slurm's announcements rate nothing. Every other source here does, and an
	// entry without it would be ranked as the rule is.
	if a.Severity == "" && a.Component != Slurm {
		return errors.New("no severity")
	}
	switch a.Severity {
	case "", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("unknown severity %q", a.Severity)
	}
	return nil
}

// Version is a parsed release number.
type Version struct {
	Parts []int // two or three numbers
	Pre   bool  // a release candidate or other pre-release
}

// Numbers is the version without prefix, suffix or zero padding.
func (v Version) Numbers() string {
	s := make([]string, len(v.Parts))
	for i, n := range v.Parts {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ".")
}

var (
	// X.Y or X.Y.Z with an optional "v", then an optional suffix that starts
	// with a separator (a vendor or distribution tag such as -ubuntu20.04,
	// -ubi8, -1.el9) or a release candidate written without one (0rc1).
	versionPattern = regexp.MustCompile(`^v?(\d{1,9})\.(\d{1,9})(?:\.(\d{1,9}))?((?:[-+_~]|rc\d|\.post\d)[0-9A-Za-z.+_~-]*)?$`)
	preRelease     = regexp.MustCompile(`(?i)(^|[-+_~.]|\d)(rc|alpha|beta|pre|dev)([-.]?\d|$|[-+_~.])`)
)

// ParseVersion reads a version string or image tag. ok is false for anything
// that does not name at least a major and a minor number: "latest", a digest,
// a lone branch such as "580", or four numbers.
func ParseVersion(s string) (Version, bool) {
	m := versionPattern.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return Version{}, false
	}
	v := Version{Pre: preRelease.MatchString(m[4])}
	for _, p := range m[1:4] {
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return Version{}, false
		}
		v.Parts = append(v.Parts, n)
	}
	return v, true
}

// SplitImage splits an image reference into repository, tag and digest.
func SplitImage(ref string) (repo, tag, digest string) {
	repo, digest, _ = strings.Cut(strings.TrimSpace(ref), "@")
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo, tag = repo[:i], repo[i+1:]
	}
	return repo, tag, digest
}

func parts(s string) []int {
	var out []int
	for _, p := range strings.Split(s, ".") {
		n, _ := strconv.Atoi(p)
		out = append(out, n)
	}
	return out
}

// compareParts compares the numbers both sides have.
func compareParts(a, b []int) int {
	n := min(len(a), len(b))
	return slices.Compare(a[:n], b[:n])
}

// Status is the verdict on one version.
type Status int

// Unknown is the zero value on purpose.
const (
	Unknown     Status = iota // cannot be read or judged
	NoKnownFlaw               // no entry of the list affects it; not a promise
	Vulnerable
)

func (s Status) String() string {
	return [...]string{"unknown", "no known flaw", "vulnerable"}[s]
}

// Result is what Match found.
type Result struct {
	Status  Status
	Reason  string     // why it is Unknown
	Matches []Advisory // the entries that affect the version
}

// rayCommit is the commit Ray writes into the tag of a hotfix image, as in
// 2.56.0.9679a5-py313.
var rayCommit = regexp.MustCompile(`^(v?\d+\.\d+\.\d+)\.[0-9a-f]{6}($|-)`)

// WithoutCommit drops a commit from a version, which leaves the release it was
// built from.
func WithoutCommit(component, raw string) string {
	if component != Ray {
		return raw
	}
	return rayCommit.ReplaceAllString(raw, "$1$2")
}

// Match judges one version of a component.
func (db *DB) Match(component, raw string) Result {
	if !slices.ContainsFunc(db.Advisories, func(a Advisory) bool { return a.Component == component }) {
		return Result{Reason: "no advisories for " + component}
	}
	// vLLM has released four part versions such as v0.10.1.1, a later build of
	// the third part.
	if component == VLLM {
		raw = fourParts.ReplaceAllString(raw, "$1.post$2")
	}
	v, ok := ParseVersion(WithoutCommit(component, raw))
	if !ok {
		return Result{Reason: "not a readable version"}
	}
	// A Linux vGPU Manager has three numbers and a driver branch of three
	// digits. A Windows host reports two, as in 582.51, and a custom tag such
	// as 2026.01.01 would otherwise count as newer than every branch.
	if component == VGPUManager && (len(v.Parts) != 3 || v.Parts[0] < 100 || v.Parts[0] > 999) {
		return Result{Reason: "not a Linux version"}
	}
	b, branched := db.Branches[component]
	var matches []Advisory
	ambiguous := false
	for _, a := range db.Advisories {
		if a.Component != component {
			continue
		}
		if branched && compareParts(v.Parts, parts(a.Branch)) != 0 {
			continue
		}
		if a.From != "" && compareParts(v.Parts, parts(a.From)) < 0 {
			continue
		}
		fixed := parts(a.Fixed)
		switch c := compareParts(v.Parts, fixed); {
		case c < 0:
			matches = append(matches, a)
		case c == 0 && (len(v.Parts) < len(fixed) || v.Pre):
			ambiguous = true // "1.19" or "1.19.1-rc.1" against 1.19.1
		}
	}
	floor := db.JudgedFrom[component]
	switch {
	case len(matches) > 0:
		return Result{Status: Vulnerable, Matches: matches}
	case floor != "" && compareParts(v.Parts, parts(floor)) < 0:
		return Result{Reason: "older than " + floor + ", which the list does not judge"}
	case ambiguous:
		return Result{Reason: "too imprecise or a pre-release: it cannot be told apart from the fixed version"}
	case branched && !judged(v.Parts[:b.Parts], b.Current):
		return Result{Reason: "the list does not say whether this release branch is affected by the newest advisories"}
	}
	return Result{Status: NoKnownFlaw}
}

// judged reports whether a branch is one the newest advisories cover, or is
// newer than all of them.
func judged(branch []int, current []string) bool {
	newer := true
	for _, c := range current {
		d := compareParts(branch, parts(c))
		if d == 0 {
			return true
		}
		newer = newer && d > 0
	}
	return newer
}

// CVEs returns the CVE ids of all matches, sorted and without repeats.
func (r Result) CVEs() []string {
	return r.collect(func(a Advisory) []string { return a.CVEs })
}

// Sources returns the source URLs of the matches, sorted.
func (r Result) Sources() []string {
	return r.collect(func(a Advisory) []string { return []string{a.Source} })
}

// Conditions returns the limits the sources put on their claims.
func (r Result) Conditions() []string {
	return r.collect(func(a Advisory) []string {
		if a.Condition == "" {
			return nil
		}
		return []string{a.Condition}
	})
}

func (r Result) collect(get func(Advisory) []string) []string {
	var out []string
	for _, a := range r.Matches {
		out = append(out, get(a)...)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Fixed is the lowest version that has every fix of the matches.
func (r Result) Fixed() string {
	best := ""
	for _, a := range r.Matches {
		if best == "" || compareParts(parts(a.Fixed), parts(best)) > 0 {
			best = a.Fixed
		}
	}
	return best
}

// Checked is the oldest date any matched entry was checked against its source.
func (r Result) Checked() string {
	out := ""
	for _, a := range r.Matches {
		if out == "" || a.Checked < out {
			out = a.Checked
		}
	}
	return out
}
