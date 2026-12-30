// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package controls links the results of a scan and of the probes to published
// controls. The map is map.yaml, built into the binary. A result is evidence
// toward a control for the objects that were scanned. It is never a statement
// about the whole control. See docs/CONTROLS.md.
package controls

import (
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/verify"
)

//go:embed map.yaml
var defaultMap []byte

// Map is the reviewed link between rules, probes and controls.
type Map struct {
	Sources    []Source    `yaml:"sources"`
	Controls   []Control   `yaml:"controls"`
	Crosswalks []Crosswalk `yaml:"crosswalks"`
}

// Source is one publication.
type Source struct {
	Key       string `yaml:"key"`
	Framework string `yaml:"framework"` // the name Select knows it by
	Name      string `yaml:"name"`
	URL       string `yaml:"url"`
	Note      string `yaml:"note"` // said wherever a control of the source is shown
}

// Crosswalk is a published list that relates the controls of one source to
// identifiers of another standard or set. It is repeated, not judged: it adds
// no control and no result.
type Crosswalk struct {
	Of        string              `yaml:"of"` // source key
	Framework string              `yaml:"framework"`
	By        string              `yaml:"by"` // whose list, such as "NIST's crosswalk"
	Name      string              `yaml:"name"`
	Version   string              `yaml:"version"`
	Target    string              `yaml:"target"` // what the identifiers are of
	URL       string              `yaml:"url"`
	Note      string              `yaml:"note"`
	IDs       map[string][]string `yaml:"ids"` // empty: the list names none
}

// Control is one control of a source, with the rules and probes that bear on it.
type Control struct {
	SourceKey  string   `yaml:"source"`
	ID         string   `yaml:"id"`
	Title      string   `yaml:"title"`
	Entries    []Entry  `yaml:"entries"`
	Source     Source   `yaml:"-"`
	Crosswalks []string `yaml:"-"` // a line per chosen crosswalk, set by Select
}

// Entry says why some rules or probes are evidence, and what they leave open.
type Entry struct {
	IDs []string `yaml:"ids"`
	Why string   `yaml:"why"`
	Not string   `yaml:"not"`
}

// Name is the source and the control id, such as "SP 800-53 SC-4".
func (c Control) Name() string { return c.Source.Name + " " + c.ID }

// IDs lists the rules and probes of the control, in the order of the map.
func (c Control) IDs() []string {
	var out []string
	for _, e := range c.Entries {
		out = append(out, e.IDs...)
	}
	return out
}

// Default returns the map built into the binary.
func Default() (Map, error) { return Load(defaultMap) }

// Load reads a map and rejects one with a part missing.
func Load(data []byte) (Map, error) {
	var m Map
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return Map{}, fmt.Errorf("parse control map: %w", err)
	}
	sources := map[string]Source{}
	for _, s := range m.Sources {
		if s.Key == "" || s.Framework == "" || s.Name == "" || s.URL == "" {
			return Map{}, fmt.Errorf("control map: a source needs a key, a framework, a name and a url")
		}
		sources[s.Key] = s
	}
	if len(m.Controls) == 0 {
		return Map{}, fmt.Errorf("control map: no controls")
	}
	seen := map[string]bool{}
	for i := range m.Controls {
		c := &m.Controls[i]
		src, ok := sources[c.SourceKey]
		if !ok || c.ID == "" || c.Title == "" || len(c.Entries) == 0 {
			return Map{}, fmt.Errorf("control map: control %q needs a known source, an id, a title and entries", c.ID)
		}
		c.Source = src
		if seen[c.Name()] {
			return Map{}, fmt.Errorf("control map: %s is listed twice", c.Name())
		}
		seen[c.Name()] = true
		ids := map[string]bool{}
		for _, e := range c.Entries {
			if len(e.IDs) == 0 || strings.TrimSpace(e.Why) == "" || strings.TrimSpace(e.Not) == "" {
				return Map{}, fmt.Errorf("control map: %s has an entry without ids, why or not", c.Name())
			}
			for _, id := range e.IDs {
				if ids[id] {
					return Map{}, fmt.Errorf("control map: %s lists %s twice", c.Name(), id)
				}
				ids[id] = true
			}
		}
	}
	frameworks := map[string]bool{}
	for _, s := range m.Sources {
		frameworks[s.Framework] = true
	}
	for _, x := range m.Crosswalks {
		if frameworks[x.Framework] {
			return Map{}, fmt.Errorf("control map: the framework %q of a crosswalk is taken", x.Framework)
		}
		frameworks[x.Framework] = true
		if err := x.check(sources, m.Controls); err != nil {
			return Map{}, err
		}
	}
	return m, nil
}

// crosswalkID is an ISO/IEC 27001 Annex A or a FedRAMP 20x indicator id.
var crosswalkID = regexp.MustCompile(`^(A\.[0-9]+\.[0-9]+|KSI-[A-Z]{3}-[A-Z]{3})$`)

// check wants a line for every control of the source, so that "none" is a
// statement somebody made and not an entry somebody forgot.
func (x Crosswalk) check(sources map[string]Source, controls []Control) error {
	if _, ok := sources[x.Of]; !ok || x.Framework == "" || x.By == "" || x.Name == "" || x.Version == "" ||
		x.Target == "" || x.URL == "" || x.Note == "" {
		return fmt.Errorf("control map: a crosswalk needs a known source, a framework, whose it is, a name, a version, a target, a url and a note")
	}
	of := map[string]bool{}
	for _, c := range controls {
		if c.SourceKey != x.Of {
			continue
		}
		of[c.ID] = true
		if _, ok := x.IDs[c.ID]; !ok {
			return fmt.Errorf("control map: the crosswalk says nothing on %s", c.ID)
		}
	}
	for id, list := range x.IDs {
		if !of[id] {
			return fmt.Errorf("control map: the crosswalk names %q, which is no control of %s", id, x.Of)
		}
		for _, to := range list {
			if !crosswalkID.MatchString(to) {
				return fmt.Errorf("control map: the crosswalk lists %q, which is no identifier", to)
			}
		}
	}
	return nil
}

// defaultFrameworks are shown when none is chosen.
var defaultFrameworks = []string{"nist", "ai-conformance"}

// Frameworks lists the names Select takes, apart from "all".
func (m Map) Frameworks() []string {
	var out []string
	for _, s := range m.Sources {
		if !slices.Contains(out, s.Framework) {
			out = append(out, s.Framework)
		}
	}
	for _, x := range m.Crosswalks {
		out = append(out, x.Framework)
	}
	return out
}

// Select returns the map with the controls of the chosen frameworks, in the
// order of the map. No choice means NIST and AI Conformance.
func (m Map) Select(names []string) (Map, error) {
	if len(names) == 0 {
		names = defaultFrameworks
	}
	known := m.Frameworks()
	chosen := map[string]bool{}
	for _, n := range names {
		switch {
		case n == "all":
			for _, k := range known {
				chosen[k] = true
			}
		case slices.Contains(known, n):
			chosen[n] = true
		default:
			return Map{}, fmt.Errorf("unknown framework %q; choose from %s or all", n, strings.Join(known, ", "))
		}
	}
	out := Map{}
	crossed := map[string]bool{} // sources a chosen crosswalk speaks of
	for _, x := range m.Crosswalks {
		if chosen[x.Framework] {
			out.Crosswalks = append(out.Crosswalks, x)
			crossed[x.Of] = true
		}
	}
	used := map[string]bool{}
	for _, c := range m.Controls {
		// A crosswalk alone shows the controls it speaks of.
		if !chosen[c.Source.Framework] && !crossed[c.SourceKey] {
			continue
		}
		c.Crosswalks = nil
		for _, x := range out.Crosswalks {
			if c.SourceKey == x.Of {
				c.Crosswalks = append(c.Crosswalks, x.line(c.ID))
			}
		}
		used[c.SourceKey] = true
		out.Controls = append(out.Controls, c)
	}
	for _, s := range m.Sources {
		if used[s.Key] {
			out.Sources = append(out.Sources, s)
		}
	}
	return out, nil
}

func (x Crosswalk) line(id string) string {
	start := fmt.Sprintf("%s %s, version %s, ", x.By, x.Name, x.Version)
	if len(x.IDs[id]) == 0 {
		return start + "lists no " + x.Target + " identifier for this SP 800-53 control."
	}
	return start + "relates this SP 800-53 control to " + x.Target + " " + strings.Join(x.IDs[id], ", ") + "."
}

// notes are the sentences that go with what is shown.
func (m Map) notes() []string {
	var out []string
	for _, s := range m.Sources {
		if s.Note != "" {
			out = append(out, s.Note)
		}
	}
	for _, x := range m.Crosswalks {
		out = append(out, x.Note+" "+x.URL)
	}
	return out
}

// builtin is every rule of every catalogue in the binary.
func builtin() ([]rules.Rule, error) {
	var all []rules.Rule
	for _, load := range []func() ([]rules.Rule, error){rules.Default, rules.DefaultSlurm, rules.DefaultFabric, rules.DefaultUFM, rules.DefaultNFS, rules.DefaultLustre, rules.DefaultNVLink, rules.DefaultKVM, rules.DefaultBlueField, rules.DefaultSlurmKeys} {
		rs, err := load()
		if err != nil {
			return nil, err
		}
		all = append(all, rs...)
	}
	return all, nil
}

// KnownIDs lists the ids of the built-in rules and probes, sorted.
func KnownIDs() ([]string, error) {
	rs, err := builtin()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, r := range rs {
		ids = append(ids, r.ID)
	}
	for _, p := range verify.All() {
		ids = append(ids, p.ID)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

func (m Map) mapped() map[string]bool {
	out := map[string]bool{}
	for _, c := range m.Controls {
		for _, id := range c.IDs() {
			out[id] = true
		}
	}
	return out
}

// WriteMap prints the map, and the ids of known that it does not name.
func WriteMap(w io.Writer, m Map, known []string) {
	fmt.Fprintln(w, "Which rules and probes are evidence toward which control. A result is evidence")
	fmt.Fprintln(w, "for the objects scanned on one date, never a statement about the whole control.")
	for _, n := range m.notes() {
		fmt.Fprintln(w, n)
	}
	for _, c := range m.Controls {
		fmt.Fprintf(w, "\n%s: %s\n  %s\n", c.Name(), c.Title, c.Source.URL)
		for _, line := range c.Crosswalks {
			fmt.Fprintf(w, "  %s\n", line)
		}
		for _, e := range c.Entries {
			fmt.Fprintf(w, "  %s\n    why:         %s\n    leaves open: %s\n", strings.Join(e.IDs, ", "), e.Why, e.Not)
		}
	}
	mapped := m.mapped()
	var rest []string
	for _, id := range known {
		if !mapped[id] {
			rest = append(rest, id)
		}
	}
	if len(rest) > 0 {
		fmt.Fprintf(w, "\nNot in the map, so no control is named for them:\n  %s\n", strings.Join(rest, ", "))
	}
}
