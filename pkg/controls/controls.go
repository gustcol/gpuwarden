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
	Sources  []Source  `yaml:"sources"`
	Controls []Control `yaml:"controls"`
}

// Source is one publication.
type Source struct {
	Key  string `yaml:"key"`
	Name string `yaml:"name"`
	URL  string `yaml:"url"`
}

// Control is one control of a source, with the rules and probes that bear on it.
type Control struct {
	SourceKey string  `yaml:"source"`
	ID        string  `yaml:"id"`
	Title     string  `yaml:"title"`
	Entries   []Entry `yaml:"entries"`
	Source    Source  `yaml:"-"`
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
		if s.Key == "" || s.Name == "" || s.URL == "" {
			return Map{}, fmt.Errorf("control map: a source needs a key, a name and a url")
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
	return m, nil
}

// builtin is every rule of every catalogue in the binary.
func builtin() ([]rules.Rule, error) {
	var all []rules.Rule
	for _, load := range []func() ([]rules.Rule, error){rules.Default, rules.DefaultSlurm, rules.DefaultFabric, rules.DefaultUFM, rules.DefaultNFS} {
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
	for _, c := range m.Controls {
		fmt.Fprintf(w, "\n%s: %s\n  %s\n", c.Name(), c.Title, c.Source.URL)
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
