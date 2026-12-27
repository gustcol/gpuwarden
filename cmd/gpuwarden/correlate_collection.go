// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collection"
	"github.com/gustcol/gpuwarden/pkg/correlate"
)

// collectionRuns are the run folders given with --collection.
type collectionRuns struct {
	dirs   []string
	loaded []*collection.Loaded // nil where the folder cannot be used
	errs   []error
	notes  []string
}

// readCollections loads the folders. One run given twice, by another path, a
// link or a copy, is one run. Two folders with one run id and different
// content are an error: one of them is not what it says.
func readCollections(dirs []string) (collectionRuns, error) {
	var c collectionRuns
	type seen struct{ dir, content string }
	ids := map[string]seen{}
	for _, d := range dirs {
		d = filepath.Clean(d)
		l, err := collection.Load(d)
		if l != nil {
			data, _ := json.Marshal([]any{l.Manifest, l.Broken, l.Unnamed})
			if first, ok := ids[l.Manifest.RunID]; ok {
				if first.content != string(data) {
					return c, fmt.Errorf("%s and %s have the run id %s and different content", first.dir, d, l.Manifest.RunID)
				}
				c.notes = append(c.notes, d+" is the same run as "+first.dir+", read once")
				continue
			}
			ids[l.Manifest.RunID] = seen{d, string(data)}
		}
		c.dirs, c.loaded, c.errs = append(c.dirs, d), append(c.loaded, l), append(c.errs, err)
	}
	return c, nil
}

// inputsSeen reads the same data once, whatever it is called.
type inputsSeen struct {
	by  map[string]string // kind and hash of the content, to the path
	msg io.Writer
}

// again says whether a file with this content was given before as this kind of
// input, and if so says so. Empty files, and what is not a regular file, are
// left to the reader of the input.
func (s *inputsSeen) again(kind, path string) bool {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > correlate.MaxFileBytes {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, correlate.MaxFileBytes)); err != nil {
		return false
	}
	key := kind + " " + hex.EncodeToString(h.Sum(nil))
	if first, ok := s.by[key]; ok {
		fmt.Fprintln(s.msg, "note:", correlate.SafeText(path+" has the same content as "+first+", read once"))
		return true
	}
	if s.by == nil {
		s.by = map[string]string{}
	}
	s.by[key] = path
	return false
}

// files are the files that are read, for the check that no output is one.
func (c collectionRuns) files() []string {
	var out []string
	for _, l := range c.loaded {
		if l != nil {
			out = slices.AppendSeq(out, maps.Values(l.Files))
		}
	}
	return out
}

// fromCollections are the layers a collection can hold records of.
var fromCollections = []correlate.Layer{correlate.Scheduler, correlate.Network, correlate.Host}

// load adds the records of the runs to ds and marks what is missing. It says
// whether anything is: the run is then incomplete, whatever the rules say.
func (c collectionRuns) load(ds *correlate.Dataset, once *inputsSeen, msg io.Writer) (incomplete bool) {
	for _, n := range c.notes {
		fmt.Fprintln(msg, "note:", correlate.SafeText(n))
	}
	// A run that cannot be used may have held RDMA records.
	mayHoldRDMA := slices.ContainsFunc(c.loaded, func(l *collection.Loaded) bool {
		return l == nil || slices.ContainsFunc(l.Manifest.Sources, func(s collection.Source) bool { return s.Format == collection.FormatRDMA })
	})
	problem := func(input string, layers []correlate.Layer, what, why string) {
		incomplete = true
		what, why = correlate.SafeText(what), correlate.SafeText(why)
		fmt.Fprintf(msg, "warning: collection %s: %s\n", what, why)
		ds.Incomplete(input, what, layers, why)
		for _, l := range layers {
			ds.Note(l, "collection "+what+": "+why)
		}
	}
	// missing is for what concerns a whole run or the time between runs.
	mayHoldAccounts := slices.ContainsFunc(c.loaded, func(l *collection.Loaded) bool {
		return l == nil || slices.ContainsFunc(l.Manifest.Sources, func(s collection.Source) bool { return feedsAccounts(s.Type) })
	})
	missing := func(what, why string) {
		problem("", fromCollections, what, why)
		if mayHoldAccounts {
			ds.IncompleteAccounts(correlate.SafeText(what), correlate.SafeText(why))
		}
		if mayHoldRDMA {
			ds.IncompleteRDMA(correlate.SafeText(what), correlate.SafeText(why))
		}
	}
	type covered struct {
		layers      []correlate.Layer
		runs        []time.Time
		listed      int // runs whose manifest has the source
		first, last *time.Time
		live        bool
	}
	sources := map[string]*covered{}
	var manifests []collection.Manifest
	if len(c.loaded) > 0 {
		ds.Collected()
	}
	// A node source that only had one scrape in its first run is no loss when
	// a later run of the same collector read it. The manifest's word for "first"
	// is not enough: a collector with a new --out on every run always says so.
	warmedUp := func(m collection.Manifest, name string) bool {
		had := func(later bool) bool {
			return slices.ContainsFunc(c.loaded, func(l *collection.Loaded) bool {
				return l != nil && l.Manifest.Collector == m.Collector && l.Manifest.Started != m.Started &&
					l.Manifest.Started.After(m.Started) == later &&
					slices.ContainsFunc(l.Manifest.Sources, func(s collection.Source) bool { return s.Name == name && (!later || s.Status == collection.OK) })
			})
		}
		return had(true) && !had(false)
	}
	for i, l := range c.loaded {
		run := filepath.Base(c.dirs[i])
		if l == nil {
			missing(run, c.errs[i].Error())
			continue
		}
		manifests = append(manifests, l.Manifest)
		if l.Manifest.Started.After(time.Now()) {
			fmt.Fprintln(msg, "note:", correlate.SafeText("collection "+run+" is dated after now (check the clock)"))
		}
		if l.Unnamed > 0 {
			missing(run, fmt.Sprintf("the folder holds %d file(s) that the manifest does not name", l.Unnamed))
		}
		for _, s := range l.Manifest.Sources {
			layers := knownLayers(s.Layers)
			// mark says that records of this source are missing.
			mark := func(input, what, why string) {
				if s.Format != collection.FormatRDMA {
					problem(input, layers, what, why)
					if feedsAccounts(s.Type) {
						ds.IncompleteAccounts(correlate.SafeText(what), correlate.SafeText(why))
					}
					return
				}
				problem("", nil, what, why)
				ds.IncompleteRDMA(correlate.SafeText(what), correlate.SafeText(why))
				ds.Note(correlate.Host, correlate.SafeText("collection "+what+": "+why))
			}
			input := ""
			switch {
			case s.Format == collection.FormatFlows:
				input = "flows"
			case s.Type == "node": // its connections are network records
				input = "events"
			}
			what := run + " source " + s.Name
			if s.Type == "sshd-journal" || s.Type == "sshd-log" {
				ds.ExpectLogins(s.Status == collection.OK && l.Broken[s.Name] == "")
			}
			warmup := s.Warmup && s.Type == "node" && l.Broken[s.Name] == "" && warmedUp(l.Manifest, s.Name)
			if s.Type == "node" {
				ds.ExpectNode()
				if !warmup && (s.Status != collection.OK || l.Broken[s.Name] != "") {
					ds.ExpectUsage()
				}
			}
			switch why := l.Broken[s.Name]; {
			case why != "":
				mark(input, what, why)
			case warmup:
				fmt.Fprintln(msg, "note:", correlate.SafeText(what+": needed a second scrape, which a later run had"))
			case s.Status != collection.OK:
				why = s.Status
				if s.Reason != "" {
					why += ": " + s.Reason
				}
				mark(input, what, why)
			}
			// A partial file is used too: what it holds still counts.
			if path := l.Files[s.Name]; path != "" {
				loadFile := ds.LoadFlows
				switch s.Format {
				case collection.FormatRDMA:
					loadFile = ds.LoadRDMA
				case collection.FormatEvents:
					loadFile = ds.LoadCollectedEvents
				}
				if loadFile != nil && !once.again(s.Format, path) {
					if err := loadFile(path); err != nil {
						incomplete = true
						fmt.Fprintln(msg, "warning:", correlate.SafeText(err.Error()))
					}
				}
			}
			if s.AllowEmpty {
				note := correlate.SafeText("collection " + what + ": an empty input file was accepted (allowEmpty)")
				fmt.Fprintln(msg, "note:", note)
				for _, l := range layers {
					ds.Note(l, note)
				}
			}
			x := sources[s.Name]
			if x == nil {
				x = &covered{layers: layers}
				sources[s.Name] = x
			}
			if s.Status != collection.Failed {
				x.runs = append(x.runs, l.Manifest.Started)
			}
			x.listed++
			x.live = x.live || s.Live
			if s.First != nil && (x.first == nil || s.First.Before(*x.first)) {
				x.first = s.First
			}
			if s.Last != nil && (x.last == nil || s.Last.After(*x.last)) {
				x.last = s.Last
			}
		}
	}
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	// every: is judged per collector and source, so that another collector
	// does not fill a gap.
	type who struct{ collector, source string }
	by := map[who][]collection.Manifest{}
	for _, m := range manifests {
		for _, s := range m.Sources {
			by[who{m.Collector, s.Name}] = append(by[who{m.Collector, s.Name}], m)
		}
	}
	// What each collector had. A source that it loses is missing data, one that
	// it gains is judged from then on.
	byCollector := map[string][]collection.Manifest{}
	for _, m := range manifests {
		byCollector[m.Collector] = append(byCollector[m.Collector], m)
	}
	for _, collector := range slices.Sorted(maps.Keys(byCollector)) {
		runs := byCollector[collector]
		slices.SortFunc(runs, func(a, b collection.Manifest) int {
			return cmp.Or(a.Started.Compare(b.Started), strings.Compare(a.RunID, b.RunID))
		})
		type source struct{ name, typ string }
		all := map[source]collection.Source{}
		var order []source
		first := map[source]int{}
		lost := map[source]time.Time{}
		for i, m := range runs {
			has := map[source]bool{}
			for _, s := range m.Sources {
				k := source{s.Name, s.Type}
				has[k] = true
				if _, ok := all[k]; !ok {
					all[k], first[k] = s, i
					order = append(order, k)
				}
			}
			for _, k := range order {
				if _, done := lost[k]; !done && !has[k] {
					lost[k] = m.Started
				}
			}
		}
		slices.SortFunc(order, func(a, b source) int { return cmp.Or(strings.Compare(a.name, b.name), strings.Compare(a.typ, b.typ)) })
		var names []string
		for _, k := range order {
			names = append(names, k.name+" ("+k.typ+")")
		}
		notes := []string{fmt.Sprintf("collector %s: %d run(s) with the source(s) %s", collector, len(runs), strings.Join(names, ", "))}
		for _, k := range order {
			s := all[k]
			if first[k] > 0 {
				notes = append(notes, fmt.Sprintf("collector %s: source %s (%s) is judged from %s on", collector, k.name, k.typ, at(runs[first[k]].Started)))
			}
			t, gone := lost[k]
			if !gone {
				continue
			}
			what, why := "collector "+collector+" source "+k.name, "a source of type "+k.typ+" that it had is not in the run of "+at(t)
			input := ""
			switch {
			case s.Format == collection.FormatFlows:
				input = "flows"
			case k.typ == "node":
				input = "events"
				ds.ExpectUsage()
			}
			if s.Format == collection.FormatRDMA {
				problem("", nil, what, why)
				ds.IncompleteRDMA(correlate.SafeText(what), correlate.SafeText(why))
				continue
			}
			problem(input, knownLayers(s.Layers), what, why)
			if feedsAccounts(k.typ) {
				ds.IncompleteAccounts(correlate.SafeText(what), correlate.SafeText(why))
			}
		}
		for _, n := range notes {
			n = correlate.SafeText(n)
			fmt.Fprintln(msg, "note:", n)
			for _, l := range fromCollections {
				ds.Note(l, n)
			}
		}
	}
	gaps := map[string][]string{} // to the sources that miss it
	for k, runs := range by {
		for _, g := range collection.Gaps(runs) {
			key := "collector " + k.collector + ": no run between " + at(g[0]) + " and " + at(g[1])
			gaps[key] = append(gaps[key], k.source)
		}
	}
	// A collector that stopped shows only where another one ran later.
	var newest time.Time
	for _, m := range manifests {
		if m.Started.After(newest) {
			newest = m.Started
		}
	}
	for collector, runs := range byCollector {
		last := runs[len(runs)-1] // sorted above
		if every := time.Duration(last.EverySeconds) * time.Second; every > 0 && newest.Sub(last.Started) > every*3/2 {
			gaps["collector "+collector+": no run after "+at(last.Started)+", while another collector went on"] = nil
		}
	}
	for _, g := range slices.Sorted(maps.Keys(gaps)) {
		why := g
		if names := gaps[g]; len(names) > 0 {
			slices.Sort(names)
			why += " (source " + strings.Join(names, ", ") + ")"
		}
		missing("gap", why)
	}
	if len(manifests) > 1 && !slices.ContainsFunc(manifests, func(m collection.Manifest) bool { return m.EverySeconds > 0 }) {
		fmt.Fprintln(msg, "note: these runs do not state how often they happen (every:), so a missing one cannot be seen")
	}
	// What each source covers, so that a gap the manifests cannot show is seen.
	for _, name := range slices.Sorted(maps.Keys(sources)) {
		x := sources[name]
		slices.SortFunc(x.runs, time.Time.Compare)
		var times []string
		for _, t := range x.runs {
			times = append(times, at(t))
		}
		if len(times) > 12 {
			times = slices.Concat(times[:6], []string{"..."}, times[len(times)-6:])
		}
		note := fmt.Sprintf("collection source %s: read in %d run(s)", name, len(x.runs))
		if x.listed < len(manifests) {
			note = fmt.Sprintf("collection source %s: read in %d of %d run(s), not in the manifest of the others", name, len(x.runs), len(manifests))
		}
		if len(times) > 0 {
			note += " at " + strings.Join(times, ", ")
		}
		if x.first != nil && x.last != nil && !x.live {
			note += "; records from " + at(*x.first) + " to " + at(*x.last)
		}
		fmt.Fprintln(msg, "note:", correlate.SafeText(note))
		for _, l := range x.layers {
			ds.Note(l, correlate.SafeText(note))
		}
	}
	return incomplete
}

// feedsAccounts says whether a source type gives the logins or jobs that
// XLR-007 reads.
func feedsAccounts(sourceType string) bool {
	switch sourceType {
	case "sacct", "kube", "sshd-journal", "sshd-log":
		return true
	}
	return false
}

// knownLayers are the layers a manifest names, or all of them when it names
// one that does not exist.
func knownLayers(names []string) []correlate.Layer {
	var out []correlate.Layer
	for _, n := range names {
		l := correlate.Layer(n)
		if !slices.Contains(fromCollections, l) {
			return fromCollections
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return fromCollections
	}
	return out
}
