// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/collection"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/noderecords"
	"github.com/gustcol/gpuwarden/pkg/records"
)

const collectUsage = `usage: gpuwarden collect --config <collect.yaml> --out <folder> [--keep 168h] [--allow-skipped]
                         [--cli kubectl|oc] [--kubeconfig <file>] [--context <name>]

Runs the sources of the configuration one after another and writes one folder
per run: a file of records per source and manifest.json, which says for each
source whether it is complete. gpuwarden correlate --collection reads it
(docs/COLLECT.md). The files hold user names and addresses.

  --out      where the run folders go. Each is readable by you only
  --keep     remove runs older than this after a run, 0 to keep all. The newest
             run in which every source was complete is never removed
  --cli      CLI for live sources (default kubectl)

Exit codes:
  0  every source was read in full
  2  usage error, another run is writing to --out, or nothing could be written
  3  a source failed, or is partial (--allow-skipped accepts partial ones only;
     the manifest says partial either way)`

// sourceType is one kind of source. A new converter is one entry here.
type sourceType struct {
	format string // collection.FormatEvents or FormatFlows
	layers []correlate.Layer
	// options are the flags of the converter that a configuration may set.
	options []string
	// files are the options that name an input file.
	files []string
	live  bool // can read the cluster or the node instead of saved files
	// noInput types are read live only.
	noInput bool
	// inOptions types take saved input in options, not in "in". live goes
	// with the liveOption.
	inOptions  bool
	liveOption string
	required   []string // options a source must set
}

var sourceTypes = map[string]sourceType{
	"sacct": {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Scheduler}, options: []string{"sacct-tz"}},
	"kube": {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Scheduler}, options: []string{"audit"},
		files: []string{"audit"}, live: true},
	"sshd-journal": {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Host}},
	"sshd-log":     {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Host}, options: []string{"log-year", "log-tz"}},
	"ps": {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Host}, options: []string{"node", "listpids"},
		files: []string{"listpids"}, required: []string{"node"}},
	"auditd": {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Host}, options: []string{"node"},
		required: []string{"node"}},
	"rdma": {format: collection.FormatRDMA, layers: []correlate.Layer{correlate.Host}, options: []string{"node", "qp", "cm-id", "root"},
		files: []string{"qp", "cm-id"}, live: true, noInput: true, required: []string{"node"}},
	"node": {format: collection.FormatEvents, layers: []correlate.Layer{correlate.Host, correlate.Network},
		options: []string{"node", "cadvisor", "ss", "cluster-cidr", "cgroup-root", "interval", "samples"}, files: []string{"cadvisor", "ss"},
		live: true, inOptions: true, liveOption: "cgroup-root", required: []string{"node"}},
	"netobserv": {format: collection.FormatFlows, layers: []correlate.Layer{correlate.Network}, options: []string{
		"cluster-cidr", "external-cidr", "known-backend", "sampling", "node-traffic", "skew", "service-limit-gib", "max-records"}},
}

type collectConfig struct {
	// Every is how often this configuration is meant to run, such as 1h.
	Every string `yaml:"every"`
	// Collector names this collector, by default the host. Two collectors
	// must not share a name.
	Collector string         `yaml:"collector"`
	Sources   []sourceConfig `yaml:"sources"`
}

type sourceConfig struct {
	Name string   `yaml:"name"`
	Type string   `yaml:"type"`
	In   []string `yaml:"in"`
	Live bool     `yaml:"live"`
	// Namespaces limits a live read. Empty reads all of them.
	Namespaces []string `yaml:"namespaces"`
	// MaxAge marks the source partial when an input file is older, such as
	// when whatever saves it has stopped.
	MaxAge string `yaml:"maxAge"`
	// AllowEmpty says that an input file of 0 bytes is normal, such as a
	// journal export of a quiet hour.
	AllowEmpty bool           `yaml:"allowEmpty"`
	Options    map[string]any `yaml:"options"`

	args   []string // the options as flags
	maxAge time.Duration
}

const maxConfigBytes = 1 << 20

var namespaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// parseCollectConfig reads and checks a configuration. Unknown keys are
// refused: a mistyped one would silently change what is collected.
func parseCollectConfig(data []byte) (collectConfig, time.Duration, error) {
	var c collectConfig
	var every time.Duration
	if len(data) > maxConfigBytes {
		return c, 0, errors.New("the configuration is larger than 1 MiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return c, 0, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return c, 0, errors.New("the configuration holds more than one document")
	}
	if c.Every != "" {
		d, err := time.ParseDuration(c.Every)
		if err != nil || d < time.Minute || d > 366*24*time.Hour {
			return c, 0, errors.New("every: a duration of at least 1m, such as 1h")
		}
		every = d
	}
	if c.Collector != "" && !collection.CollectorName.MatchString(c.Collector) {
		return c, 0, errors.New("collector: letters, digits, dot, _ and -, at most 64")
	}
	if len(c.Sources) == 0 || len(c.Sources) > collection.MaxSources {
		return c, 0, fmt.Errorf("sources: between 1 and %d", collection.MaxSources)
	}
	seen := map[string]bool{}
	for i := range c.Sources {
		s := &c.Sources[i]
		if !collection.SourceName.MatchString(s.Name) || seen[s.Name] {
			return c, 0, fmt.Errorf("source %d: name must be unique, lower case letters, digits and -, at most 40", i+1)
		}
		seen[s.Name] = true
		bad := func(what string) (collectConfig, time.Duration, error) {
			return c, 0, fmt.Errorf("source %s: %s", s.Name, what)
		}
		t, ok := sourceTypes[s.Type]
		switch {
		case !ok:
			return bad("unknown type")
		case t.noInput && !s.Live:
			return bad("this type is read on the node: set live: true")
		case slices.ContainsFunc(t.required, func(o string) bool { return s.Options[o] == nil }):
			return bad("an option that this type needs is not set")
		case s.AllowEmpty && s.Live:
			return bad("allowEmpty goes with in")
		case len(s.Namespaces) > 0 && s.Type != "kube":
			return bad("namespaces goes with type kube")
		case s.Live && !t.live:
			return bad("this type cannot be read live")
		case t.inOptions && (len(s.In) > 0 || s.AllowEmpty):
			return bad("this type takes its input in options, without in and allowEmpty")
		case t.inOptions && s.Live != (s.Options[t.liveOption] != nil):
			return bad("live: true goes with " + t.liveOption)
		case t.inOptions && !slices.ContainsFunc(append([]string{t.liveOption}, t.files...), func(o string) bool { return s.Options[o] != nil }):
			return bad("give an input option of this type")
		case !t.inOptions && s.Live == (len(s.In) > 0):
			return bad("give in, or live: true for a type that can be read live")
		case !s.Live && len(s.Namespaces) > 0:
			return bad("namespaces goes with live: true")
		case slices.ContainsFunc(s.Namespaces, func(n string) bool { return !namespaceName.MatchString(n) }):
			return bad("namespaces: not a namespace name")
		}
		if s.MaxAge != "" {
			d, err := time.ParseDuration(s.MaxAge)
			if err != nil || d <= 0 {
				return bad("maxAge: a duration such as 2h")
			}
			s.maxAge = d
		}
		keys := make([]string, 0, len(s.Options))
		for k := range s.Options {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if !slices.Contains(t.options, k) {
				return bad("an option that this type does not have")
			}
			values, ok := s.Options[k].([]any)
			if !ok {
				values = []any{s.Options[k]}
			}
			for _, v := range values {
				switch v.(type) {
				case string, int, float64:
					s.args = append(s.args, fmt.Sprintf("--%s=%v", k, v))
				default:
					return bad("an option value must be a string, a number or a list of them")
				}
			}
		}
	}
	return c, every, nil
}

type collectRun struct {
	cli, kubeconfig, kubectx string
}

func runCollect(args []string) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "")
	out := fs.String("out", "", "")
	keep := fs.Duration("keep", 7*24*time.Hour, "")
	allowSkipped := fs.Bool("allow-skipped", false, "")
	var c collectRun
	fs.StringVar(&c.cli, "cli", "kubectl", "")
	fs.StringVar(&c.kubeconfig, "kubeconfig", "", "")
	fs.StringVar(&c.kubectx, "context", "", "")
	usageError := func(msg string) int {
		fmt.Fprintln(os.Stderr, "error:", safeText(msg))
		fmt.Fprintln(os.Stderr, asProg(collectUsage))
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(asProg(collectUsage))
			return 0
		}
		return usageError(err.Error())
	}
	switch {
	case fs.NArg() > 0 || *configPath == "" || *out == "" || *out == "-":
		return usageError("--config and --out are required")
	case *keep < 0:
		return usageError("--keep cannot be negative")
	case c.cli != "kubectl" && c.cli != "oc":
		return usageError("--cli must be kubectl or oc")
	}
	fail := func(what string, err error) int {
		fmt.Fprintf(os.Stderr, "error: %s: %s\n", safeText(what), safeText(err.Error()))
		return 2
	}
	data, err := readLimited(*configPath, maxConfigBytes+1)
	if err != nil {
		return fail("--config", err)
	}
	cfg, every, err := parseCollectConfig(data)
	if err != nil {
		return fail("--config", err)
	}

	collector := cfg.Collector
	if collector == "" {
		if every > 0 && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
			// The host name of a pod is new on every run, which would hide
			// every gap.
			return fail("--config", errors.New("set collector: in a cluster the host name changes with every run"))
		}
		collector = hostCollector()
	}

	run, err := collection.Start(*out, time.Now())
	if err != nil {
		return fail("--out", err)
	}
	defer run.Close()
	m := collection.Manifest{SchemaVersion: "1", RunID: run.ID(), Collector: collector, Version: version, Started: run.Started, EverySeconds: int64(every / time.Second)}
	for _, s := range cfg.Sources {
		var msg bytes.Buffer
		res := c.source(s, run, &msg)
		if res.Status != collection.OK && oneScrape(s) && !collectedBefore(*out, s.Name) {
			res.Warmup, res.Reason = true, "needs a second scrape"
		}
		m.Sources = append(m.Sources, res)
		// The messages of one source stay together, under its name.
		fmt.Fprintf(os.Stderr, "source %s (%s): %s, %d record(s)\n", s.Name, s.Type, res.Status, res.Records)
		if res.Reason != "" {
			fmt.Fprintln(os.Stderr, "    "+res.Reason)
		}
		for l := range strings.Lines(msg.String()) {
			// A converter run alone would exit 3 where the source is fine,
			// such as on a quiet hour. The status above is what counts.
			if strings.HasPrefix(l, "error: ") && strings.Contains(l, "exit 3") {
				continue
			}
			fmt.Fprint(os.Stderr, "    "+l)
		}
	}
	m.Finished = time.Now().UTC()
	dir, err := run.Publish(m)
	if err != nil {
		return fail("--out", err)
	}
	fmt.Fprintf(os.Stderr, "gpuwarden collect: written %s\n", safeText(dir))
	removed, future, err := run.Prune(*keep, time.Now())
	for _, name := range future {
		fmt.Fprintf(os.Stderr, "note: %s is dated after now (check the clock); it does not count as the newest run\n", safeText(name))
	}
	if removed > 0 {
		fmt.Fprintf(os.Stderr, "gpuwarden collect: removed %d run(s) older than %s\n", removed, keep)
	}
	code := 0
	if err != nil {
		// Old files with names and addresses stay: that must be seen.
		fmt.Fprintln(os.Stderr, "error: old runs could not be removed:", safeText(err.Error()))
		code = 3
	}
	partial, failed := 0, 0
	for _, s := range m.Sources {
		if s.Warmup {
			continue // ordinary at the start of a collection
		}
		switch s.Status {
		case collection.Partial:
			partial++
		case collection.Failed:
			failed++
		}
	}
	if failed > 0 || (partial > 0 && !*allowSkipped) {
		fmt.Fprintf(os.Stderr, "error: %d source(s) failed and %d are partial; exit 3 (incomplete)\n", failed, partial)
		code = 3
	}
	return code
}

// oneScrape says whether all that keeps a node source from judging is that it
// has one saved answer so far: each is whole, and there is no second.
func oneScrape(s sourceConfig) bool {
	if s.Type != "node" || s.Live {
		return false
	}
	files := func(option string) []string {
		v, ok := s.Options[option]
		if !ok {
			return nil
		}
		list, isList := v.([]any)
		if !isList {
			list = []any{v}
		}
		var out []string
		for _, x := range list {
			out = append(out, fmt.Sprint(x))
		}
		return out
	}
	cadvisor, ss := files("cadvisor"), files("ss")
	if len(cadvisor) > 1 || len(ss) > 1 || len(cadvisor)+len(ss) == 0 {
		return false
	}
	read := func(path string, f func(io.Reader) error) bool {
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
			return false
		}
		r, err := os.Open(path)
		if err != nil {
			return false
		}
		defer r.Close()
		return f(r) == nil
	}
	for _, p := range cadvisor {
		c := noderecords.NewCadvisor()
		if !read(p, c.Add) || len(c.Stats.NotJudged) > 0 {
			return false
		}
	}
	for _, v := range ss {
		at, p, ok := strings.Cut(v, "=")
		t, err := time.Parse(time.RFC3339, at)
		var st noderecords.Stats
		if !ok || err != nil || !read(p, func(r io.Reader) error {
			_, err := noderecords.ReadPoll(r, t, &st)
			return err
		}) || len(st.NotJudged) > 0 {
			return false
		}
	}
	return true
}

// collectedBefore says whether an earlier run in out has a source of this
// name.
func collectedBefore(out, name string) bool {
	dirs, _ := filepath.Glob(filepath.Join(out, "run-*"))
	for _, d := range dirs {
		l, _ := collection.Load(d)
		if l != nil && slices.ContainsFunc(l.Manifest.Sources, func(s collection.Source) bool { return s.Name == name }) {
			return true
		}
	}
	return false
}

// source runs one source. It never stops the run: whatever goes wrong is the
// status of this source.
func (c collectRun) source(s sourceConfig, run *collection.Run, msg io.Writer) (res collection.Source) {
	t := sourceTypes[s.Type]
	res = collection.Source{Name: s.Name, Type: s.Type, Format: t.format, Status: collection.Failed, Live: s.Live}
	for _, l := range t.layers {
		res.Layers = append(res.Layers, string(l))
	}
	name := s.Name + "-" + run.Stamp + ".jsonl"
	path := filepath.Join(run.Dir, name)
	failed := func(why string) collection.Source {
		os.Remove(path)
		res.Status, res.Reason, res.File, res.SHA256, res.Records, res.First, res.Last = collection.Failed, why, "", "", 0, nil, nil
		return res
	}
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintln(msg, "error:", safeText(fmt.Sprint(p)))
			res = failed("the converter stopped on an internal error")
		}
	}()

	var why []string
	files := slices.Clone(s.In)
	for _, f := range t.files {
		if v, ok := s.Options[f]; ok {
			list, isList := v.([]any)
			if !isList {
				list = []any{v}
			}
			for _, x := range list {
				path := fmt.Sprint(x)
				if f == "ss" { // time=file
					_, path, _ = strings.Cut(path, "=")
				}
				files = append(files, path)
			}
		}
	}
	for _, f := range files {
		st, err := os.Stat(f)
		if err != nil || !st.Mode().IsRegular() {
			return failed("an input file is missing or is not a file")
		}
		if s.maxAge > 0 && run.Started.Sub(st.ModTime()) > s.maxAge {
			why = append(why, "an input file is older than maxAge")
		}
	}

	for _, f := range s.In {
		reason, allowed := emptyOrForeign(s.Type, f, s.AllowEmpty)
		if reason != "" && !slices.Contains(why, reason) {
			why = append(why, reason)
		}
		res.AllowEmpty = res.AllowEmpty || allowed
	}

	args := []string{"--from=" + s.Type, "--out=" + path}
	for _, f := range s.In {
		args = append(args, "--in="+f)
	}
	args = append(args, s.args...)
	var code int
	var incomplete bool
	if t.format == collection.FormatFlows {
		code = flowsRun(args, msg, &incomplete)
	} else {
		var objects []io.Reader
		if s.Live && s.Type == "kube" {
			list, problems, err := c.kube(s.Namespaces, msg)
			why = append(why, problems...)
			if err != nil {
				return failed(strings.Join(why, "; "))
			}
			objects = []io.Reader{bytes.NewReader(list)}
		}
		code = eventsRun(args, msg, objects, &incomplete)
	}
	// The converter's exit code 3 also stands for "nothing to write", which is
	// fine here unless something could not be judged.
	if code == 2 {
		return failed("the converter could not read its input (see the log)")
	}
	if incomplete {
		why = append(why, "the converter could not judge or keep everything (see the log)")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return failed("the converter wrote no file")
	}
	times, err := recordTimes(t.format, data)
	if err != nil {
		fmt.Fprintln(msg, "error:", safeText(err.Error()))
		return failed("the file that was written cannot be read back")
	}
	res.Records, res.SHA256, res.Status, res.File = len(times), collection.Hash(data), collection.OK, name
	if len(times) > 0 {
		first, last := slices.MinFunc(times, time.Time.Compare).UTC(), slices.MaxFunc(times, time.Time.Compare).UTC()
		res.First, res.Last = &first, &last
	}
	if len(why) > 0 {
		res.Status, res.Reason, res.File = collection.Partial, strings.Join(why, "; "), name+collection.PartialSuffix
		if err := os.Rename(path, filepath.Join(run.Dir, res.File)); err != nil {
			return failed("the partial file could not be renamed")
		}
	}
	return res
}

// kube reads pods and Jobs and returns them as a List, trimmed to the fields
// the converter reads. Nothing of the answer of the cluster is stored.
func (c collectRun) kube(namespaces []string, warn io.Writer) ([]byte, []string, error) {
	items, problems, err := collect.Workloads(collect.Options{CLI: c.cli, Kubeconfig: c.kubeconfig, Context: c.kubectx, Warn: warn},
		namespaces, records.TrimKubeObject)
	if err != nil {
		return nil, problems, err
	}
	list := make([]any, len(items))
	for i, it := range items {
		list[i] = it
	}
	data, err := json.Marshal(map[string]any{"kind": "List", "items": list})
	return data, problems, err
}

// recordTimes reads a written file back, which also checks it.
func recordTimes(format string, data []byte) ([]time.Time, error) {
	var out []time.Time
	if format == collection.FormatFlows {
		flows, err := correlate.ReadFlows(bytes.NewReader(data), 0)
		for _, f := range flows {
			out = append(out, f.Time)
		}
		return out, err
	}
	evs, err := events.ReadAll(bytes.NewReader(data))
	for _, e := range evs {
		out = append(out, e.Time)
	}
	return out, err
}

// hostCollector is the host name as a collector name.
func hostCollector() string {
	name, _ := os.Hostname()
	name = strings.Map(func(r rune) rune {
		if r == '.' || r == '_' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '-'
	}, name)
	name = strings.TrimLeft(name[:min(len(name), 64)], "._-")
	if name == "" {
		return "unknown"
	}
	return name
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}
