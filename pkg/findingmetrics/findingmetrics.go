// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package findingmetrics writes the result of one scan, anomaly or correlate
// run in the Prometheus text format, and serves such a file.
//
// A metrics endpoint may be readable by other tenants, so the output carries
// the command, rule ids and severities only. Namespace names are added when
// the caller asks for them. Pod names, users, addresses and evidence are never
// written: Finding has no field for them.
package findingmetrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// MaxSeries is the most series one metric gets. Counts beyond it are added up
// under rule="_other" (or tenant_namespace="_other"), so totals stay right.
const MaxSeries = 2000

const other = "_other"

// Finding is what the metrics keep of a finding. Namespace is only written
// when Run.Namespaces is set.
type Finding struct {
	Rule, Severity, Namespace string
}

// Input is how recent one input of a run was.
type Input struct {
	Layer  string    // empty when the command has a single input
	Newest time.Time // time of the newest record; zero when there was none
}

// Top is a namespace, or a node, with its records.
type Top struct {
	Name    string
	Node    bool
	Records int
}

// Run is the outcome of one run.
type Run struct {
	Command string // scan, anomaly or correlate
	Time    time.Time
	// Complete means all input was read and every applicable rule ran.
	Complete bool
	Findings []Finding
	// Evaluated lists the rules that ran over all their input. Each gets a
	// series for every entry of Severities, 0 when it found nothing. A rule
	// that is not listed here and has no finding gets no series, so it cannot
	// look clean.
	Evaluated  []string
	Severities []string
	// NotEvaluated did not run for lack of input. Partial ran but did not
	// judge everything. NotApplicable is for another platform.
	NotEvaluated, Partial, NotApplicable []string
	// Inputs is set by the commands that read recordings. A fresh run over an
	// old recording is only visible through it.
	Inputs []Input
	// JudgedUntil is set by follow mode: the record time up to which the rules
	// have judged.
	JudgedUntil time.Time
	// Forgotten, set by follow mode, counts the nodes it no longer waits for.
	Forgotten *int
	// Heavy, set by follow mode while its limit of records drops some, names
	// what holds the most.
	Heavy []Top
	// Namespaces adds gpuwarden_namespace_findings.
	Namespaces bool
}

type series struct {
	rule, severity, namespace, layer, node string
	n                                      int
}

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

// bySeverity puts the most severe first, so a limit never drops those.
func bySeverity(a, b series) int {
	if d := severityRank[b.severity] - severityRank[a.severity]; d != 0 {
		return d
	}
	if d := strings.Compare(a.rule, b.rule); d != 0 {
		return d
	}
	if d := strings.Compare(a.severity, b.severity); d != 0 {
		return d
	}
	return strings.Compare(a.namespace, b.namespace)
}

// limit keeps at most MaxSeries entries of in, which must be sorted. What does
// not fit is added up per severity (and namespace) under fold.
func limit(in []series, fold func(series) series) []series {
	if len(in) <= MaxSeries {
		return in
	}
	// Room for the folded series: one per severity is enough.
	keep := MaxSeries - 16
	out := slices.Clone(in[:keep])
	sums := map[series]int{}
	for _, s := range in[keep:] {
		sums[fold(s)] += s.n
	}
	for k, n := range sums {
		k.n = n
		out = append(out, k)
	}
	return out
}

func sorted(m map[series]int) []series {
	out := make([]series, 0, len(m))
	for k, n := range m {
		k.n = n
		out = append(out, k)
	}
	slices.SortFunc(out, bySeverity)
	return out
}

// objectName is a node name, which is a DNS subdomain, or a namespace.
var objectName = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)

var namespaceName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

var escaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// escape makes a string safe as a label value. The format escapes backslash,
// quote and line feed. Other control characters and invalid UTF-8 are replaced.
func escape(s string) string {
	s = strings.Map(func(r rune) rune {
		if (r < 0x20 && r != '\n') || r == 0x7f {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return escaper.Replace(s)
}

// The HELP texts are the same for every command: the node exporter rejects
// two textfiles that describe one metric differently.
func family(b *bytes.Buffer, name, help, command string, ss []series) {
	if len(ss) == 0 {
		return
	}
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	lines := make([]string, 0, len(ss))
	for _, s := range ss {
		l := name + `{command="` + escape(command) + `"`
		if s.rule != "" {
			l += `,rule="` + escape(s.rule) + `"`
		}
		if s.severity != "" {
			l += `,severity="` + escape(s.severity) + `"`
		}
		if s.namespace != "" {
			l += `,tenant_namespace="` + escape(s.namespace) + `"`
		}
		if s.layer != "" {
			l += `,layer="` + escape(s.layer) + `"`
		}
		if s.node != "" {
			l += `,node="` + escape(s.node) + `"`
		}
		lines = append(lines, fmt.Sprintf("%s} %d\n", l, s.n))
	}
	slices.Sort(lines)
	for _, l := range lines {
		b.WriteString(l)
	}
}

func ruleSeries(rules []string) []series {
	m := map[series]int{}
	for _, r := range rules {
		m[series{rule: r}] = 1
	}
	return limit(sorted(m), func(series) series { return series{rule: other} })
}

// Render returns the text exposition. The same Run always gives the same
// bytes, whatever the order of its slices.
func Render(r Run) []byte {
	found := map[series]int{}
	perNS := map[series]int{}
	for _, f := range r.Findings {
		sev := strings.ToLower(f.Severity)
		found[series{rule: f.Rule, severity: sev}]++
		if ns := f.Namespace; r.Namespaces && ns != "" {
			if !namespaceName.MatchString(ns) {
				ns = "_invalid"
			}
			perNS[series{rule: f.Rule, severity: sev, namespace: ns}]++
		}
	}
	fold := func(s series) series { return series{rule: other, severity: s.severity} }
	findings := limit(sorted(found), fold)

	// Zeros only take the room that is left. Dropping one never hides anything.
	zeros := map[series]int{}
	for _, rule := range r.Evaluated {
		for _, sev := range r.Severities {
			k := series{rule: rule, severity: sev}
			if _, ok := found[k]; !ok {
				zeros[k] = 0
			}
		}
	}
	z := sorted(zeros)
	if room := MaxSeries - len(findings); len(z) > room {
		z = z[:max(room, 0)]
	}
	findings = append(findings, z...)

	// The namespace can push the number of folded combinations past the limit,
	// so the fold drops the rule as well.
	namespaced := limit(sorted(perNS), func(s series) series {
		return series{rule: other, severity: s.severity, namespace: other}
	})

	var b bytes.Buffer
	family(&b, "gpuwarden_findings", "Open findings of the last run.", r.Command, findings)
	family(&b, "gpuwarden_namespace_findings", "Open findings of the last run by tenant namespace.", r.Command, namespaced)
	family(&b, "gpuwarden_rule_not_evaluated", "Rules that did not run for lack of input.", r.Command, ruleSeries(r.NotEvaluated))
	family(&b, "gpuwarden_rule_partial", "Rules that ran but did not judge everything.", r.Command, ruleSeries(r.Partial))
	family(&b, "gpuwarden_rule_not_applicable", "Rules that do not apply to the scanned platform.", r.Command, ruleSeries(r.NotApplicable))
	var inputs []series
	for _, in := range r.Inputs {
		if !in.Newest.IsZero() {
			inputs = append(inputs, series{layer: in.Layer, n: int(in.Newest.Unix())})
		}
	}
	family(&b, "gpuwarden_input_newest_timestamp_seconds", "Time of the newest input record of the last run.", r.Command, inputs)
	complete := 0
	if r.Complete {
		complete = 1
	}
	family(&b, "gpuwarden_run_complete", "1 when the last run read all its input, evaluated every rule that applies and judged every setting, else 0.",
		r.Command, []series{{n: complete}})
	family(&b, "gpuwarden_last_run_timestamp_seconds", "Unix time the last run wrote this file, whether or not it succeeded.",
		r.Command, []series{{n: int(r.Time.Unix())}})
	if !r.JudgedUntil.IsZero() {
		family(&b, "gpuwarden_judged_until_timestamp_seconds", "Record time up to which follow mode has judged.",
			r.Command, []series{{n: int(r.JudgedUntil.Unix())}})
	}
	if r.Forgotten != nil {
		family(&b, "gpuwarden_forgotten_nodes", "Nodes that sent nothing for so long that follow mode no longer waits for them.",
			r.Command, []series{{n: *r.Forgotten}})
	}
	var spaces, nodes []series
	for _, h := range r.Heavy {
		name := h.Name
		if !objectName.MatchString(name) {
			name = "_invalid"
		}
		if h.Node {
			nodes = append(nodes, series{node: name, n: h.Records})
		} else {
			spaces = append(spaces, series{namespace: name, n: h.Records})
		}
	}
	family(&b, "gpuwarden_follow_window_namespace_records", "Records of the namespaces that hold the most, while records are dropped for the limit.", r.Command, spaces)
	family(&b, "gpuwarden_follow_window_node_records", "Records of the nodes that hold the most, while records are dropped for the limit.", r.Command, nodes)
	return b.Bytes()
}

// WriteFile replaces path with data in one step: a temporary file in the same
// folder, then a rename. A reader sees the old content or the new, never half.
// The temporary name does not end in .prom, so the node exporter ignores it.
// An existing path that is not a regular file is refused: a rename would put a
// file where a symlink or, run as root, a device entry was.
func WriteFile(path string, data []byte) (err error) {
	switch st, err := os.Lstat(path); {
	case err == nil && !st.Mode().IsRegular():
		return fmt.Errorf("%s exists and is not a regular file", path)
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".gpuwarden-*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	// The scrape runs as another user. The content is meant to be published.
	if err = f.Chmod(0o644); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// maxFile is well above the largest file Render can produce.
const maxFile = 4 << 20

// read returns the file only when every line belongs to a gpuwarden metric,
// so a wrong path cannot publish something else.
func read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > maxFile || data[len(data)-1] != '\n' {
		return nil, errors.New("not a metrics file")
	}
	for _, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
		if !strings.HasPrefix(line, "gpuwarden_") && !strings.HasPrefix(line, "# HELP gpuwarden_") && !strings.HasPrefix(line, "# TYPE gpuwarden_") {
			return nil, errors.New("not a metrics file")
		}
	}
	return data, nil
}

// Handler serves the file at path on /metrics and nothing else. It reads the
// file on every request and answers 503 until there is a usable one, so the
// scrape fails where an empty answer would look fine.
func Handler(path string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch {
		case req.URL.Path != "/metrics":
			http.NotFound(w, req)
		case req.Method != http.MethodGet && req.Method != http.MethodHead:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		default:
			data, err := read(path)
			if err != nil {
				http.Error(w, "no metrics yet", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			_, _ = w.Write(data)
		}
	})
}
