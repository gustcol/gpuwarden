// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package findingmetrics

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	dashboardFile = "../../deploy/prometheus/grafana/gpuwarden.json"
	chartCopy     = "../../charts/gpuwarden/files/dashboard.json"
)

type dashboard struct {
	UID        *string
	Panels     []panel
	Templating struct {
		List []struct {
			Name, Type string
			Query      any
		}
	}
}

type panel struct {
	Title      string
	Datasource struct{ Type, UID string }
	Targets    []struct {
		Expr, LegendFormat string
		Datasource         struct{ Type, UID string }
	}
}

// exported returns the labels of every metric Render can write.
func exported() map[string]map[string]bool {
	at := time.Unix(1_700_000_000, 0)
	out := Render(Run{
		Command: "correlate", Time: at, Complete: true, Namespaces: true,
		Findings:     []Finding{{Rule: "R1", Severity: "high", Namespace: "a"}},
		NotEvaluated: []string{"R2"}, Partial: []string{"R3"}, NotApplicable: []string{"R4"},
		Inputs: []Input{{Layer: "gpu", Newest: at}},
	})
	metrics := map[string]map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^(gpuwarden_\w+)\{(.*)\} `).FindAllStringSubmatch(string(out), -1) {
		labels := map[string]bool{}
		for _, l := range regexp.MustCompile(`(\w+)="`).FindAllStringSubmatch(m[2], -1) {
			labels[l[1]] = true
		}
		metrics[m[1]] = labels
	}
	return metrics
}

func loadDashboard(t *testing.T) (dashboard, []byte) {
	t.Helper()
	data, err := os.ReadFile(dashboardFile)
	if err != nil {
		t.Fatal(err)
	}
	var d dashboard
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Panels) == 0 {
		t.Fatal("no panels")
	}
	return d, data
}

// The values the exporter writes for the labels that queries match on.
func exportedValues() map[string]map[string]bool {
	values := map[string]map[string]bool{"severity": {}, "command": {}}
	// Every command that takes --metrics registers its name with metricsFlags.
	sources, _ := filepath.Glob("../../cmd/gpuwarden/*.go")
	for _, file := range sources {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, m := range regexp.MustCompile(`metricsFlags\(\w+, "(\w+)"\)`).FindAllStringSubmatch(string(data), -1) {
			values["command"][m[1]] = true
		}
	}
	var findings []Finding
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		findings = append(findings, Finding{Rule: "R1", Severity: sev})
	}
	out := Render(Run{Command: "scan", Findings: findings})
	for _, m := range regexp.MustCompile(`severity="([^"]*)"`).FindAllStringSubmatch(string(out), -1) {
		values["severity"][m[1]] = true
	}
	return values
}

// unknown lists the metric and label names of a query that the exporter does
// not write. Prometheus adds instance and job.
func unknown(expr, legend string, metrics map[string]map[string]bool) []string {
	var bad []string
	// cluster and namespace are common target labels, only used in legends.
	all := map[string]bool{"instance": true, "job": true, "cluster": true, "namespace": true}
	for _, labels := range metrics {
		for l := range labels {
			all[l] = true
		}
	}
	// Labels the query makes itself.
	for _, m := range regexp.MustCompile(`label_replace\(.*?, "(\w+)", "[^"]*", "", ""\)`).FindAllStringSubmatch(expr, -1) {
		all[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`label_replace\([^"]*"(\w+)"`).FindAllStringSubmatch(expr, -1) {
		all[m[1]] = true
	}
	for _, m := range regexp.MustCompile(`(gpuwarden_\w+)(\{([^}]*)\})?`).FindAllStringSubmatch(expr, -1) {
		labels, ok := metrics[m[1]]
		if !ok {
			bad = append(bad, m[1])
			continue
		}
		for _, l := range regexp.MustCompile(`(\w+)\s*(=~|!~|!=|=)`).FindAllStringSubmatch(m[3], -1) {
			if !labels[l[1]] && l[1] != "instance" && l[1] != "job" {
				bad = append(bad, m[1]+" label "+l[1])
			}
		}
		for _, l := range regexp.MustCompile(`(\w+)="([^"$]*)"`).FindAllStringSubmatch(m[3], -1) {
			if values := exportedValues()[l[1]]; values != nil && !values[l[2]] {
				bad = append(bad, m[1]+" value "+l[0])
			}
		}
	}
	for _, m := range regexp.MustCompile(`\b(?:by|on|without|ignoring)\s*\(([^)]*)\)`).FindAllStringSubmatch(expr, -1) {
		for _, l := range strings.Split(m[1], ",") {
			if l = strings.TrimSpace(l); l != "" && !all[l] {
				bad = append(bad, "label "+l)
			}
		}
	}
	for _, m := range regexp.MustCompile(`\{\{\s*(\w+)\s*\}\}`).FindAllStringSubmatch(legend, -1) {
		if !all[m[1]] {
			bad = append(bad, "legend label "+m[1])
		}
	}
	return bad
}

func TestDashboardCheckCanFail(t *testing.T) {
	metrics := exported()
	for _, c := range [][2]string{
		{`gpuwarden_finding`, ""},
		{`gpuwarden_findings{namespace="a"}`, ""},
		{`gpuwarden_findings{severity="HIGH"}`, ""},
		{`gpuwarden_run_complete{command="Scan"}`, ""},
		{`sum by (pod) (gpuwarden_findings)`, ""},
		{`gpuwarden_findings`, "{{pod}}"},
	} {
		if len(unknown(c[0], c[1], metrics)) == 0 {
			t.Errorf("%q %q passed", c[0], c[1])
		}
	}
}

func TestDashboardUsesOnlyExportedNames(t *testing.T) {
	metrics := exported()
	if len(metrics) != 8 {
		t.Fatalf("%d metrics in the sample, add the new one here", len(metrics))
	}
	d, _ := loadDashboard(t)
	used := map[string]bool{}
	for _, p := range d.Panels {
		if len(p.Targets) == 0 {
			t.Errorf("%s: no query", p.Title)
		}
		for _, q := range p.Targets {
			if bad := unknown(q.Expr, q.LegendFormat, metrics); len(bad) != 0 {
				t.Errorf("%s: %v not written by the exporter", p.Title, bad)
			}
			for name := range metrics {
				if regexp.MustCompile(name + `\b`).MatchString(q.Expr) {
					used[name] = true
				}
			}
		}
	}
	for name := range metrics {
		if !used[name] {
			t.Errorf("%s is on no panel", name)
		}
	}
	for _, v := range d.Templating.List {
		if q, _ := v.Query.(string); v.Type == "query" {
			if m := regexp.MustCompile(`^label_values\((.*), (\w+)\)$`).FindStringSubmatch(q); m == nil ||
				len(unknown(m[1], "{{"+m[2]+"}}", metrics)) != 0 {
				t.Errorf("variable %s: %q", v.Name, q)
			}
		}
	}
}

func TestDashboardIsPortable(t *testing.T) {
	d, data := loadDashboard(t)
	if d.UID != nil {
		t.Error("a fixed uid")
	}
	if len(d.Templating.List) == 0 || d.Templating.List[0].Type != "datasource" || d.Templating.List[0].Name != "datasource" {
		t.Error("the first variable must pick the data source")
	}
	for _, p := range d.Panels {
		if p.Datasource.UID != "${datasource}" {
			t.Errorf("%s: data source %q", p.Title, p.Datasource.UID)
		}
		for _, q := range p.Targets {
			if q.Datasource.UID != "${datasource}" {
				t.Errorf("%s: query data source %q", p.Title, q.Datasource.UID)
			}
		}
	}
	internal := regexp.MustCompile(`(?i)/Users/|/home/|\.(internal|lan|corp)\b|\b10\.\d+\.\d+\.\d+\b|\b192\.168\.\d`)
	if m := internal.FindString(string(data)); m != "" {
		t.Errorf("internal name %q", m)
	}
	// The chart can't read outside its own folder, so it has a copy.
	chart, err := os.ReadFile(chartCopy)
	if err != nil {
		t.Fatal(err)
	}
	if string(chart) != string(data) {
		t.Errorf("%s differs from %s", chartCopy, dashboardFile)
	}
}

// A count of findings or rules must not show for a result that is missing,
// failed or old: every panel that adds them up looks at all three.
func TestDashboardCountsAreGuarded(t *testing.T) {
	d, _ := loadDashboard(t)
	seen := 0
	for _, p := range d.Panels {
		for _, q := range p.Targets {
			if !strings.Contains(q.Expr, "sum by (severity) (gpuwarden_findings") &&
				!strings.Contains(q.Expr, "sum(gpuwarden_") {
				continue
			}
			seen++
			for _, need := range []string{"gpuwarden_run_complete", "gpuwarden_last_run_timestamp_seconds", "absent(", "$stale_after"} {
				if !strings.Contains(q.Expr, need) {
					t.Errorf("%s: a count without %s", p.Title, need)
				}
			}
		}
	}
	if seen < 8 {
		t.Errorf("%d guarded counts", seen)
	}
}

// Prometheus targets often carry more labels than instance and job, such as
// cluster or namespace. A query that lists the labels it keeps, or that joins on
// a list of them, drops the others: one source then comes back twice, or two
// sources become one.

// These panels show one row per source, so no grouping may name what it keeps.
var perSource = []string{
	"State of the last run",
	"Age of the last run",
	"State over time",
	"What was skipped",
	"Age of the newest input record (anomaly and correlate)",
}

// These add up over all selected sources on purpose, and use "on ()" to hold
// back the whole number while any of them has no full, current result.
var deliberateOnAll = []string{
	"Critical findings",
	"High findings",
	"Medium findings",
	"Low findings",
	"Findings by severity over time (a gap is not zero)",
	"Rules not evaluated",
	"Rules partial",
	"Rules not applicable",
}

func dropsLabels(title, expr string) []string {
	if slices.Contains(deliberateOnAll, title) {
		expr = regexp.MustCompile(`\bon\s*\(\s*\)`).ReplaceAllString(expr, "")
	}
	bad := regexp.MustCompile(`\bon\s*\([^)]*\)`).FindAllString(expr, -1)
	if slices.Contains(perSource, title) {
		bad = append(bad, regexp.MustCompile(`\bby\s*\([^)]*\)|\b(sum|max|min|avg|count)\s*\(`).FindAllString(expr, -1)...)
	}
	return bad
}

func TestDashboardGroupingCheckCanFail(t *testing.T) {
	for _, expr := range []string{
		`max by (command) (gpuwarden_run_complete)`,
		`max(gpuwarden_run_complete)`,
		`gpuwarden_run_complete and on () gpuwarden_rule_partial`,
		`sum by (skipped, rule) (gpuwarden_rule_partial)`,
	} {
		if len(dropsLabels("State of the last run", expr)) == 0 {
			t.Errorf("%q passed", expr)
		}
	}
	if bad := dropsLabels("State of the last run", `max without (layer) (gpuwarden_run_complete) and ignoring (rule) gpuwarden_rule_partial`); bad != nil {
		t.Errorf("refused %v", bad)
	}
	if len(dropsLabels("Critical findings", `gpuwarden_findings and on (instance) gpuwarden_run_complete`)) == 0 {
		t.Error("a join on instance passed")
	}
}

func TestDashboardKeepsTargetLabels(t *testing.T) {
	d, _ := loadDashboard(t)
	titles := map[string]bool{}
	for _, p := range d.Panels {
		titles[p.Title] = true
		for _, q := range p.Targets {
			if bad := dropsLabels(p.Title, q.Expr); len(bad) != 0 {
				t.Errorf("%s: %v", p.Title, bad)
			}
			if strings.Contains(q.LegendFormat, "{{instance}}") &&
				(!strings.Contains(q.LegendFormat, "{{cluster}}") || !strings.Contains(q.LegendFormat, "{{namespace}}")) {
				t.Errorf("%s: two clusters with one instance name look the same: %q", p.Title, q.LegendFormat)
			}
		}
	}
	for _, title := range slices.Concat(perSource, deliberateOnAll) {
		if !titles[title] {
			t.Errorf("no panel %q", title)
		}
	}
}

// The queries are run by promtool over series with cluster and namespace
// labels. It is skipped without promtool.
func TestDashboardQueriesWithPromtool(t *testing.T) {
	promtool, err := exec.LookPath("promtool")
	if err != nil {
		t.Skip("needs promtool")
	}
	d, _ := loadDashboard(t)
	expr := func(title string) string {
		for _, p := range d.Panels {
			if p.Title == title {
				return strings.NewReplacer("$command", "anomaly", "$instance", ".*", "$stale_after", "10800").Replace(p.Targets[0].Expr)
			}
		}
		t.Fatalf("no panel %q", title)
		return ""
	}
	// Two clusters with one instance name. In a the input is old, in b it is
	// fresh and c, also fresh, has a partial rule.
	var series []map[string]string
	target := func(cluster string) string {
		return fmt.Sprintf(`command="anomaly",instance="i",job="j",namespace="n",cluster="%s"`, cluster)
	}
	add := func(metric, labels, values string) {
		series = append(series, map[string]string{"series": metric + "{" + labels + "}", "values": values})
	}
	for _, cluster := range []string{"a", "b", "c"} {
		add("gpuwarden_run_complete", target(cluster), "1x240")
		add("gpuwarden_last_run_timestamp_seconds", target(cluster), "14340x240")
		input := "14340x240"
		if cluster == "a" {
			input = "0x240"
		}
		add("gpuwarden_input_newest_timestamp_seconds", target(cluster)+`,layer="gpu"`, input)
	}
	add("gpuwarden_rule_partial", target("c")+`,rule="R1"`, "1x240")
	sample := func(labels string, value int) map[string]any {
		return map[string]any{"labels": "{" + labels + "}", "value": value}
	}
	check := func(expr string, want ...map[string]any) map[string]any {
		return map[string]any{"expr": expr, "eval_time": "4h", "exp_samples": want}
	}
	test := map[string]any{"tests": []any{map[string]any{
		"interval":     "1m",
		"input_series": series,
		"promql_expr_test": []any{
			check(expr("State of the last run"), sample(target("a"), 2), sample(target("b"), 3), sample(target("c"), 4)),
			check(expr("What was skipped"), sample(`cluster="c",instance="i",job="j",namespace="n",rule="R1",skipped="partial"`, 1)),
			check(expr("Age of the newest input record (anomaly and correlate)"),
				sample(`cluster="a",instance="i",job="j",layer="gpu",namespace="n"`, 14400),
				sample(`cluster="b",instance="i",job="j",layer="gpu",namespace="n"`, 60),
				sample(`cluster="c",instance="i",job="j",layer="gpu",namespace="n"`, 60)),
		},
	}}}
	data, err := json.Marshal(test) // JSON is valid YAML
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "dashboard.test.yaml")
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(promtool, "test", "rules", file).CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}
