// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package findingmetrics

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var at = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func sample() Run {
	return Run{
		Command: "scan", Time: at, Complete: true,
		Severities: []string{"critical", "high"},
		Evaluated:  []string{"GPW-002", "GPW-001"},
		Findings: []Finding{
			{Rule: "GPW-001", Severity: "critical", Namespace: "team-b"},
			{Rule: "GPW-001", Severity: "critical", Namespace: "team-a"},
			{Rule: "GPW-001", Severity: "critical", Namespace: "team-a"},
		},
		NotApplicable: []string{"GPW-025"},
	}
}

func TestRenderIsExactAndStable(t *testing.T) {
	want := `# HELP gpuwarden_findings Open findings of the last run.
# TYPE gpuwarden_findings gauge
gpuwarden_findings{command="scan",rule="GPW-001",severity="critical"} 3
gpuwarden_findings{command="scan",rule="GPW-001",severity="high"} 0
gpuwarden_findings{command="scan",rule="GPW-002",severity="critical"} 0
gpuwarden_findings{command="scan",rule="GPW-002",severity="high"} 0
# HELP gpuwarden_rule_not_applicable Rules that do not apply to the scanned platform.
# TYPE gpuwarden_rule_not_applicable gauge
gpuwarden_rule_not_applicable{command="scan",rule="GPW-025"} 1
# HELP gpuwarden_run_complete 1 when the last run read all its input, evaluated every rule that applies and judged every setting, else 0.
# TYPE gpuwarden_run_complete gauge
gpuwarden_run_complete{command="scan"} 1
# HELP gpuwarden_last_run_timestamp_seconds Unix time the last run wrote this file, whether or not it succeeded.
# TYPE gpuwarden_last_run_timestamp_seconds gauge
gpuwarden_last_run_timestamp_seconds{command="scan"} 1767323045
`
	r := sample()
	got := string(Render(r))
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	// Input order must not matter.
	r.Evaluated = []string{"GPW-001", "GPW-002"}
	r.Findings[0], r.Findings[2] = r.Findings[2], r.Findings[0]
	if again := string(Render(r)); again != got {
		t.Errorf("output changes with input order:\n%s", again)
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	r := Run{Command: "scan", Time: at, Findings: []Finding{{Rule: "a\"b\\c\nd\re\xff", Severity: "high"}}}
	got := string(Render(r))
	want := `rule="a\"b\\c\nd?e?",severity="high"} 1`
	if !strings.Contains(got, want) {
		t.Errorf("missing %s in:\n%s", want, got)
	}
}

func TestNamespaceLabelsAreOptIn(t *testing.T) {
	r := sample()
	if got := string(Render(r)); strings.Contains(got, "team-a") || strings.Contains(got, "namespace") {
		t.Errorf("namespace in default output:\n%s", got)
	}
	r.Namespaces = true
	r.Findings = append(r.Findings,
		Finding{Rule: "GPW-001", Severity: "critical", Namespace: ""},
		Finding{Rule: "GPW-001", Severity: "critical", Namespace: "user@example.com"})
	got := string(Render(r))
	for _, want := range []string{
		`gpuwarden_namespace_findings{command="scan",rule="GPW-001",severity="critical",tenant_namespace="team-a"} 2`,
		`tenant_namespace="team-b"} 1`,
		`tenant_namespace="_invalid"} 1`,
		`gpuwarden_findings{command="scan",rule="GPW-001",severity="critical"} 5`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "example.com") || strings.Contains(got, `tenant_namespace=""`) {
		t.Errorf("unexpected namespace value:\n%s", got)
	}
}

func count(out, prefix string) (n, sum int) {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix+"{") {
			var v int
			_, _ = fmt.Sscan(l[strings.LastIndexByte(l, ' ')+1:], &v)
			n++
			sum += v
		}
	}
	return n, sum
}

func TestSeriesAreBoundedAndTotalsKept(t *testing.T) {
	r := Run{Command: "scan", Time: at, Namespaces: true, Severities: []string{"critical", "high"}}
	for i := 0; i < 3*MaxSeries; i++ {
		id := fmt.Sprintf("X-%05d", i)
		sev := "high"
		if i == 3*MaxSeries-1 {
			sev = "critical"
		}
		r.Findings = append(r.Findings, Finding{Rule: id, Severity: sev, Namespace: fmt.Sprintf("ns-%d", i)})
		r.Evaluated = append(r.Evaluated, "E-"+id)
		r.NotEvaluated = append(r.NotEvaluated, id)
	}
	out := string(Render(r))
	for _, m := range []string{"gpuwarden_findings", "gpuwarden_namespace_findings"} {
		n, sum := count(out, m)
		if n > MaxSeries || sum != 3*MaxSeries {
			t.Errorf("%s: %d series, sum %d", m, n, sum)
		}
	}
	if n, _ := count(out, "gpuwarden_rule_not_evaluated"); n > MaxSeries {
		t.Errorf("%d rule series", n)
	}
	// A critical finding is never folded away behind lower severities.
	last := fmt.Sprintf(`gpuwarden_findings{command="scan",rule="X-%05d",severity="critical"} 1`, 3*MaxSeries-1)
	if !strings.Contains(out, last) {
		t.Error("the critical series was dropped")
	}
	if !strings.Contains(out, `rule="_other",severity="high"}`) || !strings.Contains(out, `tenant_namespace="_other"}`) {
		t.Error("no overflow series")
	}
}

func TestWriteFileReplacesAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.prom")
	if err := os.WriteFile(path, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A reader that has the old file open keeps reading the old content: the
	// new file is a rename, not a rewrite in place.
	old, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := WriteFile(path, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(old); string(b) != "old\n" {
		t.Errorf("old handle reads %q", b)
	}
	if b, _ := os.ReadFile(path); string(b) != "new\n" {
		t.Errorf("file holds %q", b)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o644 {
		t.Errorf("mode %v: the scrape user could not read it", st.Mode().Perm())
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("temporary files left: %v", es)
	}
}

func TestWriteFileFailureLeavesNoTemporaryFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "is-a-directory")
	if err := os.MkdirAll(filepath.Join(target, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(target, []byte("new\n")); err == nil {
		t.Fatal("no error")
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Errorf("temporary files left: %v", es)
	}
	if err := WriteFile(filepath.Join(dir, "missing", "scan.prom"), nil); err == nil {
		t.Error("no error for a missing folder")
	}
}

func TestHandlerServesOnlyTheMetrics(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.prom")
	h := Handler(path)
	get := func(method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, target, nil))
		return w
	}
	if w := get("GET", "/metrics"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("no file yet: %d", w.Code)
	}
	if err := WriteFile(path, Render(sample())); err != nil {
		t.Fatal(err)
	}
	w := get("GET", "/metrics")
	if w.Code != 200 || w.Body.String() != string(Render(sample())) || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") {
		t.Errorf("GET /metrics: %d %q %q", w.Code, w.Header().Get("Content-Type"), w.Body.String())
	}
	for _, p := range []string{"/", "/metrics/", "/scan.prom", "/debug/pprof/"} {
		if w := get("GET", p); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
	if w := get("POST", "/metrics"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", w.Code)
	}
	// A --file that points at something else must not publish it.
	if err := os.WriteFile(path, []byte("password: hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := get("GET", "/metrics"); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "hunter2") {
		t.Errorf("foreign file: %d %q", w.Code, w.Body.String())
	}
}

func TestInputTimesAreRendered(t *testing.T) {
	r := Run{Command: "correlate", Time: at, Inputs: []Input{{Layer: "network", Newest: at.Add(-time.Hour)}, {Layer: "gpu", Newest: at}, {Layer: "host"}}}
	got := string(Render(r))
	want := `# TYPE gpuwarden_input_newest_timestamp_seconds gauge
gpuwarden_input_newest_timestamp_seconds{command="correlate",layer="gpu"} 1767323045
gpuwarden_input_newest_timestamp_seconds{command="correlate",layer="network"} 1767319445
`
	if !strings.Contains(got, want) || strings.Contains(got, `layer="host"`) {
		t.Errorf("got:\n%s", got)
	}
}

func TestWriteFileRefusesWhatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	link := filepath.Join(dir, "scan.prom")
	if err := os.WriteFile(real, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{link, os.DevNull, dir} {
		if err := WriteFile(p, []byte("new\n")); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("%s: %v", p, err)
		}
	}
	if st, err := os.Lstat(link); err != nil || st.Mode()&os.ModeSymlink == 0 {
		t.Error("the symlink was replaced")
	}
	if b, _ := os.ReadFile(real); string(b) != "keep\n" {
		t.Errorf("target holds %q", b)
	}
}
