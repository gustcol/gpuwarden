// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
)

// writeScenarioFiles writes a synthetic recording the way tools/synth does
// and returns the three input paths. The labels are not written.
func writeScenarioFiles(t *testing.T, name string) (telem, sacct, flows string) {
	t.Helper()
	o, err := scenario.Generate(scenario.Options{Name: name, Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	telem, sacct, flows = filepath.Join(dir, "telemetry.jsonl"), filepath.Join(dir, "sacct.txt"), filepath.Join(dir, "flows.jsonl")
	var tb, fb strings.Builder
	for _, r := range o.Telemetry {
		b, _ := json.Marshal(r)
		tb.Write(append(b, '\n'))
	}
	for _, f := range o.Flows {
		b, _ := json.Marshal(f)
		fb.Write(append(b, '\n'))
	}
	for p, s := range map[string]string{telem: tb.String(), sacct: o.Sacct, flows: fb.String()} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return telem, sacct, flows
}

func correlateCode(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	return capture(t, func() int { return run(append([]string{"correlate"}, args...)) })
}

func TestCorrelateUsageErrors(t *testing.T) {
	telem, _, _ := writeScenarioFiles(t, "benign-idle")
	for _, args := range [][]string{
		{},
		{"--format", "json"},
		{"--telemetry", telem, "--format", "xml"},
		{"--telemetry", telem, "--fail-on", "critical"},
		{"--telemetry", telem, "--skew", "-5s"},
		{"--telemetry", telem, "--skew", "2h"},
		{"--telemetry", telem, "--min-rounds", "0"},
		{"--telemetry", telem, "--outflow-gib", "0"},
		{"--telemetry", telem, "--sacct-tz", "Not/AZone"},
		{"--telemetry", telem, "--no-such-flag"},
		{"--telemetry", telem, "stray"},
	} {
		if code, _, _ := correlateCode(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if code, out, _ := correlateCode(t, "-h"); code != 0 || !strings.Contains(out, "Exit codes:") {
		t.Errorf("-h: exit %d", code)
	}
}

func TestCorrelateExitCodes(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s3-obvious")
	all := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring"}

	// The recording has two Slurm nodes without a pod inventory, so XLR-005
	// cannot check them for silence. Unless the operator declares them, the
	// run is incomplete and says so.
	code, out, errOut := correlateCode(t, all...)
	if code != 3 || !strings.Contains(out, "[HIGH] XLR-001") || !strings.Contains(out, "pod=tenant-g/web-g") ||
		!strings.Contains(out, "XLR-005 DEGRADED") || !strings.Contains(out, "XLR-001 EVALUATED") {
		t.Errorf("all layers, no --fail-on: exit %d, stderr %q\n%s", code, errOut, out)
	}
	if code, _, _ = correlateCode(t, append(all, "--allow-skipped")...); code != 0 {
		t.Errorf("all layers, --allow-skipped: exit %d, want 0", code)
	}
	// Declared, the check is not applicable there, which is said apart from
	// what is missing, and the run is complete.
	all = append(all, "--slurm-nodes", "slurm-node-[0-1]")
	code, out, errOut = correlateCode(t, all...)
	if code != 0 || !strings.Contains(out, "XLR-005 EVALUATED") || !strings.Contains(out, "not applicable: the silence check") {
		t.Errorf("declared Slurm nodes: exit %d, stderr %q\n%s", code, errOut, out)
	}
	// Declaring only one of the two is not enough.
	if code, _, _ = correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-0"); code != 3 {
		t.Errorf("one of two declared: exit %d, want 3", code)
	}
	if code, _, _ = correlateCode(t, append(all, "--slurm-nodes", "a[1-[2]]")...); code != 2 {
		t.Errorf("bad node list: exit %d, want 2", code)
	}
	if code, _, _ = correlateCode(t, append(all, "--fail-on", "high")...); code != 1 {
		t.Errorf("--fail-on high: exit %d, want 1", code)
	}

	// Without flows two rules cannot run and two run degraded: exit 3, and
	// the text says which and why.
	code, out, errOut = correlateCode(t, "--telemetry", telem, "--sacct", sacct)
	if code != 3 || !strings.Contains(errOut, "--allow-skipped") {
		t.Errorf("no flows: exit %d, stderr %q", code, errOut)
	}
	for _, want := range []string{"XLR-003 NOT EVALUATED", "XLR-004 NOT EVALUATED", "network is absent", "XLR-002 DEGRADED", "XLR-001 EVALUATED"} {
		if !strings.Contains(out, want) {
			t.Errorf("no flows: text lacks %q", want)
		}
	}
	if code, _, _ = correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--allow-skipped"); code != 0 {
		t.Errorf("--allow-skipped: exit %d, want 0", code)
	}
	// A finding at --fail-on wins over incomplete, as in scan.
	if code, _, _ = correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--fail-on", "medium"); code != 1 {
		t.Errorf("finding and incomplete: exit %d, want 1", code)
	}
}

func TestCorrelateUnreadableAndEmptyInput(t *testing.T) {
	telem, sacct, _ := writeScenarioFiles(t, "benign-idle")
	dir := t.TempDir()
	bad := filepath.Join(dir, "flows.jsonl")
	if err := os.WriteFile(bad, []byte("{\"schemaVersion\":\"1\"}\nSECRET-TOKEN-VALUE\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonPath := filepath.Join(dir, "r.json")
	code, _, errOut := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--flows", bad, "--json", jsonPath)
	if code != 3 || !strings.Contains(errOut, "flows.jsonl: line 1") || strings.Contains(errOut, "SECRET") {
		t.Errorf("malformed flows: exit %d, stderr %q", code, errOut)
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Layers []struct{ Layer, Status, Reason string }
		Rules  []struct{ ID, Status, Reason string }
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Layers[2].Layer != "network" || rep.Layers[2].Status != "unreadable" || rep.Rules[2].Status != "not_evaluated" || strings.Contains(string(data), "SECRET") {
		t.Errorf("report: %+v", rep)
	}

	// A missing file is the same: not a usage error, and never a clean run.
	// The pod inventory keeps the scheduler layer usable, but an input that
	// was given and not read makes the run incomplete.
	sched := []string{"--telemetry", telem, "--sacct", filepath.Join(dir, "missing.txt")}
	code, out, errOut := correlateCode(t, sched...)
	if code != 3 || !strings.Contains(errOut, "missing.txt") || !strings.Contains(out, "scheduler  degraded") {
		t.Errorf("missing sacct with other scheduler data: exit %d, stderr %q\n%s", code, errOut, out)
	}
	if code, _, _ = correlateCode(t, append(sched, "--allow-skipped")...); code != 0 {
		t.Errorf("missing sacct, --allow-skipped: exit %d, want 0", code)
	}

	// Nothing to evaluate at all is exit 3 even with --allow-skipped.
	empty := filepath.Join(dir, "empty.jsonl")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = correlateCode(t, "--telemetry", empty, "--allow-skipped")
	if code != 3 || !strings.Contains(errOut, "no rule could be evaluated") || strings.Count(out, "NOT EVALUATED") != 6 {
		t.Errorf("empty telemetry: exit %d, stderr %q\n%s", code, errOut, out)
	}
	if code, _, _ = correlateCode(t, "--flows", filepath.Join(dir, "nope"), "--allow-skipped"); code != 3 {
		t.Errorf("only an unreadable file: exit %d, want 3", code)
	}
}

// Names in the input must not reach the terminal as control characters or
// as extra lines.
func TestCorrelateTextOutputEscapesInput(t *testing.T) {
	dir := t.TempDir()
	evil := `web\u001b[2J\n[HIGH] XLR-999 forged`
	var b strings.Builder
	for i := 0; i < 12; i++ {
		ts := fmt.Sprintf("2026-03-01T00:%02d:00Z", i)
		fmt.Fprintf(&b, `{"schemaVersion":"1","type":"pod","source":"kube","time":"%s","node":"n1","namespace":"team-a","pod":"%s","gpuRequest":0}`+"\n", ts, evil)
		fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":"%s","node":"n1","namespace":"team-a","pod":"%s","gpu":"0","gpuUtilPercent":50}`+"\n", ts, evil)
		fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"%s","node":"n1","namespace":"team-a","pod":"%s","pid":7,"devices":["/dev/nvidia0"],"comm":"x\u001b]0;owned\u0007"}`+"\n", ts, evil)
	}
	telem := filepath.Join(dir, "evil\x1b[31m.jsonl")
	if err := os.WriteFile(telem, []byte(b.String()), 0o600); err != nil {
		t.Skip("cannot create a file with an escape in its name:", err)
	}
	code, out, errOut := correlateCode(t, "--telemetry", telem, "--allow-skipped")
	if code != 0 || !strings.Contains(out, "[HIGH] XLR-001") {
		t.Fatalf("exit %d, stderr %q\n%s", code, errOut, out)
	}
	if strings.ContainsAny(out+errOut, "\x1b\x07") {
		t.Error("an escape sequence from the input reached the output")
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "[HIGH] XLR-999") {
			t.Errorf("forged line in the output: %q", line)
		}
	}
	// JSON output escapes them the JSON way and stays one valid document.
	code, out, _ = correlateCode(t, "--telemetry", telem, "--allow-skipped", "--format", "json")
	var doc map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &doc) != nil || strings.ContainsAny(out, "\x1b\x07") {
		t.Errorf("json output: exit %d", code)
	}
}

// validateSchema checks v against the subset of JSON Schema the correlate
// and flow schemas use: $ref into $defs, type, properties, required, items,
// enum, const, minimum, maximum and additionalProperties: false.
func validateSchema(root, s map[string]any, v any, path string) []string {
	if ref, ok := s["$ref"].(string); ok {
		s = root["$defs"].(map[string]any)[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
	}
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, path+": "+fmt.Sprintf(f, a...)) }
	if c, ok := s["const"]; ok && c != v {
		bad("want %v, got %v", c, v)
	}
	if e, ok := s["enum"].([]any); ok {
		found := false
		for _, x := range e {
			found = found || x == v
		}
		if !found {
			bad("%v is not in the enum", v)
		}
	}
	typ, _ := s["type"].(string)
	switch x := v.(type) {
	case map[string]any:
		if typ != "" && typ != "object" {
			bad("want %s, got an object", typ)
		}
		props, _ := s["properties"].(map[string]any)
		for _, r := range asList(s["required"]) {
			if _, ok := x[r.(string)]; !ok {
				bad("required field %q is missing", r)
			}
		}
		for k, val := range x {
			p, ok := props[k].(map[string]any)
			if !ok {
				if s["additionalProperties"] == false {
					bad("field %q is not in the schema", k)
				}
				continue
			}
			errs = append(errs, validateSchema(root, p, val, path+"."+k)...)
		}
	case []any:
		if typ != "array" {
			bad("want %s, got an array", typ)
		}
		if items, ok := s["items"].(map[string]any); ok {
			for i, val := range x {
				errs = append(errs, validateSchema(root, items, val, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	case string:
		if typ != "" && typ != "string" {
			bad("want %s, got a string", typ)
		}
	case float64:
		if typ != "number" && typ != "integer" && typ != "" {
			bad("want %s, got a number", typ)
		}
		if typ == "integer" && x != float64(int64(x)) {
			bad("want an integer, got %v", x)
		}
		if m, ok := s["minimum"].(float64); ok && x < m {
			bad("%v is below the minimum %v", x, m)
		}
		if m, ok := s["maximum"].(float64); ok && x > m {
			bad("%v is above the maximum %v", x, m)
		}
	case bool:
		if typ != "boolean" {
			bad("want %s, got a boolean", typ)
		}
	}
	return errs
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func loadSchema(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", name))
	if err != nil {
		t.Fatal(err)
	}
	var s map[string]any
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return s
}

// The JSON report and the flow records must match the published schemas,
// with and without findings and with layers missing.
func TestCorrelateOutputMatchesSchemas(t *testing.T) {
	schema := loadSchema(t, "correlate.schema.json")
	seen := map[string]bool{}
	for _, name := range []string{"s2-obvious", "s3-slow", "s4-obvious", "s5-obvious", "s7-obvious", "s7-falsify"} {
		telem, sacct, flows := writeScenarioFiles(t, name)
		for _, args := range [][]string{
			{"--telemetry", telem, "--sacct", sacct, "--flows", flows},
			{"--telemetry", telem},
			{"--flows", flows, "--sacct", filepath.Join(t.TempDir(), "missing")},
		} {
			_, out, _ := correlateCode(t, append(args, "--format", "json")...)
			var doc map[string]any
			if err := json.Unmarshal([]byte(out), &doc); err != nil {
				t.Fatalf("%s %v: %v", name, args, err)
			}
			for _, e := range validateSchema(schema, schema, doc, "report") {
				t.Errorf("%s %v: %s", name, args, e)
			}
			for _, f := range asList(doc["findings"]) {
				seen[f.(map[string]any)["id"].(string)] = true
			}
		}
		if name == "s5-obvious" {
			fschema := loadSchema(t, "flows.schema.json")
			data, _ := os.ReadFile(flows)
			for i, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var rec map[string]any
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatal(err)
				}
				if errs := validateSchema(fschema, fschema, rec, fmt.Sprintf("flow %d", i+1)); len(errs) > 0 {
					t.Fatalf("%v", errs)
				}
			}
		}
	}
	for _, id := range []string{"XLR-001", "XLR-002", "XLR-003", "XLR-004", "XLR-005"} {
		if !seen[id] {
			t.Errorf("no %s finding was checked against the schema", id)
		}
	}
}

// The example in docs/correlate-schema.md must match the schema too.
func TestCorrelateSchemaDocExample(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "correlate-schema.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "```json\n")
	example, _, ok2 := strings.Cut(rest, "```")
	var doc map[string]any
	if !ok || !ok2 || json.Unmarshal([]byte(example), &doc) != nil {
		t.Fatal("no JSON example in docs/correlate-schema.md")
	}
	schema := loadSchema(t, "correlate.schema.json")
	for _, e := range validateSchema(schema, schema, doc, "example") {
		t.Error(e)
	}
}

// A repeated input flag adds a file. It must not replace the one before.
func TestCorrelateRepeatedInputFlags(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s4-obvious")
	dir := t.TempDir()
	other := filepath.Join(dir, "other-flows.jsonl")
	line := `{"schemaVersion":"1","type":"flow","time":"2026-03-02T06:00:00Z","node":"gpu-node-0","peerScope":"external","bytesOut":1,"bytesIn":1}` + "\n"
	if err := os.WriteFile(other, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	sacct2 := filepath.Join(dir, "sacct2.txt")
	if err := os.WriteFile(sacct2, []byte("JobID|State|Start|End|NodeList\n9|RUNNING|2026-03-02T06:00:00|Unknown|extra-node\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The small file last: before the fix it replaced the real one and the
	// 30 GiB transfer went unseen.
	code, out, errOut := correlateCode(t, "--telemetry", telem, "--sacct", sacct, "--sacct", sacct2, "--flows", flows, "--flows", other,
		"--platform-tenants", "monitoring", "--fail-on", "high", "--format", "json")
	var rep struct {
		Layers []struct {
			Layer   string
			Records int
		}
		Findings []struct{ ID string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("exit %d, stderr %q: %v", code, errOut, err)
	}
	found := false
	for _, f := range rep.Findings {
		found = found || f.ID == "XLR-003"
	}
	if code != 1 || !found {
		t.Errorf("exit %d, XLR-003 found: %v", code, found)
	}
	data, _ := os.ReadFile(flows)
	if want := strings.Count(string(data), "\n") + 1; rep.Layers[2].Records != want {
		t.Errorf("network records %d, want %d from both files", rep.Layers[2].Records, want)
	}
}

// Text output shows what the layers left out.
func TestCorrelateReportsSkippedRowsAndCutValues(t *testing.T) {
	telem, _, flows := writeScenarioFiles(t, "benign-idle")
	dir := t.TempDir()
	sacct := filepath.Join(dir, "sacct.txt")
	rows := "JobID|JobName|State|Start|End|NodeList\n1|a|b|RUNNING|2026-03-02T06:00:00|Unknown|slurm-node-0\n2|ok|RUNNING|2026-03-02T06:00:00|Unknown|slurm-node-1\n"
	if err := os.WriteFile(sacct, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	long := filepath.Join(dir, "long.jsonl")
	rec := `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-02T06:00:00Z","node":"gpu-node-1","pid":1,"devices":["/dev/nvidia0"],"comm":"` + strings.Repeat("c", 9000) + `"}` + "\n"
	if err := os.WriteFile(long, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := correlateCode(t, "--telemetry", telem, "--telemetry", long, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring")
	if code != 3 {
		t.Errorf("exit %d, want 3", code)
	}
	for _, want := range []string{"scheduler  degraded", "1 row(s) of the sacct output", "sacct.txt:2", "1 record(s) had a comm, exe or device path longer than 4096 bytes"} {
		if !strings.Contains(out, want) {
			t.Errorf("text lacks %q", want)
		}
	}
	if strings.Contains(out, strings.Repeat("c", 5000)) {
		t.Error("the over-long value was printed in full")
	}
}

func TestCorrelateSlurmMetricsFlag(t *testing.T) {
	data := filepath.Join("..", "..", "pkg", "correlate", "testdata", "slurm-metrics-26.11.1")
	if code, _, stderr := correlateCode(t, "--slurm-metrics", data+".txt", "--flows", "x"); code != 2 || !strings.Contains(stderr, "needs --sacct") {
		t.Errorf("without --sacct: %d %s", code, stderr)
	}
	// An export with the header of the hour, but no job of account blue.
	raw, err := os.ReadFile(data + "-sacct.txt")
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, l := range strings.Split(string(raw), "\n") {
		if !strings.Contains(l, "|blue|") {
			keep = append(keep, l)
		}
	}
	sacct := filepath.Join(t.TempDir(), "sacct.txt")
	if err := os.WriteFile(sacct, []byte(strings.Join(keep, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := correlateCode(t, "--sacct", sacct, "--sacct-span", "2026-12-24T11:45:00/2026-12-24T12:46:00",
		"--slurm-metrics", data+".txt", "--format", "json")
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v %d %s", err, code, stderr)
	}
	schema := loadSchema(t, "correlate.schema.json")
	for _, e := range validateSchema(schema, schema, doc, "report") {
		t.Error(e)
	}
	if code != 3 || !strings.Contains(out, "slurmctld counted more running jobs") {
		t.Errorf("%d %s", code, out)
	}
}

// No heartbeat at all is an older agent and keeps exit 0. A node without
// heartbeats next to one with them is a gap and exit 3.
func TestCorrelateHeartbeatExit(t *testing.T) {
	rec := func(node string, minute int, rest string) string {
		return fmt.Sprintf(`{"schemaVersion":"1","time":"2026-03-01T12:%02d:00Z","node":%q,%s}`+"\n", minute, node, rest)
	}
	const who = `"namespace":"t","pod":"p","podUid":"u",`
	var old, beats, flows, once, ordinary strings.Builder
	for i := range 20 {
		for _, node := range []string{"n1", "n2"} {
			old.WriteString(rec(node, i, `"type":"pod","source":"kube",`+who+`"gpuRequest":1`))
			old.WriteString(rec(node, i, `"type":"gpu_usage","source":"dcgm",`+who+`"gpu":"0","gpuUtilPercent":50`))
			old.WriteString(rec(node, i, `"type":"gpu_process","source":"proc",`+who+`"pid":7,"devices":["/dev/nvidia0"]`))
			flows.WriteString(rec(node, i, `"type":"flow","namespace":"t","pod":"p","peer":"192.0.2.9","peerScope":"external","bytesOut":1,"bytesIn":1,"durationSeconds":60,"sampling":1`))
		}
		for _, node := range []string{"n1", "n2"} {
			// A timer that runs --once.
			once.WriteString(rec(node, i, fmt.Sprintf(`"type":"heartbeat","source":"agent","heartbeat":{"seq":1,"runId":"%s-%d","intervalSeconds":60,"once":true,"sources":{"kube":"ok","dcgm":"ok","proc":"ok"}}`, node, i)))
			// An exporter without utilization, and one failed scrape.
			dcgm := "partial"
			if i == 7 {
				dcgm = "error"
			}
			ordinary.WriteString(rec(node, i, fmt.Sprintf(`"type":"heartbeat","source":"agent","heartbeat":{"seq":%d,"runId":"%s","intervalSeconds":60,"sources":{"kube":"ok","dcgm":"%s","proc":"ok"}}`, i+1, node, dcgm)))
		}
		beats.WriteString(rec("n1", i, fmt.Sprintf(`"type":"heartbeat","source":"agent","heartbeat":{"seq":%d,"runId":"r","intervalSeconds":60,"sources":{"kube":"ok","dcgm":"ok","proc":"ok"}}`, i+1)))
	}
	write := func(name, data string) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	flowPath := write("flows.jsonl", flows.String())
	for _, c := range []struct {
		name, data string
		code       int
		want       string
	}{
		{"old", old.String(), 0, "XLR-040 NOT EVALUATED"},
		{"mixed", old.String() + beats.String(), 3, "have no heartbeat while others do (n2)"},
		{"once", old.String() + once.String(), 0, "not watched"},
		{"ordinary", old.String() + ordinary.String(), 0, "say that the dcgm source on n1 failed or was read in part"},
	} {
		code, out, errOut := correlateCode(t, "--telemetry", write(c.name+".jsonl", c.data), "--flows", flowPath)
		if code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%s: exit %d, stderr %q\n%s", c.name, code, errOut, out)
		}
	}
}

// One ordinary week: the agents are upgraded one node after the other, one
// node reboots, and a node is added. All of it ends in exit 0.
func TestCorrelateHeartbeatOrdinaryWeek(t *testing.T) {
	const step = 5 * time.Minute
	const ticks = 7 * 24 * 12
	start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	var telem, flows strings.Builder
	for _, node := range []string{"n1", "n2", "n3"} {
		var seq int
		run, boot, version := 1, 1, "v1"
		for i := range ticks {
			switch {
			case node == "n3" && i >= 990 && i < 1000: // its pods have traffic before the agent starts
				fmt.Fprintf(&flows, `{"schemaVersion":"1","time":%q,"node":"n3","type":"flow","namespace":"t","pod":"p-n3","peer":"192.0.2.9","peerScope":"external","bytesOut":1,"bytesIn":1,"durationSeconds":60,"sampling":1}`+"\n", start.Add(time.Duration(i)*step).Format(time.RFC3339))
				continue
			case node == "n3" && i < 1000: // not there yet
				continue
			case node == "n2" && i >= 700 && i < 704: // reboots, 25 minutes without a heartbeat
				if i == 700 {
					run, boot, seq = run+1, boot+1, 0
				}
				continue
			case i == 500 && node == "n1" || i == 502 && node == "n2": // rolling update
				run, seq, version = run+1, 0, "v2"
			}
			seq++
			rec := func(to *strings.Builder, rest string) {
				fmt.Fprintf(to, `{"schemaVersion":"1","time":%q,"node":%q,%s}`+"\n", start.Add(time.Duration(i)*step).Format(time.RFC3339), node, rest)
			}
			who := fmt.Sprintf(`"namespace":"t","pod":"p-%s","podUid":"u-%s",`, node, node)
			rec(&telem, `"type":"pod","source":"kube",`+who+`"gpuRequest":1`)
			rec(&telem, `"type":"gpu_usage","source":"dcgm",`+who+`"gpu":"0","gpuUtilPercent":50`)
			rec(&telem, `"type":"gpu_process","source":"proc",`+who+`"pid":7,"devices":["/dev/nvidia0"]`)
			rec(&telem, fmt.Sprintf(`"type":"heartbeat","source":"agent","heartbeat":{"seq":%d,"runId":"%s-%d","bootId":"%s-%d","agentVersion":%q,"configHash":%q,"intervalSeconds":300,"sources":{"kube":"ok","dcgm":"ok","proc":"ok"}}`,
				seq, node, run, node, boot, version, "hash-"+version))
			rec(&flows, fmt.Sprintf(`"type":"flow","namespace":"t","pod":"p-%s","peer":"192.0.2.9","peerScope":"external","bytesOut":1,"bytesIn":1,"durationSeconds":60,"sampling":1`, node))
		}
	}
	dir := t.TempDir()
	for name, data := range map[string]string{"t.jsonl": telem.String(), "f.jsonl": flows.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := correlateCode(t, "--telemetry", filepath.Join(dir, "t.jsonl"), "--flows", filepath.Join(dir, "f.jsonl"))
	for _, want := range []string{"XLR-040 EVALUATED", "n3 first seen at", "it has flow records from", "came back with a new boot id", "the version went from v1 to v2"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if code != 0 {
		t.Errorf("exit %d, stderr %q\n%.4000s", code, errOut, out)
	}
}

// Two container nodes on one machine, as in kind, report one boot id.
func TestCorrelateHeartbeatOneMachine(t *testing.T) {
	var b strings.Builder
	for i := range 20 {
		for _, node := range []string{"kind-worker", "kind-worker2"} {
			fmt.Fprintf(&b, `{"schemaVersion":"1","time":"2026-03-01T12:%02d:00Z","node":%q,"type":"heartbeat","source":"agent","heartbeat":{"seq":%d,"runId":%q,"bootId":"same","intervalSeconds":60,"sources":{"kube":"ok","dcgm":"ok","proc":"ok"}}}`+"\n",
				i, node, i+1, node)
		}
	}
	path := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := correlateCode(t, "--telemetry", path, "--allow-skipped")
	if code != 0 || !strings.Contains(out, "run on one machine") || !strings.Contains(out, "XLR-040 EVALUATED") {
		t.Errorf("exit %d, stderr %q\n%.4000s", code, errOut, out)
	}
}
