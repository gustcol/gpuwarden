// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package send

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

var runAt = time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)

// hostile is a name that tries to close a JSON string, start a new line and
// write another field.
const hostile = "pod\"}]\n{\"alertname\":\"x\"}\u2028\x1b[2J"

func scanFile(t testing.TB, skip bool) []byte {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	in := report.Input{Version: "1.2.3", SourceType: "dir", SourceLoc: "d", Rules: rs, Resources: 2,
		Platform: rules.PlatformKubernetes, Started: runAt, Finished: runAt,
		Findings: []rules.Finding{
			{RuleID: "GPW-001", Severity: "medium", Title: "Host namespaces", Kind: "Pod", APIVersion: "v1",
				Namespace: "tenant-a", Name: "one", Message: "pod shares the host IPC namespace", Remediation: "turn it off"},
			{RuleID: "GPW-002", Severity: "critical", Title: "Privileged", Kind: "Pod", APIVersion: "v1",
				Namespace: "tenant-b", Name: hostile, Message: "privileged " + hostile},
		}}
	if skip {
		in.SkippedInputs = []report.SkippedInput{{Path: "a.yaml", Reason: "not YAML"}}
	}
	data, err := ocsf.Scan(report.Build(in), "")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func read(t testing.TB, data []byte) Report {
	t.Helper()
	r, err := Read(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReadScan(t *testing.T) {
	r := read(t, scanFile(t, false))
	if r.Command != "scan" || r.Version != "1.2.3" || r.Findings != 2 || r.NotJudged != 0 || !r.Complete() {
		t.Fatalf("%+v complete=%t", r, r.Complete())
	}
	// The most severe first, and no record of a passed rule.
	if r.Events[0].fields().ruleID() != "GPW-002" || r.Events[1].fields().ruleID() != "GPW-001" || len(r.Events) != 3 || r.Events[2].Kind != KindRun {
		t.Fatalf("%d events, first %s", len(r.Events), r.Events[0].fields().ruleID())
	}
	if r = read(t, scanFile(t, true)); r.Complete() || r.NotJudged == 0 || !r.Whole() {
		t.Fatalf("a skipped input: complete=%t notJudged=%d", r.Complete(), r.NotJudged)
	}
}

func TestReadCutDamagedAndForeign(t *testing.T) {
	data := scanFile(t, false)
	lines := strings.SplitAfter(strings.TrimSuffix(string(data), "\n"), "\n")
	withoutRun := strings.Join(lines[:len(lines)-1], "")
	if r := read(t, []byte(withoutRun)); r.Ran || r.Complete() || r.Findings != 2 {
		t.Errorf("without the last line: %t %t %d", r.Ran, r.Complete(), r.Findings)
	}
	if r := read(t, data[:len(data)-20]); r.Damaged != 1 || r.Complete() || r.Findings != 2 {
		t.Errorf("cut in the last line: damaged=%d complete=%t", r.Damaged, r.Complete())
	}
	for name, bad := range map[string]string{
		"empty": "", "text": "hello\n", "other JSON": `{"token":"x"}` + "\n",
		"ours then other": string(data) + `{"a":1}` + "\n",
		"long line":       strings.Repeat("a", maxLine+1),
	} {
		if _, err := Read(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadAnomalyAndCorrelate(t *testing.T) {
	run := ocsf.Run{Version: "1", At: runAt}
	data, err := ocsf.Anomaly([]anomaly.Finding{{ID: "ANM-001", Severity: anomaly.High, Node: "n1", Namespace: "a", Pod: "p",
		Reason: "why", FirstSeen: runAt, LastSeen: runAt, Count: 1}},
		anomaly.Coverage{Evaluated: []string{"ANM-001"}, NotEvaluated: []string{"ANM-008"}}, nil, nil, run)
	if err != nil {
		t.Fatal(err)
	}
	if r := read(t, data); r.Command != "anomaly" || r.Findings != 1 || r.NotJudged != 1 || !r.Complete() || r.Events[0].fields().namespace() != "a" {
		t.Errorf("anomaly: %+v", r)
	}
	data, err = ocsf.Correlate(correlate.Report{
		Findings: []correlate.Finding{{ID: "XLR-001", Severity: anomaly.High, Entities: correlate.Entities{Node: "n1"},
			Evidence: []correlate.Evidence{{Layer: "gpu", Reason: "seen", Records: 3, Refs: []string{"f:1"}}}, DetectableAt: runAt}},
		Rules: []correlate.RuleStatus{{ID: "XLR-001", Status: correlate.StatusEvaluated}},
	}, run)
	if err != nil {
		t.Fatal(err)
	}
	r := read(t, data)
	if r.Command != "correlate" || r.Findings != 1 || r.NotJudged != 6 || !r.Complete() { // XLR-006 has no lists, XLR-007 and XLR-030 no events and XLR-020 to XLR-022 no RDMA records, which is no gap for the exit code
		t.Fatalf("correlate: %+v", r)
	}
	// The rules that had no input raise no alert: only the finding does.
	var alerts []alert
	if got := bodies(t, alertmanagerRequests(r, Meta{Now: runAt}, time.Hour)); len(got) != 1 || json.Unmarshal(got[0], &alerts) != nil ||
		len(alerts) != 1 || alerts[0].Labels["alertname"] != AlertFinding {
		t.Errorf("alerts %q", got)
	}
	data, err = ocsf.Correlate(correlate.Report{Rules: []correlate.RuleStatus{{ID: "XLR-001", Status: correlate.StatusEvaluated}}}, run)
	if err != nil {
		t.Fatal(err)
	}
	if quiet := read(t, data); quiet.NotJudged != 6 || len(bodies(t, alertmanagerRequests(quiet, Meta{Now: runAt}, time.Hour))) != 0 {
		t.Errorf("a complete run without findings: %+v", quiet)
	}
	body := string(bodies(t, otlpRequests(r, Meta{Now: runAt}))[0])
	for _, want := range []string{"gpuwarden.evidences", `{"key":"records","value":{"intValue":"3"}}`, `{"stringValue":"f:1"}`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s in %s", want, body)
		}
	}
}

func bodies(t testing.TB, reqs requests) (out [][]byte) {
	t.Helper()
	for i := range reqs.total {
		b, _, err := reqs.body(i)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// sink is a server that keeps what it gets and answers from a script.
type sink struct {
	mu      sync.Mutex
	bodies  []string
	headers []http.Header
	paths   []string
	calls   atomic.Int32
	answer  func(n int, w http.ResponseWriter)
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.bodies, s.headers, s.paths = append(s.bodies, string(data)), append(s.headers, r.Header), append(s.paths, r.URL.Path)
	s.mu.Unlock()
	n := int(s.calls.Add(1))
	if s.answer != nil {
		s.answer(n, w)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

func newClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(nil, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Backoff = time.Millisecond
	return c
}

func deliver(t *testing.T, kind, url, token string, r Report) (Result, error) {
	t.Helper()
	target, err := NewTarget(kind, url, token, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return newClient(t).Send(ctx, target, r, Meta{Cluster: "c1", Now: runAt}, time.Hour)
}

func TestOTLPEncoding(t *testing.T) {
	s := &sink{}
	srv := httptest.NewServer(s)
	defer srv.Close()
	res, err := deliver(t, OTLP, srv.URL, "s3cret", read(t, scanFile(t, false)))
	if err != nil || res.Sent != 3 || res.Requests != 1 {
		t.Fatal(res, err)
	}
	if s.paths[0] != "/v1/logs" || s.headers[0].Get("Content-Type") != "application/json" || s.headers[0].Get("Authorization") != "Bearer s3cret" {
		t.Errorf("%s %v", s.paths[0], s.headers[0])
	}
	var body struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					TimeUnixNano   string
					SeverityNumber int
					SeverityText   string
					Body           struct{ StringValue string }
					Attributes     []struct {
						Key   string
						Value map[string]any
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(s.bodies[0]), &body); err != nil {
		t.Fatal(err)
	}
	records := body.ResourceLogs[0].ScopeLogs[0].LogRecords
	if len(records) != 3 {
		t.Fatalf("%d records", len(records))
	}
	first := records[0]
	attr := map[string]any{}
	for _, a := range first.Attributes {
		if _, twice := attr[a.Key]; twice {
			t.Errorf("attribute %s twice", a.Key)
		}
		attr[a.Key] = a.Value["stringValue"]
	}
	if first.SeverityNumber != 21 || first.SeverityText != "critical" || first.TimeUnixNano != "1790856000000000000" ||
		attr["gpuwarden.rule.id"] != "GPW-002" || !strings.HasPrefix(attr["gpuwarden.fingerprint"].(string), "v1:") ||
		records[1].SeverityNumber != 13 || strings.ContainsAny(first.Body.StringValue, "\n\x1b\u2028") {
		t.Errorf("%+v %v", first, attr)
	}
}

func TestOTLPPartialSuccessAndWrongServer(t *testing.T) {
	for _, tc := range []struct {
		name, kind, body string
		rejected         int
		fails            bool
		warning          string
	}{
		{"rejected as text", "application/json", `{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"bad s3cret\nline"}}`, 2, true, ""},
		{"rejected as number", "application/json", `{"partialSuccess":{"rejectedLogRecords":1}}`, 1, true, ""},
		{"warning only", "application/json", `{"partialSuccess":{"errorMessage":"slow down"}}`, 0, false, "slow down"},
		{"login page", "text/html", `<html>sign in</html>`, 0, true, ""},
		{"not JSON", "application/json", `ok`, 0, true, ""},
	} {
		s := &sink{answer: func(_ int, w http.ResponseWriter) {
			w.Header().Set("Content-Type", tc.kind)
			_, _ = w.Write([]byte(tc.body))
		}}
		srv := httptest.NewServer(s)
		res, err := deliver(t, OTLP, srv.URL, "s3cret", read(t, scanFile(t, false)))
		srv.Close()
		if (err != nil) != tc.fails || res.Rejected != tc.rejected || res.Warning != tc.warning || s.calls.Load() != 1 {
			t.Errorf("%s: %+v %v, %d calls", tc.name, res, err, s.calls.Load())
		}
		if err != nil && (strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "\n")) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// A collector can answer with any 64-bit number. No more is rejected than was
// sent, and nothing counts as delivered.
func TestOTLPRejectsMoreThanWasSent(t *testing.T) {
	for _, n := range []string{"4294967296", "9223372036854775807"} {
		s := &sink{answer: func(_ int, w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"` + n + `"}}`))
		}}
		srv := httptest.NewServer(s)
		res, err := deliver(t, OTLP, srv.URL, "", read(t, scanFile(t, false)))
		srv.Close()
		if err == nil || res.Sent != 0 || res.Rejected <= 0 || res.Rejected > 1000 {
			t.Errorf("%s rejected: %+v %v", n, res, err)
		}
	}
}

func TestRetries(t *testing.T) {
	r := read(t, scanFile(t, false))
	for _, tc := range []struct {
		name  string
		codes []int
		after string
		calls int
		fails bool
	}{
		{"503 then accepted", []int{503, 429, 200}, "0", 3, false},
		{"always 502", []int{502}, "", attempts, true},
		{"400 is final", []int{400}, "", 1, true},
		{"500 is final", []int{500}, "", 1, true},
		{"401 is final", []int{401}, "", 1, true},
		{"asked to wait an hour", []int{429}, "3600", 1, true},
		{"redirect", []int{307}, "", 1, true},
	} {
		s := &sink{answer: func(n int, w http.ResponseWriter) {
			code := tc.codes[min(n, len(tc.codes))-1]
			w.Header().Set("Retry-After", tc.after)
			w.Header().Set("Location", "http://192.0.2.1/")
			w.WriteHeader(code)
			_, _ = w.Write([]byte("you sent Bearer s3cret"))
		}}
		srv := httptest.NewServer(s)
		_, err := deliver(t, Webhook, srv.URL+"/hook/pathsecret?k=querysecret", "s3cret", r)
		srv.Close()
		if (err != nil) != tc.fails || int(s.calls.Load()) != tc.calls {
			t.Errorf("%s: %v after %d calls", tc.name, err, s.calls.Load())
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestRetryAfterIsKept(t *testing.T) {
	s := &sink{answer: func(n int, w http.ResponseWriter) {
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(503)
		}
	}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	start := time.Now()
	if _, err := deliver(t, Webhook, srv.URL, "", read(t, scanFile(t, false))); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < time.Second {
		t.Errorf("sent again after %s", d)
	}
	if d, ok := retryAfter(runAt.Add(30*time.Second).Format(http.TimeFormat), runAt); !ok || d != 30*time.Second {
		t.Error("date form", d, ok)
	}
}

func TestNetworkErrorsNameNoPathOrToken(t *testing.T) {
	srv := httptest.NewServer(&sink{})
	url := srv.URL
	srv.Close() // nothing listens now
	_, err := deliver(t, Webhook, url+"/pathsecret?k=querysecret", "s3cret", read(t, scanFile(t, false)))
	if err == nil || strings.Contains(err.Error(), "secret") || !strings.Contains(err.Error(), "4 attempts") {
		t.Error(err)
	}
}

func TestTLS(t *testing.T) {
	s := &sink{}
	srv := httptest.NewTLSServer(s)
	defer srv.Close()
	r := read(t, scanFile(t, false))
	target, err := NewTarget(Webhook, srv.URL, "s3cret", false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := newClient(t).Send(ctx, target, r, Meta{Now: runAt}, time.Hour); err == nil || strings.Contains(err.Error(), "attempts") || s.calls.Load() != 0 {
		t.Fatalf("an unknown certificate: %v", err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	c, err := NewClient(ca, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Send(ctx, target, r, Meta{Now: runAt}, time.Hour); err != nil || s.calls.Load() != 1 {
		t.Fatal(err)
	}
	if _, err := NewClient([]byte("not a certificate"), time.Second); err == nil {
		t.Error("a CA file without a certificate was accepted")
	}
}

func TestNewTargetRefuses(t *testing.T) {
	for _, tc := range []struct {
		url, token string
		insecure   bool
		ok         bool
	}{
		{"https://example.com", "", false, true},
		{"http://127.0.0.1:4318", "", false, true},
		{"http://[::1]:4318", "", false, true},
		{"http://localhost:4318", "", false, true},
		{"http://example.com", "", false, false},
		{"http://127.0.0.1.example.com", "", false, false},
		{"http://localhost.example.com", "", false, false},
		{"http://example.com", "", true, true},
		{"ftp://example.com", "", true, false},
		{"example.com:4318", "", true, false},
		{"https://user:pw@example.com", "", false, false},
		{"https://example.com/#x", "", false, false},
		{"https://:443", "", false, false},
		{"https://example.com/%zz-secret", "", false, false},
		{"https://example.com", "a b", false, false},
		{"https://example.com", "a\r\nX-Other: 1", false, false},
	} {
		_, err := NewTarget(Webhook, tc.url, tc.token, tc.insecure)
		if (err == nil) != tc.ok {
			t.Errorf("%q %q: %v", tc.url, tc.token, err)
		}
		if err != nil && (strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "pw")) {
			t.Errorf("%q: %v", tc.url, err)
		}
	}
	for kind, want := range map[string]string{OTLP: "/custom", Alertmanager: "/custom/api/v2/alerts", Webhook: "/custom"} {
		if target, err := NewTarget(kind, "https://example.com/custom", "", false); err != nil || target.url.Path != want {
			t.Errorf("%s: %v %v", kind, target.url, err)
		}
	}
}

func TestWebhookBody(t *testing.T) {
	s := &sink{}
	srv := httptest.NewServer(s)
	defer srv.Close()
	file := scanFile(t, true)
	if _, err := deliver(t, Webhook, srv.URL, "", read(t, file)); err != nil {
		t.Fatal(err)
	}
	var b webhookBody
	if err := json.Unmarshal([]byte(s.bodies[0]), &b); err != nil {
		t.Fatal(err)
	}
	if b.SchemaVersion != "1" || b.Command != "scan" || b.Cluster != "c1" || b.Report.Complete || b.Report.Findings != 2 ||
		b.Report.NotJudged == 0 || len(b.Findings) != 2 || len(b.NotJudged) != b.Report.NotJudged || b.Part != 1 || b.Parts != 1 {
		t.Errorf("%+v", b.Report)
	}
	if _, ok := s.headers[0]["Authorization"]; ok {
		t.Error("an Authorization header without a token")
	}
}

func TestAlertmanagerAlerts(t *testing.T) {
	s := &sink{answer: func(int, http.ResponseWriter) {}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	res, err := deliver(t, Alertmanager, srv.URL, "", read(t, scanFile(t, true)))
	if err != nil || res.Sent != 3 || s.paths[0] != "/api/v2/alerts" {
		t.Fatal(res, err, s.paths)
	}
	var got []alert
	if err := json.Unmarshal([]byte(s.bodies[0]), &got); err != nil {
		t.Fatal(err)
	}
	if got[0].Labels["alertname"] != AlertIncomplete || got[1].Labels["alertname"] != AlertFinding ||
		got[1].Labels["rule"] != "GPW-002" || got[1].Labels["severity"] != "critical" || got[1].Labels["namespace"] != "tenant-b" ||
		got[1].Labels["cluster"] != "c1" || got[1].EndsAt != "2026-10-01T13:00:00Z" || got[1].Annotations["report_complete"] != "false" {
		t.Errorf("%+v", got)
	}
	for _, a := range got {
		starts, err1 := time.Parse(time.RFC3339, a.StartsAt)
		ends, err2 := time.Parse(time.RFC3339, a.EndsAt)
		if err1 != nil || err2 != nil || starts.After(runAt) || !starts.Before(ends) {
			t.Errorf("startsAt %q, endsAt %q", a.StartsAt, a.EndsAt)
		}
		for k, v := range a.Annotations {
			if strings.ContainsAny(v, "\n\x1b\u2028") {
				t.Errorf("%s holds a control character: %q", k, v)
			}
		}
	}
	// A complete report without findings has no alert to raise.
	s2 := &sink{}
	srv2 := httptest.NewServer(s2)
	defer srv2.Close()
	clean, err := ocsf.Anomaly(nil, anomaly.Coverage{}, nil, nil, ocsf.Run{At: runAt})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := deliver(t, Alertmanager, srv2.URL, "", read(t, clean)); err != nil || res.Total != 0 || s2.calls.Load() != 0 {
		t.Error(res, err)
	}
}

func TestBatches(t *testing.T) {
	if got := batches(make([]Event, 1201), func(Event) int { return 1 }); len(got) != 3 || len(got[2]) != 201 {
		t.Errorf("by count: %d", len(got))
	}
	event := func(n int) Event { return Event{Raw: make([]byte, n)} }
	big := []Event{event(batchBytes * 2), event(10), event(batchBytes), event(10)}
	if got := batches(big, rawSize); len(got) != 4 {
		t.Errorf("by size: %d", len(got))
	}
}

// A file over a limit is still sent, the most severe findings first, and says
// it is not complete.
func TestReadOverTheLimits(t *testing.T) {
	data := scanFile(t, false)
	defer func(k int, in int64) { maxKept, maxInput = k, in }(maxKept, maxInput)
	whole := read(t, data)
	maxKept = len(whole.Events[0].Raw) + 10
	r := read(t, data)
	if r.Findings != 2 || r.Dropped != 1 || r.Complete() || r.Whole() || len(r.Events) != 2 ||
		r.Events[0].fields().ruleID() != "GPW-002" || r.Events[1].Kind != KindRun {
		t.Errorf("kept: %+v", r)
	}
	maxKept, maxInput = 256<<20, int64(len(data))-10
	if r = read(t, data); !r.Cut || r.Complete() || r.Findings != 2 {
		t.Errorf("read: cut=%t findings=%d", r.Cut, r.Findings)
	}
	maxInput = 2 << 30
	long := strings.Repeat("a", maxLine+10) + "\n"
	if r = read(t, []byte(long+string(data))); r.Damaged != 1 || r.Findings != 2 || r.Complete() {
		t.Errorf("long line: damaged=%d findings=%d", r.Damaged, r.Findings)
	}
}

// Exactly one run record, and it is last.
func TestReadRunRecord(t *testing.T) {
	data := string(scanFile(t, false))
	lines := strings.SplitAfter(strings.TrimSuffix(data, "\n")+"\n", "\n")
	lines = lines[:len(lines)-1]
	run, rest := lines[len(lines)-1], strings.Join(lines[:len(lines)-1], "")
	// Twice the same run sends each finding once.
	if r := read(t, []byte(data+data)); r.Findings != 2 || len(r.Events) != 3 {
		t.Errorf("twice: findings=%d events=%d", r.Findings, len(r.Events))
	}
	for name, file := range map[string]string{
		"two runs": data + data, "not last": run + rest, "none": rest, "cut after": data + "{",
	} {
		if r := read(t, []byte(file)); r.Ran || r.Complete() || r.Findings == 0 {
			t.Errorf("%s: ran=%t complete=%t", name, r.Ran, r.Complete())
		}
	}
	// A file without the verdict does not count as complete.
	old := strings.Replace(data, `"incomplete":false,`, "", 1)
	old = strings.Replace(old, `,"incomplete":false`, "", 1)
	if r := read(t, []byte(old)); old == data || r.Complete() || !r.Whole() {
		t.Errorf("no verdict: complete=%t", r.Complete())
	}
}

func TestNoProxyForLoopback(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://192.0.2.9:3128")
	t.Setenv("HTTPS_PROXY", "http://192.0.2.9:3128")
	for _, url := range []string{"http://localhost:1", "http://LocalHost:1", "https://LOCALHOST", "http://127.0.0.2", "http://[::1]:1"} {
		req, err := http.NewRequest(http.MethodPost, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if p, err := proxyFor(req); p != nil || err != nil {
			t.Errorf("%s goes through %v", url, p)
		}
	}
	proxy := newClient(t).http.Transport.(*http.Transport).Proxy
	req, err := http.NewRequest(http.MethodPost, "http://LOCALHOST:1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := proxy(req); p != nil || err != nil {
		t.Errorf("the client uses %v", p)
	}
}

func TestAlertStartsAt(t *testing.T) {
	m := Meta{Now: runAt}
	for _, a := range [][]int64{{runAt.Add(-time.Hour).UnixMilli()}, {0, runAt.Add(-time.Hour).UnixMilli()}} {
		if got := startsAt(m, a...); got != "2026-10-01T11:00:00Z" {
			t.Errorf("%v: %s", a, got)
		}
	}
	if got := startsAt(m, runAt.Add(time.Hour).UnixMilli(), 0); got != "2026-10-01T12:00:00Z" {
		t.Error("a start ahead of now:", got)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(scanFile(f, true))
	f.Add([]byte(`{"class_uid":2004,"metadata":{"product":{"name":"GPUWarden"}},"status_id":1,"time":-1,"unmapped":{"a":[{"b":1e400}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Read(strings.NewReader(string(data)))
		if err != nil {
			return
		}
		m := Meta{Now: runAt}
		for _, reqs := range []requests{otlpRequests(r, m), webhookRequests(r, m), alertmanagerRequests(r, m, time.Hour)} {
			for _, b := range bodies(t, reqs) {
				if !json.Valid(b) {
					t.Fatalf("not JSON: %s", b)
				}
			}
		}
	})
}

// Many containers in a few pods give many findings, each on its own line. A
// file of that kind above 64 MiB was refused whole, so nothing was delivered.
func TestReadLargeFile(t *testing.T) {
	lines := strings.SplitAfter(string(scanFile(t, false)), "\n")
	uid := read(t, []byte(lines[0])).Events[0].fields().FindingInfo.UID
	var file strings.Builder
	n := 0
	for ; file.Len() < 97<<20; n++ {
		file.WriteString(strings.ReplaceAll(lines[0], uid, fmt.Sprintf("v1:%d", n)))
	}
	run := regexp.MustCompile(`"events":[0-9]+`) // the run record says how many
	file.WriteString(run.ReplaceAllString(lines[len(lines)-2], `"events":`+strconv.Itoa(n+1)))
	r := read(t, []byte(file.String()))
	if r.Findings != n || r.Dropped != 0 || !r.Complete() {
		t.Errorf("findings=%d of %d, dropped=%d complete=%t", r.Findings, n, r.Dropped, r.Complete())
	}
}

// One namespace with many findings of a severity does not push out the finding
// of another, and both are sent from the start.
func TestNamespacesShareTheLimit(t *testing.T) {
	line := func(namespace string, n int) string {
		return fmt.Sprintf(`{"class_uid":2003,"severity_id":5,"status_id":1,"metadata":{"log_name":"scan","product":{"name":"GPUWarden"}},`+
			`"finding_info":{"uid":"%s-%03d"},"unmapped":{"affected_namespace":"%s"}}`+"\n", namespace, n, namespace)
	}
	var file strings.Builder
	for n := range 100 {
		file.WriteString(line("tenant-a", n))
	}
	file.WriteString(line("tenant-b", 0))
	defer func(k int) { maxKept = k }(maxKept)
	for _, limit := range []int{256 << 20, 10 * len(line("tenant-a", 0))} {
		maxKept = limit
		r := read(t, []byte(file.String()))
		if len(r.Events) < 2 || r.Events[1].fields().namespace() != "tenant-b" {
			t.Errorf("limit %d: tenant-b is not sent early: %d events", limit, len(r.Events))
		}
	}
}

func TestAnswersThatAreNotAcceptance(t *testing.T) {
	r := read(t, scanFile(t, false))
	refusal := `{"error":"unauthorized","code":16,"message":"no token"}`
	for _, tc := range []struct{ name, kind, target, body string }{
		{"OTLP error document", "application/json", OTLP, refusal},
		{"OTLP null", "application/json", OTLP, `null`},
		{"OTLP other names", "application/json", OTLP, `{"partial_success":{"rejected_log_records":"5","error_message":"dropped"}}`},
		{"Alertmanager login page", "text/html", Alertmanager, `<html>sign in</html>`},
		{"Alertmanager error document", "application/json", Alertmanager, refusal},
		{"Alertmanager long page", "text/html", Alertmanager, strings.Repeat("x", maxAnswer+10)},
	} {
		s := &sink{answer: func(_ int, w http.ResponseWriter) {
			w.Header().Set("Content-Type", tc.kind)
			_, _ = w.Write([]byte(tc.body))
		}}
		srv := httptest.NewServer(s)
		if res, err := deliver(t, tc.target, srv.URL, "", r); err == nil || res.Requests != 0 {
			t.Errorf("%s: counted as delivered", tc.name)
		}
		srv.Close()
	}
}

// An answer that breaks off may have lost the rejection that was in it.
func TestCutAnswerIsNotAcceptance(t *testing.T) {
	s := &sink{answer: func(_ int, w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", "100")
		_, _ = w.Write([]byte("{}"))
	}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	if res, err := deliver(t, OTLP, srv.URL, "", read(t, scanFile(t, false))); err == nil || res.Requests != 0 {
		t.Error("a cut answer counted as delivered", res, err)
	}
}

// A server that sends the request line back as its status line must not get
// the path into our error.
func TestMalformedAnswerQuotesNothing(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			path := strings.Fields(line)[1]
			_, _ = fmt.Fprintf(c, "HTTP/1.1 %s\r\n\r\n", path)
			_ = c.Close()
		}
	}()
	_, err = deliver(t, Webhook, "http://"+l.Addr().String()+"/hook/pathsecret", "", read(t, scanFile(t, false)))
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Error(err)
	}
}

// A run that was cut, with a whole one after it or with lines lost inside it,
// still ends in one run record. The number of events gives it away.
func TestReadMissingAndAddedEvents(t *testing.T) {
	data := scanFile(t, false)
	lines := bytes.SplitAfter(data, []byte("\n"))
	lines = lines[:len(lines)-1]
	for name, file := range map[string][]byte{
		"cut run, then a whole one": append(slices.Clone(lines[0]), data...),
		"a line lost in the middle": slices.Concat(lines[0], slices.Concat(lines[2:]...)),
	} {
		r := read(t, file)
		if !r.Ran || !r.Miscounted || r.Complete() || r.Whole() {
			t.Errorf("%s: ran=%t miscounted=%t complete=%t", name, r.Ran, r.Miscounted, r.Complete())
		}
	}
	// A run record without the number does not count as complete.
	none := regexp.MustCompile(`"events":[0-9]+,?`).ReplaceAll(data, nil)
	if r := read(t, none); bytes.Equal(none, data) || r.Complete() || !r.Whole() {
		t.Errorf("no number: complete=%t", r.Complete())
	}
	if r := read(t, data); r.Miscounted || !r.Complete() {
		t.Errorf("the file as written: miscounted=%t complete=%t", r.Miscounted, r.Complete())
	}
}

// Over the limit the namespace that holds the most loses, also to a less severe
// finding of another.
func TestDropFromTheLargestNamespace(t *testing.T) {
	var s store
	line := func(n int) Event { return Event{Raw: make([]byte, n)} }
	for range 3 {
		s.add(5, "large", line(10))
	}
	s.add(2, "large", line(10))
	s.add(3, "small", line(10))
	for i, want := range []int{2, 5, 5} {
		large := s.byName["large"]
		before := len(large.ranks[want])
		if _, ok := s.drop(); !ok || len(large.ranks[want]) != before-1 || len(s.byName["small"].ranks[3]) != 1 {
			t.Fatalf("drop %d did not take rank %d of the large namespace", i, want)
		}
	}
	// Both hold one event now, so severity decides.
	if _, ok := s.drop(); !ok || len(s.byName["small"].ranks[3]) != 0 || len(s.byName["large"].ranks[5]) != 1 {
		t.Error("the less severe of two single events was not dropped")
	}
}

// An answer to Alertmanager that breaks off is not acceptance.
func TestCutAnswerFromAlertmanager(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "500")
	}))
	defer srv.Close()
	if res, err := deliver(t, Alertmanager, srv.URL, "", read(t, scanFile(t, false))); err == nil {
		t.Error("accepted:", res)
	}
}

func TestProxyThatRefuses(t *testing.T) {
	var calls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer proxy.Close()
	to, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := newClient(t)
	client.http.Transport.(*http.Transport).Proxy = http.ProxyURL(to)
	target, err := NewTarget(Webhook, "https://example.com/hook", "", false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Send(context.Background(), target, read(t, scanFile(t, false)), Meta{Now: runAt}, time.Hour)
	if err == nil || err.Error() != "the proxy refused the connection with 403 Forbidden" || calls.Load() != 1 {
		t.Errorf("%v after %d requests", err, calls.Load())
	}
}

func TestScanAlertsStartWhenSent(t *testing.T) {
	later := runAt.Add(time.Hour)
	bodies := bodies(t, alertmanagerRequests(read(t, scanFile(t, true)), Meta{Now: later}, time.Hour))
	var got []alert
	if err := json.Unmarshal(bodies[0], &got); err != nil || len(got) < 2 {
		t.Fatal(len(got), err)
	}
	for _, a := range got {
		if a.StartsAt != later.UTC().Format(time.RFC3339) {
			t.Errorf("%s starts at %s", a.Labels["alertname"], a.StartsAt)
		}
	}
}

// Slurm findings have no namespace. One tenant's many do not push out another's.
func TestOneSlurmTenantDoesNotPushOutAnother(t *testing.T) {
	found := func(tenant, job string, severity anomaly.Severity) correlate.Finding {
		return correlate.Finding{ID: "XLR-030", Title: "t", Severity: severity,
			Entities: correlate.Entities{Node: "n1", Job: job, Tenant: tenant},
			Window:   correlate.Window{Start: runAt, End: runAt}, DetectableAt: runAt}
	}
	var rep correlate.Report
	for i := range 20 {
		rep.Findings = append(rep.Findings, found("noisy", strconv.Itoa(i), anomaly.High))
	}
	rep.Findings = append(rep.Findings, found("quiet", "99", anomaly.Low))
	data, err := ocsf.Correlate(rep, ocsf.Run{At: runAt})
	if err != nil {
		t.Fatal(err)
	}
	defer func(k int) { maxKept = k }(maxKept)
	// Room for a few of the findings.
	maxKept = 6 * len(read(t, data).Events[0].Raw)
	r := read(t, data)
	tenants := map[string]int{}
	for _, e := range r.Events {
		if e.Kind == KindFinding {
			tenants[e.fields().unmapped("tenant")]++
		}
	}
	if r.Dropped == 0 || tenants["quiet"] != 1 || tenants["noisy"] == 0 {
		t.Errorf("kept %v, dropped %d", tenants, r.Dropped)
	}
}
