// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package send

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/report"
)

// The most events and bytes of events in one request. One event that is larger
// goes alone.
const (
	batchEvents = 500
	batchBytes  = 1 << 20
)

// batches splits events into requests by the size of their lines.
func batches(events []Event, size func(Event) int) [][]Event {
	var out [][]Event
	start, total := 0, 0
	for i, e := range events {
		n := size(e)
		if i > start && (i-start >= batchEvents || total+n > batchBytes) {
			out = append(out, events[start:i])
			start, total = i, 0
		}
		total += n
	}
	if start < len(events) {
		out = append(out, events[start:])
	}
	return out
}

func rawSize(e Event) int { return len(e.Raw) }

// requests are the bodies for one target, each built when it is sent.
type requests struct {
	total int
	// body gives request i and the number of records or alerts in it.
	body func(i int) ([]byte, int, error)
}

// Meta is what the operator says about the run, and when it is sent.
type Meta struct {
	// Cluster names the cluster, so that the same manifest in two clusters
	// does not give one alert.
	Cluster string
	Now     time.Time
}

// OTLP logs, JSON encoding:
// https://opentelemetry.io/docs/specs/otlp/#json-protobuf-encoding
// Field names are lowerCamelCase, 64-bit integers are strings and enums are
// integers. No trace or span id is set. The record is
// https://github.com/open-telemetry/opentelemetry-proto/blob/main/opentelemetry/proto/logs/v1/logs.proto

type anyValue = map[string]any

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type logRecord struct {
	TimeUnixNano         string     `json:"timeUnixNano,omitempty"`
	ObservedTimeUnixNano string     `json:"observedTimeUnixNano"`
	SeverityNumber       int        `json:"severityNumber"`
	SeverityText         string     `json:"severityText"`
	EventName            string     `json:"eventName"`
	Body                 anyValue   `json:"body"`
	Attributes           []keyValue `json:"attributes"`
}

func stringValue(s string) anyValue { return anyValue{"stringValue": s} }

// value turns decoded JSON into an AnyValue.
func value(v any) anyValue {
	switch v := v.(type) {
	case string:
		return stringValue(v)
	case bool:
		return anyValue{"boolValue": v}
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return anyValue{"intValue": strconv.FormatInt(n, 10)}
		}
		if f, err := v.Float64(); err == nil {
			return anyValue{"doubleValue": f}
		}
		return stringValue(v.String())
	case []any:
		values := make([]anyValue, 0, len(v))
		for _, x := range v {
			values = append(values, value(x))
		}
		return anyValue{"arrayValue": map[string]any{"values": values}}
	case map[string]any:
		values := make([]keyValue, 0, len(v))
		for _, k := range slices.Sorted(maps.Keys(v)) {
			values = append(values, keyValue{k, value(v[k])})
		}
		return anyValue{"kvlistValue": map[string]any{"values": values}}
	}
	return anyValue{} // null
}

// severityNumbers maps severity_id of OCSF to SeverityNumber. A finding with
// a severity that is not known is an error, not something lesser.
var severityNumbers = map[int]int{0: 17, 1: 9, 2: 10, 3: 13, 4: 17, 5: 21}

func otlpRecord(r Report, e Event, m Meta) logRecord {
	f := e.fields()
	severity := strings.ToLower(f.Severity)
	number, ok := severityNumbers[f.SeverityID]
	if !ok {
		number = 17
	}
	if e.Kind == KindNotJudged { // something was not checked
		number, severity = 13, "warning"
	}
	rec := logRecord{
		ObservedTimeUnixNano: strconv.FormatInt(m.Now.UnixNano(), 10),
		SeverityNumber:       number, SeverityText: severity,
		EventName: "gpuwarden." + e.Kind, Body: stringValue(f.Message),
	}
	if f.Time > 0 && f.Time < 1<<62/int64(time.Millisecond) {
		rec.TimeUnixNano = strconv.FormatInt(f.Time*int64(time.Millisecond), 10)
	}
	add := func(key string, v anyValue) { rec.Attributes = append(rec.Attributes, keyValue{"gpuwarden." + key, v}) }
	text := func(key, s string) {
		if s != "" {
			add(key, stringValue(s))
		}
	}
	text("record.type", e.Kind)
	text("command", f.Metadata.LogName)
	text("fingerprint", f.FindingInfo.UID)
	text("title", f.FindingInfo.Title)
	add("report.complete", anyValue{"boolValue": r.Complete()})
	switch e.Kind {
	case KindFinding:
		text("rule.id", f.ruleID())
		text("severity", strings.ToLower(f.Severity))
		text("namespace", f.namespace())
		text("evidence", f.unmapped("evidence"))
		text("remediation", f.Remediation.Desc)
	case KindRun:
		add("report.findings", anyValue{"intValue": strconv.Itoa(r.Findings)})
		add("report.not_judged", anyValue{"intValue": strconv.Itoa(r.NotJudged)})
		add("report.left_out", anyValue{"intValue": strconv.Itoa(r.Dropped)})
	default:
		text("status", f.Compliance.StatusCode+f.StatusCode)
	}
	if len(f.Resources) > 0 {
		var list []any
		for _, res := range f.Resources {
			o := map[string]any{"type": res.Type, "name": res.Name}
			if res.Namespace != "" {
				o["namespace"] = res.Namespace
			}
			list = append(list, o)
		}
		add("resources", value(list))
	}
	if len(f.Evidences) > 0 {
		add("evidences", value(f.Evidences))
	}
	if len(f.Unmapped) > 0 {
		add("details", value(f.Unmapped))
	}
	return rec
}

// otlpRequests go to /v1/logs. Each holds one log record for each finding,
// gap, note and run record.
func otlpRequests(r Report, m Meta) requests {
	resource := []keyValue{{"service.name", stringValue("gpuwarden")}}
	if r.Version != "" {
		resource = append(resource, keyValue{"service.version", stringValue(r.Version)})
	}
	if m.Cluster != "" {
		resource = append(resource, keyValue{"k8s.cluster.name", stringValue(m.Cluster)})
	}
	parts := batches(r.Events, rawSize)
	return requests{len(parts), func(i int) ([]byte, int, error) {
		records := make([]logRecord, len(parts[i]))
		for j, e := range parts[i] {
			records[j] = otlpRecord(r, e, m)
		}
		data, err := json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
			"resource": map[string]any{"attributes": resource},
			"scopeLogs": []any{map[string]any{
				"scope":      map[string]any{"name": "gpuwarden", "version": r.Version},
				"logRecords": records,
			}},
		}}})
		return data, len(records), err
	}}
}

// WebhookSchemaVersion is the version of the webhook body.
const WebhookSchemaVersion = "1"

type webhookBody struct {
	SchemaVersion string `json:"schemaVersion"`
	Source        string `json:"source"`
	Version       string `json:"version,omitempty"`
	Command       string `json:"command"`
	Cluster       string `json:"cluster,omitempty"`
	SentAt        string `json:"sentAt"`
	RunAt         string `json:"runAt,omitempty"`
	Report        struct {
		Complete  bool `json:"complete"`
		Findings  int  `json:"findings"`
		NotJudged int  `json:"notJudged"`
		LeftOut   int  `json:"leftOut"`
	} `json:"report"`
	Part  int `json:"part"`
	Parts int `json:"parts"`
	// The events are the OCSF events of the file, unchanged.
	Findings  []json.RawMessage `json:"findings"`
	NotJudged []json.RawMessage `json:"notJudged"`
	Notes     []json.RawMessage `json:"notes"`
}

// webhookRequests are always at least one request, so that a clean run is told
// apart from no run.
func webhookRequests(r Report, m Meta) requests {
	parts := batches(r.Events, rawSize)
	if len(parts) == 0 {
		parts = [][]Event{nil}
	}
	return requests{len(parts), func(i int) ([]byte, int, error) {
		part := parts[i]
		b := webhookBody{SchemaVersion: WebhookSchemaVersion, Source: "gpuwarden", Version: r.Version,
			Command: r.Command, Cluster: m.Cluster, SentAt: m.Now.UTC().Format(time.RFC3339),
			Part: i + 1, Parts: len(parts),
			Findings: []json.RawMessage{}, NotJudged: []json.RawMessage{}, Notes: []json.RawMessage{}}
		if r.At > 0 {
			b.RunAt = time.UnixMilli(r.At).UTC().Format(time.RFC3339)
		}
		b.Report.Complete, b.Report.Findings, b.Report.NotJudged, b.Report.LeftOut = r.Complete(), r.Findings, r.NotJudged, r.Dropped
		for _, e := range part {
			switch e.Kind {
			case KindFinding:
				b.Findings = append(b.Findings, e.Raw)
			case KindNotJudged:
				b.NotJudged = append(b.NotJudged, e.Raw)
			default:
				b.Notes = append(b.Notes, e.Raw)
			}
		}
		data, err := json.Marshal(b)
		return data, len(part), err
	}}
}

// alert is a postableAlert of the Alertmanager API v2:
// https://github.com/prometheus/alertmanager/blob/main/api/v2/openapi.yaml
// startsAt is when an anomaly or correlate finding was first seen, and else the
// time of the sending: a start in the past makes Alertmanager send the first
// notification without waiting group_wait for the rest. Alertmanager keeps the
// earliest start of an alert that is still active.
type alert struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    string            `json:"startsAt"`
	EndsAt      string            `json:"endsAt"`
}

// Alert names.
const (
	AlertFinding    = "GPUWardenFinding"
	AlertIncomplete = "GPUWardenReportIncomplete"
)

// labels drops empty values and cleans the rest.
func labels(pairs ...string) map[string]string {
	out := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			out[pairs[i]] = report.CleanText(pairs[i+1], 512)
		}
	}
	return out
}

// startsAt gives the start of an alert. A time that is missing or ahead of
// now is the time of the sending.
func startsAt(m Meta, ms ...int64) string {
	for _, v := range ms {
		if v > 0 && v <= m.Now.UnixMilli() {
			return time.UnixMilli(v).UTC().Format(time.RFC3339)
		}
	}
	return m.Now.UTC().Format(time.RFC3339)
}

// incompleteAlert says that the report is not complete, and why.
func incompleteAlert(r Report, m Meta, ends string) alert {
	var why []string
	add := func(on bool, s string) {
		if on {
			why = append(why, s)
		}
	}
	add(r.Verdict, "The run did not call itself complete.")
	add(!r.Ran, "The file does not end with exactly one run record.")
	add(r.Miscounted, "The file does not hold the number of events its run record names.")
	add(r.Damaged > 0, strconv.Itoa(r.Damaged)+" lines of the file could not be read.")
	add(r.Cut, "The file is longer than what is read.")
	add(r.Dropped > 0, strconv.Itoa(r.Dropped)+" events did not fit in the limits and were not sent.")
	why = append(why, "Missing findings do not mean the cluster is clean.")
	return alert{
		Labels: labels("alertname", AlertIncomplete, "severity", "warning", "command", r.Command, "cluster", m.Cluster),
		Annotations: labels("summary", "A gpuwarden "+r.Command+" report is incomplete",
			"description", strings.Join(why, " "), "not_judged", strconv.Itoa(r.NotJudged)),
		StartsAt: startsAt(m), EndsAt: ends,
	}
}

func findingAlert(r Report, e Event, m Meta, ends string) alert {
	f := e.fields()
	var on []string
	for _, res := range f.Resources {
		name := res.Type + " " + res.Name
		if res.Namespace != "" {
			name = res.Type + " " + res.Namespace + "/" + res.Name
		}
		on = append(on, name)
	}
	// A scan does not know when a finding was first seen.
	var seen []int64
	if f.Metadata.LogName != "scan" {
		seen = []int64{f.StartTime, f.Time}
	}
	return alert{
		Labels: labels("alertname", AlertFinding, "severity", strings.ToLower(f.Severity), "rule", f.ruleID(),
			"fingerprint", f.FindingInfo.UID, "command", f.Metadata.LogName, "cluster", m.Cluster, "namespace", f.namespace()),
		Annotations: labels("summary", f.FindingInfo.Title, "description", f.Message,
			"resources", strings.Join(on, ", "), "evidence", f.unmapped("evidence"), "remediation", f.Remediation.Desc,
			"report_complete", strconv.FormatBool(r.Complete())),
		StartsAt: startsAt(m, seen...), EndsAt: ends,
	}
}

// alertmanagerRequests hold one alert for each finding and, for an incomplete
// report, one that says so, first. There is none for a complete report without
// findings.
func alertmanagerRequests(r Report, m Meta, ttl time.Duration) requests {
	ends := m.Now.Add(ttl).UTC().Format(time.RFC3339)
	var findings []Event
	for _, e := range r.Events {
		if e.Kind == KindFinding {
			findings = append(findings, e)
		}
	}
	parts := batches(findings, rawSize)
	if len(parts) == 0 && !r.Complete() {
		parts = [][]Event{nil}
	}
	return requests{len(parts), func(i int) ([]byte, int, error) {
		var out []alert
		if i == 0 && !r.Complete() {
			out = append(out, incompleteAlert(r, m, ends))
		}
		for _, e := range parts[i] {
			out = append(out, findingAlert(r, e, m, ends))
		}
		data, err := json.Marshal(out)
		return data, len(out), err
	}}
}
