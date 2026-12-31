// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package ocsf writes findings as events of the Open Cybersecurity Schema
// Framework, version 1.3.0, one JSON object per line. Scan results are
// Compliance Findings (class 2003). Anomaly and correlate results are
// Detection Findings (class 2004). docs/INTEGRATIONS.md says how fields are
// filled.
//
// Text from scanned objects and recordings goes into free text fields only,
// cleaned and cut. No field a consumer follows, such as a URL or an
// observable, is written.
package ocsf

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

const (
	version     = "1.3.0"
	productName = "GPUWarden"
	vendorName  = "Brainiacs B.V."

	complianceClass = 2003
	detectionClass  = 2004

	maxName = 512
	maxText = 2000
	// The most entries of a list taken from input.
	maxList = 20
)

// Run is what the events of one anomaly or correlate run share.
type Run struct {
	Version string
	// At is when the run happened. It is the time of the records about what
	// was not judged. A finding carries its own time.
	At time.Time
	// Incomplete is the run's own verdict, the one behind exit code 3. It goes
	// into the record that says the command ran. Correlate takes it from the
	// report and ignores this.
	Incomplete bool
	// Only, for a correlate run that was asked for some rules, names them. The
	// records then say nothing about the others or the inputs they need.
	Only []string
}

type object = map[string]any

type event struct {
	ActivityID   int      `json:"activity_id"`
	ActivityName string   `json:"activity_name"`
	CategoryName string   `json:"category_name"`
	CategoryUID  int      `json:"category_uid"`
	ClassName    string   `json:"class_name"`
	ClassUID     int      `json:"class_uid"`
	TypeUID      int      `json:"type_uid"`
	Time         int64    `json:"time"`
	StartTime    int64    `json:"start_time,omitempty"`
	EndTime      int64    `json:"end_time,omitempty"`
	Count        int      `json:"count,omitempty"`
	SeverityID   int      `json:"severity_id"`
	Severity     string   `json:"severity"`
	ConfidenceID int      `json:"confidence_id,omitempty"`
	Confidence   string   `json:"confidence,omitempty"`
	Score        *int     `json:"confidence_score,omitempty"`
	RiskScore    *int     `json:"risk_score,omitempty"`
	StatusID     int      `json:"status_id,omitempty"`
	Status       string   `json:"status,omitempty"`
	StatusCode   string   `json:"status_code,omitempty"`
	StatusDetail string   `json:"status_detail,omitempty"`
	Message      string   `json:"message,omitempty"`
	Metadata     object   `json:"metadata"`
	FindingInfo  object   `json:"finding_info"`
	Compliance   object   `json:"compliance,omitempty"`
	Resources    []object `json:"resources,omitempty"`
	Remediation  object   `json:"remediation,omitempty"`
	Evidences    []object `json:"evidences,omitempty"`
	Unmapped     object   `json:"unmapped,omitempty"`
}

var severityNames = []string{"Unknown", "Informational", "Low", "Medium", "High", "Critical"}

// severity maps a GPUWarden severity to severity_id. Records that are not
// findings are Informational.
func severity(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "":
		return 1
	}
	return 0
}

func newEvent(class int, command, productVersion string, at time.Time, severityID int) event {
	name := "Compliance Finding"
	if class == detectionClass {
		name = "Detection Finding"
	}
	product := object{"name": productName, "vendor_name": vendorName}
	if productVersion != "" {
		product["version"] = text(productVersion)
	}
	return event{
		ActivityID: 1, ActivityName: "Create", CategoryName: "Findings", CategoryUID: 2,
		ClassName: name, ClassUID: class, TypeUID: class*100 + 1, Time: millis(at),
		SeverityID: severityID, Severity: severityNames[severityID],
		Metadata: object{"version": version, "product": product, "log_name": command},
	}
}

// open marks an event as a finding nobody has reviewed. GPUWarden keeps no
// review state. What is not a finding has no status, so that a count of new
// findings holds findings only.
func (e *event) open() { e.StatusID, e.Status = 1, "New" }

// resource is one entry of resources. Its uid is the same in the three
// commands: the type, then what tells two of that name apart, then the name.
func resource(kind, within, name string) object {
	uid := kind + "/" + name
	if within != "" {
		uid = kind + "/" + within + "/" + name
	}
	return set(object{}, "uid", uid, "type", kind, "name", name)
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// times sets the times of a finding. A recording can hold any time, such as
// the year 1 or 9999. One before 2000 or more than a day after the run is
// replaced with the run's and kept in unmapped. A zero start or end that was
// never given is left out.
func (e *event) times(run Run, when, start, end time.Time) {
	fix := func(key string, t time.Time) int64 {
		if t.Year() >= 2000 && !t.After(run.At.Add(24*time.Hour)) {
			return millis(t)
		}
		if e.Unmapped == nil {
			e.Unmapped = object{}
		}
		e.Unmapped[key] = t.Format(time.RFC3339Nano)
		return millis(run.At)
	}
	e.Time = fix("original_time", when)
	e.StartTime = fix("original_start_time", start)
	e.EndTime = fix("original_end_time", end)
	e.FindingInfo["first_seen_time"], e.FindingInfo["last_seen_time"] = e.StartTime, e.EndTime
}

func nameOf(s string) string { return report.CleanText(s, maxName) }
func text(s string) string   { return report.CleanText(s, maxText) }

func texts(l []string) []string {
	out := make([]string, 0, min(len(l), maxList))
	for _, s := range l[:min(len(l), maxList)] {
		if s != "" {
			out = append(out, text(s))
		}
	}
	return out
}

// set adds the values that are not empty, cleaned.
func set(o object, pairs ...string) object {
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			o[pairs[i]] = text(pairs[i+1])
		}
	}
	return o
}

func marshal(events []event) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf) // one line each, with a newline after it
	for _, e := range events {
		// The record that says the command ran also says how many events the
		// run wrote, so that a reader sees when some are missing or added.
		if _, isRun := e.Unmapped["incomplete"]; isRun {
			e.Unmapped["events"] = len(events)
		}
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// IsExport says whether data is a file this package wrote, so the command only
// ever replaces its own. An empty file is not recognized.
func IsExport(data []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(data))
	for n := 0; ; n++ {
		var e struct {
			ClassUID int `json:"class_uid"`
			Metadata struct {
				Product struct {
					Name string `json:"name"`
				} `json:"product"`
			} `json:"metadata"`
		}
		err := dec.Decode(&e)
		if errors.Is(err, io.EOF) {
			return n > 0
		}
		if err != nil || e.Metadata.Product.Name != productName ||
			(e.ClassUID != complianceClass && e.ClassUID != detectionClass) {
			return false
		}
	}
}

// standard is what compliance.standards names. The rules are GPUWarden's own:
// no published framework is claimed here.
const standard = "GPUWarden tenant isolation rules"

// Scan renders a scan report. namespace is the value of --namespace: a
// narrowed scan reports no rule as passed.
func Scan(r report.Report, namespace string) ([]byte, error) {
	at, _ := time.Parse(time.RFC3339, r.StartedAt) // Build wrote it
	scope := set(object{}, "source_type", r.Source.Type, "source", r.Source.Location, "platform", r.Platform)
	if r.Scope != nil && r.Scope.Cluster != nil {
		set(scope, "cluster_context", r.Scope.Cluster.Context)
	}
	newScan := func(sev int) event {
		e := newEvent(complianceClass, "scan", r.Tool.Version, at, sev)
		e.Unmapped = object{}
		for k, v := range scope {
			e.Unmapped[k] = v
		}
		return e
	}

	var out []event
	failed, seen := map[string]bool{}, map[string]bool{}
	for _, f := range r.Findings {
		failed[f.RuleID] = true
		if seen[f.Fingerprint] {
			continue
		}
		seen[f.Fingerprint] = true
		e := newScan(severity(f.Severity))
		e.Message = text(f.Message)
		e.FindingInfo = set(object{"uid": f.Fingerprint, "analytic": set(object{"type_id": 1, "type": "Rule"}, "uid", f.RuleID, "name", f.Title)},
			"title", f.Title, "desc", f.Message)
		if t := texts(f.Controls); len(t) > 0 {
			e.FindingInfo["types"] = t
		}
		e.Compliance = object{"control": nameOf(f.RuleID), "standards": []string{standard}, "status_id": 3, "status": "Fail", "status_code": "fail"}
		if t := texts(f.Controls); len(t) > 0 {
			e.Compliance["requirements"] = t
		}
		e.open()
		res := resource(f.Resource.Kind, f.Resource.Namespace, f.Resource.Name)
		e.Resources = []object{set(res, "namespace", f.Resource.Namespace)}
		if f.Remediation != "" {
			e.Remediation = object{"desc": text(f.Remediation)}
		}
		set(e.Unmapped, "affected_namespace", f.Namespace, "api_version", f.Resource.APIVersion, "evidence", f.Evidence)
		if f.Unconfirmed {
			e.Unmapped["unconfirmed"] = true
		}
		out = append(out, e)
	}

	states := report.RuleStates(r, "", 0, failed)
	if namespace != "" {
		states = slices.DeleteFunc(states, func(s report.RuleState) bool { return s.Result == "pass" })
		states = append(states, report.RuleState{Rule: "outside-namespace", Result: "skip",
			Message: "the scan was limited to namespace " + namespace + ", so no rule is reported as passed"})
	}
	for _, s := range states {
		statusID, status, code := 2, "Warning", "not_judged"
		switch {
		case s.Result == "pass":
			statusID, status, code = 1, "Pass", "pass"
		case s.Result == "skip" && onlyNotApplicable(s.Message):
			statusID, status, code = 99, "Not applicable", "not_applicable"
		}
		uid := "gpuwarden/" + s.Result + "/" + s.Rule
		if s.Namespace != "" {
			uid += "/" + s.Namespace
		}
		title := s.Rule + ": " + status
		if code == "not_judged" {
			title = s.Rule + ": not judged in full"
		}
		e := newScan(1)
		e.Message = text(s.Message)
		e.FindingInfo = set(object{"uid": nameOf(uid)}, "title", title, "desc", s.Message)
		e.Compliance = set(object{"standards": []string{standard}, "status_id": statusID, "status": status, "status_code": code},
			"control", s.Rule, "status_detail", s.Message)
		if s.Namespace != "" {
			e.Resources = []object{set(object{}, "name", s.Namespace, "type", "Namespace")}
		}
		out = append(out, e)
	}
	// A run line, so that a scan with few rules does not look like a full one.
	said := fmt.Sprintf("%d rules in the catalogue, %d findings, %d objects read.", len(r.Catalogue.Rules), len(r.Findings), r.Summary.Resources)
	e := newScan(1)
	e.Message = said
	e.FindingInfo = object{"uid": "gpuwarden/run/scan", "title": "gpuwarden scan ran", "desc": said}
	e.Compliance = object{"control": "gpuwarden", "standards": []string{standard}, "status_id": 99, "status": "Run", "status_code": "run"}
	e.Unmapped["incomplete"] = scanIncomplete(r)
	out = append(out, e)
	return marshal(out)
}

// scanIncomplete is the scan's own verdict, the one that gives exit code 3:
// an input or a setting could not be read, a file was left out, or there was
// nothing to scan. What an operator declared, and what a rule does not cover,
// leave the scan complete.
func scanIncomplete(r report.Report) bool {
	gap := func(reason string) bool { return reason == rules.SkipNotCollected || reason == rules.SkipSetting }
	return r.Summary.Resources == 0 || len(r.SkippedInputs) > 0 ||
		slices.ContainsFunc(r.SkippedRules, func(s report.SkippedRule) bool { return gap(s.Reason) }) ||
		slices.ContainsFunc(r.Notes, func(n report.Note) bool { return gap(n.Reason) })
}

// onlyNotApplicable says that nothing in a skip is a gap. RuleStates starts
// such a message so.
func onlyNotApplicable(message string) bool {
	return strings.HasPrefix(message, "not applicable: ") && !strings.Contains(message, "; not fully judged: ") &&
		!strings.Contains(message, "; does not cover: ")
}

// identity is the finding uid of a detection: the recipe of the scan
// fingerprint, "v1:" and the SHA-256 of each value after its length.
func identity(parts ...string) string {
	h := sha256.New()
	for _, s := range parts {
		s = string([]rune(s))
		h.Write([]byte(strconv.Itoa(len(s)) + ":" + s))
	}
	return "v1:" + hex.EncodeToString(h.Sum(nil))
}

// Declared is the record of an option that takes something out of what the
// rules report.
func Declared(option string, values []string, effect string) Gap {
	return Gap{Code: "note", About: option, Title: "--" + option + " was given",
		Detail: "--" + option + " " + strings.Join(slices.Sorted(slices.Values(values)), ",") + ": " + effect}
}

// Gap is something a run did not judge.
type Gap struct {
	// Code is the status_code, such as not_judged.
	Code string
	// About names what was not judged. It goes into the uid, so it has to be
	// the same from run to run for the same gap.
	About         string
	Title, Detail string
}

// record is a Detection Finding event that is not a finding: a gap, or that the
// command ran.
func record(command string, run Run, g Gap) event {
	e := newEvent(detectionClass, command, run.Version, run.At, 1)
	e.StatusCode, e.StatusDetail, e.Message = g.Code, text(g.Detail), text(g.Detail)
	e.FindingInfo = set(object{"uid": nameOf("gpuwarden/" + g.Code + "/" + g.About)}, "title", g.Title, "desc", g.Detail)
	return e
}

// ran is the record that says the command ran, so that a run without a finding
// or a gap does not leave an empty file.
func ran(command string, run Run, findings int, evaluated, partial, notEvaluated []string) event {
	list := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(l, ", ")
	}
	e := record(command, run, Gap{Code: "run", About: command, Title: "gpuwarden " + command + " ran",
		Detail: fmt.Sprintf("%d findings. Rules evaluated: %s. Partial: %s. Not evaluated: %s.",
			findings, list(evaluated), list(partial), list(notEvaluated))})
	e.Unmapped = object{"incomplete": run.Incomplete}
	return e
}

// Anomaly renders the findings of an anomaly run, then a record for each rule
// that coverage says was not judged in full, for each other gap, and one that
// says the command ran. reasons holds, by rule, why it was not judged in full,
// where more is known than that records are missing.
func Anomaly(findings []anomaly.Finding, coverage anomaly.Coverage, reasons map[string]string, gaps []Gap, run Run) ([]byte, error) {
	var out []event
	for _, f := range findings {
		e := newEvent(detectionClass, "anomaly", run.Version, f.LastSeen, severity(string(f.Severity)))
		e.open()
		e.Count = f.Count
		score := int(math.Round(f.Score))
		e.RiskScore = &score
		e.Message = text(f.Reason)
		title := f.ID
		if f.Metric != "" {
			title += " " + f.Metric
		}
		// What the engine merges repeats on, so the uid stays when the score,
		// the count and the reason change.
		uid := identity(f.ID, f.Node, f.Namespace, f.Pod, f.Subject, f.Metric)
		analytic := set(object{"type_id": 1, "type": "Rule"}, "uid", f.ID)
		if f.ID == anomaly.IDSpike || f.ID == anomaly.IDRise {
			analytic["type_id"], analytic["type"] = 3, "Statistical"
		}
		e.FindingInfo = set(object{"uid": uid, "analytic": analytic},
			"title", title, "desc", f.Reason)
		if f.Pod != "" {
			e.Resources = append(e.Resources, set(resource("Pod", f.Namespace, f.Pod), "namespace", f.Namespace))
		}
		if f.Node != "" {
			e.Resources = append(e.Resources, resource("Node", "", f.Node))
		}
		e.Unmapped = set(object{}, "namespace", f.Namespace, "subject", f.Subject, "metric", f.Metric)
		if f.Metric != "" {
			e.Unmapped["value"] = f.Value
		}
		e.times(run, f.LastSeen, f.FirstSeen, f.LastSeen)
		out = append(out, e)
	}
	why := func(id, otherwise string) string {
		if r := reasons[id]; r != "" {
			return r
		}
		return otherwise
	}
	for _, id := range coverage.Partial {
		out = append(out, record("anomaly", run, Gap{"degraded", id, id + " was degraded",
			id + " ran over part of the data: " + why(id, "some records it needs are missing")}))
	}
	for _, id := range coverage.NotEvaluated {
		out = append(out, record("anomaly", run, Gap{"not_evaluated", id, id + " was not evaluated",
			id + " was not evaluated: " + why(id, "the recording lacks the records this rule needs.")}))
	}
	for _, g := range gaps {
		out = append(out, record("anomaly", run, g))
	}
	out = append(out, ran("anomaly", run, len(findings), coverage.Evaluated, coverage.Partial, coverage.NotEvaluated))
	return marshal(out)
}

// Correlate renders a correlate report: its findings, then one record for each
// rule and layer that was not judged in full, and one that says it ran.
func Correlate(rep correlate.Report, run Run, declared ...Gap) ([]byte, error) {
	run.Incomplete = rep.Incomplete() || rep.NothingEvaluated()
	var out []event
	// Findings about the same entities share an identity. The earliest keeps
	// it and the others add their start, so that no two share a uid.
	order := make([]int, len(rep.Findings))
	for i := range order {
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return rep.Findings[a].Window.Start.Compare(rep.Findings[b].Window.Start)
	})
	uids, taken := make([]string, len(rep.Findings)), map[string]bool{}
	for _, i := range order {
		f := rep.Findings[i]
		x, pid := f.Entities, ""
		if x.PID != nil {
			pid = strconv.Itoa(*x.PID)
		}
		parts := []string{f.ID, x.Node, x.Tenant, x.Job, x.Namespace, x.Pod, x.GPU, pid, x.Process, x.Peer, x.PeerTenant, x.PeerJob}
		// Only findings that have them, so that other identities stay.
		if x.Device != "" {
			parts = append(parts, x.Device, x.Counter)
		}
		if x.PodUID != "" {
			parts = append(parts, "podUid", x.PodUID)
		}
		if x.UnlistedNames > 0 {
			parts = append(parts, strconv.Itoa(x.UnlistedNames))
		}
		if x.User != "" { // only then, so that the uids of other findings stay
			parts = append(parts, x.User)
		}
		uid := identity(parts...)
		if taken[uid] {
			uid = identity(append(parts, f.Window.Start.UTC().Format(time.RFC3339Nano))...)
		}
		for n := 2; taken[uid]; n++ {
			uid = identity(append(parts, f.Window.Start.UTC().Format(time.RFC3339Nano), strconv.Itoa(n))...)
		}
		uids[i], taken[uid] = uid, true
	}
	for i, f := range rep.Findings {
		e := newEvent(detectionClass, "correlate", run.Version, f.DetectableAt, severity(string(f.Severity)))
		e.open()
		score := int(math.Round(f.Confidence * 100))
		e.Score = &score
		switch {
		case score >= 70:
			e.ConfidenceID, e.Confidence = 3, "High"
		case score >= 40:
			e.ConfidenceID, e.Confidence = 2, "Medium"
		default:
			e.ConfidenceID, e.Confidence = 1, "Low"
		}
		reasons := make([]string, 0, len(f.Evidence))
		for _, ev := range f.Evidence {
			reasons = append(reasons, ev.Reason)
		}
		said := strings.Join(texts(reasons), "; ")
		e.Message = text(said)
		if e.Message == "" {
			e.Message = text(f.Title)
		}
		e.FindingInfo = set(object{"uid": uids[i], "analytic": set(object{"type_id": 1, "type": "Rule"}, "uid", f.ID, "name", f.Title)},
			"title", f.Title, "desc", said)
		x := f.Entities
		// The tenant owns its pod and job. A node and its GPUs are not its own.
		for _, r := range []struct {
			kind, name, namespace, within string
			owned                         bool
		}{
			{"Pod", x.Pod, x.Namespace, x.Namespace, true}, {"Node", x.Node, "", "", false},
			{"Job", x.Job, "", "", true}, {"GPU", x.GPU, "", x.Node, false},
		} {
			if r.name == "" {
				continue
			}
			res := set(resource(r.kind, r.within, r.name), "namespace", r.namespace)
			if r.owned && x.Tenant != "" {
				res["owner"] = set(object{}, "name", x.Tenant)
			}
			e.Resources = append(e.Resources, res)
		}
		e.Unmapped = set(object{}, "scenario", f.Scenario, "tenant", x.Tenant, "namespace", x.Namespace,
			"process", x.Process, "peer", x.Peer, "peer_tenant", x.PeerTenant, "peer_job", x.PeerJob)
		if x.PID != nil {
			e.Unmapped["pid"] = *x.PID
		}
		if x.UnlistedNames > 0 {
			e.Unmapped["unlisted_names"] = x.UnlistedNames
		}
		if x.User != "" {
			e.Unmapped["user"] = x.User
		}
		if n := texts(f.Notes); len(n) > 0 {
			e.Unmapped["notes"] = n
		}
		for _, ev := range f.Evidence[:min(len(f.Evidence), maxList)] {
			data := set(object{"records": ev.Records}, "layer", string(ev.Layer), "reason", ev.Reason)
			if refs := texts(ev.Refs); len(refs) > 0 {
				data["refs"] = refs
			}
			e.Evidences = append(e.Evidences, object{"data": data})
		}
		e.times(run, f.DetectableAt, f.Window.Start, f.Window.End)
		out = append(out, e)
	}

	add := func(code, about, title string, detail []string) {
		out = append(out, record("correlate", run, Gap{code, about, title, strings.Join(detail, "; ")}))
	}
	var evaluated, partial, notEvaluated []string
	for _, r := range rep.Rules {
		switch r.Status {
		case correlate.StatusEvaluated:
			evaluated = append(evaluated, r.ID)
		case correlate.StatusDegraded:
			partial = append(partial, r.ID)
		default:
			notEvaluated = append(notEvaluated, r.ID)
		}
		said := r.Reason
		if said == "" {
			said = r.Title
		}
		switch r.Status {
		case correlate.StatusEvaluated:
			if len(r.Notes) > 0 {
				add("note", r.ID, r.ID+" has notes on what it judged", texts(r.Notes))
			}
		default:
			add(nameOf(r.Status), r.ID, r.ID+" was "+strings.ReplaceAll(r.Status, "_", " "), append([]string{said}, texts(r.Notes)...))
		}
		if len(r.NotApplicable) > 0 {
			add("not_applicable", r.ID, r.ID+" has a check that does not apply", texts(r.NotApplicable))
		}
	}
	// A run of some rules is silent about the others: listed stands for "in the
	// report, or not asked for".
	listed := func(id string) bool {
		return run.Only != nil && !slices.Contains(run.Only, id) ||
			slices.ContainsFunc(rep.Rules, func(r correlate.RuleStatus) bool { return r.ID == id })
	}
	// The share rule is left out of a report altogether without --lists.
	if !listed(correlate.IDOverShare) {
		notEvaluated = append(notEvaluated, correlate.IDOverShare)
		add("not_evaluated", correlate.IDOverShare, correlate.IDOverShare+" was not evaluated",
			[]string{"it needs agreed GPU shares, given with --lists"})
	}
	// So is the account rule without --events.
	if !listed(correlate.IDNewSource) {
		notEvaluated = append(notEvaluated, correlate.IDNewSource)
		add("not_evaluated", correlate.IDNewSource, correlate.IDNewSource+" was not evaluated",
			[]string{"it needs login and job events, given with --events"})
	}
	// So are the RDMA rules without --rdma.
	for _, id := range []string{correlate.IDRDMAOrphan, correlate.IDRDMAErrors, correlate.IDRDMALink} {
		if !listed(id) {
			notEvaluated = append(notEvaluated, id)
			add("not_evaluated", id, id+" was not evaluated", []string{"it needs RDMA records, given with --rdma"})
		}
	}
	// So is the CPU rule without --events.
	if !listed(correlate.IDCPUMiner) {
		notEvaluated = append(notEvaluated, correlate.IDCPUMiner)
		add("not_evaluated", correlate.IDCPUMiner, correlate.IDCPUMiner+" was not evaluated",
			[]string{"it needs CPU use records, given with --events"})
	}
	for _, l := range rep.Layers {
		said := texts(append([]string{l.Reason}, l.Notes...))
		about, name := "layer-"+string(l.Layer), "the "+string(l.Layer)+" layer"
		switch {
		case run.Only != nil && l.Status == correlate.LayerAbsent:
		case l.Status != correlate.LayerPresent:
			if len(said) == 0 {
				said = []string{name + " is " + l.Status}
			}
			add(nameOf(l.Status), about, name+" is "+l.Status, said)
		case len(said) > 0:
			add("note", about, name+" has notes", said)
		}
	}
	for _, g := range declared {
		out = append(out, record("correlate", run, g))
	}
	out = append(out, ran("correlate", run, len(rep.Findings), evaluated, partial, notEvaluated))
	return marshal(out)
}
