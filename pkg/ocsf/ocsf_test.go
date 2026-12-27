// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package ocsf_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

type attribute struct {
	Type, Object, Requirement, Profile string
	Array, Deprecated                  bool
	Enum                               map[string]string
}

type definition struct {
	Attributes  map[string]attribute
	Constraints map[string][]string
}

type definitions struct{ Classes, Objects map[string]definition }

func load(t *testing.T) definitions {
	t.Helper()
	data, err := os.ReadFile("testdata/ocsf-1.3.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var d definitions
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// check holds an object to a definition: no unknown, deprecated or profile
// attribute (GPUWarden declares no profile), required ones present, types,
// enum values and the captions that go with them.
func (d definitions) check(def definition, obj map[string]any, path string) []string {
	var errs []string
	for name, a := range def.Attributes {
		if _, ok := obj[name]; !ok && a.Requirement == "required" && a.Profile == "" {
			errs = append(errs, path+": missing "+name)
		}
	}
	for _, names := range def.Constraints {
		if !slices.ContainsFunc(names, func(n string) bool { _, ok := obj[n]; return ok }) {
			errs = append(errs, fmt.Sprintf("%s: needs one of %v", path, names))
		}
	}
	for name, v := range obj {
		a, ok := def.Attributes[name]
		p := path + "." + name
		if !ok || a.Deprecated || a.Profile != "" {
			errs = append(errs, p+": not an attribute GPUWarden may use in 1.3.0")
			continue
		}
		values := []any{v}
		if a.Array {
			list, ok := v.([]any)
			if !ok || len(list) == 0 {
				errs = append(errs, p+": want a non-empty array")
				continue
			}
			values = list
		}
		for _, v := range values {
			errs = append(errs, d.value(a, v, p)...)
		}
		if caption, ok := obj[strings.TrimSuffix(name, "_id")].(string); ok && a.Enum != nil && strings.HasSuffix(name, "_id") {
			if n, ok := v.(float64); ok && n != 99 && a.Enum[strconv.Itoa(int(n))] != caption {
				errs = append(errs, fmt.Sprintf("%s: %v does not go with %q", p, v, caption))
			}
		}
	}
	return errs
}

func (d definitions) value(a attribute, v any, p string) []string {
	bad := []string{fmt.Sprintf("%s: %v is not a %s", p, v, a.Type)}
	switch a.Type {
	case "string_t", "username_t":
		if s, ok := v.(string); !ok || s == "" {
			return bad
		}
	case "integer_t", "long_t", "timestamp_t":
		n, ok := v.(float64)
		if !ok || n != math.Trunc(n) {
			return bad
		}
		if a.Enum != nil && a.Enum[strconv.Itoa(int(n))] == "" {
			return []string{fmt.Sprintf("%s: %v is not in the enum", p, v)}
		}
	case "json_t":
	case "object_t":
		m, ok := v.(map[string]any)
		if !ok {
			return bad
		}
		if a.Object == "object" { // the free form "unmapped"
			return nil
		}
		def, ok := d.Objects[a.Object]
		if !ok {
			return []string{p + ": object " + a.Object + " is not in the test definitions"}
		}
		return d.check(def, m, p)
	default:
		return []string{p + ": type " + a.Type + " (URLs and the like) is not expected"}
	}
	return nil
}

// events parses the export and holds every line to its class.
func events(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	d := load(t)
	var out []map[string]any
	for i, line := range bytes.SplitAfter(data, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
		class := map[float64]string{2003: "compliance_finding", 2004: "detection_finding"}[e["class_uid"].(float64)]
		def, ok := d.Classes[class]
		if !ok {
			t.Fatalf("line %d: class %v", i+1, e["class_uid"])
		}
		for _, msg := range d.check(def, e, fmt.Sprintf("line %d", i+1)) {
			t.Error(msg)
		}
		if e["type_uid"] != e["class_uid"].(float64)*100+e["activity_id"].(float64) {
			t.Errorf("line %d: type_uid %v", i+1, e["type_uid"])
		}
		if e["category_uid"] != 2.0 || at(e, "metadata", "version") != "1.3.0" {
			t.Errorf("line %d: category or version", i+1)
		}
		out = append(out, e)
	}
	return out
}

func at(v any, path ...string) any {
	for _, p := range path {
		if l, ok := v.([]any); ok {
			v = l[0]
		}
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}

func find(es []map[string]any, uid string) map[string]any {
	for _, e := range es {
		if at(e, "finding_info", "uid") == uid {
			return e
		}
	}
	return nil
}

var start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func finding(id, severity, name string) rules.Finding {
	return rules.Finding{RuleID: id, Severity: severity, Title: "Title of " + id, Kind: "Pod", APIVersion: "v1",
		Namespace: "team-a", Name: name, Message: "message about " + name, Remediation: "do this",
		Controls: []string{"tenant-isolation/ipc"}}
}

func scanReport(in report.Input) report.Report {
	in.Version, in.Started, in.Finished = "1.2.3", start, start
	for i := 1; i <= 6; i++ {
		in.Rules = append(in.Rules, rules.Rule{ID: fmt.Sprintf("R-%d", i), Severity: "high", Title: "t"})
	}
	return report.Build(in)
}

func render(t *testing.T, r report.Report, namespace string) []map[string]any {
	t.Helper()
	data, err := ocsf.Scan(r, namespace)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 0 && !ocsf.IsExport(data) {
		t.Error("the export is not seen as our own")
	}
	return events(t, data)
}

func TestScanFindingsAndRuleStates(t *testing.T) {
	r := scanReport(report.Input{Resources: 4,
		Findings: []rules.Finding{finding("R-1", "critical", "a"), finding("R-1", "low", "b"), finding("R-1", "medium", "c"), finding("R-1", "high", "d")},
		Skips: []rules.Skip{
			{RuleID: "R-2", Reason: rules.SkipNotCollected, Detail: "the API server refused the list of NetworkPolicy"},
			{RuleID: "R-3", Reason: rules.SkipPlatform, Detail: "openshift only"},
			{RuleID: "R-4", Reason: rules.SkipNotJudged, Detail: "a setting could not be judged"},
			{RuleID: "R-5", Reason: rules.SkipNotCovered, Detail: "not looked at"},
		}})
	es := render(t, r, "")
	for _, f := range r.Findings {
		e := find(es, f.Fingerprint)
		want := map[string]float64{"critical": 5, "high": 4, "medium": 3, "low": 2}[f.Severity]
		if e == nil || e["severity_id"] != want || at(e, "compliance", "status_id") != 3.0 || at(e, "compliance", "control") != "R-1" ||
			at(e, "resources", "name") != f.Resource.Name || at(e, "remediation", "desc") != "do this" || e["time"] != float64(start.UnixMilli()) {
			t.Errorf("finding %s: %v", f.Severity, e)
		}
	}
	for uid, want := range map[string]struct {
		id     float64
		status string
	}{
		"gpuwarden/error/R-2": {2, "Warning"},
		"gpuwarden/skip/R-3":  {99, "Not applicable"},
		"gpuwarden/skip/R-4":  {2, "Warning"},
		"gpuwarden/skip/R-5":  {2, "Warning"},
		"gpuwarden/pass/R-6":  {1, "Pass"},
	} {
		e := find(es, uid)
		if e == nil || at(e, "compliance", "status_id") != want.id || at(e, "compliance", "status") != want.status || e["severity_id"] != 1.0 {
			t.Errorf("%s: %v", uid, e)
		}
	}
	for _, id := range []string{"R-1", "R-2", "R-3", "R-4", "R-5"} {
		if find(es, "gpuwarden/pass/"+id) != nil {
			t.Errorf("%s is reported as passed", id)
		}
	}
}

func TestScanNeverPassesWhatItDidNotSee(t *testing.T) {
	for name, c := range map[string]struct {
		in        report.Input
		namespace string
		uid       string
	}{
		"empty input":   {report.Input{}, "", "gpuwarden/error/input-objects"},
		"skipped input": {report.Input{Resources: 1, SkippedInputs: []report.SkippedInput{{Path: "x.yaml", Reason: "bad"}}}, "", "gpuwarden/error/input-files"},
		"narrowed":      {report.Input{Resources: 1}, "team-a", "gpuwarden/skip/outside-namespace"},
	} {
		es := render(t, scanReport(c.in), c.namespace)
		if find(es, c.uid) == nil {
			t.Errorf("%s: no %s record", name, c.uid)
		}
		for _, e := range es {
			if at(e, "compliance", "status_id") == 1.0 {
				t.Errorf("%s: a pass: %v", name, at(e, "finding_info", "uid"))
			}
		}
	}
}

func TestScanQuietedRuleDoesNotPass(t *testing.T) {
	es := render(t, scanReport(report.Input{Resources: 1, SlurmQuieted: []rules.Finding{finding("R-2", "high", "q")}}), "")
	if find(es, "gpuwarden/pass/R-2") != nil || find(es, "gpuwarden/skip/R-2") == nil {
		t.Error("a rule with a finding kept out by --slurm-namespaces must not pass")
	}
}

// Names a tenant chooses cannot add a line, reorder text, or reach a field a
// consumer follows. events() refuses every URL typed field.
func TestHostileText(t *testing.T) {
	evil := "x\"}\n{\"class_uid\":2003}\u2028\u202e\x00\xffhttp://evil.example/" + strings.Repeat("y", 100000)
	f := finding("R-1", "high", evil)
	f.Namespace, f.Kind, f.APIVersion, f.Message = evil, evil, evil, evil
	r := scanReport(report.Input{Resources: 1, Findings: []rules.Finding{f},
		SkippedInputs: []report.SkippedInput{{Path: evil, Reason: evil}}})
	data, err := ocsf.Scan(r, "")
	if err != nil {
		t.Fatal(err)
	}
	es := events(t, data)
	if len(es) != bytes.Count(data, []byte("\n")) || len(es) != 3 {
		t.Fatalf("%d events", len(es))
	}
	for _, bad := range []string{"\u2028", "\u202e", "\u0000", "src_url", "url_string", "references", "observables"} {
		for _, e := range es {
			flat := fmt.Sprintf("%v", e)
			if strings.Contains(flat, bad) {
				t.Errorf("%q is in the export", bad)
			}
		}
	}
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(line) > 32<<10 {
			t.Errorf("a line of %d bytes", len(line))
		}
	}
}

func TestAnomaly(t *testing.T) {
	f := anomaly.Finding{ID: anomaly.IDUsageNoRequest, Severity: anomaly.High, Score: 90.4, Reason: "why", Node: "n1",
		Namespace: "a", Pod: "p", Metric: "gpu_util_percent", FirstSeen: start, LastSeen: start.Add(time.Minute), Count: 3}
	run := ocsf.Run{Version: "1.2.3", At: start.Add(time.Hour)}
	coverage := anomaly.Coverage{Evaluated: []string{"ANM-001"}, Partial: []string{"ANM-006"}, NotEvaluated: []string{"ANM-002"}}
	host := ocsf.Gap{Code: "not_judged", About: "host-view", Title: "t", Detail: "the host view is incomplete"}
	data, err := ocsf.Anomaly([]anomaly.Finding{f}, coverage, nil, []ocsf.Gap{host}, run)
	if err != nil {
		t.Fatal(err)
	}
	es := events(t, data)
	for _, uid := range []string{"gpuwarden/degraded/ANM-006", "gpuwarden/not_evaluated/ANM-002", "gpuwarden/not_judged/host-view", "gpuwarden/run/anomaly"} {
		if e := find(es, uid); e == nil || e["severity_id"] != 1.0 {
			t.Errorf("%s: %v", uid, e)
		}
	}
	if len(es) != 5 || es[0]["class_uid"] != 2004.0 || es[0]["severity_id"] != 4.0 || es[0]["risk_score"] != 90.0 ||
		es[0]["time"] != float64(f.LastSeen.UnixMilli()) || es[0]["count"] != 3.0 ||
		es[0]["status_code"] != nil {
		t.Fatalf("%v", es)
	}
	// The identity is what the engine merges on, not what changes on the way.
	g := f
	g.Score, g.Count, g.Reason, g.LastSeen, g.Severity = 10, 9, "other", start.Add(time.Hour), anomaly.Low
	other := f
	other.Pod = "p2"
	data, err = ocsf.Anomaly([]anomaly.Finding{g, other}, coverage, nil, nil, run)
	if err != nil {
		t.Fatal(err)
	}
	again := events(t, data)
	uid := at(es[0], "finding_info", "uid")
	if at(again[0], "finding_info", "uid") != uid || at(again[1], "finding_info", "uid") == uid ||
		!strings.HasPrefix(uid.(string), "v1:") {
		t.Errorf("uids %v %v %v", uid, at(again[0], "finding_info", "uid"), at(again[1], "finding_info", "uid"))
	}
	// A gap keeps its uid when another one appears before it.
	data, err = ocsf.Anomaly(nil, anomaly.Coverage{}, nil, []ocsf.Gap{{Code: "not_judged", About: "source-state", Title: "t", Detail: "d"}, host}, run)
	if err != nil || find(events(t, data), "gpuwarden/not_judged/host-view") == nil {
		t.Errorf("gap uid moved: %s %v", data, err)
	}
	// A run with nothing to report is not an empty file.
	data, err = ocsf.Anomaly(nil, anomaly.Coverage{}, nil, nil, run)
	if err != nil || find(events(t, data), "gpuwarden/run/anomaly") == nil {
		t.Errorf("nothing found: %q %v", data, err)
	}
}

func TestCorrelateUIDCountsUnlistedNames(t *testing.T) {
	uid := func(names int) any {
		f := correlate.Finding{ID: correlate.IDOutflow, Title: "t", Severity: anomaly.Low, Entities: correlate.Entities{Node: "n1", Peer: "unlisted-name", UnlistedNames: names},
			Window: correlate.Window{Start: start, End: start}, DetectableAt: start}
		data, err := ocsf.Correlate(correlate.Report{Findings: []correlate.Finding{f}}, ocsf.Run{Version: "1", At: start})
		if err != nil {
			t.Fatal(err)
		}
		return at(events(t, data)[0], "finding_info", "uid")
	}
	if uid(1) == uid(2) {
		t.Error("one more name, the same uid")
	}
}

func TestCorrelate(t *testing.T) {
	f := correlate.Finding{ID: correlate.IDOutsideJob, Title: "GPU use outside a job", Severity: anomaly.Medium, Confidence: 0.55,
		Entities: correlate.Entities{Node: "n1", Namespace: "a", Pod: "p"}, Window: correlate.Window{Start: start, End: start.Add(time.Minute)},
		DetectableAt: start.Add(time.Second), Evidence: []correlate.Evidence{{Layer: correlate.GPU, Reason: "used", Records: 2, Refs: []string{"f:1"}}},
		Notes: []string{"a note"}}
	later := f
	later.Window.Start = start.Add(time.Hour)
	later.Window.End, later.DetectableAt = later.Window.Start, later.Window.Start
	rep := correlate.Report{
		Layers: []correlate.LayerStatus{{Layer: correlate.GPU, Status: correlate.LayerPresent}, {Layer: correlate.Network, Status: correlate.LayerUnreadable, Reason: "bad file"}},
		Rules: []correlate.RuleStatus{
			{ID: "XLR-001", Title: "a", Status: correlate.StatusEvaluated},
			{ID: "XLR-002", Title: "b", Status: correlate.StatusDegraded, Reason: "no flows"},
			{ID: "XLR-003", Title: "c", Status: correlate.StatusNotEvaluated, Reason: "network is absent"},
			{ID: "XLR-005", Title: "e", Status: correlate.StatusEvaluated, NotApplicable: []string{"declared nodes"}},
		},
		Findings: []correlate.Finding{f, later},
	}
	data, err := ocsf.Correlate(rep, ocsf.Run{Version: "1", At: start})
	if err != nil {
		t.Fatal(err)
	}
	es := events(t, data)
	if len(es) != 13 {
		t.Fatalf("%d events", len(es))
	}
	if es[0]["severity_id"] != 3.0 || es[0]["confidence_score"] != 55.0 || es[0]["start_time"] != float64(start.UnixMilli()) {
		t.Errorf("finding: %v", es[0])
	}
	if at(es[0], "finding_info", "uid") == at(es[1], "finding_info", "uid") {
		t.Error("two findings share a uid")
	}
	for uid, code := range map[string]string{
		"gpuwarden/degraded/XLR-002": "degraded", "gpuwarden/not_evaluated/XLR-003": "not_evaluated",
		"gpuwarden/not_applicable/XLR-005": "not_applicable", "gpuwarden/unreadable/layer-network": "unreadable",
	} {
		if e := find(es, uid); e == nil || e["status_code"] != code {
			t.Errorf("%s: %v", uid, e)
		}
	}
	for _, uid := range []string{"gpuwarden/not_evaluated/XLR-006", "gpuwarden/not_evaluated/XLR-007", "gpuwarden/not_evaluated/XLR-020", "gpuwarden/not_evaluated/XLR-030", "gpuwarden/run/correlate"} {
		if find(es, uid) == nil {
			t.Errorf("no %s", uid)
		}
	}
}

func TestIsExport(t *testing.T) {
	for _, s := range []string{"", "\n", "{}\n", "[]\n", "not json\n",
		`{"class_uid":2003,"metadata":{"product":{"name":"other"}}}` + "\n",
		`{"class_uid":1001,"metadata":{"product":{"name":"GPUWarden"}}}` + "\n",
		`{"class_uid":2003,"metadata":{"product":{"name":"GPUWarden"}}}` + "\nmine\n",
	} {
		if ocsf.IsExport([]byte(s)) {
			t.Errorf("%q is taken for our own file", s)
		}
	}
}

// Objects left out with the system namespaces were not judged, so no rule
// passes, in OCSF and in OpenReports alike.
func TestNoPassWhenSystemNamespacesAreLeftOut(t *testing.T) {
	r := scanReport(report.Input{Resources: 1, SkippedResources: 1, SkippedNamespaces: []string{"kube-system"}})
	es := render(t, r, "")
	for _, e := range es {
		if at(e, "compliance", "status_id") == 1.0 {
			t.Errorf("a pass: %v", at(e, "finding_info", "uid"))
		}
	}
	if e := find(es, "gpuwarden/skip/system-namespaces"); e == nil || at(e, "compliance", "status_id") != 2.0 {
		t.Errorf("system namespaces: %v", e)
	}
	for name, export := range map[string]func(report.Report, report.OpenReportsOptions) ([]byte, error){
		"openreports": report.OpenReports, "policyreport": report.PolicyReports,
	} {
		data, err := export(r, report.OpenReportsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(`result: "pass"`)) || !bytes.Contains(data, []byte("system-namespaces")) {
			t.Errorf("%s:\n%s", name, data)
		}
	}
}

// A declaration makes rules look away, and there is no list of which. So no
// rule passes under one, in any of the three exports, and each says why.
func TestNoPassUnderADeclaration(t *testing.T) {
	for name, in := range map[string]report.Input{
		"--platform-namespaces":  {PlatformNamespaces: []string{"tenant-a"}},
		"tenantNamespaces":       {TenantNamespaces: []string{"tennant-*"}},
		"--system-namespaces":    {SystemNamespaces: []string{"gone"}},
		"confidentialHandlers":   {ConfidentialHandlers: []string{"runc"}},
		"ordinaryHandlers":       {OrdinaryHandlers: []string{"kata-x"}},
		"--tenant-label":         {TenantGrouping: &rules.Grouping{JoinedNamespaces: 1}},
		"--tenant-label removed": {TenantGrouping: &rules.Grouping{JoinedNamespaces: 1, Removed: map[string]int{"R-2": 1}}},
	} {
		in.Resources, in.Findings = 1, []rules.Finding{finding("R-1", "high", "a")}
		r := scanReport(in)
		es := render(t, r, "")
		listed := in.TenantGrouping != nil && in.TenantGrouping.Removed != nil
		e := find(es, "gpuwarden/skip/R-2")
		said, _ := e["message"].(string)
		if e == nil || at(e, "compliance", "status_id") != 2.0 || !strings.Contains(said, strings.Fields(name)[0]) {
			t.Errorf("%s: R-2: %v", name, e)
		}
		// With a list of what was taken out, the other rules still pass.
		if passed := find(es, "gpuwarden/pass/R-3") != nil; passed != listed {
			t.Errorf("%s: R-3 passed: %v", name, passed)
		}
		if find(es, "gpuwarden/pass/R-2") != nil || find(es, "gpuwarden/skip/R-1") != nil {
			t.Errorf("%s: R-2 passed, or the failed R-1 was skipped", name)
		}
		for format, export := range map[string]func(report.Report, report.OpenReportsOptions) ([]byte, error){
			"openreports": report.OpenReports, "policyreport": report.PolicyReports,
		} {
			data, err := export(r, report.OpenReportsOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if n := bytes.Count(data, []byte(`result: "pass"`)); (n > 0) != listed {
				t.Errorf("%s %s: %d passes", name, format, n)
			}
		}
	}
}

// A finding that --slurm-namespaces keeps out takes the pass of its rule, in
// OpenReports too.
func TestQuietedRuleDoesNotPassInOpenReports(t *testing.T) {
	r := scanReport(report.Input{Resources: 1, SlurmNamespaces: []string{"slurm"}, SlurmQuieted: []rules.Finding{finding("R-2", "high", "q")}})
	data, err := report.OpenReports(r, report.OpenReportsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, block := range strings.Split(string(data), "\n  - ") {
		if strings.Contains(block, `"R-2"`) && strings.Contains(block, `result: "pass"`) {
			t.Errorf("R-2 passes:\n%s", block)
		}
	}
}

// A field added to the scope of a report has to be sorted here: does it make
// rules look away? Then report.RuleStates has to know it.
func TestEveryScopeFieldIsSorted(t *testing.T) {
	known := []string{
		"Namespace", "PlatformNamespaces", "SlurmNamespaces", "SystemNamespaces", "TenantNamespaces", "TenantGrouping",
		"ConfidentialHandlers", "OrdinaryHandlers",
		// These add to what is judged, or say nothing about it.
		"ConfidentialNamespaces", "GPUDrivers", "FailOn", "Profile", "Cluster",
		// Only decides whether the tenant label is used. What the grouping
		// then takes out is in TenantGrouping.Removed.
		"PlatformSubjects",
	}
	typ := reflect.TypeOf(report.Scope{})
	for i := range typ.NumField() {
		if name := typ.Field(i).Name; !slices.Contains(known, name) {
			t.Errorf("Scope.%s: does it narrow what the rules judge? Handle it in report.RuleStates and list it here", name)
		}
	}
}

func TestScanRunRecord(t *testing.T) {
	e := find(render(t, scanReport(report.Input{Resources: 3}), ""), "gpuwarden/run/scan")
	if e == nil || at(e, "compliance", "status_id") != 99.0 || e["status_code"] != nil || at(e, "compliance", "status_code") != "run" ||
		!strings.Contains(e["message"].(string), "6 rules") {
		t.Errorf("run record: %v", e)
	}
}

func TestImplausibleTimes(t *testing.T) {
	run := ocsf.Run{Version: "1", At: start}
	for _, bad := range []time.Time{{}, time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)} {
		a, err := ocsf.Anomaly([]anomaly.Finding{{ID: "ANM-001", Severity: anomaly.High, FirstSeen: bad, LastSeen: bad}}, anomaly.Coverage{}, nil, nil, run)
		if err != nil {
			t.Fatal(err)
		}
		c, err := ocsf.Correlate(correlate.Report{Findings: []correlate.Finding{{ID: "XLR-001", Title: "t", Severity: anomaly.High,
			Window: correlate.Window{Start: bad, End: bad}, DetectableAt: bad}}}, run)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []map[string]any{events(t, a)[0], events(t, c)[0]} {
			for _, v := range []any{e["time"], e["start_time"], e["end_time"], at(e, "finding_info", "first_seen_time"), at(e, "finding_info", "last_seen_time")} {
				if v != float64(start.UnixMilli()) {
					t.Errorf("%v: time %v", bad, v)
				}
			}
			if said, _ := at(e, "unmapped", "original_time").(string); said != bad.Format(time.RFC3339Nano) {
				t.Errorf("%v: original_time %q", bad, said)
			}
		}
	}
}

// A tool groups on standard fields: an open finding is New, what is not a
// finding has no status, and a resource has one uid in all three files.
func TestStatusAndResourceIdentity(t *testing.T) {
	scan := render(t, scanReport(report.Input{Resources: 1, Findings: []rules.Finding{finding("R-1", "high", "a")}}), "")
	run := ocsf.Run{Version: "1", At: start}
	data, err := ocsf.Anomaly([]anomaly.Finding{{ID: "ANM-001", Severity: anomaly.High, Node: "n1", Namespace: "team-a", Pod: "a",
		FirstSeen: start, LastSeen: start}}, anomaly.Coverage{NotEvaluated: []string{"ANM-002"}}, nil, nil, run)
	if err != nil {
		t.Fatal(err)
	}
	detected := events(t, data)
	data, err = ocsf.Correlate(correlate.Report{Findings: []correlate.Finding{{ID: "XLR-001", Title: "t", Severity: anomaly.High,
		Entities: correlate.Entities{Node: "n1", Namespace: "team-a", Pod: "a", Tenant: "team-a", Job: "7", GPU: "3"},
		Window:   correlate.Window{Start: start, End: start}, DetectableAt: start}}}, run)
	if err != nil {
		t.Fatal(err)
	}
	joined := events(t, data)
	for _, es := range [][]map[string]any{scan, detected, joined} {
		for _, e := range es {
			uid, _ := at(e, "finding_info", "uid").(string)
			if isFinding := strings.HasPrefix(uid, "v1:"); isFinding && (e["status_id"] != 1.0 || e["status"] != "New") {
				t.Errorf("finding %s: status %v %v", uid, e["status_id"], e["status"])
			} else if !isFinding && (e["status_id"] != nil || e["status"] != nil) {
				t.Errorf("%s is not a finding and has a status", uid)
			}
		}
	}
	for name, c := range map[string]struct {
		event map[string]any
		want  []string // uid, then the owner
	}{
		"scan":    {scan[0], []string{"Pod/team-a/a "}},
		"anomaly": {detected[0], []string{"Pod/team-a/a ", "Node/n1 "}},
		// The tenant owns the pod and the job, not the node or its GPU.
		"correlate": {joined[0], []string{"Pod/team-a/a team-a", "Node/n1 ", "Job/7 team-a", "GPU/n1/3 "}},
	} {
		var got []string
		for _, r := range c.event["resources"].([]any) {
			owner, _ := at(r, "owner", "name").(string)
			got = append(got, fmt.Sprintf("%v %s", at(r, "uid"), owner))
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: resources %q, want %q", name, got, c.want)
		}
	}
}
