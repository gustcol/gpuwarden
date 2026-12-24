// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func anomalyOn(t *testing.T, content string, args ...string) (int, string, string) {
	t.Helper()
	in := filepath.Join(t.TempDir(), "t.jsonl")
	if err := os.WriteFile(in, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return capture(t, func() int { return runAnomaly(append([]string{"--in", in}, args...)) })
}

const stateLine = `{"schemaVersion":"1","type":"source_state","source":"proc","time":"2026-03-01T12:00:00Z","node":"n\u001b[2J","state":"error","unreadableProcesses":3,"namespace":"t","pod":"p\u001b[31m"}` + "\n"

const podLine = `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T12:00:00Z","node":"n","namespace":"t","pod":"p","gpuRequest":0}` + "\n"

// States alone are not a recording that was checked.
func TestAnomalyOfStatesAloneExits3(t *testing.T) {
	for name, content := range map[string]string{
		"error": stateLine,
		"ok":    strings.Replace(stateLine, `"state":"error"`, `"state":"ok"`, 1),
	} {
		if code, _, errOut := anomalyOn(t, content); code != 3 || strings.ContainsRune(errOut, 0x1b) {
			t.Errorf("%s: exit %d, %q", name, code, errOut)
		}
	}
	// As the agent writes it when the scan fails and nothing else is on.
	out := filepath.Join(t.TempDir(), "a.jsonl")
	capture(t, func() int {
		return runAgent([]string{"--once", "--kube", "off", "--host-pid", "--proc-root", "/nonexistent", "--out", out, "--listen", ""})
	})
	if code, _, _ := capture(t, func() int { return runAnomaly([]string{"--in", out}) }); code != 3 {
		t.Errorf("failed scan: exit %d", code)
	}
}

func TestAnomalyNotesAnIncompleteHostView(t *testing.T) {
	code, out, _ := anomalyOn(t, podLine+stateLine)
	if code != 0 || !strings.Contains(out, "note: the host view is incomplete") || !strings.Contains(out, "ANM-002, ANM-006 and ANM-007") ||
		!strings.Contains(out, "1 pod(s)") || strings.ContainsRune(out, 0x1b) {
		t.Errorf("exit %d, %q", code, out)
	}
	_, out, _ = anomalyOn(t, podLine+stateLine, "--format", "json")
	var rep struct {
		Notes      []string `json:"notes"`
		UnreadPods []string `json:"unreadPods"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "incomplete") || len(rep.UnreadPods) != 1 {
		t.Errorf("json = %s", out)
	}
	if _, out, _ = anomalyOn(t, podLine, "--format", "json"); strings.Contains(out, "notes") || strings.Contains(out, "unreadPods") {
		t.Errorf("nothing to note: %s", out)
	}
}

func TestAnomalyNotesARecordingWithoutStates(t *testing.T) {
	proc := `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":"2026-03-01T12:00:00Z","node":"n","pid":1,"devices":["/dev/nvidia0"]}` + "\n"
	if _, out, _ := anomalyOn(t, proc); !strings.Contains(out, "no source_state record") {
		t.Errorf("%q", out)
	}
}

// A pod whose utilization is never there is named, not called idle. The name
// comes from the recording, so it is escaped.
func TestAnomalyNotesPodsWithoutUtilization(t *testing.T) {
	var in string
	for _, at := range []string{"12:00", "12:02"} {
		in += `{"schemaVersion":"1","type":"pod","source":"kube","time":"2026-03-01T` + at + `:00Z","node":"n","namespace":"t","pod":"p\u001b[31m","gpuRequest":1}` + "\n"
	}
	code, out, _ := anomalyOn(t, in, "--idle-after", "1m")
	if code != 0 || !strings.Contains(out, "utilization samples are missing for 1 pod(s)") || strings.Contains(out, "ANM-008 score") || strings.ContainsRune(out, 0x1b) {
		t.Errorf("exit %d, %q", code, out)
	}
}

// healthy is two hours of one busy GPU pod with no Xid value, as dcgm-exporter
// serves a GPU that never had a fault.
func healthy(step time.Duration) string {
	var b strings.Builder
	start := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for at := start; at.Before(start.Add(2 * time.Hour)); at = at.Add(step) {
		pre := `{"schemaVersion":"1","time":"` + at.Format(time.RFC3339) + `","node":"n","namespace":"t","pod":"p",`
		b.WriteString(pre + `"type":"pod","source":"kube","gpuRequest":1}` + "\n")
		b.WriteString(pre + `"type":"gpu_usage","source":"dcgm","gpu":"0","fbUsedMiB":500,"gpuUtilPercent":50}` + "\n")
		b.WriteString(pre + `"type":"gpu_process","source":"proc","pid":1,"devices":["/dev/nvidia0"]}` + "\n")
	}
	return b.String()
}

// No Xid value is the normal state before a first fault. It is reported as not
// evaluated, and it does not make the run incomplete.
func TestAnomalyWithoutXidValuesIsCompleteAndSaysSo(t *testing.T) {
	prom := filepath.Join(t.TempDir(), "a.prom")
	code, out, _ := anomalyOn(t, healthy(15*time.Second), "--metrics", prom)
	if code != 0 || !strings.Contains(out, "note: ANM-009 not evaluated") || !strings.Contains(out, "not enabled") {
		t.Errorf("exit %d, %q", code, out)
	}
	m, err := os.ReadFile(prom)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`gpuwarden_run_complete{command="anomaly"} 1`, `gpuwarden_rule_not_evaluated{command="anomaly",rule="ANM-009"} 1`} {
		if !strings.Contains(string(m), want) {
			t.Errorf("metrics miss %q:\n%s", want, m)
		}
	}
	_, out, _ = anomalyOn(t, healthy(15*time.Second), "--format", "json")
	var rep struct {
		NotEvaluated []struct{ Rule, Reason string } `json:"notEvaluated"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.NotEvaluated) != 1 || rep.NotEvaluated[0].Rule != "ANM-009" || rep.NotEvaluated[0].Reason == "" {
		t.Errorf("notEvaluated = %+v", rep.NotEvaluated)
	}
}

func TestAnomalyNotesRoundsTooFarApart(t *testing.T) {
	_, out, _ := anomalyOn(t, healthy(6*time.Minute))
	if !strings.Contains(out, "more than 5m0s apart") || strings.Contains(out, "samples are missing") {
		t.Errorf("%q", out)
	}
}

// What a recording cannot judge is listed in notEvaluated, and a short one is
// said in words too.
func TestAnomalyListsWhatIsNotEvaluated(t *testing.T) {
	var short, noDCGM string
	for i := 0; i < 30; i++ {
		at := time.Date(2026, 3, 1, 12, i, 0, 0, time.UTC).Format(time.RFC3339)
		pre := `{"schemaVersion":"1","time":"` + at + `","node":"n","namespace":"t","pod":"p",`
		pod := pre + `"type":"pod","source":"kube","gpuRequest":1}` + "\n"
		noDCGM += pod
		short += pod + pre + `"type":"gpu_usage","source":"dcgm","gpu":"0","fbUsedMiB":500,"gpuUtilPercent":0}` + "\n"
	}
	for name, c := range map[string]struct{ in, rule, note string }{
		"30 minutes": {short, "ANM-008", "ANM-008 not evaluated"},
		"no DCGM":    {noDCGM, "ANM-009", ""},
	} {
		_, out, _ := anomalyOn(t, c.in, "--format", "json")
		var rep struct {
			NotEvaluated []struct{ Rule, Reason string } `json:"notEvaluated"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("%s: %v in %q", name, err, out)
		}
		found := false
		for _, n := range rep.NotEvaluated {
			found = found || (n.Rule == c.rule && n.Reason != "")
		}
		if !found {
			t.Errorf("%s: notEvaluated = %+v", name, rep.NotEvaluated)
		}
		if _, text, _ := anomalyOn(t, c.in); c.note != "" && !strings.Contains(text, c.note) {
			t.Errorf("%s: %q", name, text)
		}
	}
}
