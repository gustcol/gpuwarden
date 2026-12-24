// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
