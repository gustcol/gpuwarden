// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The recordings of lab/k8s-abuse give the findings its README lists, with and
// without the history. When a rule changes what it says about them, change the
// table there too.
func TestLabK8sRecordings(t *testing.T) {
	const (
		lab      = "../../lab/k8s-abuse/"
		platform = "kube-system,netobserv,netobserv-privileged,gpuwarden-system,cert-manager,local-path-storage"
	)
	events := func(dir, audit string) string {
		out := filepath.Join(t.TempDir(), "events.jsonl")
		code, _, errOut := capture(t, func() int {
			return run([]string{"events", "--from", "kube", "--in", lab + dir + "/objects.json", "--audit", lab + dir + "/" + audit, "--out", out})
		})
		if code != 0 {
			t.Fatalf("events of %s: exit %d: %s", dir, code, errOut)
		}
		return out
	}
	history := events("history", "audit.jsonl")
	for _, tc := range []struct {
		phase   string
		history bool
		want    []string
	}{
		{"clean", false, nil},
		{"clean", true, nil},
		{"cases", false, []string{"XLR-003 low", "XLR-004 medium", "XLR-005 high", "XLR-040 low"}},
		{"cases", true, []string{"XLR-003 low", "XLR-004 medium", "XLR-005 high", "XLR-007 low", "XLR-040 low"}},
	} {
		name := tc.phase
		if tc.history {
			name += " with history"
		}
		t.Run(name, func(t *testing.T) {
			dir := "recordings/" + tc.phase
			args := []string{"--telemetry", lab + dir + "/agent.jsonl", "--flows", lab + dir + "/flows.jsonl",
				"--events", events(dir, "audit.jsonl"), "--platform-tenants", platform, "--format", "json"}
			if tc.history {
				args = append(args, "--events", history)
			}
			// The recordings are incomplete: no GPU, and some traffic the
			// converter could not use.
			code, out, errOut := correlateCode(t, args...)
			if code != 3 {
				t.Fatalf("exit %d: %s", code, errOut)
			}
			var report struct {
				Findings []struct {
					ID       string `json:"id"`
					Severity string `json:"severity"`
				} `json:"findings"`
				Rules []struct {
					ID    string   `json:"id"`
					Notes []string `json:"notes"`
				} `json:"rules"`
			}
			if err := json.Unmarshal([]byte(out), &report); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range report.Findings {
				got = append(got, f.ID+" "+f.Severity)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) {
				t.Errorf("findings %v, want %v", got, tc.want)
			}
			// Without the history the account is not judged, and the rule
			// says so.
			said := false
			for _, r := range report.Rules {
				said = said || r.ID == "XLR-007" && strings.Contains(strings.Join(r.Notes, " "), "no known source yet")
			}
			if said == tc.history {
				t.Errorf("note about an unknown source: %v, with history %v", said, tc.history)
			}
		})
	}
}
