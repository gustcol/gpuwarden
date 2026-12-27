// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate/scenario"
	"github.com/gustcol/gpuwarden/pkg/events"
)

func writeEventFile(t *testing.T, path string, evs []events.Event) string {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := events.NewWriter(f)
	for _, e := range evs {
		if err := w.Write(e); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func accountCase(t *testing.T, name string) []events.Event {
	t.Helper()
	evs, err := scenario.Accounts(name, 1)
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

// The history of one run is enough for the next, a rerun says the same, and
// the source of a finding is never learned.
func TestCorrelateAccountHistory(t *testing.T) {
	dir := t.TempDir()
	evs := accountCase(t, "stolen-night-big")
	cut := evs[len(evs)-2].Time // the last login and job
	var old, day []events.Event
	for _, e := range evs {
		if e.Time.Before(cut) {
			old = append(old, e)
		} else {
			day = append(day, e)
		}
	}
	history := filepath.Join(dir, "history.json")
	first := writeEventFile(t, filepath.Join(dir, "old.jsonl"), old)
	code, out, errOut := correlateCode(t, "--events", first, "--baseline", history)
	if code != 0 || !strings.Contains(out, "0 findings") || !strings.Contains(errOut, "a new history is started") {
		t.Fatalf("an ordinary history: exit %d %s\n%s", code, errOut, out)
	}
	today := writeEventFile(t, filepath.Join(dir, "today.jsonl"), day)
	var said []string
	for range 2 {
		code, out, errOut = correlateCode(t, "--events", today, "--baseline", history, "--fail-on", "low")
		if code != 1 || !strings.Contains(out, "[LOW] XLR-007") || !strings.Contains(out, "user=user-a") {
			t.Fatalf("exit %d %s\n%s", code, errOut, out)
		}
		said = append(said, out[strings.Index(out, "1 findings"):])
	}
	if said[0] != said[1] {
		t.Errorf("a rerun says something else:\n%s\n%s", said[0], said[1])
	}
	data, err := os.ReadFile(history)
	if err != nil {
		t.Fatal(err)
	}
	address := day[0].Login.Source
	if strings.Contains(string(data), address) || strings.Contains(string(data), "slurm:") || !strings.Contains(string(data), "flagged") {
		t.Errorf("the history holds too much or too little:\n%s", data)
	}
	if fi, err := os.Stat(history); err != nil || fi.Mode().Perm() != 0o600 {
		t.Error("mode", err)
	}

	// The same in one long run: the source is flagged and not learned later
	// in that run either.
	// Three weeks later the same source is still not known.
	late := append([]events.Event(nil), day...)
	for i := range late {
		e := &late[i]
		e.Time = e.Time.Add(21 * 24 * time.Hour)
		if e.Job != nil {
			j := *e.Job
			start := e.Time
			j.Start, e.Job, e.JobID = &start, &j, "slurm:late"
		}
	}
	for _, d := range []int{-7, -5, -3} {
		l := late[0]
		l.Time = l.Time.Add(time.Duration(d) * 24 * time.Hour)
		late = append(late, l)
	}
	events.SortByTime(late)
	code, out, errOut = correlateCode(t, "--events", writeEventFile(t, filepath.Join(dir, "late.jsonl"), late), "--baseline", history)
	if !strings.Contains(out, "XLR-007 EVALUATED      1 findings") {
		t.Errorf("a flagged source was learned: exit %d %s\n%s", code, errOut, out)
	}
	whole := append(append([]events.Event(nil), evs...), late...)
	events.SortByTime(whole)
	code, out, errOut = correlateCode(t, "--events", writeEventFile(t, filepath.Join(dir, "whole.jsonl"), whole))
	if !strings.Contains(out, "XLR-007 EVALUATED      2 findings") {
		t.Errorf("a source flagged earlier in the run was learned: exit %d %s\n%s", code, errOut, out)
	}
}

func TestCorrelateAccountInputs(t *testing.T) {
	dir := t.TempDir()
	evs := accountCase(t, "stolen-night-big")
	file := writeEventFile(t, filepath.Join(dir, "events.jsonl"), evs)
	address := evs[len(evs)-2].Login.Source

	known := filepath.Join(dir, "known")
	if err := os.WriteFile(known, []byte("# vpn\nuser-a "+address+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := correlateCode(t, "--events", file, "--known-sources", known); code != 0 || !strings.Contains(out, "0 findings") {
		t.Errorf("a listed source: exit %d %s\n%s", code, errOut, out)
	}
	if err := os.WriteFile(known, []byte("user-a not-an-address\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := correlateCode(t, "--events", file, "--known-sources", known); code != 2 {
		t.Errorf("a bad list: exit %d, want 2", code)
	}

	cut := filepath.Join(dir, "cut.jsonl")
	if err := os.WriteFile(cut, []byte(`{"schemaVersion":"1","kind":"lo`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := correlateCode(t, "--events", file, "--events", cut)
	if code != 3 || !strings.Contains(out, "XLR-007 NOT EVALUATED") {
		t.Errorf("a cut file: exit %d\n%s", code, out)
	}

	history := filepath.Join(dir, "history.json")
	if err := os.WriteFile(history, []byte("not a store"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := correlateCode(t, "--events", file, "--baseline", history); code != 2 {
		t.Errorf("a damaged history: exit %d, want 2", code)
	}
	if data, _ := os.ReadFile(history); string(data) != "not a store" {
		t.Error("a history that cannot be read was written over")
	}
	for _, args := range [][]string{{"--baseline", history}, {"--events", file, "--baseline-days", "1"}} {
		if code, _, _ := correlateCode(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

// Logins that say user@domain are matched to jobs with --login-domain.
func TestCorrelateLoginDomain(t *testing.T) {
	evs := accountCase(t, "stolen-night-big")
	for i := range evs {
		if evs[i].Kind == events.KindLogin {
			evs[i].User += "@corp.example"
		}
	}
	path := writeEventFile(t, filepath.Join(t.TempDir(), "events.jsonl"), evs)
	code, out, errOut := correlateCode(t, "--events", path)
	if code != 3 || !strings.Contains(out, "0 findings") || !strings.Contains(out, "--login-domain") {
		t.Errorf("without the domain: exit %d %s\n%s", code, errOut, out)
	}
	code, out, errOut = correlateCode(t, "--events", path, "--login-domain", "corp.example")
	if code != 0 || !strings.Contains(out, "XLR-007 EVALUATED      1 findings") {
		t.Errorf("with the domain: exit %d %s\n%s", code, errOut, out)
	}
	for _, args := range [][]string{
		{"--events", path, "--login-domain", "@corp.example"},
		{"--sacct", path, "--login-domain", "corp.example"},
	} {
		if code, _, errOut = correlateCode(t, args...); code != 2 || !strings.Contains(errOut, "--login-domain") {
			t.Errorf("%v: exit %d %s", args, code, errOut)
		}
	}
}

// A site with text logs only, whose logins all carry a domain, sees nothing
// without --login-domain and says so.
func TestCorrelateTextLogDomain(t *testing.T) {
	evs := accountCase(t, "stolen-night-big")
	var office string
	for i := range evs {
		if evs[i].Kind == events.KindLogin {
			if office == "" {
				office = evs[i].Login.SourceNet
			}
			evs[i].User += "@corp.example"
			evs[i].Login.Unverified = true
		}
	}
	dir := t.TempDir()
	path := writeEventFile(t, filepath.Join(dir, "events.jsonl"), evs)
	known := filepath.Join(dir, "known")
	if err := os.WriteFile(known, []byte(scenario.AccountUser+" "+office+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := correlateCode(t, "--events", path, "--known-sources", known)
	if code != 3 || !strings.Contains(out, "0 findings") || !strings.Contains(out, "--login-domain") {
		t.Errorf("without the domain: exit %d %s\n%s", code, errOut, out)
	}
	code, out, errOut = correlateCode(t, "--events", path, "--known-sources", known, "--login-domain", "corp.example")
	if code != 0 || !strings.Contains(out, "XLR-007 EVALUATED      1 findings") {
		t.Errorf("with the domain: exit %d %s\n%s", code, errOut, out)
	}
}

// Whoever gives job records or an option of XLR-007 asks for the rule: with
// no login it was not run, and the run is incomplete. Node records alone do
// not ask.
func TestCorrelateNodeRecordsAndAccountRule(t *testing.T) {
	telem, sacct, flows := writeScenarioFiles(t, "s3-obvious")
	clean := []string{"--telemetry", telem, "--sacct", sacct, "--flows", flows, "--platform-tenants", "monitoring", "--slurm-nodes", "slurm-node-[0-1]"}
	dir := t.TempDir()
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	node := writeEventFile(t, filepath.Join(dir, "node.jsonl"), []events.Event{{SchemaVersion: events.SchemaVersion, Kind: events.KindUsage,
		Source: "cadvisor", Time: at, Node: "n1", Namespace: "team-a", Pod: "p", Usage: &events.Usage{CPUCores: 0.5, WindowSeconds: 60}}})
	jobs := writeEventFile(t, filepath.Join(dir, "jobs.jsonl"), []events.Event{{SchemaVersion: events.SchemaVersion, Kind: events.KindJob,
		Source: "sacct", Time: at, User: "user-a", JobID: "slurm:1", Job: &events.Job{State: "completed", Start: &at, GPUs: 1}}})
	known := filepath.Join(dir, "known")
	if err := os.WriteFile(known, []byte("* 192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		extra []string
		want  int
	}{
		{"a node file", nil, 0},
		{"jobs beside it", []string{"--events", jobs}, 3},
		{"a history", []string{"--baseline", filepath.Join(dir, "history.json")}, 3},
		{"known sources", []string{"--known-sources", known}, 3},
		{"a login domain", []string{"--login-domain", "corp.example"}, 3},
	} {
		args := append(append(append([]string(nil), clean...), "--events", node), c.extra...)
		code, out, errOut := correlateCode(t, args...)
		if code != c.want || !strings.Contains(out, "XLR-007 NOT EVALUATED") {
			t.Errorf("%s: exit %d, want %d, %s\n%s", c.name, code, c.want, errOut, out)
		}
	}
}
