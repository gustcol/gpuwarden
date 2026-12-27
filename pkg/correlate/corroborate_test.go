// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// XLR-007 alone is low. A finding of XLR-001 to 003 on the same job, or on
// another job of the same user, makes it medium.
func TestNewSourceMediumNeedsOtherEvidence(t *testing.T) {
	const office, elsewhere = "192.0.2.10", "198.51.100.10"
	login := func(user, address string, when time.Time, verified bool) events.Event {
		return events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindLogin, Source: "sshd", Time: when, Node: "login-0", User: user,
			Login: &events.Login{Service: "sshd", Outcome: "accepted", Source: address, SourceNet: events.SourceNet(address), Unverified: !verified}}
	}
	job := func(user, id, ns, pod string, when time.Time, gpus int) events.Event {
		uid := ""
		if pod != "" {
			uid = "uid-" + ns + "-" + pod
		}
		return events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindJob, Source: "kube", Time: when, User: user, JobID: id, Namespace: ns, Pod: pod, PodUID: uid,
			Job: &events.Job{State: "completed", Start: &when, GPUs: gpus}}
	}
	// The pod team-b/web holds no GPU and uses one: XLR-001.
	w := base()
	w.pod(0, 120, "n1", "team-b", "web", 0)
	w.usage(50, 60, "n1", "team-b", "web", flat(40))
	w.proc(50, 60, "n1", "team-b", "web", "python3")

	analyze := func(extra []events.Event, verified bool) Finding {
		t.Helper()
		var evs []events.Event
		for d := 30; d > 0; d-- {
			day := t0.Add(-time.Duration(d) * 24 * time.Hour)
			evs = append(evs, login("user-a", office, day.Add(-time.Hour), true), job("user-a", "slurm:"+day.Format("0102"), "", "", day, 1))
		}
		evs = append(evs, login("user-a", elsewhere, at(-30), verified))
		ds := w.ds(t)
		ds.AddEvents("events.jsonl", append(evs, extra...))
		rep := run(t, ds)
		one(t, rep, IDOutsideJob)
		return one(t, rep, IDNewSource)
	}
	cases := []struct {
		name     string
		extra    []events.Event
		verified bool
		want     anomaly.Severity
		why      string
	}{
		{"the same job", []events.Event{job("user-a", "", "team-b", "web", at(0), 8)}, true, anomaly.Medium, "on the same job"},
		{"another job of the user", []events.Event{
			job("user-a", "slurm:9000", "", "", at(0), 8), job("user-a", "", "team-b", "web", at(1), 1),
		}, true, anomaly.Medium, "another job of the user, k8s:uid-team-b-web"},
		{"somebody else's job", []events.Event{
			job("user-a", "slurm:9000", "", "", at(0), 8), job("user-b", "", "team-b", "web", at(1), 1),
		}, true, anomaly.Low, ""},
		{"the same name without its uid", []events.Event{func() events.Event {
			e := job("user-a", "", "team-b", "web", at(0), 8)
			e.PodUID = ""
			return e
		}()}, true, anomaly.Low, ""},
		{"an unverified login", []events.Event{job("user-a", "", "team-b", "web", at(0), 8)}, false, anomaly.Low, ""},
	}
	for _, c := range cases {
		f := analyze(c.extra, c.verified)
		notes := strings.Join(f.Notes, "; ")
		if f.Severity != c.want || strings.Contains(notes, "medium because") != (c.why != "") || !strings.Contains(notes, c.why) {
			t.Errorf("%s: %s, notes %q", c.name, f.Severity, notes)
		}
	}
}

// A finding outside the window of the login does not count.
func TestCorroborateWindow(t *testing.T) {
	finding := func(id, job string, from, to time.Time) Finding {
		return Finding{ID: id, Severity: anomaly.Low, Entities: Entities{Job: job, User: "user-a"}, Window: Window{from, to}}
	}
	ds := NewDataset()
	ds.Jobs = []Job{{Kind: "slurm", ID: "7_1", User: "user-a", Start: at(1)}, {Kind: "slurm", ID: "8", User: "user-a", Start: at(1)}}
	login := at(0)
	for _, c := range []struct {
		name string
		g    Finding
		want anomaly.Severity
	}{
		{"same job, an array task", finding(IDOutflow, "7_1", at(5), at(9)), anomaly.Medium},
		{"same id long before", finding(IDOutflow, "7", at(-3000), at(-2000)), anomaly.Low},
		{"same id long after", finding(IDOutflow, "7", at(3000), at(3010)), anomaly.Low},
		{"other job, in the window", finding(IDHiddenMiner, "8", at(600), at(610)), anomaly.Medium},
		{"other job, after the window", finding(IDHiddenMiner, "8", at(800), at(810)), anomaly.Low},
		{"a rule that does not count", finding(IDCrossTenant, "7", at(5), at(9)), anomaly.Low},
	} {
		fs := []Finding{c.g, finding(IDNewSource, "slurm:7", login, at(2))}
		fs[1].jobs, fs[1].account = []string{"slurm:7"}, "user-a"
		corroborate(&index{ds: ds}, fs, time.Minute)
		if fs[1].Severity != c.want {
			t.Errorf("%s: %s", c.name, fs[1].Severity)
		}
	}
}
