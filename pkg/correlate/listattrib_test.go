// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A match on a Slurm node is put on a job only when every matching record lies
// inside that one job. Otherwise another tenant would be blamed for it. A
// process also says by its cgroup which job it is in.
func TestListMatchIsOnlyAttributedToAJobThatHoldsAllOfIt(t *testing.T) {
	type job struct {
		id, account string
		from, to    int
	}
	one := []job{{"1", "a", 10, 40}}
	for name, c := range map[string]struct {
		from, to int // ticks of the matching records
		jobs     []job
		flow     string // the job named for flow records, "" for none
		process  string // and for processes in the cgroup of job 1
	}{
		"inside":          {20, 30, one, "1", "1"},
		"within the skew": {10, 40, one, "1", "1"},
		"before it":       {0, 20, one, "", ""},
		"after it":        {30, 60, one, "", ""},
		"two in a row":    {20, 60, []job{{"1", "a", 10, 40}, {"2", "b", 45, 90}}, "", ""},
		"two at once":     {20, 30, []job{{"1", "a", 10, 40}, {"2", "b", 10, 40}}, "", "1"},
		"no job":          {60, 70, one, "", ""},
	} {
		for kind, want := range map[string]string{"flow": c.flow, "process": c.process} {
			t.Run(name+" "+kind, func(t *testing.T) {
				w := &world{}
				if kind == "process" {
					w.proc(c.from, c.to, "s1", "", "", "listedminer")
					inJob(w, "1", "", "")
				} else {
					for i := c.from; i <= c.to; i += 10 {
						w.flow(i, "s1", "", "", 100, nil)
					}
				}
				for _, j := range c.jobs {
					w.job(j.id, j.account, "s1", j.from, j.to)
				}
				w.span(0, 90)
				f := minerFinding(t, withLists(t, w.ds(t), miningLists))
				account := map[string]string{"1": "a"}[want]
				if f.Entities.Job != want || f.Entities.Tenant != account {
					t.Errorf("job %q tenant %q, want %q", f.Entities.Job, f.Entities.Tenant, want)
				}
				if n := strings.Join(f.Notes, "; "); (want != "") != (n == "") || (want == "" && !strings.Contains(n, unnamedNote)) {
					t.Errorf("notes %q", n)
				}
			})
		}
	}
}

// After the end of the stated period, nothing says the job was still running.
func TestRunningJobIsNamedOnlyUpToTheEndOfTheFile(t *testing.T) {
	for to, want := range map[int]string{30: "1", 200: ""} {
		w := &world{}
		for i := 20; i <= to; i += 10 {
			w.flow(i, "s1", "", "", 100, nil)
		}
		w.job("1", "a", "s1", 0, -1)
		w.job("2", "b", "s2", 0, 60)
		w.span(0, 60)
		if f := minerFinding(t, withLists(t, w.ds(t), miningLists)); f.Entities.Job != want {
			t.Errorf("records to %d: job %q, want %q", to, f.Entities.Job, want)
		}
	}
}

// A flow record that runs on after the job ends may hold what came next.
func TestLongFlowRecordPastTheJobIsNotAttributed(t *testing.T) {
	w := &world{}
	w.flow(30, "s1", "", "", 100, func(f *Flow) { f.DurationSeconds = 3600 })
	w.job("1", "a", "s1", 10, 40)
	w.span(0, 120)
	if f := minerFinding(t, withLists(t, w.ds(t), miningLists)); f.Entities.Job != "" || f.Entities.Tenant != "" {
		t.Errorf("%+v", f.Entities)
	}
}

// A running job is known to run only up to the last time in its own file. A
// later file that does not list it says nothing about it.
func TestRunningJobStopsAtTheHorizonOfItsOwnFile(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, -1)
	w.job("2", "b", "s2", 0, 60)
	d := w.ds(t)
	later := &world{}
	later.job("3", "b", "s2", 30, 480)
	text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
	if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: 8h\n  tenants: {a: 1}\n")
	// Job 1 is known for one hour of the eight, not for all of them.
	if fs := findings(Analyze(d, cfg), IDOverShare); len(fs) != 0 {
		t.Errorf("%+v", fs)
	}
}

// Each sacct file has its own stated period. Two that meet cover the window,
// two with a hole between them do not.
func TestSacctFilesWithAHoleDoNotCoverTheWindow(t *testing.T) {
	for meets, want := range map[int]string{60: StatusEvaluated, 61: StatusEvaluated, 120: StatusDegraded} {
		w := &world{}
		w.job("1", "b", "s1", 0, 60)
		w.span(0, 60)
		d := w.ds(t)
		later := &world{}
		later.job("2", "b", "s1", meets, 480)
		text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
		if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := d.StateSacctSpan(Window{at(meets), at(480)}); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, "gpuShares:\n  window: 8h\n  tenants: {a: 1}\n")
		if st, _ := ruleStatus(Analyze(d, cfg), IDOverShare); st.Status != want {
			t.Errorf("second period from %d: %+v", meets, st)
		}
	}
}

// An unlisted address that stands for whatever the node polls regularly.
const polled = "203.0.113.200"

func toPeer(p string) func(*Flow) { return func(f *Flow) { f.Peer = p } }

// A time daemon, a monitoring agent and a license client make the same small
// regular flows as a miner, and a flow record holds a node and a time only. So
// regular flows alone name nobody, whoever held the node.
func TestRegularFlowsAloneNameNobody(t *testing.T) {
	every64s := func(w *world) {
		for n := range 20 {
			w.flow(20, "s1", "", "", 100, func(f *Flow) { f.Peer, f.Time = polled, at(20).Add(time.Duration(n)*64*time.Second) })
		}
	}
	for name, c := range map[string]struct {
		end    int // of job 1, -1 while it runs
		second bool
		lists  string
		note   string
	}{
		"a running job":             {-1, false, "", "job 1 held s1 in that period, but a daemon of the node"},
		"a job that ended":          {60, false, "", "job 1 held s1 in that period, but a daemon of the node"},
		"a list that matches none":  {60, false, miningLists, "job 1 held s1 in that period, but a daemon of the node"},
		"two jobs of one tenant":    {30, true, "", "jobs 1, 2 held s1 in that period, but a daemon of the node"},
		"a process list, no record": {60, false, "processes: [listedminer]\n", "job 1 held s1 in that period, but a daemon of the node"},
	} {
		w := &world{}
		every64s(w)
		w.job("1", "acct", "s1", 10, c.end)
		if c.second {
			w.job("2", "acct", "s1", 30, 90)
		}
		w.span(0, 90)
		cfg := DefaultConfig()
		if c.lists != "" {
			cfg.Lists = opLists(t, c.lists)
		}
		f := minerFinding(t, Analyze(w.ds(t), cfg))
		n := strings.Join(f.Notes, "; ")
		if f.Entities.Job != "" || f.Entities.Tenant != "" || !strings.Contains(n, c.note) || !strings.Contains(n, unnamedNote) || strings.Contains(n, "acct") {
			t.Errorf("%s: %+v, notes %q", name, f.Entities, n)
		}
	}
}

// restsOn is the start of the note of a name given to a finding that holds more
// than the records that carry it, with the time those records span.
func restsOn(what string, from, to int) string {
	return fmt.Sprintf("the name rests on the %s, from %s to %s", what, stamp(at(from)), stamp(at(to)))
}

const (
	onListed    = "listed records"
	onProcess   = "matching process records"
	onBoth      = "listed records and the matching process records"
	besides     = "; the regular flows in this finding may come from the node itself or from another job"
	notListed   = "; the listed flows are not attributed ("
	listedPool  = "pool.example.com:443"
	defaultPool = "203.0.113.9:443"
)

// A listed flow or a process in the job's cgroup carries a name on its own.
// The regular flows of the same finding are not attributed, so where they lie
// changes nothing.
func TestRegularFlowsThatMeetAMatch(t *testing.T) {
	listed := func(ticks ...int) func(w *world) {
		return func(w *world) {
			for _, i := range ticks {
				w.flow(i, "s1", "", "", 100, toPeer("pool.example.com"))
			}
		}
	}
	both := func(a, b func(*world)) func(*world) { return func(w *world) { a(w); b(w) } }
	process := func(w *world) { w.proc(20, 30, "s1", "", "", "listedminer"); inJob(w, "1", "", "") }
	const past = 20 * 60 // seconds: from any tick used here into job 2
	lasting := func(i int, s float64) func(*world) {
		return func(w *world) {
			w.flow(i, "s1", "", "", 100, func(f *Flow) { f.Peer, f.DurationSeconds = polled, s })
		}
	}
	for name, c := range map[string]struct {
		add        func(w *world)
		want, note string
	}{
		"nothing":                          {func(*world) {}, "", "but a daemon of the node"},
		"listed flows inside":              {listed(22, 23), "1", restsOn(onListed, 22, 23) + besides},
		"listed flows past the job":        {listed(31, 33, 50, 60), "", "a record runs on until " + stamp(at(60))},
		"a process of the job":             {process, "1", restsOn(onProcess, 20, 30) + besides},
		"a process and listed flows":       {both(process, listed(22, 23)), "1", restsOn(onBoth, 20, 30) + besides},
		"a regular record reaches past":    {both(listed(22, 23), func(w *world) { w.flows[11].DurationSeconds = past }), "1", restsOn(onListed, 22, 23) + besides},
		"a duplicate reaches past":         {both(listed(22, 23), lasting(31, past)), "1", restsOn(onListed, 22, 23) + besides},
		"past the job, with a process":     {both(process, func(w *world) { w.flows[11].DurationSeconds = past }), "1", restsOn(onProcess, 20, 30) + besides},
		"a listed record reaches past":     {both(listed(22, 23), func(w *world) { w.flows[13].DurationSeconds = past }), "", "a record runs on until " + stamp(at(23+20))},
		"a listed record reaches, process": {both(process, both(listed(22), func(w *world) { w.flows[12].DurationSeconds = past + 8*60 })), "1", restsOn(onProcess, 20, 30) + notListed},
	} {
		w := &world{}
		for i := 20; i < 32; i++ {
			w.flow(i, "s1", "", "", 100, toPeer(polled))
		}
		c.add(w)
		w.job("1", "a", "s1", 10, 40)
		w.job("2", "b", "s1", 45, 90)
		w.span(0, 90)
		rep := withLists(t, w.ds(t), "pools: [pool.example.com]\nprocesses: [listedminer]\n")
		f := minerFinding(t, rep)
		account := map[string]string{"1": "a"}[c.want]
		n := strings.Join(f.Notes, "; ")
		if f.Entities.Job != c.want || f.Entities.Tenant != account || !strings.Contains(n, c.note) {
			t.Errorf("%s: job %q tenant %q, want %q with %q (%v)", name, f.Entities.Job, f.Entities.Tenant, c.want, c.note, f.Notes)
		}
	}
}

// pollForDays is what a time daemon or a monitoring agent of s1 sends.
func pollForDays(w *world) {
	for i := 0; i <= 3*24*60; i += 5 {
		w.flow(i, "s1", "", "", 100, toPeer(polled))
	}
}

// A node that polls something all the time must not hide every name: the
// listed flows are judged alone.
func TestConstantPollDoesNotHideAListedName(t *testing.T) {
	for name, c := range map[string]struct {
		lasts float64 // seconds of the second listed record
		job   string
	}{
		"inside one job":                   {0, "1"},
		"one record into another tenant's": {200 * 60, ""},
	} {
		w := &world{}
		pollForDays(w)
		w.flow(1000, "s1", "", "", 100, toPeer("pool.example.com"))
		w.flow(1005, "s1", "", "", 100, func(f *Flow) { f.Peer, f.DurationSeconds = "pool.example.com", c.lasts })
		w.job("1", "a", "s1", 900, 1100)
		w.job("2", "b", "s1", 1200, 1500)
		w.span(0, 4400)
		f := minerFinding(t, withLists(t, w.ds(t), miningLists))
		n := strings.Join(f.Notes, "; ")
		account := map[string]string{"1": "a"}[c.job]
		if f.Entities.Job != c.job || f.Entities.Tenant != account || !f.Window.Start.Equal(at(0)) || f.Window.End.Before(at(4320)) {
			t.Errorf("%s: %+v window %v (%v)", name, f.Entities, f.Window, f.Notes)
		}
		want := c.job != ""
		if strings.Contains(n, restsOn(onListed, 1000, 1005)+besides) != want || strings.Contains(n, unnamedNote) == want || strings.Contains(n, "severity") {
			t.Errorf("%s: notes %q", name, n)
		}
		// A name stands next to nothing of the flows it does not rest on. An
		// unnamed finding shows the peer as before.
		if peer := map[bool]string{true: listedPool, false: polled + ":443"}[want]; f.Entities.Peer != peer {
			t.Errorf("%s: peer %q, want %q", name, f.Entities.Peer, peer)
		}
	}
}

// A process is proven by its cgroup, so the poll beside it changes neither the
// name nor what the name needs. It adds a layer, and a note says so.
func TestConstantPollBesideAProcessNamesItAsAlone(t *testing.T) {
	const higher = "the severity is medium only because of the regular flows, which are not attributed; without them it would be low"
	for name, c := range map[string]struct{ stated bool }{"a stated period": {true}, "none": {false}} {
		var got [2]Finding
		for i, poll := range []bool{false, true} {
			w := &world{}
			if poll {
				pollForDays(w)
			}
			w.proc(1000, 1010, "s1", "", "", "listedminer")
			inJob(w, "1", "", "")
			w.job("1", "a", "s1", 900, 1100)
			w.job("2", "b", "s1", 1200, 1500)
			if c.stated {
				w.span(0, 4400)
			}
			got[i] = minerFinding(t, withLists(t, w.ds(t), miningLists))
		}
		alone, polledToo := got[0], got[1]
		if alone.Entities.Job != "1" || polledToo.Entities.Job != "1" || polledToo.Entities.Tenant != "a" {
			t.Errorf("%s: alone %+v, with a poll %+v (%v)", name, alone.Entities, polledToo.Entities, polledToo.Notes)
		}
		n := strings.Join(polledToo.Notes, "; ")
		if polledToo.Entities.Peer != "" {
			t.Errorf("%s: peer %q", name, polledToo.Entities.Peer)
		}
		if !strings.Contains(n, restsOn(onProcess, 1000, 1010)+besides) || !strings.Contains(n, higher) || polledToo.Severity != anomaly.Medium || alone.Severity != anomaly.Low {
			t.Errorf("%s: severity %v and %v, notes %q", name, alone.Severity, polledToo.Severity, n)
		}
	}
}

// A listed flow that cannot be attributed at all does not take away what the
// cgroup of a process proves. One that clearly belongs to another job does.
func TestProcessNamesWhenListedFlowsCannotBeAttributed(t *testing.T) {
	for name, c := range map[string]struct {
		tick    int
		lasts   float64
		add     func(w *world)
		noSpan  bool
		want    string
		because string
	}{
		"no stated period":        {1020, 0, nil, true, "1", "does not say which period"},
		"no period, other's time": {1300, 0, nil, true, "1", "does not say which period"},
		"pods on the node":        {1020, 0, func(w *world) { w.pod(1020, 1021, "s1", "x", "p", 1) }, false, "1", "also runs pods"},
		"a shared node":           {1090, 0, func(w *world) { w.job("3", "c", "s1", 1080, 1100) }, false, "1", "do not all fall inside one job"},
		"a record into the next":  {1090, 200 * 60, nil, false, "1", "do not all fall inside one job"},
		"clearly in another job":  {1300, 0, nil, false, "", ""},
		"one of them clearly is": {1300, 0, func(w *world) {
			w.flow(1090, "s1", "", "", 100, func(f *Flow) { f.Peer, f.DurationSeconds = "pool.example.com", 200*60 })
		}, false, "", ""},
		"attributable and agreeing": {1020, 0, nil, false, "1", ""},
	} {
		w := &world{}
		w.proc(1000, 1010, "s1", "", "", "listedminer")
		inJob(w, "1", "", "")
		w.flow(c.tick, "s1", "", "", 100, func(f *Flow) { f.Peer, f.DurationSeconds = "pool.example.com", c.lasts })
		pollForDays(w)
		w.job("1", "a", "s1", 900, 1100)
		w.job("2", "b", "s1", 1200, 1500)
		if c.add != nil {
			c.add(w)
		}
		if !c.noSpan {
			w.span(0, 4400)
		}
		slices.SortStableFunc(w.flows, func(a, b Flow) int { return a.Time.Compare(b.Time) })
		slices.SortStableFunc(w.recs, func(a, b telemetry.Record) int { return a.Time.Compare(b.Time) })
		f := minerFinding(t, withLists(t, w.ds(t), miningLists))
		n := strings.Join(f.Notes, "; ")
		account := map[string]string{"1": "a"}[c.want]
		if f.Entities.Job != c.want || f.Entities.Tenant != account {
			t.Errorf("%s: %+v (%v)", name, f.Entities, f.Notes)
			continue
		}
		switch {
		case c.want == "":
			if !strings.Contains(n, "the matching process records are in job 1 and a listed record in job 2") && !strings.Contains(n, "the listed records in job 2") {
				t.Errorf("%s: notes %q", name, n)
			}
		case c.because != "":
			if !strings.Contains(n, restsOn(onProcess, 1000, 1010)+notListed) || !strings.Contains(n, c.because) || !strings.Contains(n, besides) || f.Entities.Peer != "" {
				t.Errorf("%s: peer %q notes %q", name, f.Entities.Peer, n)
			}
		default:
			if !strings.Contains(n, restsOn(onBoth, 1000, 1020)+besides) || f.Entities.Peer != listedPool {
				t.Errorf("%s: peer %q notes %q", name, f.Entities.Peer, n)
			}
		}
	}
}

// A listed record that the sacct output can speak for, and whose holders do not
// include the process's job, is not that job's. One holder, several or none
// make no difference. Only a clock difference within the skew explains it.
func TestListedRecordOfOtherJobsContradictsTheProcess(t *testing.T) {
	skew := DefaultConfig().Skew
	side := func(w *world) {
		w.job("3", "c", "s1", 1150, 1180)
		w.job("4", "b", "s1", 1150, 1180)
	}
	for name, c := range map[string]struct {
		at    time.Time // of the listed record
		add   func(w *world)
		named bool
		note  string
	}{
		"two other jobs":                 {at(1160), side, false, "and a listed record in jobs "},
		"one other job":                  {at(1300), nil, false, "and the listed records in job 2"},
		"the process's job and another":  {at(1090), func(w *world) { w.job("3", "c", "s1", 1080, 1100) }, true, notListed},
		"no job":                         {at(1150), nil, false, "in no job of the sacct file"},
		"at the skew after the end":      {at(1100).Add(skew), nil, true, ""},
		"past the skew after the end":    {at(1100).Add(skew + time.Second), nil, false, "in no job of the sacct file"},
		"at the skew before the start":   {at(900).Add(-skew), nil, true, ""},
		"past the skew before the start": {at(900).Add(-skew - time.Second), nil, false, "in no job of the sacct file"},
	} {
		w := &world{}
		w.proc(1000, 1010, "s1", "", "", "listedminer")
		inJob(w, "1", "", "")
		w.flow(0, "s1", "", "", 100, func(f *Flow) { f.Peer, f.Time = "pool.example.com", c.at })
		w.job("1", "a", "s1", 900, 1100)
		w.job("2", "b", "s1", 1200, 1500)
		if c.add != nil {
			c.add(w)
		}
		pollForDays(w) // makes the flow and the process one finding
		w.span(0, 4400)
		slices.SortStableFunc(w.flows, func(a, b Flow) int { return a.Time.Compare(b.Time) })
		f := minerFinding(t, withLists(t, w.ds(t), miningLists))
		n := strings.Join(f.Notes, "; ")
		job, account := "", ""
		if c.named {
			job, account = "1", "a"
		}
		if f.Entities.Job != job || f.Entities.Tenant != account || !strings.Contains(n, c.note) || strings.Contains(n, unnamedNote) == c.named {
			t.Errorf("%s: %+v, notes %q", name, f.Entities, n)
		}
	}
}

// Regular flows to a listed peer are listed records. No note calls them flows
// that the name does not rest on.
func TestRegularFlowsToAListedPeerAreListedRecords(t *testing.T) {
	w := &world{}
	for i := 20; i < 32; i++ {
		w.flow(i, "s1", "", "", 100, toPeer("pool.example.com"))
	}
	w.job("1", "a", "s1", 10, 40)
	w.span(0, 90)
	f := minerFinding(t, withLists(t, w.ds(t), miningLists))
	if n := strings.Join(f.Notes, "; "); f.Entities.Job != "1" || strings.Contains(n, "regular flows") {
		t.Errorf("%+v %q", f.Entities, n)
	}
}

// A process of one job and listed flows of another name nobody, also when one
// tenant owns both.
func TestListedRecordsAndAProcessThatDisagreeNameNobody(t *testing.T) {
	for name, c := range map[string]struct {
		second, job string
		tick        int // of the listed flow
	}{
		"they agree":         {"b", "1", 1020},
		"another tenant":     {"b", "", 1300},
		"one tenant, 2 jobs": {"a", "", 1300},
	} {
		w := &world{}
		pollForDays(w)
		w.flow(c.tick, "s1", "", "", 100, toPeer("pool.example.com"))
		w.proc(1000, 1010, "s1", "", "", "listedminer")
		inJob(w, "1", "", "")
		w.job("1", "a", "s1", 900, 1100)
		w.job("2", c.second, "s1", 1200, 1500)
		w.span(0, 4400)
		f := minerFinding(t, withLists(t, w.ds(t), miningLists))
		n := strings.Join(f.Notes, "; ")
		account := map[string]string{"1": "a"}[c.job]
		if f.Entities.Job != c.job || f.Entities.Tenant != account {
			t.Errorf("%s: %+v (%v)", name, f.Entities, f.Notes)
		}
		if c.job == "" && (!strings.Contains(n, "the matching process records are in job 1 and the listed records in job 2") || !strings.Contains(n, unnamedNote)) {
			t.Errorf("%s: notes %q", name, n)
		}
		if c.job != "" && (!strings.Contains(n, restsOn(onBoth, 1000, 1020)+besides) || f.Entities.Peer != listedPool) {
			t.Errorf("%s: notes %q", name, n)
		}
	}
}

// Flows inside jobs that follow one another and are all of one tenant name the
// tenant and no job, as processes do.
func TestFlowsInConsecutiveJobsOfOneTenant(t *testing.T) {
	type job struct {
		id, account string
		from, to    int
	}
	two := []job{{"1", "a", 10, 40}, {"2", "a", 45, 90}}
	for name, c := range map[string]struct {
		ticks []int
		jobs  []job
		peer  string
		want  string
	}{
		"one tenant":                {[]int{30, 35, 50}, two, "", "a"},
		"a record in the gap":       {[]int{30, 42, 50}, two, "", ""},
		"two tenants":               {[]int{30, 35, 50}, []job{{"1", "a", 10, 40}, {"2", "b", 45, 90}}, "", ""},
		"another tenant beside":     {[]int{30, 35, 50}, append([]job{{"3", "b", 20, 60}}, two...), "", ""},
		"past the last job":         {[]int{50, 70, 100}, two, "", ""},
		"jobs side by side":         {[]int{30, 35, 50}, []job{{"1", "a", 10, 60}, {"2", "a", 20, 90}}, "", ""},
		"regular flows and no list": {[]int{30, 31, 32, 33, 34, 35, 36, 37, 50, 51}, two, polled, ""},
	} {
		w := &world{}
		for _, i := range c.ticks {
			mod := func(*Flow) {}
			if c.peer != "" {
				mod = toPeer(c.peer)
			}
			w.flow(i, "s1", "", "", 100, mod)
		}
		for _, j := range c.jobs {
			w.job(j.id, j.account, "s1", j.from, j.to)
		}
		w.span(0, 120)
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, miningLists)
		cfg.SteadyWindow = time.Hour // one stretch
		f := minerFinding(t, Analyze(w.ds(t), cfg))
		if f.Entities.Job != "" || f.Entities.Tenant != c.want {
			t.Errorf("%s: job %q tenant %q, want tenant %q (%v)", name, f.Entities.Job, f.Entities.Tenant, c.want, f.Notes)
		}
	}
}

// A job shown as running is known to run only up to what its own file shows.
// A later file that does not list it covers the records and says nothing
// about that job.
func TestNameStopsAtTheHorizonOfARunningJob(t *testing.T) {
	for to, want := range map[int]string{50: "1", 200: ""} {
		w := &world{}
		for i := 20; i <= to; i += 10 {
			w.flow(i, "s1", "", "", 100, nil)
		}
		w.job("1", "a", "s1", 0, -1)
		w.span(0, 60)
		d := w.ds(t)
		later := &world{}
		later.job("2", "b", "s2", 60, 90)
		text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
		if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := d.StateSacctSpan(Window{at(60), at(240)}); err != nil {
			t.Fatal(err)
		}
		if f := minerFinding(t, withLists(t, d, miningLists)); f.Entities.Job != want {
			t.Errorf("records to %d: job %q, want %q (%v)", to, f.Entities.Job, want, f.Notes)
		}
	}
}

// The last of consecutive jobs may be running. It holds a record only up to
// what its own file shows.
func TestConsecutiveJobsStopAtTheHorizonOfARunningJob(t *testing.T) {
	for last, want := range map[int]string{50: "a", 200: ""} {
		w := &world{}
		w.flow(30, "s1", "", "", 100, nil)
		w.flow(last, "s1", "", "", 100, nil)
		w.job("1", "a", "s1", 10, 40)
		w.job("2", "a", "s1", 45, -1)
		w.span(0, 60)
		d := w.ds(t)
		later := &world{}
		later.job("3", "b", "s2", 60, 90)
		text := strings.ReplaceAll(SacctFormat, ",", "|") + "\n" + later.sacct[0] + "\n"
		if err := d.AddSacct("later.txt", text, time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := d.StateSacctSpan(Window{at(60), at(240)}); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, miningLists)
		cfg.SteadyWindow = 3 * time.Hour // one stretch
		if f := minerFinding(t, Analyze(d, cfg)); f.Entities.Job != "" || f.Entities.Tenant != want {
			t.Errorf("records to %d: job %q tenant %q, want tenant %q (%v)", last, f.Entities.Job, f.Entities.Tenant, want, f.Notes)
		}
	}
}

// Random jobs of three tenants on one node, some still running, with random
// listed flows, listed processes in job cgroups and runs of regular flows. A
// name is judged on the records that carry it: a listed flow has to lie in a
// job of that tenant with no other tenant on the node at its time, and a
// process has to be in the cgroup of such a job. Regular flows carry nothing,
// and no shown peer may be of another owner. Some timelines have no stated
// period or a pod on the node, where only a process can name, and no listed
// flow of a named finding may clearly belong to another job.
func TestNoNameWhileAnotherOwnerWasPossible(t *testing.T) {
	const rounds, horizon = 4000, 400
	skew := DefaultConfig().Skew
	var named, jobNamed, byProcess, beside, onRunning, processWins, peers, contradicted, unnamed, wrong, nearOthers, nearEdge int
	for seed := range rounds {
		r := rand.New(rand.NewSource(int64(seed)))
		w := &world{}
		type job struct {
			id, account string
			from, to    int // to is -1 while it runs
		}
		var jobs []job
		for start, n := r.Intn(30), 0; start < 200; n++ {
			j := job{fmt.Sprint(n + 1), []string{"a", "a", "a", "b", "c"}[r.Intn(5)], start, start + 5 + r.Intn(120)}
			jobs = append(jobs, j)
			start += r.Intn(100)
		}
		if r.Intn(3) == 0 {
			jobs[len(jobs)-1].to = -1
		}
		for _, j := range jobs {
			w.job(j.id, j.account, "s1", j.from, j.to)
		}
		add := func(tick int, peer string) {
			w.flow(tick, "s1", "", "", 100, func(f *Flow) {
				f.Peer = peer
				if r.Intn(10) == 0 {
					f.DurationSeconds = float64(r.Intn(3600))
				}
			})
		}
		for range r.Intn(6) {
			add(r.Intn(200), "pool.example.com")
		}
		for range r.Intn(3) {
			for i, from := 0, r.Intn(190); i < 8+r.Intn(10); i++ {
				add(from+i, polled)
			}
		}
		for range max(0, r.Intn(4)-1) {
			j := jobs[r.Intn(len(jobs))]
			// Mostly inside the job, now and then before or after it.
			end := j.to
			if end < 0 {
				end = 220
			}
			from := max(0, j.from+r.Intn(end-j.from+20)-10)
			first := len(w.recs)
			w.proc(from, from+6, "s1", "", "", "listedminer")
			for i := first; i < len(w.recs); i++ {
				w.recs[i].SlurmJob = j.id
			}
		}
		if len(w.flows) == 0 && len(w.recs) == 0 {
			continue
		}
		noSpan, pods := r.Intn(10) == 0, r.Intn(10) == 0
		if pods {
			w.pod(0, 1, "s1", "x", "p", 1)
		}
		slices.SortStableFunc(w.flows, func(a, b Flow) int { return a.Time.Compare(b.Time) })
		slices.SortStableFunc(w.recs, func(a, b telemetry.Record) int { return a.Time.Compare(b.Time) })
		if !noSpan {
			w.span(0, horizon)
		}
		ds := w.ds(t)
		for _, f := range findings(withLists(t, ds, "pools: [pool.example.com]\nprocesses: [listedminer]\n"), IDHiddenMiner) {
			if f.Entities.Pod != "" {
				continue
			}
			if f.Entities.Tenant == "" {
				if strings.Contains(strings.Join(f.Notes, "; "), "and a listed record") {
					contradicted++
				}
				unnamed++
				continue
			}
			named++
			if f.Entities.Job != "" {
				jobNamed++
			}
			in := func(t time.Time) bool { return !t.Before(f.Window.Start) && !t.After(f.Window.End) }
			// ours reports whether j may be what the finding names.
			ours := func(j job) bool {
				return j.account == f.Entities.Tenant && (f.Entities.Job == "" || f.Entities.Job == j.id)
			}
			end := func(j job) time.Time {
				if j.to < 0 {
					return at(horizon)
				}
				return at(j.to)
			}
			// Two findings of the node can overlap in time, so only the kinds
			// of records that are in this one are judged.
			listed := strings.Contains(reasons(f), "pool list")
			process := slices.ContainsFunc(f.Evidence, func(e Evidence) bool { return e.Layer == Host })
			carried, bad := false, false
			// within: a listed record begins inside a named job. deep: more
			// than the skew inside. touched: a record may be another tenant's.
			within, deep, touched := false, false, false
			// A process won over listed flows that could not be attributed.
			if strings.Contains(strings.Join(f.Notes, "; "), notListed) {
				processWins++
				listed = false
				// Each listed record that sacct can speak for has to reach a
				// job of the processes, within the skew.
				for _, i := range f.recs {
					fl := w.flows[i]
					reaches := slices.ContainsFunc(f.procs, func(p *TRec) bool {
						return slices.ContainsFunc(jobs, func(j job) bool {
							return j.id == p.SlurmJob && (j.to < 0 || !fl.Time.After(at(j.to).Add(skew))) && !flowEnd(fl).Before(at(j.from).Add(-skew))
						})
					})
					bad = bad || !process || !noSpan && !pods && !reaches
				}
			}
			bad = bad || listed && (noSpan || pods)
			if peer := f.Entities.Peer; peer != "" {
				peers++
				bad = bad || !listed || peer != listedPool
			}
			for _, fl := range w.flows {
				if !listed || !in(fl.Time) || fl.Peer != "pool.example.com" {
					continue
				}
				carried = true
				inside := false
				for _, j := range jobs {
					from, to := at(j.from).Add(-skew), end(j).Add(skew)
					holds := !fl.Time.Before(from) && !flowEnd(fl).After(to)
					// A running job is on its node from its start on.
					touches := (j.to < 0 || !fl.Time.After(to)) && !flowEnd(fl).Before(from)
					if j.account != f.Entities.Tenant && touches {
						touched = true
						// Never a job that ran beside the named one.
						bad = bad || slices.ContainsFunc(jobs, func(o job) bool {
							return ours(o) && at(j.from).Before(end(o)) && end(j).After(at(o.from))
						})
					}
					if ours(j) {
						within = within || !fl.Time.Before(at(j.from)) && !fl.Time.After(end(j))
						deep = deep || fl.Time.After(at(j.from).Add(skew)) && fl.Time.Before(end(j).Add(-skew))
					}
					inside = inside || holds && ours(j)
					if holds && ours(j) && j.to < 0 {
						onRunning++
					}
				}
				bad = bad || !inside
			}
			// A record that another tenant's job fits as well is allowed only
			// beside one that no clock error can give to it, and is said.
			if listed && carried {
				noted := strings.Contains(strings.Join(f.Notes, "; "), "the name rests on the others")
				bad = bad || !within || touched && (!deep || !noted || f.Entities.Job == "")
				if touched {
					nearOthers++
				}
				if strings.Contains(strings.Join(f.Notes, "; "), "outside any job") {
					nearEdge++
					bad = bad || touched
				}
			}
			// The window can also hold processes of another finding, so the
			// finding's own are judged.
			for _, p := range f.procs {
				carried = true
				bad = bad || !slices.ContainsFunc(jobs, func(j job) bool {
					return j.id == p.SlurmJob && ours(j) && !p.Time.Before(at(j.from).Add(-skew)) && !p.Time.After(end(j).Add(skew))
				})
			}
			if process {
				byProcess++
			}
			if strings.Contains(reasons(f), "regular intervals") {
				beside++
			}
			if bad || !carried {
				wrong++
				if wrong < 4 {
					t.Errorf("seed %d: %+v window %v (%v)", seed, f.Entities, f.Window, f.Notes)
				}
			}
		}
	}
	t.Logf("%d timelines: %d findings named (%d with a job, %d with a process, %d beside regular flows, %d listed records in running jobs, %d by a process over unattributed flows, %d showing a peer), %d contradicted, %d unnamed, %d named while another owner was possible",
		rounds, named, jobNamed, byProcess, beside, onRunning, processWins, peers, contradicted, unnamed, wrong)
	if wrong != 0 || nearOthers == 0 || nearEdge == 0 || named < 100 || named == jobNamed || byProcess < 50 || beside < 50 || onRunning == 0 || processWins == 0 || peers == 0 || contradicted == 0 {
		t.Errorf("%d near another job, %d near an edge, %d wrong, %d named, %d with a job, %d with a process, %d beside regular flows, %d on running jobs, %d process wins, %d peers", nearOthers, nearEdge, wrong, named, jobNamed, byProcess, beside, onRunning, processWins, peers)
	}
}
