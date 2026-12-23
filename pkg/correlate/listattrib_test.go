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

// A listed flow or a process in the job's cgroup carries a name on its own.
// The regular flows that join such a finding have to lie in the job as well,
// each to the end of its record.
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
		add  func(w *world)
		want string
	}{
		"nothing":                      {func(*world) {}, ""},
		"listed flows inside":          {listed(22, 23), "1"},
		"listed flows past the job":    {listed(31, 33, 50, 60), ""},
		"a process of the job":         {process, "1"},
		"all records end inside":       {both(listed(22, 23), func(w *world) { w.flows[11].DurationSeconds = 5 * 60 }), "1"},
		"the last record reaches past": {both(listed(22, 23), func(w *world) { w.flows[11].DurationSeconds = past }), ""},
		"one in the middle":            {both(listed(22, 23), func(w *world) { w.flows[5].DurationSeconds = past + 6*60 }), ""},
		"a duplicate, last second":     {both(listed(22, 23), lasting(31, past)), ""},
		"a duplicate, earlier second":  {both(listed(22, 23), lasting(25, past+6*60)), ""},
		"past the job, with a process": {both(process, func(w *world) { w.flows[11].DurationSeconds = past }), ""},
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
		if f.Entities.Job != c.want || f.Entities.Tenant != account {
			t.Errorf("%s: job %q tenant %q, want %q (%v)", name, f.Entities.Job, f.Entities.Tenant, c.want, f.Notes)
		}
		if name == "the last record reaches past" {
			n := strings.Join(f.Notes, "; ")
			if want := "a record runs on until " + stamp(at(31+20)); !strings.Contains(n, want) || !f.Window.End.Equal(at(31)) {
				t.Errorf("window %v, notes %q", f.Window, n)
			}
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

// Random jobs of three tenants on one node, and random listed flows and runs
// of regular ones. A finding is named only if it holds a listed flow and every
// record of it lies in a job of that tenant, with no other tenant on the node
// at the time of any of them.
func TestNoNameWhileAnotherOwnerWasPossible(t *testing.T) {
	const rounds = 4000
	skew := DefaultConfig().Skew
	named, jobNamed, unnamed, wrong := 0, 0, 0, 0
	for seed := range rounds {
		r := rand.New(rand.NewSource(int64(seed)))
		w := &world{}
		type job struct {
			id, account string
			from, to    int
		}
		var jobs []job
		for start, n := r.Intn(30), 0; start < 200; n++ {
			j := job{fmt.Sprint(n + 1), []string{"a", "a", "a", "b", "c"}[r.Intn(5)], start, start + 5 + r.Intn(120)}
			jobs = append(jobs, j)
			start += r.Intn(100)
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
		if len(w.flows) == 0 {
			continue
		}
		slices.SortStableFunc(w.flows, func(a, b Flow) int { return a.Time.Compare(b.Time) })
		w.span(0, 400)
		for _, f := range findings(withLists(t, w.ds(t), "pools: [pool.example.com]\n"), IDHiddenMiner) {
			if f.Entities.Tenant == "" {
				unnamed++
				continue
			}
			named++
			if f.Entities.Job != "" {
				jobNamed++
			}
			listed, bad := false, false
			for _, fl := range w.flows {
				if fl.Time.Before(f.Window.Start) || fl.Time.After(f.Window.End) {
					continue
				}
				listed = listed || fl.Peer == "pool.example.com"
				inside := false
				for _, j := range jobs {
					from, to := at(j.from).Add(-skew), at(j.to).Add(skew)
					holds := !fl.Time.Before(from) && !flowEnd(fl).After(to)
					touches := !fl.Time.After(to) && !flowEnd(fl).Before(from)
					switch {
					case j.account != f.Entities.Tenant && touches:
						bad = true
					case holds && j.account == f.Entities.Tenant && (f.Entities.Job == "" || f.Entities.Job == j.id):
						inside = true
					}
				}
				bad = bad || !inside
			}
			if bad || !listed {
				wrong++
				if wrong < 4 {
					t.Errorf("seed %d: %+v window %v", seed, f.Entities, f.Window)
				}
			}
		}
	}
	t.Logf("%d timelines: %d findings named (%d with a job), %d unnamed, %d named while another owner was possible", rounds, named, jobNamed, unnamed, wrong)
	if wrong != 0 || named < 100 || named == jobNamed {
		t.Errorf("%d wrong, %d named, %d with a job", wrong, named, jobNamed)
	}
}
