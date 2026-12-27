// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/baseline"
	"github.com/gustcol/gpuwarden/pkg/events"
)

const (
	officeAddr = "192.0.2.10"
	otherAddr  = "198.51.100.10"
)

func accountLoginEvent(user, address string, when time.Time, verified bool) events.Event {
	return events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindLogin, Source: "sshd", Time: when, Node: "login-0", User: user,
		Login: &events.Login{Service: "sshd", Outcome: "accepted", Source: address, SourceNet: events.SourceNet(address), Unverified: !verified}}
}

// accountPod is a job as the audit log gives it: a namespace and maybe a name.
func accountPod(user, name string, when time.Time, gpus int) events.Event {
	return events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindJob, Source: "kube_audit", Time: when, User: user, Namespace: "team-a",
		Job: &events.Job{State: "other", Name: name, Submit: &when, GPUs: gpus}}
}

// accountHistory is 30 days of office logins at 8 and a job at 9 to 16.
func accountHistory(user, job string) []events.Event {
	var evs []events.Event
	for d := 30; d > 0; d-- {
		day := t0.Truncate(24 * time.Hour).Add(-time.Duration(d) * 24 * time.Hour)
		name := job
		if name == "" {
			name = fmt.Sprintf("work-%d", d)
		}
		evs = append(evs, accountLoginEvent(user, officeAddr, day.Add(8*time.Hour), true), accountPod(user, name, day.Add(time.Duration(9+d%8)*time.Hour), 1))
	}
	return evs
}

var accountNight = t0.Truncate(24 * time.Hour).Add(2 * time.Hour)

func accountReport(t *testing.T, evs []events.Event) (Report, []Finding) {
	t.Helper()
	ds := NewDataset()
	ds.AddEvents("events.jsonl", evs)
	rep := run(t, ds)
	return rep, findings(rep, IDNewSource)
}

// A name that was used before, or no name at all, must not make a new job
// pass for an old one.
func TestNewSourceJobsWithoutUID(t *testing.T) {
	for _, name := range []string{"train", "work-3", ""} {
		for _, before := range []string{name, "train"} {
			evs := accountHistory("user-a", before)
			evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, true), accountPod("user-a", name, accountNight.Add(time.Minute), 1))
			if _, fs := accountReport(t, evs); len(fs) != 1 {
				t.Errorf("job %q after jobs %q: %d findings", name, before, len(fs))
			}
		}
	}
}

// One login is one finding, however many jobs follow it.
func TestNewSourceOneFindingPerLogin(t *testing.T) {
	for _, verified := range []bool{true, false} {
		evs := accountHistory("user-a", "")
		evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, verified))
		for i := range 500 {
			evs = append(evs, accountPod("user-a", fmt.Sprintf("n-%d", i), accountNight.Add(time.Duration(i+1)*time.Second), 1+i/499*7))
		}
		_, fs := accountReport(t, evs)
		if len(fs) != 1 {
			t.Fatalf("verified %v: %d findings", verified, len(fs))
		}
		e := fs[0].Evidence[0]
		if e.Records != 500 || len(e.Refs) != 4 || !strings.Contains(e.Reason, "500 jobs") || !strings.Contains(e.Reason, "first team-a/n-0, team-a/n-1, team-a/n-2") ||
			!strings.Contains(e.Reason, "team-a/n-499 with 8 GPUs") {
			t.Errorf("evidence %+v", e)
		}
	}
}

// A line in a text log adds nothing to the finding about a verified login.
func TestNewSourceUnverifiedIsApart(t *testing.T) {
	evs := accountHistory("user-a", "")
	evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, true), accountPod("user-a", "a", accountNight.Add(time.Minute), 1),
		accountLoginEvent("user-a", "203.0.113.7", accountNight.Add(time.Hour), false), accountPod("user-a", "b", accountNight.Add(61*time.Minute), 1))
	_, fs := accountReport(t, evs)
	if len(fs) != 1 || fs[0].Evidence[0].Records != 2 || !strings.Contains(fs[0].Evidence[1].Reason, "198.51.100.0/24") || strings.Contains(strings.Join(fs[0].Notes, " "), "text log") {
		t.Errorf("findings %+v", fs)
	}
}

func TestNewSourceNotes(t *testing.T) {
	notes := func(rep Report) string { return strings.Join(status(rep, IDNewSource).Notes, "; ") }
	// The history starts inside the input, so the first logins have nothing
	// to be held against, and the last one has.
	evs := accountHistory("user-a", "")
	rep, _ := accountReport(t, evs)
	if n := notes(rep); strings.Contains(n, "no known source") || strings.Contains(n, "no job") {
		t.Errorf("an ordinary history: %q", n)
	}
	rep, _ = accountReport(t, evs[:4])
	if n := notes(rep); !strings.Contains(n, "1 user(s) have no known source") {
		t.Errorf("a new user: %q", n)
	}
	// The logins spell the name one way and the jobs another.
	var spelled []events.Event
	for _, e := range evs {
		if e.Kind == events.KindLogin {
			e.User += "@example.com"
		}
		spelled = append(spelled, e)
	}
	rep, _ = accountReport(t, spelled)
	if n := status(rep, IDNewSource).Reason; !strings.Contains(n, "1 of 1 user(s) with a login have no job") || !strings.Contains(n, "spelled differently") {
		t.Errorf("names that differ: %q", n)
	}
	rep, _ = accountReport(t, append(evs, accountLoginEvent("user-b", officeAddr, accountNight, true)))
	if n := notes(rep); !strings.Contains(n, "1 of 2 user(s) with a login have no job") || strings.Contains(n, "spell") {
		t.Errorf("one without jobs: %q", n)
	}
}

// Two creates of one name in one second are two jobs, and a record given
// twice is one.
func TestNewSourceRecordsStandAlone(t *testing.T) {
	when := accountNight.Add(time.Minute)
	evs := accountHistory("user-a", "")
	small, large := accountPod("user-a", "x", when, 1), accountPod("user-a", "x", when, 8)
	evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, true), small, large, large)
	_, fs := accountReport(t, evs)
	if len(fs) != 1 || fs[0].Evidence[0].Records != 2 {
		t.Errorf("findings %+v", fs)
	}
}

// One finding per user and source for a day: later logins from it add to it,
// another source does not, and a forger choosing sources gets one.
func TestNewSourceGroups(t *testing.T) {
	for _, c := range []struct {
		name     string
		verified bool
		nets     []string
		hours    []int
		want     int
	}{
		{"one source over a day", true, []string{otherAddr, otherAddr, otherAddr}, []int{0, 13, 23}, 1},
		{"one source over two days", true, []string{otherAddr, otherAddr}, []int{0, 26}, 2},
		{"two sources", true, []string{otherAddr, "203.0.113.5"}, []int{0, 1}, 2},
		{"forged sources", false, []string{otherAddr, "203.0.113.5", "203.0.114.5", "203.0.115.5"}, []int{0, 1, 2, 3}, 1},
	} {
		evs := accountHistory("user-a", "")
		for i, addr := range c.nets {
			when := accountNight.Add(time.Duration(c.hours[i]) * time.Hour)
			// Twice the largest earlier job, so that the hour does not matter.
			evs = append(evs, accountLoginEvent("user-a", addr, when, c.verified), accountPod("user-a", "", when.Add(time.Minute), 8))
		}
		if _, fs := accountReport(t, evs); len(fs) != c.want {
			t.Errorf("%s: %d findings, want %d", c.name, len(fs), c.want)
		}
	}
}

func TestNewSourceNamesThatDiffer(t *testing.T) {
	var evs []events.Event
	for _, e := range accountHistory("user-a", "") {
		if e.Kind == events.KindLogin {
			e.User += "@corp.example"
		}
		evs = append(evs, e)
	}
	evs = append(evs, accountLoginEvent("user-a@corp.example", otherAddr, accountNight, true), accountPod("user-a", "x", accountNight.Add(time.Minute), 1))
	rep, fs := accountReport(t, evs)
	st := status(rep, IDNewSource)
	if len(fs) != 0 || st.Status != StatusDegraded || !strings.Contains(st.Reason, "1 of 1 user(s)") || !strings.Contains(st.Reason, `1 of them named with "@"`) {
		t.Errorf("without the domain: %d findings, %s %q", len(fs), st.Status, st.Reason)
	}
	for domain, want := range map[string]int{"corp.example": 1, "example": 0} {
		ds := NewDataset()
		ds.AddEvents("events.jsonl", evs)
		cfg := DefaultConfig()
		cfg.LoginDomains = []string{domain}
		if got := len(findings(Analyze(ds, cfg), IDNewSource)); got != want {
			t.Errorf("--login-domain %s: %d findings", domain, got)
		}
	}
}

func TestNewSourceSharedNetwork(t *testing.T) {
	for n, want := range map[int]bool{sharedUsers - 1: false, sharedUsers: true} {
		var evs []events.Event
		for i := range n {
			user := fmt.Sprintf("user-%d", i)
			evs = append(evs, accountLoginEvent(user, officeAddr, t0, true), accountPod(user, "x", t0, 1))
		}
		rep, _ := accountReport(t, evs)
		if got := strings.Contains(strings.Join(status(rep, IDNewSource).Notes, " "), "proxy"); got != want {
			t.Errorf("%d users: note %v", n, got)
		}
	}
}

// Lines in a text log must not make the run quadratic. 40,000 jobs with as many
// forged lines took about 20 s when every job looked at every line before it.
func TestNewSourceManyForgedLines(t *testing.T) {
	const n = 40_000
	evs := accountHistory("user-a", "")
	for i := range n {
		when := accountNight.Add(time.Duration(i) * time.Second)
		evs = append(evs, accountLoginEvent("user-a", otherAddr, when, false), accountPod("user-a", "", when, 1))
	}
	start := time.Now()
	_, fs := accountReport(t, evs)
	if took := time.Since(start); len(fs) != 1 || took > 10*time.Second {
		t.Errorf("%d findings in %s", len(fs), took)
	}
}

// Days on which no login user has a job are ordinary, and not a mismatch.
func TestNewSourceDaysWithoutJobs(t *testing.T) {
	history := accountHistory("user-a", "")
	admin := accountLoginEvent("admin", officeAddr, accountNight, true)
	for name, evs := range map[string][]events.Event{
		"an admin logs in while a cron job runs": {admin, accountPod("user-a", "cron", accountNight.Add(time.Minute), 1)},
		"a login and no jobs":                    {admin},
		"a user looks around":                    {admin, accountLoginEvent("user-b", officeAddr, accountNight, true), accountPod("user-c", "x", accountNight, 1)},
	} {
		rep, _ := accountReport(t, evs)
		st := status(rep, IDNewSource)
		if st.Status != StatusEvaluated || len(st.Notes) == 0 {
			t.Errorf("%s: %s %q %v", name, st.Status, st.Reason, st.Notes)
		}
	}
	// The same with the history of the run before.
	h := baseline.New()
	for _, evs := range [][]events.Event{history, {admin, accountPod("user-a", "cron", accountNight.Add(time.Minute), 1)}} {
		ds := NewDataset()
		ds.AddEvents("events.jsonl", evs)
		cfg := DefaultConfig()
		cfg.History = h
		if st := status(Analyze(ds, cfg), IDNewSource); st.Status != StatusEvaluated {
			t.Errorf("with a history: %s %q", st.Status, st.Reason)
		}
	}
	for _, name := range []string{"oidc:user-a", "user-a@corp.example", `corp\user-a`} {
		rep, _ := accountReport(t, []events.Event{accountLoginEvent(name, officeAddr, accountNight, true), accountPod("user-a", "x", accountNight, 1)})
		if st := status(rep, IDNewSource); st.Status != StatusDegraded {
			t.Errorf("%s: %s", name, st.Status)
		}
	}
}

// A second new source does not hide the first: both are named and neither is
// learned.
func TestNewSourceSecondSourceDoesNotHide(t *testing.T) {
	evs := accountHistory("user-a", "")
	evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, true),
		accountLoginEvent("user-a", "203.0.113.5", accountNight.Add(10*time.Minute), true),
		accountPod("user-a", "x", accountNight.Add(20*time.Minute), 8))
	ds := NewDataset()
	ds.AddEvents("events.jsonl", evs)
	cfg := DefaultConfig()
	cfg.History = baseline.New()
	f := one(t, Analyze(ds, cfg), IDNewSource)
	if got := f.Evidence[1].Reason; !strings.Contains(got, "203.0.113.0/24") || !strings.Contains(got, "198.51.100.0/24") {
		t.Errorf("reason %q", got)
	}
	var flagged []string
	cfg.History.Each("user-a", histFlagged, func(n string, _ time.Time) { flagged = append(flagged, n) })
	if len(flagged) != 2 {
		t.Errorf("flagged %v", flagged)
	}
}

// More new sources than are kept are counted.
func TestNewSourceManySources(t *testing.T) {
	evs := accountHistory("user-a", "")
	for i := range maxNewSources + 3 {
		evs = append(evs, accountLoginEvent("user-a", fmt.Sprintf("10.0.%d.1", i), accountNight.Add(time.Duration(i)*time.Second), true))
	}
	rep, _ := accountReport(t, evs)
	if n := strings.Join(status(rep, IDNewSource).Notes, " "); !strings.Contains(n, "3 new source(s) were not kept") {
		t.Errorf("notes %q", n)
	}
}

// The tasks of an array that start one after the other are one job.
func TestNewSourceArrayIsOneJob(t *testing.T) {
	evs := accountHistory("user-a", "")
	evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, true))
	for i := range 40 {
		when := accountNight.Add(time.Duration(i+1) * time.Minute)
		e := accountPod("user-a", "", when, 1)
		e.JobID, e.Namespace = fmt.Sprintf("slurm:9000_%d", i), ""
		evs = append(evs, e)
	}
	_, fs := accountReport(t, evs)
	if len(fs) != 1 || fs[0].Evidence[0].Records != 40 || strings.Contains(fs[0].Evidence[0].Reason, "jobs from") {
		t.Errorf("findings %+v", fs)
	}
}

// One person with SSH and Slurm under a short name and Kubernetes through
// OIDC under a long one.
func TestNewSourceMixedSite(t *testing.T) {
	const long = "user-a@Corp.Example"
	evs := accountHistory("user-a", "")
	for _, e := range accountHistory(long, "") {
		evs = append(evs, e)
	}
	events.SortByTime(evs)
	for _, name := range []string{"user-a", long} {
		for _, domains := range [][]string{nil, {"corp.example"}} {
			ds := NewDataset()
			ds.AddEvents("events.jsonl", append(slices.Clone(evs), accountLoginEvent(name, otherAddr, accountNight, true), accountPod(name, "x", accountNight.Add(time.Minute), 1)))
			cfg := DefaultConfig()
			cfg.LoginDomains = domains
			rep := Analyze(ds, cfg)
			fs := findings(rep, IDNewSource)
			if len(fs) != 1 || fs[0].Entities.User != name || !strings.HasPrefix(fs[0].Evidence[1].Reason, name+" logged in") {
				t.Errorf("%s with %v: %+v", name, domains, fs)
			}
			if st := status(rep, IDNewSource); st.Status != StatusEvaluated {
				t.Errorf("%s with %v: %s %q", name, domains, st.Status, st.Reason)
			}
		}
	}
	// A known source may be listed in either spelling.
	for _, listedAs := range []string{"user-a", long} {
		ds := NewDataset()
		ds.AddEvents("events.jsonl", append(slices.Clone(evs), accountLoginEvent("user-a", otherAddr, accountNight, true), accountPod("user-a", "x", accountNight.Add(time.Minute), 1)))
		cfg := DefaultConfig()
		cfg.LoginDomains = []string{"corp.example"}
		cfg.KnownSources = []KnownSource{{listedAs, netip.MustParsePrefix("198.51.100.0/24")}}
		if fs := findings(Analyze(ds, cfg), IDNewSource); len(fs) != 0 {
			t.Errorf("listed as %s: %+v", listedAs, fs)
		}
	}
}

// A login written another way is reported also when other logins match.
func TestNewSourcePartialMismatch(t *testing.T) {
	for _, c := range [][2]string{{"user-a@corp.example", "user-a"}, {`CORP\user-a`, "user-a"}, {"user-a", "user-a@corp.example"}} {
		rep, _ := accountReport(t, []events.Event{accountLoginEvent("user-b", officeAddr, accountNight, true), accountPod("user-b", "x", accountNight, 1),
			accountLoginEvent(c[0], officeAddr, accountNight, true), accountPod(c[1], "y", accountNight, 1)})
		if st := status(rep, IDNewSource); st.Status != StatusDegraded {
			t.Errorf("%v: %s", c, st.Status)
		}
	}
	rep, _ := accountReport(t, []events.Event{accountLoginEvent("ci", officeAddr, accountNight, true), accountPod("system:serviceaccount:team-a:ci", "y", accountNight, 1)})
	if st := status(rep, IDNewSource); st.Status != StatusEvaluated {
		t.Errorf("a service account: %s %q", st.Status, st.Reason)
	}
}

// A GPU count of -1 is unknown: not 0, and not small.
func TestNewSourceUnknownSize(t *testing.T) {
	night := func(history []events.Event, gpus int) []Finding {
		evs := append(history, accountLoginEvent("user-a", otherAddr, accountNight.Add(9*time.Hour), true), accountPod("user-a", "x", accountNight.Add(9*time.Hour+time.Minute), gpus))
		_, fs := accountReport(t, evs)
		return fs
	}
	unknown := accountHistory("user-a", "")
	for _, e := range unknown {
		if e.Job != nil {
			e.Job.GPUs = -1
		}
	}
	if fs := night(unknown, 8); len(fs) != 0 {
		t.Errorf("against jobs of unknown size: %+v", fs)
	}
	// And the run says that the size was not judged.
	for history, want := range map[*[]events.Event]bool{&unknown: true, ptr(accountHistory("user-a", "")): false} {
		rep, _ := accountReport(t, append(slices.Clone(*history), accountLoginEvent("user-a", otherAddr, accountNight.Add(9*time.Hour), true),
			accountPod("user-a", "x", accountNight.Add(9*time.Hour+time.Minute), 8)))
		if got := strings.Contains(strings.Join(status(rep, IDNewSource).Notes, " "), "was not judged: fewer than"); got != want {
			t.Errorf("note on the size: %v, want %v", got, want)
		}
	}
	// At an unusual hour the time alone is found, and the size is not called
	// anything.
	evs := append(accountHistory("user-a", ""), accountLoginEvent("user-a", otherAddr, accountNight, true), accountPod("user-a", "x", accountNight.Add(time.Minute), -1))
	if _, fs := accountReport(t, evs); len(fs) != 1 || !strings.Contains(fs[0].Evidence[0].Reason, "size is not known") || strings.Contains(fs[0].Evidence[0].Reason, "GPUs") {
		t.Errorf("unknown size at night: %+v", fs)
	}
	if fs := night(accountHistory("user-a", ""), -1); len(fs) != 0 {
		t.Errorf("a job of unknown size: %+v", fs)
	}
	if fs := night(accountHistory("user-a", ""), 8); len(fs) != 1 {
		t.Errorf("a job of known size: %d findings", len(fs))
	}
}

// A second new source that logs in after the job of a finding is not learned
// either.
func TestNewSourceLaterSourceNotLearned(t *testing.T) {
	evs := accountHistory("user-a", "")
	evs = append(evs, accountLoginEvent("user-a", otherAddr, accountNight, true), accountPod("user-a", "x", accountNight.Add(time.Minute), 8),
		accountLoginEvent("user-a", "203.0.113.5", accountNight.Add(time.Hour), true))
	ds := NewDataset()
	ds.AddEvents("events.jsonl", evs)
	cfg := DefaultConfig()
	cfg.History = baseline.New()
	Analyze(ds, cfg)
	var flagged []string
	cfg.History.Each("user-a", histFlagged, func(n string, _ time.Time) { flagged = append(flagged, n) })
	if len(flagged) != 2 {
		t.Errorf("flagged %v", flagged)
	}
}

// One forged line with another spelling must not make a run incomplete.
func TestNewSourceForgedSpelling(t *testing.T) {
	for _, forged := range []string{"user-a@x", `x\user-a`, "oidc:user-a"} {
		evs := append(accountHistory("user-a", ""), accountLoginEvent(forged, otherAddr, accountNight, false))
		rep, _ := accountReport(t, evs)
		st := status(rep, IDNewSource)
		if st.Status != StatusEvaluated || !strings.Contains(strings.Join(st.Notes, " "), "have no job") || !strings.Contains(strings.Join(st.Notes, " "), "--login-domain") {
			t.Errorf("%s: %s %q %v", forged, st.Status, st.Reason, st.Notes)
		}
		// The same name with a verified login is evidence, whatever lines
		// there are beside it.
		rep, _ = accountReport(t, append(evs, accountLoginEvent(forged, officeAddr, accountNight.Add(time.Minute), true)))
		if st := status(rep, IDNewSource); st.Status != StatusDegraded {
			t.Errorf("%s verified: %s", forged, st.Status)
		}
	}
}

// A quiet day: the only verified login is of a person with no job. A forged
// line with another spelling of the cron job's user changes nothing. Without
// any verified login the same line is all there is to go by.
func TestNewSourceForgedSpellingQuietDay(t *testing.T) {
	forged := accountLoginEvent("user-a@x", otherAddr, accountNight, false)
	cron := accountPod("user-a", "nightly", accountNight, 1)
	for _, c := range []struct {
		logins []events.Event
		want   string
	}{
		{[]events.Event{accountLoginEvent("admin", officeAddr, accountNight, true), forged}, StatusEvaluated},
		{[]events.Event{forged}, StatusDegraded},
	} {
		rep, _ := accountReport(t, append(c.logins, cron))
		if st := status(rep, IDNewSource); st.Status != c.want {
			t.Errorf("%d login(s): %s %q %v, want %s", len(c.logins), st.Status, st.Reason, st.Notes, c.want)
		}
	}
}

// Without a verified login, a forged line with a job user's own name turns the
// degraded run into an evaluated one. It cannot remove the note that says so.
func TestNewSourceForgedExactName(t *testing.T) {
	const sentence = "no login of this run is verified"
	spelled := accountLoginEvent("user-a@x", otherAddr, accountNight, false)
	exact := accountLoginEvent("user-a", otherAddr, accountNight, false)
	admin := accountLoginEvent("admin", officeAddr, accountNight, true)
	cron := accountPod("user-a", "nightly", accountNight, 1)
	for _, c := range []struct {
		logins []events.Event
		status string
		said   bool
	}{
		{[]events.Event{spelled}, StatusDegraded, false},
		{[]events.Event{spelled, exact}, StatusEvaluated, true},
		{[]events.Event{spelled, exact, admin}, StatusEvaluated, false},
	} {
		rep, _ := accountReport(t, append(c.logins, cron))
		st := status(rep, IDNewSource)
		if st.Status != c.status || strings.Contains(strings.Join(st.Notes, " "), sentence) != c.said {
			t.Errorf("%d login(s): %s %q %v", len(c.logins), st.Status, st.Reason, st.Notes)
		}
	}
}

// --events feeds two rules. A file for one of them must not leave the run
// incomplete because of the other.
func TestEventsForOneRuleOnly(t *testing.T) {
	usage := events.Event{SchemaVersion: events.SchemaVersion, Kind: events.KindUsage, Source: "cadvisor", Time: t0, Node: "n1", Namespace: "team-a", Pod: "p",
		Usage: &events.Usage{CPUCores: 1, WindowSeconds: 60}}
	logins := accountHistory("user-a", "")
	optional := func(rep Report, id string) bool {
		st := status(rep, id)
		return st.Status != StatusNotEvaluated || st.optional
	}
	// Telemetry and logins: XLR-030 was not asked for.
	w := base()
	ds := w.ds(t)
	if err := ds.AddEvents("logins.jsonl", logins); err != nil {
		t.Fatal(err)
	}
	if rep := run(t, ds); !optional(rep, IDCPUMiner) || status(rep, IDNewSource).Status != StatusEvaluated {
		t.Errorf("logins: %+v %+v", status(rep, IDCPUMiner), status(rep, IDNewSource))
	}
	// Telemetry and node records: XLR-007 was not asked for.
	ds = base().ds(t)
	if err := ds.AddEvents("node.jsonl", []events.Event{usage}); err != nil {
		t.Fatal(err)
	}
	if rep := run(t, ds); !optional(rep, IDNewSource) || status(rep, IDCPUMiner).Status == StatusNotEvaluated {
		t.Errorf("node records: %+v %+v", status(rep, IDNewSource), status(rep, IDCPUMiner))
	}
	// Job records and the options serve only XLR-007, so they ask for it.
	var jobs []events.Event
	for _, e := range logins {
		if e.Kind == events.KindJob {
			jobs = append(jobs, e)
		}
	}
	for name, c := range map[string]struct {
		extra []events.Event
		set   func(*Config)
		asked bool
	}{
		"node records alone":  {nil, func(*Config) {}, false},
		"with jobs":           {jobs, func(*Config) {}, true},
		"with a history":      {nil, func(c *Config) { c.History = baseline.New() }, true},
		"with known sources":  {nil, func(c *Config) { c.KnownSources = []KnownSource{{"*", netip.MustParsePrefix("192.0.2.0/24")}} }, true},
		"with a login domain": {nil, func(c *Config) { c.LoginDomains = []string{"corp.example"} }, true},
	} {
		ds = base().ds(t)
		if err := ds.AddEvents("node.jsonl", append([]events.Event{usage}, c.extra...)); err != nil {
			t.Fatal(err)
		}
		cfg := DefaultConfig()
		c.set(&cfg)
		st := status(Analyze(ds, cfg), IDNewSource)
		if st.Status != StatusNotEvaluated || st.optional == c.asked {
			t.Errorf("%s: %s, optional %v", name, st.Status, st.optional)
		}
	}
	// Both in one run: both rules are asked for.
	ds = base().ds(t)
	if err := ds.AddEvents("node.jsonl", []events.Event{usage}); err != nil {
		t.Fatal(err)
	}
	if err := ds.AddEvents("logins.jsonl", logins); err != nil {
		t.Fatal(err)
	}
	rep := run(t, ds)
	if status(rep, IDNewSource).Status != StatusEvaluated || status(rep, IDCPUMiner).Status == StatusNotEvaluated {
		t.Errorf("both: %+v %+v", status(rep, IDNewSource), status(rep, IDCPUMiner))
	}
	if n := strings.Join(rep.Layers[len(rep.Layers)-2].Notes, " "); strings.Contains(n, "kind correlate does not read") {
		t.Errorf("notes %q", n)
	}
	// The rules are listed in id order.
	var ids []string
	for _, r := range rep.Rules {
		ids = append(ids, r.ID)
	}
	if !slices.IsSorted(ids) {
		t.Errorf("rules %v", ids)
	}
}

func ptr[T any](v T) *T { return &v }
