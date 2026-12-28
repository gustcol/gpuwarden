// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// A job of a sacct file and the GPU it holds, in seconds from the start of the
// test.
type namedJob struct {
	id, tenant string
	from, to   int
	gpu        int
}

const namePool, otherPool = "203.0.113.9", "203.0.113.10"

// secs is the time that many seconds after the start of the test.
func secs(n int) time.Time { return at(0).Add(time.Duration(n) * time.Second) }

// namingReport analyzes the jobs, the flows and a full load of each job in
// load on one node.
func namingReport(t *testing.T, jobs []namedJob, flows []Flow, load ...namedJob) Report {
	t.Helper()
	return withLists(t, namingDataset(t, jobs, flows, Window{secs(-86400), secs(86400)}, load...), namingLists)
}

const namingLists = "pools: [\"" + namePool + ":443\", \"" + namePool + ":3333\", \"" + otherPool + ":443\"]\n"

// namingDataset is the input of namingReport with the stated sacct period.
func namingDataset(t *testing.T, jobs []namedJob, flows []Flow, span Window, load ...namedJob) *Dataset {
	t.Helper()
	text := "JobID|User|Account|State|Start|End|NodeList|AllocTRES\n"
	for _, j := range jobs {
		text += fmt.Sprintf("%s|u|%s|COMPLETED|%s|%s|n1|gres/gpu=1\n", j.id, j.tenant, secs(j.from).Format(sacctTime), secs(j.to).Format(sacctTime))
	}
	var b strings.Builder
	for _, l := range load {
		for s := l.from + 5; s < l.to; s += 30 {
			when := secs(s).Format(time.RFC3339)
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_usage","source":"dcgm","time":%q,"node":"n1","noPod":true,"gpu":"0","gpuUtilPercent":99,"gpuMinors":[%d]}`+"\n", when, l.gpu)
			fmt.Fprintf(&b, `{"schemaVersion":"1","type":"gpu_process","source":"proc","time":%q,"node":"n1","pid":100,"cgroup":"host","slurmJob":%q,"gpuMinors":[%d],"devices":["/dev/nvidia%d"],"comm":"python","exe":"/usr/bin/python3"}`+"\n", when, l.id, l.gpu, l.gpu)
		}
	}
	ds := NewDataset()
	recs, err := telemetry.ReadAll(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	ds.AddTelemetry("t.jsonl", recs)
	slices.SortStableFunc(flows, func(a, b Flow) int { return a.Time.Compare(b.Time) })
	ds.AddFlows("f.jsonl", flows)
	if err := ds.AddSacct("sacct.txt", text, time.UTC); err != nil {
		t.Fatal(err)
	}
	if err := ds.StateSacctSpan(span); err != nil {
		t.Fatal(err)
	}
	return ds
}

// flowsAt returns a flow record to peer at each of the seconds.
func flowsAt(peer string, lasting int, seconds ...int) []Flow {
	var out []Flow
	for _, s := range seconds {
		out = append(out, Flow{SchemaVersion: "1", Type: "flow", Time: secs(s), DurationSeconds: float64(lasting), Node: "n1",
			Peer: peer, PeerPort: 443, PeerScope: ScopeExternal, BytesOut: 300, BytesIn: 200})
	}
	return out
}

func every30(from, end int) []int {
	var out []int
	for ; from < end; from += 30 {
		out = append(out, from)
	}
	return out
}

// A listed contact names a job only when it cannot be that of the job before
// or after it, and not when it may be that of no job.
func TestListedContactsNameTheirJob(t *testing.T) {
	job := namedJob{"13", "b", 8, 2108, 1}
	before := namedJob{"12", "a", -600, 0, 0}
	after := namedJob{"14", "a", 2112, 2500, 0}
	earlier := namedJob{"12", "a", -900, -300, 0}
	sameTenant := namedJob{"12", "b", -600, 0, 0}
	touching := namedJob{"12", "a", -600, 8, 0}
	all := func(off int) []Flow { return flowsAt(namePool, 0, every30(9+off, 2100+off)...) }
	const margin, edge = "the name rests on the others", "a clock difference could put that outside any job"
	for _, c := range []struct {
		name        string
		jobs        []namedJob
		flows       []Flow
		job, tenant string
		note        string
	}{
		{"alone", []namedJob{job}, all(0), "13", "b", ""},
		{"another tenant's job 8 s before", []namedJob{before, job}, all(0), "13", "b", margin},
		{"another tenant's job 4 s after", []namedJob{job, after}, flowsAt(namePool, 0, every30(60, 2107)...), "13", "b", margin},
		{"jobs on both sides", []namedJob{before, job, after}, all(0), "13", "b", margin},
		{"the same tenant's job 8 s before", []namedJob{sameTenant, job}, all(0), "13", "b", margin},
		{"the job before talked to the pool earlier too", []namedJob{before, job}, append(all(0), flowsAt(namePool, 0, -300, -200)...), "", "", ""},
		{"only the job before, its last contacts late", []namedJob{before, job}, flowsAt(namePool, 0, -10, 5, 20), "", "", ""},
		{"another pool only in the margin", []namedJob{before, job}, append(all(0), flowsAt(otherPool, 0, 3)...), "", "", ""},
		{"side by side", []namedJob{{"12", "a", -600, 1200, 0}, job}, all(0), "", "", ""},
		{"side by side for 1 s", []namedJob{{"12", "a", -600, 9, 0}, job}, all(0), "", "", ""},
		{"a contact in a long gap", []namedJob{earlier, job}, flowsAt(namePool, 0, -150), "", "", ""},
		{"a contact in the gap, 20 s before the start", []namedJob{earlier, job}, flowsAt(namePool, 0, -12), "", "", ""},
		{"a contact in the gap beside its own", []namedJob{earlier, job}, append(all(0), flowsAt(namePool, 0, -150)...), "", "", ""},
		{"the flow clock 25 s behind", []namedJob{before, job}, all(-25), "13", "b", margin},
		{"the flow clock 25 s ahead", []namedJob{before, job, after}, all(25), "13", "b", margin},
		{"the flow clock 45 s behind", []namedJob{before, job}, all(-45), "", "", ""},
		{"one long connection from the first second, alone", []namedJob{job}, flowsAt(namePool, 2000, 9), "13", "b", edge},
		{"one long connection from the first second, after a job", []namedJob{before, job}, flowsAt(namePool, 2000, 9), "", "", ""},
		{"a connection that lasts to the end of its job", []namedJob{before, job}, flowsAt(namePool, 2040, 68), "13", "b", ""},
		{"30 s inside, right after a job", []namedJob{touching, job}, flowsAt(namePool, 0, 38), "", "", ""},
		{"32 s inside, right after a job", []namedJob{touching, job}, flowsAt(namePool, 0, 40), "13", "b", ""},
		{"one record from the job before into this one", []namedJob{touching, job}, flowsAt(namePool, 100, -92), "12", "a", ""},
		{"a 45 s job alone", []namedJob{{"13", "b", 8, 53, 1}}, flowsAt(namePool, 0, 30), "13", "b", edge},
		{"a 45 s job after another", []namedJob{before, {"13", "b", 8, 53, 1}}, flowsAt(namePool, 0, 30), "", "", ""},
		{"one tenant's jobs, contacts only at their edges", []namedJob{sameTenant, job}, flowsAt(namePool, 0, -2, 10), "", "b", edge},
		{"one tenant's jobs, contacts only between them", []namedJob{sameTenant, job}, flowsAt(namePool, 0, 3, 5), "", "", ""},
	} {
		got := findings(namingReport(t, c.jobs, c.flows), IDHiddenMiner)
		if len(got) == 0 {
			t.Errorf("%s: no finding", c.name)
		}
		var notes []string
		named := false
		for _, f := range got {
			// Where a finding splits, the parts have to agree.
			if f.Entities.Job != c.job || f.Entities.Tenant != c.tenant || f.Severity != "low" {
				t.Errorf("%s: %s job %q tenant %q %v", c.name, f.Severity, f.Entities.Job, f.Entities.Tenant, f.Notes)
			}
			notes = append(notes, f.Notes...)
			named = named || f.Entities.Job != ""
		}
		all := strings.Join(notes, "\n")
		for _, n := range []string{margin, edge} {
			if (named || c.tenant != "") && strings.Contains(all, n) != (n == c.note) {
				t.Errorf("%s: note %q: %s", c.name, n, all)
			}
		}
	}
}

// sacct cuts times to whole seconds, so a record half a second past the skew
// can still be of the job before.
func TestListedContactHalfASecondPastTheSkew(t *testing.T) {
	flows := flowsAt(namePool, 0, 38)
	flows[0].Time = flows[0].Time.Add(500 * time.Millisecond)
	for _, f := range findings(namingReport(t, []namedJob{{"12", "a", -600, 8, 0}, {"13", "b", 8, 2108, 1}}, flows), IDHiddenMiner) {
		if f.Entities.Job != "" || f.Entities.Tenant != "" {
			t.Errorf("%+v %v", f.Entities, f.Notes)
		}
	}
}

// A job beyond an end of the stated period is not in the file and may have made
// a contact close to that end.
func TestListedContactsAtTheEndsOfTheStatedPeriod(t *testing.T) {
	ended := namedJob{"13", "b", 12, 2990, 1}
	running := namedJob{"13", "b", 12, 3500, 1}
	before := namedJob{"13", "b", -100, 2000, 1}
	for _, c := range []struct {
		name  string
		job   namedJob
		flows []Flow
		named bool
		note  bool
	}{
		{"just before the end, job ended", ended, flowsAt(namePool, 0, 2981), false, false},
		{"just before the end, job runs past it", running, flowsAt(namePool, 0, 2981), false, false},
		{"just after the start", namedJob{"13", "b", 3, 2000, 1}, flowsAt(namePool, 0, 15), false, false},
		{"just after the start, job runs from before it", before, flowsAt(namePool, 0, 15), false, false},
		{"a long job with contacts up to the end", running, flowsAt(namePool, 0, every30(1000, 3000)...), true, true},
		{"well inside the period", ended, flowsAt(namePool, 0, 1500), true, false},
		{"one tenant, only just before the end", ended, flowsAt(namePool, 0, 2981, 2982), false, false},
	} {
		ds := namingDataset(t, []namedJob{c.job}, c.flows, Window{secs(0), secs(3000)})
		for _, f := range findings(withLists(t, ds, namingLists), IDHiddenMiner) {
			noted := strings.Contains(strings.Join(f.Notes, "\n"), "beyond the stated period")
			if (f.Entities.Job == "13") != c.named || (f.Entities.Tenant == "b") != c.named || noted != c.note {
				t.Errorf("%s: %+v %v", c.name, f.Entities, f.Notes)
			}
		}
	}
}

// The same for a tenant named from several of its jobs.
func TestListedContactsOfOneTenantAtTheEndOfThePeriod(t *testing.T) {
	jobs := []namedJob{{"12", "b", 100, 2975, 1}, {"13", "b", 2980, 2995, 1}}
	ds := namingDataset(t, jobs, flowsAt(namePool, 0, 2981, 2982), Window{secs(0), secs(3000)})
	for _, f := range findings(withLists(t, ds, namingLists), IDHiddenMiner) {
		if f.Entities.Job != "" || f.Entities.Tenant != "" {
			t.Errorf("%+v %v", f.Entities, f.Notes)
		}
	}
}

// A hole between two stated periods has ends of periods on both sides.
func TestListedContactsBesideAHoleInTheStatedPeriod(t *testing.T) {
	for _, c := range []struct {
		at    int
		named bool
	}{{1495, false}, {1525, false}, {1400, true}} {
		ds := namingDataset(t, []namedJob{{"13", "b", 100, 2900, 1}}, flowsAt(namePool, 0, c.at), Window{secs(0), secs(1500)})
		ds.spans = append(ds.spans, statedSpan{Window{secs(1520), secs(3000)}, ds.spans[0].src})
		for _, f := range findings(withLists(t, ds, namingLists), IDHiddenMiner) {
			if (f.Entities.Job == "13") != c.named {
				t.Errorf("at %d: %+v %v", c.at, f.Entities, f.Notes)
			}
		}
	}
}

// A tenant named from several jobs says which records may be beyond the
// period, and a record after its end is one of them.
func TestListedContactsPastTheEndOfThePeriodAreSaid(t *testing.T) {
	for _, c := range []struct {
		name        string
		jobs        []namedJob
		flows       []Flow
		job, tenant string
	}{
		{"one tenant", []namedJob{{"12", "b", 2000, 2900, 1}, {"13", "b", 2905, 3500, 1}}, flowsAt(namePool, 0, 2850, 2940, 2985), "", "b"},
		{"one job, a record after the end", []namedJob{{"13", "b", 100, 3500, 1}}, flowsAt(namePool, 0, 2900, 2950, 3010), "13", "b"},
	} {
		ds := namingDataset(t, c.jobs, c.flows, Window{secs(0), secs(3000)})
		got := findings(withLists(t, ds, namingLists), IDHiddenMiner)
		if len(got) != 1 || got[0].Entities.Job != c.job || got[0].Entities.Tenant != c.tenant ||
			!strings.Contains(strings.Join(got[0].Notes, "\n"), "1 of the 3 matching records may be of a job the sacct output does not list") {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// A record between two jobs of one tenant, far from the ends of the stated
// period, is not said to be of a job beyond it.
func TestListedContactsBetweenTwoJobsInsideThePeriod(t *testing.T) {
	jobs := []namedJob{{"12", "b", 100, 1000, 1}, {"13", "b", 1005, 2000, 1}}
	ds := namingDataset(t, jobs, flowsAt(namePool, 0, 500, 1002, 1500), Window{secs(0), secs(3000)})
	got := findings(withLists(t, ds, namingLists), IDHiddenMiner)
	if len(got) != 1 || got[0].Entities.Job != "" || got[0].Entities.Tenant != "b" ||
		strings.Contains(strings.Join(got[0].Notes, "\n"), "does not list") {
		t.Errorf("%+v", got)
	}
}

// The note on a contact close to an edge states the distance that was asked
// for, so that it is also true of a contact exactly that far in.
func TestListedContactEdgeNoteStatesTheMargin(t *testing.T) {
	for _, jobs := range [][]namedJob{
		{{"13", "b", 8, 108, 1}},
		{{"12", "b", -600, 0, 1}, {"13", "b", 8, 108, 1}},
	} {
		flows := flowsAt(namePool, 0, 39)
		if len(jobs) > 1 {
			flows = flowsAt(namePool, 0, -31, 39)
		}
		got := findings(namingReport(t, jobs, flows), IDHiddenMiner)
		var notes []string
		for _, f := range got {
			notes = append(notes, f.Notes...)
		}
		if !strings.Contains(strings.Join(notes, "\n"), "only within 31s of the start or end") {
			t.Errorf("%d job(s): %+v", len(jobs), got)
		}
	}
}

// A job that sacct shows as ended a moment before a contact may still have made
// it, since sacct cuts its times to whole seconds: it counts for one tenant and
// for jobs side by side.
func TestListedContactsAndAJobASecondAway(t *testing.T) {
	fraction := flowsAt(namePool, 0, 30)
	fraction[0].Time = fraction[0].Time.Add(800 * time.Millisecond)
	for _, c := range []struct {
		name  string
		jobs  []namedJob
		flows []Flow
	}{
		{"a job beside the named one", []namedJob{{"12", "a", -600, 0, 0}, {"13", "b", -300, 2000, 1}}, fraction},
		{"another tenant before one tenant's jobs", []namedJob{{"11", "a", -600, 0, 0}, {"12", "b", 20, 500, 1}, {"13", "b", 500, 1000, 1}}, flowsAt(namePool, 0, 31, 200, 700)},
	} {
		got := findings(namingReport(t, c.jobs, c.flows), IDHiddenMiner)
		if len(got) == 0 {
			t.Errorf("%s: no finding", c.name)
		}
		for _, f := range got {
			if f.Entities.Job != "" || f.Entities.Tenant != "" {
				t.Errorf("%s: %+v %v", c.name, f.Entities, f.Notes)
			}
		}
	}
}

// Every peer needs its own proof, also two ports of one address, and a job
// whose rows contradict each other proves nothing beside another.
func TestListedContactsOfTwoPortsAndAContradictoryJob(t *testing.T) {
	job := namedJob{"13", "b", 8, 2108, 1}
	before := namedJob{"12", "a", -600, 0, 0}
	margin := flowsAt(namePool, 100, 3)
	margin[0].PeerPort = 3333
	for _, c := range []struct {
		name  string
		jobs  []namedJob
		flows []Flow
	}{
		{"one port only in the margin", []namedJob{before, job}, append(flowsAt(namePool, 0, 100), margin...)},
		{"the job before has two rows", []namedJob{before, {"12", "c", -600, 0, 0}, job}, flowsAt(namePool, 0, 3, 100)},
	} {
		got := findings(namingReport(t, c.jobs, c.flows), IDHiddenMiner)
		if len(got) == 0 {
			t.Errorf("%s: no finding", c.name)
		}
		for _, f := range got {
			if f.Entities.Job != "" || f.Entities.Tenant != "" {
				t.Errorf("%s: %+v %v", c.name, f.Entities, f.Notes)
			}
		}
	}
}

// The case of the lab: a job with a flat load right after another one. It is
// one finding with the job, and nothing for the job that did no harm.
func TestListedContactsAndFlatLoadOfOneJob(t *testing.T) {
	job := namedJob{"13", "b", 8, 2108, 1}
	before := namedJob{"12", "a", -600, 0, 0}
	got := findings(namingReport(t, []namedJob{before, job}, flowsAt(namePool, 0, every30(17, 2100)...), job), IDHiddenMiner)
	if len(got) != 1 || got[0].Severity != "medium" || got[0].Entities.Job != "13" || got[0].Entities.Tenant != "b" || got[0].Entities.GPU != "0" {
		t.Errorf("%+v", got)
	}
}

// Where a process in the job's cgroup names the job, listed flows only have to
// agree with it, also one that could not name a job on its own.
func TestListedContactsBesideProcessesOnlyHaveToAgree(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, 5)
	w.job("2", "b", "s1", 10, 60)
	w.flow(10, "s1", "", "", 100, func(f *Flow) {
		f.Peer, f.Time = "pool.example.com", at(10).Add(-12*time.Second)
	})
	w.proc(10, 16, "s1", "", "", "listedminer")
	for i := range w.recs {
		w.recs[i].SlurmJob = "2"
	}
	w.span(0, 100)
	got := findings(withLists(t, w.ds(t), "pools: [pool.example.com]\nprocesses: [listedminer]\n"), IDHiddenMiner)
	if len(got) != 1 || got[0].Entities.Job != "2" || got[0].Entities.Peer != "pool.example.com:443" || strings.Contains(strings.Join(got[0].Notes, "\n"), "not attributed") {
		t.Errorf("%+v", got)
	}
}
