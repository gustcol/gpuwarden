// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

// handColumns is the header of a hand-made file without a Cluster column.
const handColumns = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES"

const exportColumns = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES|Cluster|Restarts"

// exportFile writes what deploy/slurm/gpuwarden-sacct-export.sh writes.
func exportFile(header string, rows ...string) string {
	body := header + "\n" + exportColumns + "\n"
	for _, r := range rows {
		body += r + "\n"
	}
	return body + fmt.Sprintf("#gpuwarden-sacct-end rows=%d sha256=%x\n", len(rows), sha256.Sum256([]byte(body)))
}

func exportHeader(start, end, saved, flags string) string {
	return "#gpuwarden-sacct-export version=1 start=" + start + " end=" + end + " saved=" + saved + " flags=" + flags
}

const (
	day1     = "2026-03-01T00:00:00Z"
	day2     = "2026-03-02T00:00:00Z"
	savedAt  = "2026-03-02T00:15:00Z"
	allFlags = "-a,-D,-X,-P,--local"
	// A requeued job with one run, which in a hand-made file asks for -D.
	requeuedRow = "7|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T03:00:00|s1|gres/gpu=2|c|1"
)

func goodExport() string {
	return exportFile(exportHeader(day1, day2, savedAt, allFlags), requeuedRow)
}

func exportRun(t *testing.T, text string) (*Dataset, Report, error) {
	t.Helper()
	d := NewDataset()
	// The zone is the operator's --sacct-tz. An export is in UTC whatever it says.
	err := d.AddSacct("sacct.txt", text, time.FixedZone("x", 3600))
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: 24h\n  tenants: {a: 1}\n")
	return d, Analyze(d, cfg), err
}

// An export states its own period and -D, so nothing else has to be given.
func TestExportStatesItsOwnPeriod(t *testing.T) {
	d, rep, err := exportRun(t, goodExport())
	if err != nil {
		t.Fatal(err)
	}
	st, _ := ruleStatus(rep, IDOverShare)
	if st.Status != StatusEvaluated || d.HiddenRuns() != "" {
		t.Errorf("%+v %q", st, d.HiddenRuns())
	}
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "from 2026-03-01T00:00:00Z to 2026-03-02T00:00:00Z") {
		t.Errorf("window: %q", n)
	}
	if n := schedulerNotes(rep); strings.Contains(n, restsOnStatement) {
		t.Errorf("%q", n)
	}
	// Times of an export are read as UTC.
	if j := d.Jobs[0]; !j.Start.Equal(at(60)) {
		t.Errorf("start %s", j.Start)
	}
	if err := d.StateSacctSpan(Window{at(0), at(24 * 60)}); err != nil {
		t.Errorf("the same period: %v", err)
	}
	if err := d.StateSacctSpan(Window{at(0), at(25 * 60)}); err == nil || !strings.Contains(err.Error(), "header") {
		t.Errorf("another period: %v", err)
	}
	if n := schedulerNotes(Analyze(d, DefaultConfig())); strings.Contains(n, restsOnStatement) {
		t.Errorf("after the same period was given: %q", n)
	}
}

func TestEmptyExportIsComplete(t *testing.T) {
	d, _, err := exportRun(t, exportFile(exportHeader(day1, day2, savedAt, allFlags)))
	if err != nil || d.StateSacctSpan(Window{at(0), at(24 * 60)}) != nil {
		t.Errorf("%v", err)
	}
}

func TestDamagedExportIsNeverRead(t *testing.T) {
	good := goodExport()
	lines := strings.SplitAfter(good, "\n")
	for name, c := range map[string]struct{ text, why string }{
		"cut after a row":     {strings.Join(lines[:3], ""), "cut"},
		"cut within a row":    {good[:len(lines[0])+len(lines[1])+10], "cut"},
		"cut within the end":  {good[:len(good)-5], "cut"},
		"header only":         {lines[0], "cut"},
		"two files joined":    {good + good, "after the end"},
		"a row appended":      {good + requeuedRow + "\n", "after the end"},
		"a row edited":        {strings.Replace(good, "gres/gpu=2", "gres/gpu=1", 1), "changed"},
		"a row removed":       {lines[0] + lines[1] + lines[3], "changed"},
		"the period edited":   {strings.Replace(good, "start="+day1, "start=2026-02-28T00:00:00Z", 1), "changed"},
		"second header":       {lines[0] + lines[0] + lines[1] + lines[2] + lines[3], "header"},
		"header removed":      {lines[1] + lines[2] + lines[3], "header"},
		"saved before E":      {exportFile(exportHeader(day1, day2, "2026-03-01T23:00:00Z", allFlags), requeuedRow), "before"},
		"without -D":          {exportFile(exportHeader(day1, day2, savedAt, "-a,-X,-P"), requeuedRow), "-D"},
		"without -a":          {exportFile(exportHeader(day1, day2, savedAt, "-D,-X,-P"), requeuedRow), "-a"},
		"a later version":     {strings.Replace(good, "version=1", "version=2", 1), "version"},
		"end before start":    {exportFile(exportHeader(day2, day1, savedAt, allFlags), requeuedRow), "period"},
		"a time that is none": {exportFile(exportHeader("yesterday", day2, savedAt, allFlags), requeuedRow), "header"},
	} {
		d, rep, err := exportRun(t, c.text)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v, want %q", name, err, c.why)
		}
		if len(d.Jobs) != 0 || !rep.Incomplete() {
			t.Errorf("%s: %d jobs, incomplete %v", name, len(d.Jobs), rep.Incomplete())
		}
	}
}

// Consecutive days cover a window together.
func TestConsecutiveExportsCoverTheWindow(t *testing.T) {
	d := NewDataset()
	row := "1|u|a|gpu|RUNNING|2026-03-01T01:00:00|Unknown|s1|gres/gpu=2|c|0"
	for i, text := range []string{
		exportFile(exportHeader(day1, day2, savedAt, allFlags), row),
		exportFile(exportHeader(day2, "2026-03-03T00:00:00Z", "2026-03-03T00:15:00Z", allFlags), row),
	} {
		if err := d.AddSacct(fmt.Sprintf("day%d.txt", i), text, time.UTC); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.Lists = opLists(t, "gpuShares:\n  window: 48h\n  tenants: {a: 10}\n")
	if st, _ := ruleStatus(Analyze(d, cfg), IDOverShare); st.Status != StatusEvaluated {
		t.Errorf("%+v", st)
	}
}

// What --sacct-span states is the operator's word, also when -D is proven.
func TestStatementLineIsAlwaysPrintedForAGivenPeriod(t *testing.T) {
	w := &world{}
	sacctRun(w, "5", "b", "FAILED", "s2", 0, 10)
	sacctRun(w, "5", "b", "COMPLETED", "s2", 20, 30)
	w.span(0, 60)
	if n := schedulerNotes(run(t, w.ds(t))); !strings.Contains(n, restsOnStatement) {
		t.Errorf("%q", n)
	}
}

func savedNote(day, saved string) string {
	return "the export of " + day + " was saved at " + saved + "; jobs that reached slurmdbd later are not in it"
}

// A job can reach slurmdbd after the export was saved, so the report always
// says when that was, also next to a name that rests on the export.
func TestSaveTimeOfAnExportIsAlwaysSaid(t *testing.T) {
	const row = "1|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T03:00:00|s1|gres/gpu=2|c|0"
	want := savedNote("2026-03-01", savedAt)
	for header, unchecked := range map[string]bool{
		exportHeader(day1, day2, savedAt, allFlags) + " queue=empty":   false,
		exportHeader(day1, day2, savedAt, allFlags) + " queue=unknown": true,
		exportHeader(day1, day2, savedAt, allFlags):                    true,
	} {
		d := NewDataset()
		w := &world{}
		w.flow(120, "s1", "", "", 100, nil)
		d.AddFlows("flows.jsonl", w.flows)
		if err := d.AddSacct("day.txt", exportFile(header, row), time.UTC); err != nil {
			t.Fatal(err)
		}
		rep := withLists(t, d, miningLists)
		f := minerFinding(t, rep)
		if f.Entities.Tenant != "a" {
			t.Fatalf("%+v", f)
		}
		for where, n := range map[string]string{"report": schedulerNotes(rep), "finding": strings.Join(f.Notes, "; ")} {
			if !strings.Contains(n, want) || strings.Contains(n, "could not be checked") != unchecked {
				t.Errorf("%s of %q: %q", where, header, n)
			}
		}
	}
}

func TestExportFromTheFutureIsRefused(t *testing.T) {
	for _, h := range []string{
		exportHeader(day1, day2, "2099-01-01T00:00:00Z", allFlags),
		exportHeader(day1, "2099-01-01T00:00:00Z", "2099-01-01T00:15:00Z", allFlags),
	} {
		d, rep, err := exportRun(t, exportFile(h, requeuedRow))
		if err == nil || !strings.Contains(err.Error(), "future") || len(d.Jobs) != 0 || !rep.Incomplete() {
			t.Errorf("%v", err)
		}
	}
}

// Node names repeat between clusters. Once exports of two are seen, no job of
// either is used, whichever file came first.
func TestExportsOfTwoClustersNameNobody(t *testing.T) {
	const day3 = "2026-03-03T00:00:00Z"
	next := exportHeader(day2, day3, "2026-03-03T00:15:00Z", allFlags)
	one := goodExport()
	two := exportFile(next, "8|u|b|gpu|COMPLETED|2026-03-02T01:00:00|2026-03-02T03:00:00|s1|gres/gpu=2|d|0")
	more := exportFile(exportHeader(day3, "2026-03-04T00:00:00Z", "2026-03-04T00:15:00Z", allFlags),
		"9|u|a|gpu|COMPLETED|2026-03-03T01:00:00|2026-03-03T03:00:00|s1|gres/gpu=2|c|0")
	for name, files := range map[string][]string{"c first": {one, two, more}, "d first": {two, one, more}} {
		d := NewDataset()
		if err := d.AddSacct("one.txt", files[0], time.UTC); err != nil {
			t.Fatal(err)
		}
		for _, f := range files[1:] {
			if err := d.AddSacct("more.txt", f, time.UTC); err == nil || !strings.Contains(err.Error(), "two clusters") {
				t.Errorf("%s: %v", name, err)
			}
		}
		// 12 beacons of a node without pods, inside the job of either export.
		w := &world{}
		for i := range 12 {
			w.flow(70+i, "s1", "", "", 100, nil)
		}
		d.AddFlows("flows.jsonl", w.flows)
		cfg := DefaultConfig()
		cfg.Lists = opLists(t, "gpuShares:\n  window: 24h\n  tenants: {a: 0.01, b: 0.01}\n")
		rep := Analyze(d, cfg)
		if len(d.Jobs) != 0 || len(d.spans) != 0 {
			t.Errorf("%s: %d jobs, %d periods", name, len(d.Jobs), len(d.spans))
		}
		for _, f := range rep.Findings {
			if f.Entities.Job != "" || f.Entities.Tenant != "" {
				t.Errorf("%s: %s names %+v", name, f.ID, f.Entities)
			}
		}
		if f := minerFinding(t, rep); !strings.Contains(strings.Join(f.Notes, "; "), "two clusters") {
			t.Errorf("%s: %v", name, f.Notes)
		}
		if st, _ := ruleStatus(rep, IDOverShare); st.Status == StatusEvaluated {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

// Every file with a Cluster column counts, made by hand or not, and so does
// what scontrol reports. A file without the column next to one with it cannot
// be told apart from another cluster's.
func TestAnyTwoClustersNameNobody(t *testing.T) {
	row := func(id, cluster string) string {
		return id + "|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T03:00:00|s1|gres/gpu=2|" + cluster
	}
	hand := func(rows ...string) string {
		return handColumns + "|Cluster\n" + strings.Join(rows, "\n") + "\n"
	}
	bare := handColumns + "\n" + strings.TrimSuffix(row("5", ""), "|") + "\n"
	handC := hand(row("1", "c"))
	handD := hand(row("2", "d"))
	handBoth := hand(row("1", "c"), row("2", "d"))
	control := func(cluster string) string {
		return strings.ReplaceAll(jobsDoc(oneNode(7, "s1", "gpu:a100:1(IDX:0)")), `"account"`, `"cluster": "`+cluster+`", "account"`)
	}
	sacct := func(text string) func(*Dataset) error {
		return func(d *Dataset) error { return d.AddSacct("sacct.txt", text, time.UTC) }
	}
	scontrol := func(cluster string) func(*Dataset) error {
		return func(d *Dataset) error { return d.AddScontrolJobs("jobs.json", control(cluster), time.UTC) }
	}
	for name, c := range map[string]struct {
		inputs []func(*Dataset) error
		why    string // "" when the files fit
	}{
		"two hand-made files":           {[]func(*Dataset) error{sacct(handC), sacct(handD)}, "two clusters"},
		"one file of two":               {[]func(*Dataset) error{sacct(handBoth)}, "two clusters"},
		"hand-made, then an export":     {[]func(*Dataset) error{sacct(handD), sacct(goodExport())}, "two clusters"},
		"an export, then hand-made":     {[]func(*Dataset) error{sacct(goodExport()), sacct(handD)}, "two clusters"},
		"then scontrol of another":      {[]func(*Dataset) error{sacct(goodExport()), scontrol("d")}, "two clusters"},
		"scontrol of another first":     {[]func(*Dataset) error{scontrol("d"), sacct(goodExport())}, "two clusters"},
		"a file without the column":     {[]func(*Dataset) error{sacct(goodExport()), sacct(bare)}, "does not name its cluster"},
		"without the column first":      {[]func(*Dataset) error{sacct(bare), sacct(handC)}, "does not name its cluster"},
		"two without the column":        {[]func(*Dataset) error{sacct(bare), sacct(bare)}, ""},
		"one cluster all over":          {[]func(*Dataset) error{sacct(handC), sacct(goodExport()), scontrol("c")}, ""},
		"no column, scontrol beside it": {[]func(*Dataset) error{sacct(bare), scontrol("d")}, ""},
	} {
		d := NewDataset()
		var last error
		for _, in := range c.inputs {
			if err := in(d); err != nil {
				last = err
			}
		}
		switch {
		case c.why == "" && (last != nil || len(d.Jobs) == 0):
			t.Errorf("%s: %v, %d jobs", name, last, len(d.Jobs))
		case c.why != "" && (last == nil || !strings.Contains(last.Error(), c.why) || len(d.Jobs) != 0):
			t.Errorf("%s: %v, %d jobs", name, last, len(d.Jobs))
		}
	}
}

// Telemetry that goes on after the last export asks for the next one.
func TestRecordsAfterTheLastExport(t *testing.T) {
	d := NewDataset()
	w := &world{}
	w.flow(24*60+30, "s1", "", "", 100, nil)
	d.AddFlows("flows.jsonl", w.flows)
	if err := d.AddSacct("day.txt", goodExport(), time.UTC); err != nil {
		t.Fatal(err)
	}
	if n := schedulerNotes(withLists(t, d, miningLists)); !strings.Contains(n, "add the export of the next day or cut the telemetry at "+day2) {
		t.Errorf("%q", n)
	}
}

// Quiet days at the end of a stated period are still part of it.
func TestQuietDaysInAGivenPeriod(t *testing.T) {
	w := &world{}
	w.job("1", "a", "s1", 0, 10)
	w.job("2", "a", "s1", 20, 30)
	w.span(0, 5*24*60)
	d := w.ds(t)
	rep := shareReport(t, d, "gpuShares:\n  window: 24h\n  tenants: {a: 1}\n")
	st, _ := ruleStatus(rep, IDOverShare)
	n := ruleNotes(rep, IDOverShare)
	if !strings.Contains(n, "to 2026-03-06T00:00:00Z") || strings.Contains(n+st.Reason, "far from the rest") {
		t.Errorf("%q %q", n, st.Reason)
	}
}

// A day without jobs gives no record, and was saved at some time all the same.
func TestSaveTimeOfAnEmptyExportIsSaid(t *testing.T) {
	_, rep, err := exportRun(t, exportFile(exportHeader(day1, day2, savedAt, allFlags)+" queue=empty"))
	if n := schedulerNotes(rep); err != nil || !strings.Contains(n, savedNote("2026-03-01", savedAt)) {
		t.Errorf("%v %q", err, n)
	}
}

// A cluster name comes from the file and is printed on a terminal.
func TestClusterNamesAreSafeToPrint(t *testing.T) {
	next := exportHeader(day2, "2026-03-03T00:00:00Z", "2026-03-03T00:15:00Z", allFlags)
	row := "8|u|a|gpu|COMPLETED|2026-03-02T01:00:00|2026-03-02T03:00:00|s1|gres/gpu=2|"
	for _, first := range []string{"c", "a\x1b[2Jb"} {
		d := NewDataset()
		if err := d.AddSacct("one.txt", exportFile(exportHeader(day1, day2, savedAt, allFlags), "1|u|a|gpu|COMPLETED|2026-03-01T01:00:00|2026-03-01T03:00:00|s1|gres/gpu=2|"+first+"|0"), time.UTC); err != nil {
			t.Fatal(err)
		}
		err := d.AddSacct("two.txt", exportFile(next, row+"d\x1b]0;x\a|0"), time.UTC)
		if err == nil || !strings.Contains(err.Error(), "two clusters") || strings.ContainsAny(err.Error(), "\x1b\a") {
			t.Errorf("%q", err)
		}
	}
	// A cluster name as long as a payload is a row that cannot be read.
	d := NewDataset()
	if err := d.AddSacct("long.txt", exportFile(next, row+strings.Repeat("c", maxNameBytes+1)+"|0"), time.UTC); err != nil {
		t.Fatal(err)
	}
	if len(d.Jobs) != 0 || d.sacctSkipped != 1 {
		t.Errorf("%d jobs, %d skipped", len(d.Jobs), d.sacctSkipped)
	}
}
