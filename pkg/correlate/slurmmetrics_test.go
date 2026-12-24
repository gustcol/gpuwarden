// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The testdata files were saved from slurmctld and sacct of Slurm 25.11.9 and
// 26.11.1 in containers: the request documented in docs/CORRELATE.md, and
// sacct two seconds later for the hour before. A request is compared only
// --skew inside a stated period, so the tests state one that ends a little
// later than the sacct run did.
func realMetrics(t *testing.T, version string, edit func(sacct string) string) Report {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "slurm-metrics-"+version+"-sacct.txt"))
	if err != nil {
		t.Fatal(err)
	}
	return metricsReport(t, edit(string(raw)), filepath.Join("testdata", "slurm-metrics-"+version+".txt"))
}

func metricsReport(t *testing.T, sacct string, metrics ...string) Report {
	t.Helper()
	p := filepath.Join(t.TempDir(), "sacct.txt")
	if err := os.WriteFile(p, []byte(sacct), 0o600); err != nil {
		t.Fatal(err)
	}
	ds := NewDataset()
	if err := ds.LoadSacct(p, time.UTC); err != nil {
		t.Fatal(err)
	}
	span := Window{time.Date(2026, 12, 24, 11, 45, 0, 0, time.UTC), time.Date(2026, 12, 24, 12, 46, 0, 0, time.UTC)}
	if err := ds.StateSacctSpan(span); err != nil {
		t.Fatal(err)
	}
	for _, m := range metrics {
		_ = ds.LoadSlurmMetrics(m) // the report says what failed
	}
	return Analyze(ds, DefaultConfig())
}

func schedulerLayer(rep Report) LayerStatus { return rep.Layers[0] }

// without drops the sacct rows of one account.
func without(account string) func(string) string {
	return func(s string) string {
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, "|"+account+"|") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
}

func TestRealMetricsAgainstSacct(t *testing.T) {
	for _, v := range []string{"25.11.9", "26.11.1"} {
		st := schedulerLayer(realMetrics(t, v, func(s string) string { return s }))
		if st.Status != LayerPresent || !strings.Contains(strings.Join(st.Notes, "; "), "does not show that it is complete") {
			t.Errorf("%s, the whole export: %+v", v, st)
		}
		st = schedulerLayer(realMetrics(t, v, without("blue")))
		if st.Status != LayerDegraded || !strings.Contains(st.Reason, "8 running job(s) against 4; account blue: 4 against 0") {
			t.Errorf("%s, without account blue: %+v", v, st)
		}
	}
}

// One job less in one account shows even when the total does not.
func TestMetricsCountPerAccount(t *testing.T) {
	st := schedulerLayer(realMetrics(t, "26.11.1", func(s string) string {
		return strings.Replace(s, "\n2|bob|blue|", "\n2|bob|red|", 1)
	}))
	if st.Status != LayerDegraded || !strings.Contains(st.Reason, "(account blue: 4 against 3)") {
		t.Errorf("%+v", st)
	}
}

const metricsRows = "JobID|User|Account|Partition|State|Start|End|NodeList|AllocTRES|Cluster\n" +
	"1|u|a|p|RUNNING|2026-12-24T12:00:00|Unknown|n1|gres/gpu=1|c\n" +
	"2|u|a|p|COMPLETED|2026-12-24T12:00:00|2026-12-24T12:29:45|n1|gres/gpu=1|c\n"

func metricsFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func snapshot(at string, running string) string {
	return "#gpuwarden-slurm-metrics time=" + at + "\n# TYPE slurm_jobs_running gauge\nslurm_jobs_running " + running + "\n"
}

func TestMetricsClockErrorAndPeriod(t *testing.T) {
	// Job 2 ended 15s before the request, within the 30s allowed.
	st := schedulerLayer(metricsReport(t, metricsRows, metricsFile(t, "m", snapshot("2026-12-24T12:30:00Z", "2"))))
	if st.Status != LayerPresent {
		t.Errorf("%+v", st)
	}
	st = schedulerLayer(metricsReport(t, metricsRows, metricsFile(t, "m", snapshot("2026-12-24T12:31:00Z", "2"))))
	if st.Status != LayerDegraded || !strings.Contains(st.Reason, "2 running job(s) against 1") {
		t.Errorf("%+v", st)
	}
	// A request outside the stated period is not compared, and when none is
	// left the layer says so.
	old := metricsFile(t, "old", snapshot("2026-12-23T12:30:00Z", "9"))
	st = schedulerLayer(metricsReport(t, metricsRows, old))
	if st.Status != LayerDegraded || !strings.Contains(st.Reason, "no metrics file could be compared") {
		t.Errorf("%+v", st)
	}
	st = schedulerLayer(metricsReport(t, metricsRows, old, metricsFile(t, "m", snapshot("2026-12-24T12:10:00Z", "2"))))
	if st.Status != LayerPresent || !strings.Contains(strings.Join(st.Notes, "; "), "1 metrics file(s) are of a time that is not inside") {
		t.Errorf("%+v", st)
	}
}

// A day without a job in sacct while the controller counted some is not an
// empty layer.
func TestMetricsAgainstAnEmptyExport(t *testing.T) {
	header := metricsRows[:strings.Index(metricsRows, "\n")+1]
	st := schedulerLayer(metricsReport(t, header, metricsFile(t, "m", snapshot("2026-12-24T12:10:00Z", "3"))))
	if st.Status != LayerUnreadable || !strings.Contains(st.Reason, "3 running job(s) against 0") {
		t.Errorf("%+v", st)
	}
}

// Jobs missing from sacct leave a tenant within its share unjudged.
func TestMetricsMismatchAndTheShare(t *testing.T) {
	body := "gpuShares:\n  window: 1h\n  tenants: {red: 100}\n"
	for _, c := range []struct {
		edit     func(string) string
		unjudged bool
	}{{func(s string) string { return s }, false}, {without("blue"), true}} {
		raw, err := os.ReadFile(filepath.Join("testdata", "slurm-metrics-26.11.1-sacct.txt"))
		if err != nil {
			t.Fatal(err)
		}
		ds := NewDataset()
		if err := ds.LoadSacct(metricsFile(t, "sacct", c.edit(string(raw))), time.UTC); err != nil {
			t.Fatal(err)
		}
		end := time.Date(2026, 12, 24, 12, 46, 0, 0, time.UTC)
		if err := ds.StateSacctSpan(Window{end.Add(-time.Hour), end}); err != nil {
			t.Fatal(err)
		}
		if err := ds.LoadSlurmMetrics(filepath.Join("testdata", "slurm-metrics-26.11.1.txt")); err != nil {
			t.Fatal(err)
		}
		st, _ := ruleStatus(withLists(t, ds, body), IDOverShare)
		if got := strings.Contains(st.Reason, "share in what was read are not judged") && strings.Contains(st.Reason, "slurmctld counted more"); got != c.unjudged {
			t.Errorf("unjudged %v: %+v", c.unjudged, st)
		}
	}
}

func TestMetricsFilesThatAreRefused(t *testing.T) {
	const head = "#gpuwarden-slurm-metrics time=2026-12-24T12:10:00Z\n"
	ok := head + "slurm_jobs_running 1\n"
	for name, body := range map[string]string{
		"empty":            "",
		"only the header":  head,
		"no header":        "slurm_jobs_running 1\n",
		"bad time":         "#gpuwarden-slurm-metrics time=yesterday\nslurm_jobs_running 1\n",
		"cut":              head + "slurm_jobs_running 1",
		"negative":         head + "slurm_jobs_running -1\n",
		"not a number":     head + "slurm_jobs_running NaN\n",
		"fraction":         head + "slurm_jobs_running 1.5\n",
		"exponent":         head + "slurm_jobs_running 1e9\n",
		"too large":        head + "slurm_jobs_running 99999999999999999999\n",
		"label":            head + "slurm_jobs_running{a=\"b\"} 1\n",
		"twice":            ok + "slurm_jobs_running 1\n",
		"two requests":     ok + ok,
		"account twice":    ok + "slurm_account_jobs_running{account=\"a\"} 1\nslurm_account_jobs_running{account=\"A\"} 1\n",
		"account form":     ok + "slurm_account_jobs_running{account=\"a\",x=\"y\"} 1\n",
		"account negative": ok + "slurm_account_jobs_running{account=\"a\"} -1\n",
		"long line":        ok + "# " + strings.Repeat("x", maxMetricsLine) + "\n",
		"too large a file": ok + strings.Repeat("# x\n", maxMetricsBytes/4+1),
		"login refused":    head + "Authentication failure\n",
	} {
		ds := NewDataset()
		if err := ds.LoadSacct(metricsFile(t, "sacct", metricsRows), time.UTC); err != nil {
			t.Fatal(err)
		}
		err := ds.LoadSlurmMetrics(metricsFile(t, "m", body))
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if st := ds.Status(Scheduler); st.Status != LayerDegraded {
			t.Errorf("%s: %+v", name, st)
		}
	}
	// A file that cannot be read leaves a good sacct output degraded.
	st := schedulerLayer(metricsReport(t, metricsRows, metricsFile(t, "m", head)))
	if st.Status != LayerDegraded || !strings.Contains(st.Reason, "no slurm_jobs_running") {
		t.Errorf("%+v", st)
	}
	// The same time given twice.
	ds := NewDataset()
	if err := ds.LoadSlurmMetrics(metricsFile(t, "m", ok)); err != nil {
		t.Fatal(err)
	}
	if err := ds.LoadSlurmMetrics(metricsFile(t, "n", ok)); err == nil {
		t.Error("a second file of one time was accepted")
	}
}

// A later export knows that a job an earlier one shows as running has ended.
func TestMetricsTakeTheEndOfALaterExport(t *testing.T) {
	later := strings.Replace(metricsRows, "|RUNNING|2026-12-24T12:00:00|Unknown|", "|COMPLETED|2026-12-24T12:00:00|2026-12-24T12:05:00|", 1)
	ds := NewDataset()
	for _, body := range []string{metricsRows, later} {
		if err := ds.LoadSacct(metricsFile(t, "sacct", body), time.UTC); err != nil {
			t.Fatal(err)
		}
		if err := ds.StateSacctSpan(Window{time.Date(2026, 12, 24, 11, 45, 0, 0, time.UTC), time.Date(2026, 12, 24, 12, 45, 0, 0, time.UTC)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := ds.LoadSlurmMetrics(metricsFile(t, "m", snapshot("2026-12-24T12:20:00Z", "2"))); err != nil {
		t.Fatal(err)
	}
	if st := schedulerLayer(Analyze(ds, DefaultConfig())); !strings.Contains(st.Reason, "2 running job(s) against 1") {
		t.Errorf("%+v", st)
	}
}
