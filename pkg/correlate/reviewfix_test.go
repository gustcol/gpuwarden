// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Records with a gap already show a tenant above its share. A margin must not
// leave that unsaid.
func TestShareOverWithinTheMarginIsSaidAcrossAGap(t *testing.T) {
	w := &world{}
	w.pod(0, 60, "n1", "a", "p", 5)
	w.pod(180, 240, "n1", "a", "p", 5)
	w.pod(0, 60, "n1", "b", "q", 1)
	w.pod(180, 240, "n1", "b", "q", 1)
	_, st := shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {a: 2, b: 2}\n  marginPercent: 50\n")
	n := strings.Join(st.Notes, "; ")
	if st.Status != StatusDegraded || !strings.Contains(n, "not reported (a: at least 2.5") || !strings.Contains(n, "against a share of 2)") {
		t.Errorf("%+v", st)
	}
}

func TestEveryTenantWithinTheMarginIsNamed(t *testing.T) {
	w := &world{}
	for _, ns := range []string{"a", "b", "c", "d"} {
		w.pod(0, 240, "n1", ns, "p", 3)
	}
	_, st := shareRun(t, w, "gpuShares:\n  window: 4h\n  tenants: {a: 2, b: 2, c: 2, d: 2}\n  marginPercent: 50\n")
	n := strings.Join(st.Notes, "; ")
	if !strings.Contains(n, "d: 3.00 against a share of 2)") || strings.Contains(n, "at least") {
		t.Errorf("%q", n)
	}
}

// The note names them without a margin too, the largest user first.
func TestTenantsWithoutAShareByUse(t *testing.T) {
	w := &world{}
	w.pod(0, 240, "n1", "a", "p", 1)
	for ns, gpus := range map[string]int{"e": 3, "d": 1, "c": 1, "b": 2, "f": 4} {
		w.pod(0, 240, "n1", ns, "p", gpus)
	}
	_, st := shareRun(t, w, share2)
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, "have no agreed share (f, e, b, c, d)") {
		t.Errorf("%q", n)
	}
	for i := range maxUnshared {
		w.pod(0, 240, "n1", fmt.Sprintf("z%02d", i), "p", 1)
	}
	_, st = shareRun(t, w, share2)
	if n := strings.Join(st.Notes, "; "); !strings.Contains(n, " and 5 more)") {
		t.Errorf("%q", n)
	}
}

const noAccountRows = "JobID|User|Account|State|Start|End|NodeList\n" +
	"1|u|a|RUNNING|2026-12-24T12:00:00|Unknown|n1\n" +
	"2|blue||RUNNING|2026-12-24T12:00:00|Unknown|n1\n"

const askedAt = "2026-12-24T12:10:00Z"

func metricsOf(t *testing.T, sacct, body string) LayerStatus {
	t.Helper()
	return schedulerLayer(metricsReport(t, sacct, metricsFile(t, "m", body)))
}

// Two rows of one job with the same start: the one that ended at once does not
// end the one that runs.
func TestMetricsRunOfZeroLengthBesideARunningOne(t *testing.T) {
	rows := "JobID|User|Account|State|Start|End|NodeList\n" +
		"1|u|a|NODE_FAIL|2026-12-24T12:00:00|2026-12-24T12:00:00|n1\n" +
		"1|u|a|RUNNING|2026-12-24T12:00:00|Unknown|n2\n"
	body := snapshot(askedAt, "1") + "slurm_account_jobs_running{account=\"a\"} 1\n"
	if st := metricsOf(t, rows, body); st.Status != LayerPresent {
		t.Errorf("%+v", st)
	}
}

// slurmctld leaves the label out for jobs without an account.
func TestMetricsJobsWithoutAnAccount(t *testing.T) {
	body := snapshot(askedAt, "2") + "slurm_account_jobs_running{account=\"a\"} 1\nslurm_account_jobs_running 1\n"
	if st := metricsOf(t, noAccountRows, body); st.Status != LayerPresent {
		t.Errorf("%+v", st)
	}
	st := metricsOf(t, noAccountRows, snapshot(askedAt, "2")+"slurm_account_jobs_running 2\n")
	if st.Status != LayerDegraded || !strings.Contains(st.Reason, "jobs without an account: 2 against 1") {
		t.Errorf("%+v", st)
	}
	st = metricsOf(t, noAccountRows, body+"slurm_account_jobs_running 1\n")
	if !strings.Contains(st.Reason, "twice") {
		t.Errorf("%+v", st)
	}
}

// A user name is not an account name.
func TestMetricsAccountIsNotTheUser(t *testing.T) {
	st := metricsOf(t, noAccountRows, snapshot(askedAt, "2")+"slurm_account_jobs_running{account=\"blue\"} 1\n")
	if st.Status != LayerDegraded || !strings.Contains(st.Reason, "account blue: 1 against 0") {
		t.Errorf("%+v", st)
	}
}

func TestMetricsWithoutAnAccountColumn(t *testing.T) {
	sacct := "JobID|User|State|Start|End|NodeList\n1|u|RUNNING|2026-12-24T12:00:00|Unknown|n1\n"
	st := metricsOf(t, sacct, snapshot(askedAt, "1")+"slurm_account_jobs_running{account=\"a\"} 1\n")
	if st.Status != LayerPresent || !strings.Contains(strings.Join(st.Notes, "; "), "1 of them by the total only") {
		t.Errorf("%+v", st)
	}
	// Nor does a file without account series compare more than the total.
	st = metricsOf(t, noAccountRows, snapshot(askedAt, "2"))
	if !strings.Contains(strings.Join(st.Notes, "; "), "1 of them by the total only") {
		t.Errorf("%+v", st)
	}
}

// The period of metricsReport is 11:45 to 12:46.
func TestMetricsAtTheEdgeOfThePeriod(t *testing.T) {
	for _, edge := range []string{"2026-12-24T11:45:10Z", "2026-12-24T12:45:50Z"} {
		st := metricsOf(t, metricsRows, snapshot(edge, "9"))
		if strings.Contains(st.Reason, "counted more") || !strings.Contains(st.Reason, "no metrics file could be compared") {
			t.Errorf("%s: %+v", edge, st)
		}
	}
	st := metricsOf(t, metricsRows, snapshot("2026-12-24T11:45:30Z", "9"))
	if !strings.Contains(st.Reason, "counted more") {
		t.Errorf("%+v", st)
	}
}

func TestMetricsWithoutAStatedPeriod(t *testing.T) {
	ds := NewDataset()
	if err := ds.LoadSacct(metricsFile(t, "sacct", metricsRows), time.UTC); err != nil {
		t.Fatal(err)
	}
	if err := ds.LoadSlurmMetrics(metricsFile(t, "m", snapshot(askedAt, "1"))); err != nil {
		t.Fatal(err)
	}
	st := schedulerLayer(Analyze(ds, DefaultConfig()))
	if !strings.Contains(st.Reason, "no period is stated") || !strings.Contains(st.Reason, "--sacct-span") {
		t.Errorf("%+v", st)
	}
}

// As many accounts as are allowed, each with the series slurmctld writes.
func TestMetricsOfManyAccounts(t *testing.T) {
	var b strings.Builder
	b.WriteString(snapshot(askedAt, "1"))
	for i := range maxMetricsAccounts {
		for _, state := range []string{"bootfail", "cancelled", "completed", "completing", "configuring", "failed", "hold", "pending", "requeued", "running"} {
			fmt.Fprintf(&b, "slurm_account_jobs_%s{account=\"account-%06d\"} 0\n", state, i)
		}
	}
	if err := NewDataset().LoadSlurmMetrics(metricsFile(t, "m", b.String())); err != nil {
		t.Errorf("%d bytes: %v", b.Len(), err)
	}
}

func TestWithoutKeepsTheMetrics(t *testing.T) {
	ds := NewDataset()
	if err := ds.LoadSacct(metricsFile(t, "sacct", metricsRows), time.UTC); err != nil {
		t.Fatal(err)
	}
	if err := ds.LoadSlurmMetrics(metricsFile(t, "m", snapshot(askedAt, "1"))); err != nil {
		t.Fatal(err)
	}
	if got := ds.Without(Network); len(got.metrics) != 1 || !got.metricsGiven {
		t.Errorf("%+v", got.metrics)
	}
	if got := ds.Without(Scheduler); len(got.metrics) != 0 || got.metricsGiven {
		t.Errorf("%+v", got.metrics)
	}
}

// Saved from Slurm 25.11.9 in containers without AccountingStorageEnforce: one
// job of account blue and two of a user named blue who has no account.
func TestRealMetricsWithoutAnAccount(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "slurm-metrics-noaccount-sacct.txt"))
	if err != nil {
		t.Fatal(err)
	}
	ds := NewDataset()
	if err := ds.LoadSacct(metricsFile(t, "sacct", string(raw)), time.UTC); err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	if err := ds.StateSacctSpan(Window{day, day.Add(24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := ds.LoadSlurmMetrics(filepath.Join("testdata", "slurm-metrics-noaccount.txt")); err != nil {
		t.Fatal(err)
	}
	st := schedulerLayer(Analyze(ds, DefaultConfig()))
	if st.Status != LayerPresent || strings.Contains(strings.Join(st.Notes, "; "), "total only") {
		t.Errorf("%+v", st)
	}
}
