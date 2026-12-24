// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Slurm 25.11 and newer serve counts of jobs on the slurmctld port
// (https://slurm.schedmd.com/metrics.html). They name no job, so they join
// nothing and prove nothing about a tenant. One thing they can show is that
// the sacct output lacks jobs: the controller counted more running jobs at a
// time than sacct lists for it. The reverse shows nothing, and counts that
// agree do not make an export complete.
//
// The endpoint states no time, so a saved file starts with a header line that
// gives it (docs/CORRELATE.md#slurm-metrics).
const (
	metricsHeader = "#gpuwarden-slurm-metrics time="

	// Room for the series of maxMetricsAccounts and as many users. The file
	// is read line by line.
	maxMetricsBytes    = 64 << 20
	maxMetricsLine     = 4096
	maxMetricsAccounts = 10_000
	maxMetricsJobs     = 10_000_000
	maxMetricsFiles    = 1000
)

var (
	metricsValue = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	// slurmctld leaves the label out for jobs that have no account.
	accountRunning = regexp.MustCompile(`^slurm_account_jobs_running(?:\{account="([^"\\{}]{1,256})"\})? ([^ ]+)$`)
)

// metricsSnapshot is what is used of one saved file.
type metricsSnapshot struct {
	at       time.Time
	running  int
	accounts map[string]int // running jobs by account, lower case; "" for none
}

// LoadSlurmMetrics reads one saved answer of the metrics endpoints of
// slurmctld. A file that cannot be read returns the error and leaves the
// report incomplete.
func (d *Dataset) LoadSlurmMetrics(path string) error {
	d.metricsGiven = true
	err := func() error {
		if len(d.metrics) >= maxMetricsFiles {
			return fmt.Errorf("more than %d metrics files", maxMetricsFiles)
		}
		f, err := openLimited(path)
		if err != nil {
			return err
		}
		defer f.Close()
		s, err := readSlurmMetrics(f)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(d.metrics, func(o metricsSnapshot) bool { return o.at.Equal(s.at) }) {
			return fmt.Errorf("a second file for %s", stamp(s.at))
		}
		d.metrics = append(d.metrics, s)
		return nil
	}()
	if err == nil {
		return nil
	}
	d.fail(SafeText(filepath.Base(path)), []Layer{Scheduler}, err)
	return fmt.Errorf("%s: %w", SafeText(path), err)
}

// readSlurmMetrics takes the two series it uses and ignores the others. An
// error does not quote the file: the wrong one may be given.
func readSlurmMetrics(r io.Reader) (metricsSnapshot, error) {
	s := metricsSnapshot{running: -1, accounts: map[string]int{}}
	br := bufio.NewReaderSize(r, maxMetricsLine)
	read := 0
	for n := 1; ; n++ {
		raw, err := br.ReadSlice('\n')
		read += len(raw)
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			return s, fmt.Errorf("line %d: longer than %d bytes", n, maxMetricsLine)
		case read > maxMetricsBytes:
			return s, fmt.Errorf("larger than %d MiB", maxMetricsBytes>>20)
		case errors.Is(err, io.EOF) && len(raw) > 0:
			return s, fmt.Errorf("line %d: the file ends within a line, so it was cut", n)
		case errors.Is(err, io.EOF):
			switch {
			case n == 1:
				return s, errors.New("the file is empty")
			case s.running < 0:
				return s, errors.New("no slurm_jobs_running: save the answer of /metrics/jobs (the request may have failed)")
			}
			return s, nil
		case err != nil:
			return s, err
		}
		line := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
		if n == 1 {
			text, ok := strings.CutPrefix(line, metricsHeader)
			at, err := time.Parse("2006-01-02T15:04:05Z", text)
			if !ok || err != nil || at.Year() < 2000 {
				return s, fmt.Errorf("line 1: want %s<YYYY-MM-DDTHH:MM:SSZ>, the time the request was made", metricsHeader)
			}
			s.at = at
			continue
		}
		if strings.HasPrefix(line, metricsHeader) {
			return s, fmt.Errorf("line %d: a second header; save one request per file", n)
		}
		count := func(text string) (int, error) {
			v, err := strconv.Atoi(text)
			if err != nil || !metricsValue.MatchString(text) || v > maxMetricsJobs {
				return 0, fmt.Errorf("line %d: a job count is a whole number from 0 to %d", n, maxMetricsJobs)
			}
			return v, nil
		}
		name := line
		if i := strings.IndexAny(line, "{ \t"); i >= 0 {
			name = line[:i]
		}
		switch name {
		case "slurm_jobs_running":
			text, ok := strings.CutPrefix(line, name+" ")
			if !ok {
				return s, fmt.Errorf("line %d: slurm_jobs_running takes no label", n)
			}
			if s.running >= 0 {
				return s, fmt.Errorf("line %d: slurm_jobs_running is there twice", n)
			}
			if s.running, err = count(text); err != nil {
				return s, err
			}
		case "slurm_account_jobs_running":
			m := accountRunning.FindStringSubmatch(line)
			if m == nil {
				return s, fmt.Errorf("line %d: slurm_account_jobs_running is not in the form slurmctld writes", n)
			}
			account := strings.ToLower(m[1])
			if _, ok := s.accounts[account]; ok {
				return s, fmt.Errorf("line %d: the same account twice", n)
			}
			if len(s.accounts) >= maxMetricsAccounts {
				return s, fmt.Errorf("line %d: more than %d accounts", n, maxMetricsAccounts)
			}
			if s.accounts[account], err = count(m[2]); err != nil {
				return s, err
			}
		}
	}
}

// metricsCheck is the comparison of the saved counts with the sacct output.
type metricsCheck struct {
	notes []string
	// gap is why the scheduler layer is incomplete, or "".
	gap string
	// missing is set when the gap is jobs that sacct does not list.
	missing bool
}

// apply puts the result on the scheduler layer. It can only take the layer
// further from complete.
func (c metricsCheck) apply(st *LayerStatus) {
	st.Notes = append(st.Notes, c.notes...)
	if c.gap == "" {
		return
	}
	switch st.Status {
	case LayerPresent:
		st.Status, st.Reason = LayerDegraded, c.gap
	case LayerDegraded, LayerUnreadable:
		st.Reason += "; " + c.gap
	case LayerEmpty:
		st.Status, st.Reason = LayerUnreadable, c.gap
	}
}

// metricsRun is one run of a job as far as the comparison needs it.
type metricsRun struct {
	start, end time.Time // end is zero while no row gives one
	open       bool      // a row has no end, or rows contradict each other: it may still run
	accounts   []string  // lower case; "" for a job without an account
}

// metricsRuns are the runs of the merged jobs, one for each job id and start.
// The merged jobs take the end from a later export where an earlier one had
// none.
func (d *Dataset) metricsRuns() []*metricsRun {
	byKey := map[runKey]*metricsRun{}
	var runs []*metricsRun
	for _, j := range d.merged() {
		k := runKey{j.ID, j.Start.Unix()}
		r := byKey[k]
		if r == nil {
			r = &metricsRun{start: j.Start}
			byKey[k], runs = r, append(runs, r)
		}
		r.open = r.open || j.Conflict || j.End.IsZero()
		r.end = maxTime(r.end, j.End)
		if a := strings.ToLower(j.Account); j.hasAccount && !slices.Contains(r.accounts, a) {
			r.accounts = append(r.accounts, a)
		}
	}
	return runs
}

// periods are the stated periods of the sacct files, joined where they touch.
func (d *Dataset) periods() []Window {
	var all, out []Window
	for _, w := range d.spans {
		all = append(all, w.Window)
	}
	slices.SortFunc(all, func(a, b Window) int { return a.Start.Compare(b.Start) })
	for _, w := range all {
		if n := len(out); n > 0 && !w.Start.After(out[n-1].End) {
			out[n-1].End = maxTime(out[n-1].End, w.End)
			continue
		}
		out = append(out, w)
	}
	return out
}

// checkMetrics compares each snapshot that falls in a stated period of the
// sacct files, with the clock error allowed, slack, to spare on both sides.
func (d *Dataset) checkMetrics(slack time.Duration) metricsCheck {
	var c metricsCheck
	// A file that could not be read is a problem of the layer already.
	if len(d.metrics) == 0 {
		return c
	}
	periods := d.periods()
	if len(periods) == 0 {
		c.gap = "the metrics were not compared with the sacct output: no period is stated for it (give the values of sacct -S and -E as --sacct-span <start>/<end>)"
		return c
	}
	snaps := slices.Clone(d.metrics)
	slices.SortFunc(snaps, func(a, b metricsSnapshot) int { return a.at.Compare(b.at) })

	// The runs that may be going are counted in one pass: the snapshots are
	// in order, each run is added once and taken away once.
	starts := d.metricsRuns()
	var ends []*metricsRun
	for _, r := range starts {
		if !r.open && !r.end.IsZero() {
			ends = append(ends, r)
		}
	}
	slices.SortFunc(starts, func(a, b *metricsRun) int { return a.start.Compare(b.start) })
	slices.SortFunc(ends, func(a, b *metricsRun) int { return a.end.Compare(b.end) })
	total, unknown, accounts := 0, 0, map[string]int{}
	count := func(r *metricsRun, n int) {
		total += n
		if len(r.accounts) == 0 {
			unknown += n
		}
		for _, a := range r.accounts {
			accounts[a] += n
		}
	}

	compared, totalOnly, outside := 0, 0, 0
	var short []string
	for _, s := range snaps {
		from, to := s.at.Add(-slack), s.at.Add(slack)
		if !slices.ContainsFunc(periods, func(w Window) bool { return !from.Before(w.Start) && !to.After(w.End) }) {
			outside++
			continue
		}
		compared++
		// A job that started or ended within the clock error counts, and so
		// does a suspended one, so the number is not too low for what sacct
		// lists. A run ends no earlier than it starts, so it is added before
		// it is taken away.
		for ; len(starts) > 0 && !starts[0].start.After(to); starts = starts[1:] {
			count(starts[0], 1)
		}
		for ; len(ends) > 0 && ends[0].end.Before(from); ends = ends[1:] {
			count(ends[0], -1)
		}
		var what []string
		if s.running > total {
			what = append(what, fmt.Sprintf("%d running job(s) against %d", s.running, total))
		}
		// Accounts can be compared only when the account of every run is
		// known and the file has them.
		var names []string
		if unknown > 0 || len(s.accounts) == 0 {
			totalOnly++
		} else {
			for a, n := range s.accounts {
				if n > accounts[a] {
					names = append(names, a)
				}
			}
		}
		slices.Sort(names)
		for i, a := range names {
			name := "account " + SafeText(a)
			if a == "" {
				name = "jobs without an account"
			}
			names[i] = fmt.Sprintf("%s: %d against %d", name, s.accounts[a], accounts[a])
		}
		if len(names) > 0 {
			what = append(what, some(names))
		}
		if len(what) > 0 {
			short = append(short, stamp(s.at)+" ("+strings.Join(what, "; ")+")")
		}
	}
	if outside > 0 {
		c.notes = append(c.notes, fmt.Sprintf("%d metrics file(s) are of a time that is not inside a stated period of the sacct output, --skew to spare, and were not compared", outside))
	}
	if totalOnly > 0 {
		c.notes = append(c.notes, fmt.Sprintf("%d metrics file(s) were compared, %d of them by the total only, because the file has no account series or sacct gave no Account column", compared, totalOnly))
	}
	switch {
	case len(short) > 0:
		c.missing = true
		c.gap = fmt.Sprintf("slurmctld counted more running jobs than the sacct output lists at %s, so jobs are missing from it (export again; if it stays, check what sacct may show this user, the clocks, --sacct-tz and that both are of one cluster)", some(short))
	case compared == 0:
		c.gap = "no metrics file could be compared with the sacct output: the time of each is outside every stated period of it, or within --skew of its edge"
	default:
		c.notes = append(c.notes, fmt.Sprintf("the sacct output lists at least as many running jobs as slurmctld counted, at %d time(s) from the metrics; that does not show that it is complete", compared))
	}
	return c
}
