// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// Sacct turns saved sacct output into job events. It reads the files the way
// correlate --sacct does. The job name is left out: a user chooses it, and one
// with a line break can add a row. Times without a zone are read in loc.
func Sacct(paths []string, loc *time.Location) ([]events.Event, Stats, error) {
	var st Stats
	d := correlate.NewDataset()
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, st, err
		}
		data, err := readWhole(f, maxInputBytes)
		f.Close()
		if err != nil {
			return nil, st, err
		}
		if err := d.AddSacct(filepath.Base(p), string(data), loc); err != nil {
			return nil, st, err
		}
	}
	// The scheduler layer says what correlate would: skipped rows, a JobName
	// column, two clusters.
	switch s := d.Status(correlate.Scheduler); s.Status {
	case correlate.LayerDegraded, correlate.LayerUnreadable:
		st.notJudged(text(s.Reason))
	default:
		// A file with no readable job reads as empty there.
		if d.SacctSkipped() > 0 {
			st.notJudged("rows of the sacct output could not be read, so jobs may be missing")
		}
	}
	for range d.SacctUnstarted() {
		st.note("jobs that never started, such as pending ones, are not written")
	}
	for range d.SacctLost() {
		st.notJudged("jobs that ran but have no start time or node list are not written")
	}
	var out []events.Event
	for _, j := range d.SacctJobs() {
		if j.Conflict {
			st.notJudged("rows that contradict each other for one job id were left out")
			continue
		}
		start := j.Start
		e := events.Event{Kind: events.KindJob, Source: "sacct", Time: start,
			User: text(j.User), Account: text(j.Account), JobID: "slurm:" + j.ID,
			Job: &events.Job{State: slurmState(j.State), Partition: text(j.Partition), Start: &start, GPUs: j.GPUs}}
		if !j.End.IsZero() {
			end := j.End
			e.Job.End = &end
		}
		for _, n := range j.Nodes {
			e.Job.Nodes = append(e.Job.Nodes, text(n))
		}
		if len(j.Nodes) == 1 {
			e.Node = e.Job.Nodes[0]
		}
		if j.GPUs < 0 {
			st.notJudged("jobs whose GPU count sacct did not say (gpus is -1)")
		}
		var err error
		if out, err = add(out, e, &st); err != nil {
			return nil, st, err
		}
	}
	return out, st, nil
}

func slurmState(s string) string {
	switch s = strings.ToLower(s); s {
	case "pending", "running", "completed", "failed", "cancelled", "timeout":
		return s
	}
	return "other"
}
