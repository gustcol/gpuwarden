// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// sacctSeen is how far the sacct files reach.
//
// A file was saved at some time after every time it holds, and says nothing
// about what came later. So a job it shows as running is known to run only up
// to the last time in that file. Which jobs a file leaves out cannot be read
// from the file at all: sacct -S also lists older jobs that were still
// running, with their real start, while jobs that ended before it are missing
// without a trace. Only the operator can say which period was asked for.
type sacctSeen struct {
	stated  []Window             // periods the operator stated, merged and in order
	running map[runKey]time.Time // last time of the files that show a run as running
}

type runKey struct {
	id    string
	start int64
}

func (ix *index) sacctSeen() sacctSeen {
	s := sacctSeen{running: map[runKey]time.Time{}}
	if !ix.hasSacct {
		return s
	}
	// A time far from the rest does not tell how far a running job got.
	end := ix.recordEnd()
	known := map[int]time.Time{}
	for _, j := range ix.ds.Jobs {
		for _, t := range []time.Time{j.Start, j.End} {
			if !t.After(end.at) {
				known[j.Ref.Src] = maxTime(known[j.Ref.Src], t)
			}
		}
	}
	for _, j := range ix.ds.Jobs {
		if k := (runKey{j.ID, j.Start.Unix()}); j.End.IsZero() {
			s.running[k] = maxTime(s.running[k], known[j.Ref.Src])
		}
	}
	all := slices.Clone(ix.ds.spans)
	slices.SortFunc(all, func(a, b Window) int { return a.Start.Compare(b.Start) })
	for _, w := range all {
		if n := len(s.stated); n > 0 && !w.Start.After(s.stated[n-1].End) {
			s.stated[n-1].End = maxTime(s.stated[n-1].End, w.End)
			continue
		}
		s.stated = append(s.stated, w)
	}
	return s
}

// until is the last time a job is known to have held its nodes.
func (s sacctSeen) until(j *Job) time.Time {
	if !j.End.IsZero() {
		return j.End
	}
	return s.running[runKey{j.ID, j.Start.Unix()}]
}

// covers reports whether the stated periods together reach over from to to,
// with no hole longer than slack.
func (s sacctSeen) covers(from, to time.Time, slack time.Duration) bool {
	at, reached := from, false
	for _, w := range s.stated {
		if w.End.Before(at.Add(-slack)) {
			continue
		}
		if w.Start.After(at.Add(slack)) {
			break
		}
		at, reached = maxTime(at, w.End), true
	}
	return reached && !at.Before(to.Add(-slack))
}

// StateSacctSpan records which period the sacct file read last was asked for:
// the values given to sacct -S and -E. The file then lists every job that ran
// in that period.
func (d *Dataset) StateSacctSpan(w Window) error {
	if !d.sacctRead {
		return errors.New("no sacct file was read")
	}
	if !w.End.After(w.Start) {
		return errors.New("the end is not after the start")
	}
	d.spans = append(d.spans, w)
	return nil
}

// LateStart notes a job of the sacct file read last that starts after the
// stated end, or returns "". It does not contradict the statement: without -s,
// sacct -E selects on the time a job became eligible, which the file does not
// hold, so a job that waited in the queue is listed with a later start. It is
// worth a look all the same, since a mistyped -E looks like this too.
func (d *Dataset) LateStart(w Window) string {
	for _, j := range d.Jobs {
		if j.Ref.Src == d.lastSacct && j.Start.After(w.End) {
			return fmt.Sprintf("job %s in %s starts at %s, after the stated end %s; sacct -E selects on the time a job became eligible, so this happens to a job that waited in the queue, and nothing after the end is judged",
				j.ID, d.Sources[d.lastSacct], stamp(j.Start), stamp(w.End))
		}
	}
	return ""
}

// statedEnd is the latest end of the stated periods. Nothing the sacct files
// say about later times is complete, so nothing later is judged from them.
func (d *Dataset) statedEnd() (end time.Time, ok bool) {
	for _, w := range d.spans {
		end = maxTime(end, w.End)
	}
	return end, len(d.spans) > 0
}
