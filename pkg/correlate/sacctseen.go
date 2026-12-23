// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// unproven is why a stated file cannot be taken as complete.
const unproven = "a requeued job has one row only and nothing shows that sacct was run with -D, so a job may be missing from the sacct output"

// sacctSeen is how far the sacct files reach.
//
// A file was saved at some time after every time it holds, and says nothing
// about what came later. So a job it shows as running is known to run only up
// to the last time in that file, or up to the stated end: the operator states
// that the file was saved at or after it. Which jobs a file leaves out cannot be read
// from the file at all: sacct -S also lists older jobs that were still
// running, with their real start, while jobs that ended before it are missing
// without a trace. Only the operator can say which period was asked for.
type sacctSeen struct {
	stated  []Window             // periods the operator stated, merged and in order
	running map[runKey]time.Time // last time of the files that show a run as running
	hidden  bool                 // a stated file may lack runs of a requeued job
}

// statedSpan is the period stated for one sacct file.
type statedSpan struct {
	Window
	src int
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
	var all []Window
	for _, w := range ix.ds.spans {
		all = append(all, w.Window)
		known[w.src] = maxTime(known[w.src], w.End)
		s.hidden = s.hidden || ix.ds.hidden[w.src] != ""
	}
	for _, j := range ix.ds.Jobs {
		if k := (runKey{j.ID, j.Start.Unix()}); j.End.IsZero() {
			s.running[k] = maxTime(s.running[k], known[j.Ref.Src])
		}
	}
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

// covers reports whether the stated periods together reach over from to to.
// The holes between them may add up to slack at most. Nothing is covered when
// a file may lack the runs of a requeued job.
func (s sacctSeen) covers(from, to time.Time, slack time.Duration) bool {
	if s.hidden {
		return false
	}
	at, reached, holes := from, false, time.Duration(0)
	for _, w := range s.stated {
		if w.End.Before(from.Add(-slack)) {
			continue
		}
		if w.Start.After(to.Add(slack)) {
			break
		}
		if w.Start.After(at) {
			holes += minTime(w.Start, maxTime(to, at)).Sub(at)
		}
		at, reached = maxTime(at, w.End), true
	}
	if to.After(at) {
		holes += to.Sub(at)
	}
	return reached && holes <= slack
}

// StateSacctSpan records which period the sacct file read last was asked for:
// the values given to sacct -S and -E. The statement is that the file is
// complete from the one to the other, was exported with -D and was saved at or
// after the end.
func (d *Dataset) StateSacctSpan(w Window) error {
	if !d.sacctRead {
		return errors.New("no sacct file was read")
	}
	if !w.End.After(w.Start) {
		return errors.New("the end is not after the start")
	}
	// An export states its own period, which nothing may contradict.
	if own, ok := d.Export(); ok {
		if !own.Start.Equal(w.Start) || !own.End.Equal(w.End) {
			return fmt.Errorf("the header of %s states %s to %s, and another period was given", d.Sources[d.lastSacct], stamp(own.Start), stamp(own.End))
		}
		return nil
	}
	d.spans = append(d.spans, statedSpan{w, d.lastSacct})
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

// HiddenRuns notes jobs of the sacct file read last that were requeued and
// have one row only, when nothing in the file shows that -D was used, or
// returns "".
func (d *Dataset) HiddenRuns() string { return d.hidden[d.lastSacct] }

// statedEnd is the latest end of the stated periods. Nothing the sacct files
// say about later times is complete, so nothing later is judged from them.
func (d *Dataset) statedEnd() (end time.Time, ok bool) {
	for _, w := range d.spans {
		end = maxTime(end, w.End)
	}
	return end, len(d.spans) > 0
}

// unlisted follows a statement that no job held something, where no stated
// period covers the time. The file may leave the job out, so the statement is
// said and not counted.
const unlisted = "the sacct output is not known to list every job of that time (state its period with --sacct-span, and export with -D), so a job may be missing and this is not counted as evidence"
