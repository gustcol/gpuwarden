// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"sort"
	"time"
)

// sacctSeen is how far the sacct files reach. A file was saved at some time
// after every time it holds, and says nothing about what came later. So a job
// it shows as running is known to run only up to the last time in that file.
type sacctSeen struct {
	// spans run from the first start to the last time of each file, merged
	// and in order.
	spans   []Window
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
	files, known := map[int]Window{}, map[int]time.Time{}
	for _, j := range ix.ds.Jobs {
		w, ok := files[j.Ref.Src]
		if !ok || j.Start.Before(w.Start) {
			w.Start = j.Start
		}
		for _, t := range []time.Time{j.Start, j.End} {
			w.End = maxTime(w.End, t)
			if !t.After(end.at) {
				known[j.Ref.Src] = maxTime(known[j.Ref.Src], t)
			}
		}
		files[j.Ref.Src] = w
	}
	for _, j := range ix.ds.Jobs {
		if k := (runKey{j.ID, j.Start.Unix()}); j.End.IsZero() {
			s.running[k] = maxTime(s.running[k], known[j.Ref.Src])
		}
	}
	all := make([]Window, 0, len(files))
	for _, w := range files {
		all = append(all, w)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Start.Before(all[j].Start) })
	for _, w := range all {
		if n := len(s.spans); n > 0 && !w.Start.After(s.spans[n-1].End) {
			s.spans[n-1].End = maxTime(s.spans[n-1].End, w.End)
			continue
		}
		s.spans = append(s.spans, w)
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

// covers reports whether the files together reach over from to to, with no
// hole longer than slack.
func (s sacctSeen) covers(from, to time.Time, slack time.Duration) bool {
	at := from
	for _, w := range s.spans {
		if w.Start.After(at.Add(slack)) {
			break
		}
		at = maxTime(at, w.End)
	}
	return !at.Before(to.Add(-slack))
}
