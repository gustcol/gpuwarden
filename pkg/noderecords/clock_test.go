// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"testing"
	"time"
)

// Two reads of one process are timed by the monotonic clock: the wall clock can
// be set back between them. Without that clock the times of the reads count.
func TestTreeEventsAcrossAClockStep(t *testing.T) {
	wall := time.Date(2026, 3, 2, 6, 0, 0, 0, time.UTC)
	read := func(at time.Time, clock time.Duration, usec uint64) Tree {
		return Tree{Time: at, clock: clock, Groups: map[string]Group{"a": {PodUID: "u", Usec: usec}}}
	}
	for name, c := range map[string]struct {
		wallGap, clockGap time.Duration
		bothClocks        bool
		window            int // 0 for no record
	}{
		"wall clock set back":             {-3 * time.Second, 2 * time.Second, true, 2},
		"wall clock set forward":          {48 * time.Hour, 2 * time.Second, true, 2},
		"reads too close":                 {time.Minute, 500 * time.Millisecond, true, 0},
		"saved reads":                     {2 * time.Second, 0, false, 2},
		"saved reads, too close":          {500 * time.Millisecond, 0, false, 0},
		"one saved read, the wall counts": {2 * time.Second, time.Hour, false, 2},
	} {
		var st Stats
		from, to := time.Duration(0), time.Duration(0)
		if c.bothClocks {
			from, to = time.Second, time.Second+c.clockGap
		} else if c.clockGap != 0 {
			to = c.clockGap
		}
		evs := TreeEvents("n1", read(wall, from, 0), read(wall.Add(c.wallGap), to, 4_000_000), &st)
		switch {
		case c.window == 0 && len(evs) != 0:
			t.Errorf("%s: %d records", name, len(evs))
		case c.window != 0 && (len(evs) != 1 || evs[0].Usage.WindowSeconds != c.window || evs[0].Usage.CPUCores != 2 || !evs[0].Time.Equal(wall.Add(c.wallGap))):
			t.Errorf("%s: %+v %v", name, evs, st.NotJudged)
		}
	}
}

// ReadTree notes the monotonic clock: the reads of one run have it.
func TestReadTreeKeepsItsClock(t *testing.T) {
	var st Stats
	first := time.Now()
	a, err := ReadTree(t.TempDir(), first, &st)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ReadTree(t.TempDir(), first.Add(time.Second), &st)
	if err != nil {
		t.Fatal(err)
	}
	if a.clock == 0 || b.clock-a.clock != time.Second {
		t.Errorf("%s then %s", a.clock, b.clock)
	}
}
