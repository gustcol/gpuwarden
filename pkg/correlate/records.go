// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Between keeps the telemetry, heartbeat and source_state records dated from
// from to to. A zero time leaves that end open.
func (d *Dataset) Between(from, to time.Time) {
	for _, list := range []*[]TRec{&d.Telemetry, &d.States, &d.Beats} {
		*list = slices.DeleteFunc(*list, func(r TRec) bool {
			return r.Time.Before(from) || !to.IsZero() && r.Time.After(to)
		})
	}
}

// ReadRecords reads complete lines of a telemetry file, with the checks of
// LoadTelemetry. A file is refused as a whole there. Here, where the lines
// arrive over time, a line that cannot be used is counted in bad and left out,
// and err says why the first one was. Ref.Line counts from 1 in data.
func ReadRecords(data []byte) (recs []TRec, truncated, bad int, err error) {
	recs, truncated, err = readTelemetry(bytes.NewReader(data), 0)
	if err == nil {
		return recs, truncated, 0, nil
	}
	recs, truncated, err = nil, 0, nil
	for n := 1; len(data) > 0; n++ {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		one, cut, lerr := readTelemetry(bytes.NewReader(line), 0)
		if lerr != nil {
			bad++
			if err == nil {
				// The reader saw one line, so it calls every line the first.
				_, why, _ := strings.Cut(lerr.Error(), ": ")
				err = &lineError{n, why}
			}
			continue
		}
		for i := range one {
			one[i].Ref.Line = n
		}
		recs, truncated = append(recs, one...), truncated+cut
	}
	return recs, truncated, bad, err
}

type lineError struct {
	line int
	why  string
}

func (e *lineError) Error() string { return "line " + strconv.Itoa(e.line) + ": " + e.why }

// Parts is how many parts the records of a Dataset have: telemetry,
// source_state records, heartbeats, and heartbeats that cannot be read.
const Parts = 4

// PartOf is the part of r, from 0 to Parts-1.
func PartOf(r *TRec) int {
	switch {
	case r.Type == telemetry.TypeSourceState:
		return 1
	case r.Type != telemetry.TypeHeartbeat:
		return 0
	case beatReadable(r.Heartbeat):
		return 2
	}
	return 3
}

// Adopt fills a new Dataset with records that ReadRecords read, without
// copying them: the Dataset holds that slice. labels name the files, and
// Ref.Src of every record is the index of its file in labels. recs has the
// records of part 0 first, then those of part 1 and so on, count of each.
// truncated is the count ReadRecords gave for them.
func (d *Dataset) Adopt(labels []string, recs []TRec, count [Parts]int, truncated int) {
	d.given["telemetry"] = true
	for _, l := range labels {
		d.source(l)
	}
	next := func(n int) []TRec {
		part := recs[:n:n]
		recs = recs[n:]
		return part
	}
	d.Telemetry, d.States, d.Beats = next(count[0]), next(count[1]), next(count[2])
	d.badBeats += count[3]
	d.truncated += truncated
}
