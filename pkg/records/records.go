// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package records turns saved scheduler and host output into pkg/events
// events (docs/events-schema.md, "Saved records"). It reads what it is given
// and contacts nothing. It keeps no command line, environment variable or
// annotation.
//
// Every reader takes untrusted input. What it cannot read or cannot tell is
// counted in Stats.NotJudged, never dropped silently.
package records

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// Limits on input. maxDocumentBytes bounds a JSON document that is read into
// memory as a whole, maxLineBytes one line of a log.
const (
	maxDocumentBytes = 256 << 20
	maxLineBytes     = 16 << 20
	maxNameBytes     = 1024
)

var (
	maxInputBytes int64 = correlate.MaxFileBytes
	maxEvents           = events.MaxRecords
)

// Stats counts what a reader did.
type Stats struct {
	// NotJudged counts, by reason, what may be missing from the events or is
	// unknown in them. Any entry means the output is incomplete.
	NotJudged map[string]int
	// Notes counts, by reason, what a reader should know.
	Notes map[string]int
}

func (s *Stats) notJudged(reason string) { s.NotJudged = inc(s.NotJudged, reason) }
func (s *Stats) note(reason string)      { s.Notes = inc(s.Notes, reason) }

// Incomplete says that something was not judged.
func (s Stats) Incomplete() bool { return len(s.NotJudged) > 0 }

func inc(m map[string]int, k string) map[string]int {
	if m == nil {
		m = map[string]int{}
	}
	m[k]++
	return m
}

// text makes a value from the input safe to write and to show.
func text(s string) string { return correlate.SafeText(s) }

const (
	reasonLongLine = "lines over 16 MiB were not read"
	reasonBadLine  = "lines could not be read"
	reasonCut      = "last lines without a line break were not read, as they may be cut off (add the line break if the file is complete)"
)

// wholeLines drops a last line without a line break and counts it. A cut line
// can still parse, as another job id or another GPU count. It is for the
// readers that take a whole file; eachLine does the same.
func wholeLines(data []byte, st *Stats) []byte {
	whole := data[:bytes.LastIndexByte(data, '\n')+1]
	if len(bytes.TrimSpace(data[len(whole):])) > 0 {
		st.notJudged(reasonCut)
	}
	return whole
}

// readWhole reads at most limit bytes and fails on more.
func readWhole(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("the input is larger than %d MiB", limit>>20)
	}
	return data, err
}

// eachJSONLine is eachLine for a log of one JSON object per line. A cut
// object does not parse, so a last line without a line break that does parse
// is whole and is read.
func eachJSONLine(r io.Reader, st *Stats, f func(n int, line []byte) error) error {
	return lines(r, st, func(last []byte) bool { return len(last) > 0 && last[0] == '{' && json.Valid(last) }, f)
}

// eachLine calls f for every line without its line ending. A line over the
// limit is counted and skipped, so that one long line cannot hide the rest,
// and so is a last line without a line break. The slice is only good until f
// returns.
func eachLine(r io.Reader, st *Stats, f func(n int, line []byte) error) error {
	return lines(r, st, func([]byte) bool { return false }, f)
}

// lines is eachLine; whole says whether a last line without a line break can
// be read all the same.
func lines(r io.Reader, st *Stats, whole func([]byte) bool, f func(n int, line []byte) error) error {
	lr := &io.LimitedReader{R: r, N: maxInputBytes + 1}
	br := bufio.NewReaderSize(lr, 64<<10)
	var line []byte
	long := false
	for n := 1; ; {
		part, err := br.ReadSlice('\n')
		if lr.N <= 0 {
			return fmt.Errorf("the input is larger than %d MiB", maxInputBytes>>20)
		}
		if !long {
			line = append(line, part...)
			long = len(line) > maxLineBytes
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		switch {
		case long:
			st.notJudged(reasonLongLine)
		case err != nil && !whole(bytes.TrimSpace(line)): // no line break at the end of the input
			if len(bytes.TrimSpace(line)) > 0 {
				st.notJudged(reasonCut)
			}
		default:
			for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
				line = line[:len(line)-1]
			}
			if len(line) > 0 {
				if ferr := f(n, line); ferr != nil {
					return ferr
				}
			}
		}
		if err != nil {
			return nil
		}
		line, long = line[:0], false
		n++
	}
}

// repeats drops a record that is there twice, as when a file is given twice or
// two exports overlap.
type repeats map[[sha256.Size]byte]bool

func (r repeats) seen(record []byte, st *Stats) bool {
	sum := sha256.Sum256(record)
	if r[sum] {
		st.note("records that were there twice were read once")
		return true
	}
	r[sum] = true
	return false
}

// add keeps an event the writer will take. One bad record, such as a time of
// year 1, must not cost the whole run.
func add(out []events.Event, e events.Event, st *Stats) ([]events.Event, error) {
	if e.Validate() != nil {
		st.notJudged("records with a time that cannot be used")
		return out, nil
	}
	if len(out) >= maxEvents {
		return nil, fmt.Errorf("more than %d events", maxEvents)
	}
	return append(out, e), nil
}
