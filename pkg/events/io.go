// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits of ReadAll. Event files are untrusted input.
const (
	MaxLineBytes  = 4 << 20   // one line, without the line ending
	MaxRecords    = 1_000_000 // events in one input
	MaxInputBytes = 1 << 30   // whole input
)

// Errors for input over a limit.
var (
	ErrLineTooLong    = errors.New("line is too long")
	ErrTooManyRecords = errors.New("too many records")
	ErrInputTooBig    = errors.New("input is too big")
)

// Writer writes events as JSON lines. It is not safe for concurrent use.
type Writer struct{ w io.Writer }

// NewWriter returns a Writer on w.
func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }

// Write fills SchemaVersion, converts times to UTC, validates and writes one
// line. The caller's event and payloads are not changed.
func (w *Writer) Write(e Event) error {
	e.SchemaVersion = SchemaVersion
	normalize(&e)
	if err := e.Validate(); err != nil {
		return fmt.Errorf("invalid event: %w", err)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encoding event: %w", err)
	}
	if len(line) > MaxLineBytes {
		return fmt.Errorf("encoding event: %w (%d bytes, limit %d)", ErrLineTooLong, len(line), MaxLineBytes)
	}
	_, err = w.w.Write(append(line, '\n'))
	return err
}

// normalize converts times to UTC and gives a heartbeat a source map, because
// the schema wants an object and not null. It copies a payload before it
// changes it.
func normalize(e *Event) {
	e.Time = e.Time.UTC()
	if e.Job != nil {
		j := *e.Job
		for _, p := range []**time.Time{&j.Submit, &j.Start, &j.End} {
			if *p != nil {
				u := (*p).UTC()
				*p = &u
			}
		}
		e.Job = &j
	}
	if e.Proc != nil && e.Proc.End != nil {
		p := *e.Proc
		u := p.End.UTC()
		p.End = &u
		e.Proc = &p
	}
	if e.Heartbeat != nil && e.Heartbeat.Sources == nil {
		h := *e.Heartbeat
		h.Sources = map[string]string{}
		e.Heartbeat = &h
	}
}

// lineError names the line and keeps the message short, because a decoding
// error can quote the input.
type lineError struct {
	line int
	err  error
}

func (e lineError) Error() string {
	msg := e.err.Error()
	if len(msg) > 200 {
		msg = strings.ToValidUTF8(msg[:200], "") + "..."
	}
	return fmt.Sprintf("line %d: %s", e.line, msg)
}

func (e lineError) Unwrap() error { return e.err }

// ReadAll reads JSON lines. Blank lines are skipped and unknown fields are
// ignored. The first bad line ends the read with an error that names it, and
// no events are returned.
func ReadAll(r io.Reader) ([]Event, error) { return readAll(r, MaxRecords, MaxInputBytes, nil) }

// ReadLines is ReadAll that also gives the line number of each event.
func ReadLines(r io.Reader) ([]Event, []int, error) {
	var lines []int
	evs, err := readAll(r, MaxRecords, MaxInputBytes, &lines)
	return evs, lines, err
}

func readAll(r io.Reader, maxRecords int, maxBytes int64, lines *[]int) ([]Event, error) {
	// One byte more than allowed, to tell "at the limit" from "over it".
	lr := &io.LimitedReader{R: r, N: maxBytes + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, 64*1024), MaxLineBytes+len("\r\n"))
	var out []Event
	n := 0
	for sc.Scan() {
		n++
		if lr.N == 0 {
			return nil, lineError{n, fmt.Errorf("%w (limit %d bytes)", ErrInputTooBig, maxBytes)}
		}
		line := sc.Bytes()
		if len(line) > MaxLineBytes {
			return nil, lineError{n, fmt.Errorf("%w (limit %d bytes)", ErrLineTooLong, MaxLineBytes)}
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if len(out) >= maxRecords {
			return nil, lineError{n, fmt.Errorf("%w (limit %d)", ErrTooManyRecords, maxRecords)}
		}
		e, err := decode(line)
		if err != nil {
			return nil, lineError{n, err}
		}
		out = append(out, e)
		if lines != nil {
			*lines = append(*lines, n)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			err = fmt.Errorf("%w (limit %d bytes)", ErrLineTooLong, MaxLineBytes)
		}
		return nil, lineError{n + 1, err}
	}
	return out, nil
}

func decode(line []byte) (Event, error) {
	var e Event
	if !utf8.Valid(line) {
		return e, errors.New("not valid UTF-8")
	}
	if err := json.Unmarshal(line, &e); err != nil {
		return e, err
	}
	if e.SchemaVersion != SchemaVersion {
		return e, fmt.Errorf("schemaVersion %q is not supported (want %q)", e.SchemaVersion, SchemaVersion)
	}
	normalize(&e)
	return e, e.Validate()
}
