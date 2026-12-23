// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
	"time"
)

// A file written by deploy/slurm/gpuwarden-sacct-export.sh starts with a line
// that says which period sacct was asked for, when the file was saved and with
// which flags, and ends with a line that counts and sums what is between. Such
// a file needs no --sacct-span. The sum is there to catch a cut, joined or
// edited file, not somebody who means to forge one.
const (
	exportMark  = "#gpuwarden-sacct-" // no other line of sacct starts so
	exportStart = exportMark + "export "
	exportEnd   = exportMark + "end "
)

// readExportHeader reads the first line of an export and returns the period it
// states.
func readExportHeader(line string) (Window, error) {
	var w Window
	bad := errors.New("the header of the export cannot be read")
	fields := map[string]string{}
	for _, f := range strings.Fields(strings.TrimPrefix(line, exportStart)) {
		k, v, ok := strings.Cut(f, "=")
		if _, twice := fields[k]; !ok || twice {
			return w, bad
		}
		fields[k] = v
	}
	if v := fields["version"]; v != "1" {
		return w, errors.New("the export has a format version this program does not know")
	}
	var saved time.Time
	for name, t := range map[string]*time.Time{"start": &w.Start, "end": &w.End, "saved": &saved} {
		v, err := time.Parse(time.RFC3339, fields[name])
		if err != nil {
			return w, bad
		}
		*t = v.UTC()
	}
	flags := strings.Split(fields["flags"], ",")
	switch {
	case !w.End.After(w.Start):
		return w, errors.New("the header states an empty period")
	case saved.Before(w.End):
		return w, errors.New("the export was saved before the end of its period")
	case !slices.Contains(flags, "-D"):
		return w, errors.New("the export was made without -D, so earlier runs of requeued jobs are missing")
	case !slices.Contains(flags, "-a"):
		return w, errors.New("the export was made without -a, so it lists the jobs of one user only")
	}
	return w, nil
}

// exportReader hands the lines between the two marker lines to the sacct
// reader, and fails unless the end line counts and sums them.
type exportReader struct {
	br      *bufio.Reader
	sum     hash.Hash
	pending []byte
	lines   int // of sacct output, the column header included
	err     error
}

func (r *exportReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		r.next()
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func (r *exportReader) next() {
	line, err := r.br.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		r.err = errors.New("a line is too long")
	case errors.Is(err, io.EOF):
		r.err = errors.New("the export is cut: it has no end line")
	case err != nil:
		r.err = err
	case bytes.HasPrefix(line, []byte(exportEnd)):
		r.err = r.checkEnd(string(line))
	case bytes.HasPrefix(line, []byte(exportMark)):
		r.err = errors.New("a second header inside the export; one file holds one export")
	default:
		r.sum.Write(line)
		r.lines++
		r.pending = line
	}
}

// checkEnd returns io.EOF when the end line fits what was read.
func (r *exportReader) checkEnd(line string) error {
	if line != fmt.Sprintf("%srows=%d sha256=%x\n", exportEnd, r.lines-1, r.sum.Sum(nil)) {
		return errors.New("the export was changed after it was written: its end line does not fit its rows")
	}
	if _, err := r.br.ReadByte(); !errors.Is(err, io.EOF) {
		return errors.New("there are lines after the end of the export; one file holds one export")
	}
	return io.EOF
}

// openExport returns the reader for a sacct file. For an export it also
// returns the period of its header.
func openExport(f io.Reader) (io.Reader, *Window, error) {
	br := bufio.NewReaderSize(f, maxSacctLine+2)
	if start, _ := br.Peek(len(exportStart)); string(start) != exportStart {
		return br, nil, nil
	}
	line, err := br.ReadSlice('\n')
	if errors.Is(err, io.EOF) {
		return nil, nil, errors.New("the export is cut: it has no end line")
	}
	if err != nil {
		return nil, nil, errors.New("the header of the export cannot be read")
	}
	w, err := readExportHeader(strings.TrimSuffix(string(line), "\n"))
	if err != nil {
		return nil, nil, err
	}
	sum := sha256.New()
	sum.Write(line)
	// The empty line keeps the line numbers of references those of the file.
	return &exportReader{br: br, sum: sum, pending: []byte("\n")}, &w, nil
}

// addSacctFrom reads one sacct file, hand-made or written by the export script.
func (d *Dataset) addSacctFrom(src int, f io.Reader, loc *time.Location) error {
	r, period, err := openExport(f)
	if err != nil {
		return err
	}
	if period != nil {
		loc = time.UTC // the script runs sacct in UTC
	}
	jobs, skipped, named, hint, err := readSacct(r, src, loc)
	if err != nil {
		return err
	}
	d.addJobs(src, jobs, skipped, named)
	if period == nil {
		d.addHint(src, hint)
		return nil
	}
	if d.exported == nil {
		d.exported = map[int]Window{}
	}
	d.exported[src] = *period
	d.spans = append(d.spans, statedSpan{*period, src})
	return nil
}

// Export returns the period that the header of the sacct file read last
// states. ok is false for a hand-made file.
func (d *Dataset) Export() (w Window, ok bool) {
	w, ok = d.exported[d.lastSacct]
	return w, ok
}
