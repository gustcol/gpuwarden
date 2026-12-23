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
	"maps"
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

// export is what the header of an export says about it.
type export struct {
	Window
	saved time.Time
	// queueEmpty is set when sdiag showed, before the export, that slurmctld
	// had nothing left to send to slurmdbd.
	queueEmpty bool
}

// clockSlack is how far the clock of the host that exported may run ahead.
const clockSlack = 5 * time.Minute

// readExportHeader reads the first line of an export.
func readExportHeader(line string) (export, error) {
	var w export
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
	for name, t := range map[string]*time.Time{"start": &w.Start, "end": &w.End, "saved": &w.saved} {
		v, err := time.Parse(time.RFC3339, fields[name])
		if err != nil {
			return w, bad
		}
		*t = v.UTC()
	}
	w.queueEmpty = fields["queue"] == "empty"
	flags := strings.Split(fields["flags"], ",")
	switch {
	case !w.End.After(w.Start):
		return w, errors.New("the header states an empty period")
	case w.saved.After(time.Now().Add(clockSlack)):
		return w, errors.New("the header gives a time in the future")
	case w.saved.Before(w.End):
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
// returns its header.
func openExport(f io.Reader) (io.Reader, *export, error) {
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

// errTwoClusters refuses every sacct file once exports of two clusters were
// seen: node names repeat between clusters, and nothing says which of the two
// the other records are of. The order of the files must not decide it.
var errTwoClusters = errors.New("the exports are of two clusters")

// addSacctFrom reads one sacct file, hand-made or written by the export script.
func (d *Dataset) addSacctFrom(src int, f io.Reader, loc *time.Location) error {
	if d.twoClusters {
		return fmt.Errorf("%w, so this file is not used either", errTwoClusters)
	}
	r, header, err := openExport(f)
	if err != nil {
		return err
	}
	if header != nil {
		loc = time.UTC // the script runs sacct in UTC
	}
	jobs, skipped, named, hint, err := readSacct(r, src, loc)
	if err != nil {
		return err
	}
	if header == nil {
		d.addJobs(src, jobs, skipped, named)
		d.addHint(src, hint)
		return nil
	}
	// Node names repeat between clusters, and a flow record names no cluster.
	cluster := d.cluster
	for _, j := range jobs {
		if j.Cluster != "" && cluster != "" && j.Cluster != cluster {
			d.dropSacct()
			d.twoClusters = true
			return fmt.Errorf("%w, %s and %s, so no job of either is used; give those of the cluster whose nodes were recorded", errTwoClusters, SafeText(cluster), SafeText(j.Cluster))
		}
		cluster = max(cluster, j.Cluster)
	}
	d.cluster = cluster
	d.addJobs(src, jobs, skipped, named)
	if d.exported == nil {
		d.exported = map[int]export{}
	}
	d.exported[src] = *header
	d.spans = append(d.spans, statedSpan{header.Window, src})
	return nil
}

// Export returns the period that the header of the sacct file read last
// states. ok is false for a hand-made file.
func (d *Dataset) Export() (w Window, ok bool) {
	e, ok := d.exported[d.lastSacct]
	return e.Window, ok
}

// savedNote says when an export was saved. What reached slurmdbd later is not
// in it, and nothing in the file can show that.
func (e export) savedNote() string {
	note := fmt.Sprintf("the export of %s was saved at %s; jobs that reached slurmdbd later are not in it", e.Start.Format(time.DateOnly), stamp(e.saved))
	if !e.queueEmpty {
		note += ", and whether slurmdbd was behind then could not be checked with sdiag"
	}
	return note
}

// exportNotes are the notes of the report about the exports that were read.
func (d *Dataset) exportNotes() []string {
	if len(d.exported) == 0 {
		return nil
	}
	exports := slices.SortedFunc(maps.Values(d.exported), func(a, b export) int {
		if c := a.Start.Compare(b.Start); c != 0 {
			return c
		}
		return a.saved.Compare(b.saved)
	})
	var notes []string
	var end time.Time
	for _, e := range exports {
		notes = append(notes, e.savedNote())
		end = maxTime(end, e.End)
	}
	var last time.Time
	for i := range d.Telemetry {
		last = maxTime(last, d.Telemetry[i].Time)
	}
	for _, f := range d.Flows {
		last = maxTime(last, f.Time)
	}
	// A period given for a hand-made file may reach further.
	if stated, _ := d.statedEnd(); last.After(end) && last.After(stated) {
		notes = append(notes, "records go on past the end of the last export; add the export of the next day or cut the telemetry at "+stamp(end))
	}
	return notes
}
