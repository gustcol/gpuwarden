// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package noderecords turns saved output of one node into the records of
// pkg/events: CPU use per pod and Slurm job from cAdvisor metrics or a cgroup
// v2 tree, bytes sent per pod from the same metrics, and connections from
// polls of `ss`. It contacts nothing.
//
// All input is untrusted. Errors and counters never quote it. What cannot be
// read is counted and never written as zero.
package noderecords

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"
)

// Limits of one input.
const (
	maxFileBytes = 256 << 20
	maxLine      = 64 << 10
	maxSeries    = 500_000 // series, sockets or cgroups
	maxWindow    = 24 * time.Hour
)

var errTooBig = errors.New("the input is larger than the limit")

// Stats counts what was left out, by reason. A reason listed in NotJudged
// means that the records are not the whole picture. Notes are routine.
type Stats struct {
	NotJudged map[string]int
	Notes     map[string]int
}

func (s *Stats) skip(why string) {
	if s.NotJudged == nil {
		s.NotJudged = map[string]int{}
	}
	s.NotJudged[why]++
}

func (s *Stats) note(why string) {
	if s.Notes == nil {
		s.Notes = map[string]int{}
	}
	s.Notes[why]++
}

func (s *Stats) total() (n int) {
	for _, c := range s.NotJudged {
		n += c
	}
	return n
}

// Lines renders the counters in a fixed order.
func Lines(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = fmt.Sprintf("%d: %s", m[k], k)
	}
	return out
}

// lines calls f for every line of r. A line over maxLine is counted and
// skipped, and so is a last line without a newline, which a cut file leaves.
func lines(r io.Reader, st *Stats, f func(string) error) error {
	lr := &io.LimitedReader{R: r, N: maxFileBytes + 1}
	br := bufio.NewReaderSize(lr, maxLine)
	long := false
	for {
		b, err := br.ReadSlice('\n')
		if lr.N == 0 {
			return errTooBig
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			long = true
			continue
		case errors.Is(err, io.EOF):
			if len(b) > 0 || long {
				st.skip("the last line has no line break, so the input may be cut")
			}
			return nil
		case err != nil:
			return err
		}
		if long {
			long = false
			st.skip("a line is too long")
			continue
		}
		s := string(b[:len(b)-1])
		if n := len(s); n > 0 && s[n-1] == '\r' {
			s = s[:n-1]
		}
		if err := f(s); err != nil {
			return err
		}
	}
}
