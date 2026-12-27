// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package baseline keeps the history that rules compare new events against:
// numeric samples and sets of members with the time each was last seen, both
// grouped by a key (such as "user:user-a") and a feature name.
//
// Nothing here reads the wall clock. Every time comes from the caller. A Store
// is not safe for concurrent use.
package baseline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	fileVersion  = "1"
	maxSamples   = 500       // numeric samples kept per key and feature
	maxFileBytes = 256 << 20 // largest file Load reads and Save writes
	hoursPerWeek = 7 * 24
)

type sample struct {
	t time.Time
	v float64
}

func compareSamples(a, b sample) int {
	if c := a.t.Compare(b.t); c != 0 {
		return c
	}
	switch {
	case a.v < b.v:
		return -1
	case a.v > b.v:
		return 1
	}
	return 0
}

// Store holds the history. The zero value is an empty store.
type Store struct {
	series  map[string]map[string][]sample             // sorted by time, then value
	members map[string]map[string]map[string]time.Time // member to last seen
}

// New returns an empty store.
func New() *Store {
	return &Store{
		series:  map[string]map[string][]sample{},
		members: map[string]map[string]map[string]time.Time{},
	}
}

// clean replaces invalid UTF-8, which the file format cannot hold. Names come
// from tenants, so it is applied on every way in.
func clean(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

// usable reports whether t is set and can be written to the file.
func usable(t time.Time) bool {
	y := t.UTC().Year()
	return !t.IsZero() && y >= 0 && y <= 9999
}

// Observe adds a numeric sample and keeps the newest 500 per key and feature.
// NaN, infinities and unusable times are ignored.
func (s *Store) Observe(key, feature string, t time.Time, v float64) {
	if !usable(t) || math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	key, feature = clean(key), clean(feature)
	if s.series == nil {
		s.series = map[string]map[string][]sample{}
	}
	if s.series[key] == nil {
		s.series[key] = map[string][]sample{}
	}
	list := s.series[key][feature]
	n := sample{t.UTC(), v}
	i, _ := slices.BinarySearchFunc(list, n, compareSamples)
	list = slices.Insert(list, i, n)
	if len(list) > maxSamples {
		list = slices.Delete(list, 0, len(list)-maxSamples)
	}
	s.series[key][feature] = list
}

// ObserveMember records that member was seen at t. The last-seen time never
// moves back.
func (s *Store) ObserveMember(key, feature, member string, t time.Time) {
	if !usable(t) {
		return
	}
	key, feature, member = clean(key), clean(feature), clean(member)
	if s.members == nil {
		s.members = map[string]map[string]map[string]time.Time{}
	}
	if s.members[key] == nil {
		s.members[key] = map[string]map[string]time.Time{}
	}
	set := s.members[key][feature]
	if set == nil {
		set = map[string]time.Time{}
		s.members[key][feature] = set
	}
	if last, ok := set[member]; !ok || t.After(last) {
		set[member] = t.UTC()
	}
}

func (s *Store) samples(key, feature string) []sample { return s.series[clean(key)][clean(feature)] }

// Count returns the number of numeric samples held.
func (s *Store) Count(key, feature string) int { return len(s.samples(key, feature)) }

// Span returns the newest minus the oldest sample time.
func (s *Store) Span(key, feature string) time.Duration {
	list := s.samples(key, feature)
	if len(list) == 0 {
		return 0
	}
	return list[len(list)-1].t.Sub(list[0].t)
}

// Quantile returns the q quantile of the values, with linear interpolation
// between the two nearest ones. It returns false when there are no samples or
// q is outside 0 to 1.
func (s *Store) Quantile(key, feature string, q float64) (float64, bool) {
	list := s.samples(key, feature)
	if len(list) == 0 || !(q >= 0 && q <= 1) {
		return 0, false
	}
	vals := make([]float64, len(list))
	for i, x := range list {
		vals[i] = x.v
	}
	slices.Sort(vals)
	pos := q * float64(len(vals)-1)
	lo := int(pos)
	hi := min(lo+1, len(vals)-1)
	frac := pos - float64(lo)
	// Weighted form: the difference of two large values could overflow.
	return vals[lo]*(1-frac) + vals[hi]*frac, true
}

func hourOfWeek(t time.Time) int {
	t = t.UTC()
	return int(t.Weekday())*24 + t.Hour()
}

// HourOfWeekShare returns the share of samples whose UTC hour of the week is
// within pad hours of the one of t, wrapping at the end of the week, and the
// number of samples held. A negative pad counts as 0.
func (s *Store) HourOfWeekShare(key, feature string, t time.Time, pad int) (share float64, n int) {
	list := s.samples(key, feature)
	if len(list) == 0 {
		return 0, 0
	}
	at, hits := hourOfWeek(t), 0
	for _, x := range list {
		d := hourOfWeek(x.t) - at
		if d < 0 {
			d = -d
		}
		if min(d, hoursPerWeek-d) <= max(pad, 0) {
			hits++
		}
	}
	return float64(hits) / float64(len(list)), len(list)
}

// Seen reports whether member was last seen at since or later.
func (s *Store) Seen(key, feature, member string, since time.Time) bool {
	last, ok := s.members[clean(key)][clean(feature)][clean(member)]
	return ok && !last.Before(since)
}

// Members returns the number of members held.
func (s *Store) Members(key, feature string) int { return len(s.members[clean(key)][clean(feature)]) }

// ObserveOnce is Observe for a sample that may be given again, such as the
// records of a file that is read twice: an equal time and value is held once.
func (s *Store) ObserveOnce(key, feature string, t time.Time, v float64) {
	if _, held := slices.BinarySearchFunc(s.samples(key, feature), sample{t.UTC(), v}, compareSamples); !held {
		s.Observe(key, feature, t, v)
	}
}

// Samples calls f for every numeric sample, oldest first.
func (s *Store) Samples(key, feature string, f func(t time.Time, v float64)) {
	for _, x := range s.samples(key, feature) {
		f(x.t, x.v)
	}
}

// Each calls f for every member, in the order of their names.
func (s *Store) Each(key, feature string, f func(member string, last time.Time)) {
	set := s.members[clean(key)][clean(feature)]
	for _, m := range slices.Sorted(maps.Keys(set)) {
		f(m, set[m])
	}
}

// Prune drops samples and members last seen before the given time.
func (s *Store) Prune(before time.Time) {
	for key, features := range s.series {
		for feature, list := range features {
			list = slices.DeleteFunc(list, func(x sample) bool { return x.t.Before(before) })
			if len(list) == 0 {
				delete(features, feature)
			} else {
				features[feature] = list
			}
		}
		if len(features) == 0 {
			delete(s.series, key)
		}
	}
	for key, features := range s.members {
		for feature, set := range features {
			for member, last := range set {
				if last.Before(before) {
					delete(set, member)
				}
			}
			if len(set) == 0 {
				delete(features, feature)
			}
		}
		if len(features) == 0 {
			delete(s.members, key)
		}
	}
}

// The file format. encoding/json writes map keys in sorted order.
type file struct {
	Version string                                  `json:"version"`
	Series  map[string]map[string][]fileSample      `json:"series"`
	Members map[string]map[string]map[string]string `json:"members"`
}

type fileSample struct {
	T string   `json:"t"`
	V *float64 `json:"v"`
}

// Save writes the store to a temporary file next to path and renames it over
// path, with mode 0600. The same content gives the same bytes.
func (s *Store) Save(path string) error { return s.save(path, maxFileBytes) }

func (s *Store) save(path string, limit int) (err error) {
	out := file{Version: fileVersion,
		Series:  map[string]map[string][]fileSample{},
		Members: map[string]map[string]map[string]string{}}
	for key, features := range s.series {
		out.Series[key] = map[string][]fileSample{}
		for feature, list := range features {
			rows := make([]fileSample, len(list))
			for i, x := range list {
				rows[i] = fileSample{T: x.t.Format(time.RFC3339Nano), V: &x.v}
			}
			out.Series[key][feature] = rows
		}
	}
	for key, features := range s.members {
		out.Members[key] = map[string]map[string]string{}
		for feature, set := range features {
			m := make(map[string]string, len(set))
			for member, last := range set {
				m[member] = last.Format(time.RFC3339Nano)
			}
			out.Members[key][feature] = m
		}
	}
	// One value per line, so that a syntax error in a damaged file has a
	// useful line number.
	data, err := json.MarshalIndent(out, "", "")
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	data = append(data, '\n')
	if len(data) > limit {
		return fmt.Errorf("baseline: store is %d bytes, more than the limit of %d: prune it first", len(data), limit)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".baseline-*.tmp")
	if err != nil {
		return fmt.Errorf("baseline: %w", err)
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
			err = fmt.Errorf("baseline: %w", err)
		}
	}()
	if err = tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Load reads a store written by Save. A missing file gives an empty store.
func Load(path string) (*Store, error) { return load(path, maxFileBytes) }

func load(path string, limit int64) (*Store, error) {
	// Check the type before opening: opening a named pipe would block.
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return New(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("baseline: %s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("baseline: %s is larger than %d bytes", path, limit)
	}
	s, err := parse(data)
	if err != nil {
		msg := err.Error()
		if len(msg) > 300 { // the message can quote the file
			msg = strings.ToValidUTF8(msg[:300], "") + "..."
		}
		return nil, fmt.Errorf("baseline: %s: %s", path, msg)
	}
	return s, nil
}

func parse(data []byte) (*Store, error) {
	var in file
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		offset := dec.InputOffset()
		var syntax *json.SyntaxError
		var typ *json.UnmarshalTypeError
		switch {
		case errors.As(err, &syntax):
			offset = syntax.Offset
		case errors.As(err, &typ):
			offset = typ.Offset
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			offset = int64(len(data))
		}
		offset = min(max(offset, 0), int64(len(data)))
		return nil, fmt.Errorf("line %d: %w", 1+bytes.Count(data[:offset], []byte("\n")), err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the end of the store")
	}
	if in.Version != fileVersion {
		return nil, fmt.Errorf("version %q is not supported (want %q)", in.Version, fileVersion)
	}

	s := New()
	for key, features := range in.Series {
		for feature, rows := range features {
			where := fmt.Sprintf("series %q %q", key, feature)
			if len(rows) > maxSamples {
				return nil, fmt.Errorf("%s: more than %d samples", where, maxSamples)
			}
			for i, r := range rows {
				t, err := parseTime(r.T)
				if err != nil || r.V == nil {
					return nil, fmt.Errorf("%s: sample %d needs a valid time and a value", where, i)
				}
				s.Observe(key, feature, t, *r.V)
			}
		}
	}
	for key, features := range in.Members {
		for feature, set := range features {
			for member, text := range set {
				t, err := parseTime(text)
				if err != nil {
					return nil, fmt.Errorf("members %q %q %q: bad time", key, feature, member)
				}
				s.ObserveMember(key, feature, member, t)
			}
		}
	}
	return s, nil
}

func parseTime(text string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, text)
	if err == nil && !usable(t) {
		err = errors.New("time out of range")
	}
	return t, err
}
