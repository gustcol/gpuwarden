// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package baseline

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// monday is a Monday at 00:00 UTC, hour 0 of the week.
var monday = time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC)

const k, f = "user:user-a", "gpus"

func TestQuantile(t *testing.T) {
	s := New()
	if _, ok := s.Quantile(k, f, 0.5); ok {
		t.Error("quantile of nothing")
	}
	for i, v := range []float64{40, 10, 30, 20, 50} {
		s.Observe(k, f, monday.Add(time.Duration(i)), v)
	}
	for q, want := range map[float64]float64{0: 10, 0.25: 20, 0.5: 30, 0.95: 48, 1: 50} {
		if got, ok := s.Quantile(k, f, q); !ok || math.Abs(got-want) > 1e-9 {
			t.Errorf("q=%v: %v %v, want %v", q, got, ok, want)
		}
	}
	for _, q := range []float64{-0.1, 1.1, math.NaN()} {
		if _, ok := s.Quantile(k, f, q); ok {
			t.Errorf("q=%v accepted", q)
		}
	}
}

func TestCapKeepsNewest(t *testing.T) {
	s := New()
	at := func(i int) time.Time { return monday.Add(time.Duration(i) * time.Minute) }
	for i := 1; i <= maxSamples; i++ {
		s.Observe(k, f, at(i), float64(i))
	}
	if n := s.Count(k, f); n != maxSamples {
		t.Fatalf("count = %d", n)
	}
	s.Observe(k, f, at(0), -1) // older than everything held: dropped
	if v, _ := s.Quantile(k, f, 0); v != 1 {
		t.Errorf("min = %v after an old sample", v)
	}
	s.Observe(k, f, at(maxSamples+1), float64(maxSamples+1))
	lo, _ := s.Quantile(k, f, 0)
	hi, _ := s.Quantile(k, f, 1)
	if s.Count(k, f) != maxSamples || lo != 2 || hi != maxSamples+1 {
		t.Errorf("count %d, lo %v, hi %v", s.Count(k, f), lo, hi)
	}
	if got := s.Span(k, f); got != (maxSamples-1)*time.Minute {
		t.Errorf("span = %v", got)
	}
}

func TestSpan(t *testing.T) {
	s := New()
	if s.Span(k, f) != 0 {
		t.Error("span of nothing")
	}
	s.Observe(k, f, monday.Add(time.Hour), 1)
	if s.Span(k, f) != 0 {
		t.Error("span of one sample")
	}
	s.Observe(k, f, monday, 1) // out of order
	if s.Span(k, f) != time.Hour {
		t.Errorf("span = %v", s.Span(k, f))
	}
}

func TestIgnoresValuesThatCannotBeSaved(t *testing.T) {
	s := New()
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		s.Observe(k, f, monday, v)
	}
	s.Observe(k, f, time.Time{}, 1)
	s.Observe(k, f, time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC), 1)
	s.ObserveMember(k, f, "m", time.Time{})
	s.ObserveMember(k, f, "m", time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC))
	if s.Count(k, f) != 0 || s.Members(k, f) != 0 {
		t.Errorf("count %d members %d", s.Count(k, f), s.Members(k, f))
	}
}

func TestHourOfWeekShare(t *testing.T) {
	s := New()
	if share, n := s.HourOfWeekShare(k, f, monday, 1); share != 0 || n != 0 {
		t.Errorf("empty: %v %d", share, n)
	}
	// Hours of the week: 0 (Mon 00), 1, 2, 167 (Sun 23), each in another week.
	for i, h := range []int{0, 1, 2, 167} {
		s.Observe(k, f, monday.Add(time.Duration(i*168+h)*time.Hour+59*time.Minute), 1)
	}
	zone := time.FixedZone("x", 5*3600)
	for _, c := range []struct {
		t    time.Time
		pad  int
		want float64
	}{
		{monday, 0, 0.25},
		{monday, 1, 0.75},                   // 167, 0, 1
		{monday.Add(-time.Hour), 1, 0.5},    // Sun 23: 167 and 0
		{monday.In(zone), 0, 0.25},          // the zone of t does not matter
		{monday.Add(50 * time.Hour), 1, 0},  // nothing near
		{monday, -3, 0.25},                  // negative pad is 0
		{monday.Add(50 * time.Hour), 84, 1}, // the whole week
		{monday, math.MaxInt, 1},
	} {
		share, n := s.HourOfWeekShare(k, f, c.t, c.pad)
		if n != 4 || share != c.want {
			t.Errorf("t=%v pad=%d: %v of %d, want %v", c.t, c.pad, share, n, c.want)
		}
	}
}

func TestMembers(t *testing.T) {
	s := New()
	if s.Seen(k, "net", "a", time.Time{}) || s.Members(k, "net") != 0 {
		t.Error("empty store has members")
	}
	s.ObserveMember(k, "net", "a", monday)
	s.ObserveMember(k, "net", "a", monday.Add(-time.Hour)) // does not move last seen back
	s.ObserveMember(k, "net", "b", monday)
	if s.Members(k, "net") != 2 {
		t.Errorf("members = %d", s.Members(k, "net"))
	}
	for since, want := range map[time.Time]bool{
		{}:                     true,
		monday.Add(-time.Hour): true,
		monday:                 true,
		monday.Add(1):          false,
	} {
		if got := s.Seen(k, "net", "a", since); got != want {
			t.Errorf("since %v: %v", since, got)
		}
	}
	if s.Seen(k, "other", "a", time.Time{}) || s.Seen("user:x", "net", "a", time.Time{}) {
		t.Error("seen under another key or feature")
	}
}

func TestZeroStoreWorks(t *testing.T) {
	var s Store
	s.Observe(k, f, monday, 1)
	s.ObserveMember(k, f, "m", monday)
	if s.Count(k, f) != 1 || s.Members(k, f) != 1 {
		t.Error("zero Store does not hold data")
	}
}

func TestPrune(t *testing.T) {
	s := New()
	s.Observe(k, f, monday.Add(-time.Hour), 1)
	s.Observe(k, f, monday, 2)
	s.Observe("gone", f, monday.Add(-time.Hour), 1)
	s.ObserveMember(k, "net", "old", monday.Add(-time.Hour))
	s.ObserveMember(k, "net", "new", monday)
	s.ObserveMember("gone", "net", "old", monday.Add(-time.Hour))
	s.Prune(monday)
	if s.Count(k, f) != 1 || s.Members(k, "net") != 1 || !s.Seen(k, "net", "new", monday) {
		t.Errorf("count %d members %d", s.Count(k, f), s.Members(k, "net"))
	}
	if _, ok := s.series["gone"]; ok {
		t.Error("empty series key kept")
	}
	if _, ok := s.members["gone"]; ok {
		t.Error("empty member key kept")
	}
}

func filled(order []int) *Store {
	s := New()
	for _, i := range order {
		at := monday.Add(time.Duration(i) * time.Nanosecond)
		s.Observe(k, f, at, float64(i)+0.5)
		s.Observe("tenant:tenant-a", "bytes", at, 1e300)
		s.ObserveMember(k, "net", strings.Repeat("m", i+1), at)
	}
	s.ObserveMember(k, "net", "bad\xffutf8", monday)
	return s
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := filled([]int{0, 1, 2})
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
	first, _ := os.ReadFile(path)
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, s) {
		t.Errorf("loaded store differs:\n%+v\n%+v", got, s)
	}
	if !got.Seen(k, "net", "bad\xffutf8", monday) {
		t.Error("a member with invalid UTF-8 is lost")
	}
	for _, again := range []*Store{got, s, filled([]int{2, 0, 1})} {
		if err := again.Save(path); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(path); !bytes.Equal(first, b) {
			t.Errorf("bytes differ:\n%s\n%s", first, b)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temp files left: %v", entries)
	}
}

func TestLoadMissingFile(t *testing.T) {
	s, err := Load(filepath.Join(t.TempDir(), "none"))
	if err != nil || s == nil || s.Count(k, f) != 0 {
		t.Errorf("%v, %v", s, err)
	}
}

func TestSaveErrors(t *testing.T) {
	dir := t.TempDir()
	if err := New().Save(filepath.Join(dir, "none", "x")); err == nil {
		t.Error("saved into a missing directory")
	}
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(filepath.Join(sub, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := New().Save(sub); err == nil {
		t.Error("renamed over a directory")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temp files left: %v", entries)
	}
	path := filepath.Join(dir, "big")
	if err := filled([]int{0}).save(path, 10); err == nil {
		t.Error("wrote a file that Load would refuse")
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("the refused file exists")
	}
}

func TestLoadRejects(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.json")
	many := `{"version":"1","series":{"k":{"f":[` + strings.Repeat(`{"t":"2026-03-02T00:00:00Z","v":1},`, maxSamples) +
		`{"t":"2026-03-02T00:00:00Z","v":1}]}}}`
	for name, body := range map[string]string{
		"empty":         "",
		"truncated":     `{"version":"1"`,
		"not an object": `[]`,
		"null":          `null`,
		"trailing":      `{"version":"1"}{}`,
		"version":       `{"version":"2"}`,
		"unknown field": `{"version":"1","extra":1}`,
		"bad time":      `{"version":"1","series":{"k":{"f":[{"t":"x","v":1}]}}}`,
		"null sample":   `{"version":"1","series":{"k":{"f":[null]}}}`,
		"no value":      `{"version":"1","series":{"k":{"f":[{"t":"2026-03-02T00:00:00Z"}]}}}`,
		"huge value":    `{"version":"1","series":{"k":{"f":[{"t":"2026-03-02T00:00:00Z","v":1e999}]}}}`,
		"member time":   `{"version":"1","members":{"k":{"f":{"m":"x"}}}}`,
		"zero time":     `{"version":"1","members":{"k":{"f":{"m":"0001-01-01T00:00:00Z"}}}}`,
		"too many":      many,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if s, err := Load(path); err == nil || s != nil {
			t.Errorf("%s: accepted", name)
		} else if len(err.Error()) > 500 {
			t.Errorf("%s: long error", name)
		}
	}
	for name, body := range map[string]string{
		"syntax": "{\n\"version\":\"1\",\n}",
		"type":   "{\n\"version\":\"1\",\n\"series\": 3}",
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "line 3") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Load(dir); err == nil {
		t.Error("loaded a directory")
	}
	if err := filled([]int{0}).Save(path); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(path)
	if _, err := load(path, fi.Size()); err != nil {
		t.Errorf("at the size limit: %v", err)
	}
	if _, err := load(path, fi.Size()-1); err == nil {
		t.Error("over the size limit: accepted")
	}
}

func TestObserveOnceSamplesAndEach(t *testing.T) {
	s := New()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s.ObserveOnce("k", "f", at, 2)
	s.ObserveOnce("k", "f", at, 2)
	s.ObserveOnce("k", "f", at, 3)
	n := 0
	s.Samples("k", "f", func(time.Time, float64) { n++ })
	s.ObserveMember("k", "g", "b", at)
	s.ObserveMember("k", "g", "a", at)
	members := ""
	s.Each("k", "g", func(m string, _ time.Time) { members += m })
	if n != 2 || members != "ab" {
		t.Error(n, members)
	}
}
