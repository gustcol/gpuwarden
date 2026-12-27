// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collection

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var t0 = time.Date(2026, 3, 2, 6, 0, 0, 0, time.UTC)

// publish writes one run with one source.
func publish(t *testing.T, out, status string, at time.Time) string {
	t.Helper()
	r, err := Start(out, at)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s := Source{Name: "a", Type: "sacct", Format: FormatEvents, Layers: []string{"scheduler"}, Status: status}
	if status != Failed {
		s.File = "a-" + r.Stamp + ".jsonl"
		if status == Partial {
			s.File += PartialSuffix
		}
		s.SHA256 = Hash([]byte("x\n"))
		if err := os.WriteFile(filepath.Join(r.Dir, s.File), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := r.Publish(Manifest{SchemaVersion: "1", RunID: r.ID(), Collector: "c", Started: r.Started, Sources: []Source{s}})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLoad(t *testing.T) {
	dir := publish(t, t.TempDir(), OK, t0)
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatal(st.Mode(), err)
	}
	l, err := Load(dir)
	if err != nil || len(l.Files) != 1 || len(l.Broken) != 0 || l.Unnamed != 0 {
		t.Fatalf("%+v %v", l, err)
	}
	file := l.Files["a"]
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "extra.jsonl"), "")
	write(file, "y\n")
	if l, _ = Load(dir); l.Unnamed != 1 || l.Broken["a"] == "" || len(l.Files) != 0 {
		t.Fatalf("%+v", l)
	}
	// A link in place of the file is not followed.
	target := filepath.Join(t.TempDir(), "t")
	write(target, "x\n")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if l, _ = Load(dir); l.Broken["a"] != "its file is missing" {
		t.Fatalf("%+v", l)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	if l, _ = Load(dir); l.Broken["a"] == "" {
		t.Fatalf("%+v", l)
	}
	for _, bad := range []string{
		"", "{", `{"schemaVersion":"2"}`,
		`{"schemaVersion":"1","runId":"20260302T060000Z-00000000","collector":"c","started":"2026-03-02T06:00:00Z","sources":[{"name":"a","format":"events","status":"ok","file":"../a.jsonl"}]}`,
		`{"schemaVersion":"1","runId":"20260302T060000Z-00000000","collector":"c","started":"2026-03-02T06:00:00Z","sources":[{"name":"a","format":"events","status":"partial","file":"a.jsonl"}]}`,
		`{"schemaVersion":"1","runId":"20260302T060000Z-00000000","collector":"c","started":"2026-03-02T06:00:00Z","sources":[{"name":"a","format":"events","status":"ok"}]}`,
	} {
		write(filepath.Join(dir, "manifest.json"), bad)
		if _, err := Load(dir); err == nil {
			t.Error("loaded:", bad)
		}
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("a folder without a manifest loaded")
	}
}

func TestOneRunAtATime(t *testing.T) {
	out := t.TempDir()
	first, err := Start(out, t0)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(out)
	if _, err := Start(out, t0); !errors.Is(err, ErrBusy) {
		t.Fatal(err)
	}
	if after, _ := os.ReadDir(out); len(after) != len(before) {
		t.Fatal("the second run changed the folder")
	}
	first.Close()
	second, err := Start(out, t0)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
}

func TestPrune(t *testing.T) {
	out := t.TempDir()
	day := 24 * time.Hour
	oldest := publish(t, out, OK, t0.Add(-40*day))
	complete := publish(t, out, OK, t0.Add(-30*day))
	partial := publish(t, out, Partial, t0.Add(-20*day))
	failed := publish(t, out, Failed, t0.Add(-10*day))
	young := publish(t, out, Failed, t0.Add(-time.Hour))
	// Not ours, or not to be followed.
	elsewhere := publish(t, t.TempDir(), OK, t0.Add(-50*day))
	foreign := filepath.Join(out, "run-20250101T000000Z-00000000")
	link := filepath.Join(out, "run-20250101T000000Z-11111111")
	stale := filepath.Join(out, ".gpuwarden-run-deadbeef")
	for _, d := range []string{foreign, stale} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	r, err := Start(out, t0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	if n, _, err := r.Prune(0, t0); n != 0 || err != nil || exists(stale) || !exists(oldest) {
		t.Fatal(n, err)
	}
	n, _, err := r.Prune(7*day, t0)
	if n != 3 || err != nil {
		t.Fatal(n, err)
	}
	for p, want := range map[string]bool{oldest: false, complete: true, partial: false, failed: false, young: true,
		foreign: true, link: true, elsewhere: true} {
		if exists(p) != want {
			t.Error(p, "exists:", !want)
		}
	}
}

func TestGaps(t *testing.T) {
	m := func(h int, every int64) Manifest {
		return Manifest{Started: t0.Add(time.Duration(h) * time.Hour), EverySeconds: every}
	}
	if g := Gaps([]Manifest{m(2, 3600), m(0, 3600), m(1, 3600)}); len(g) != 0 {
		t.Fatal(g)
	}
	if g := Gaps([]Manifest{m(3, 3600), m(0, 3600), m(1, 3600)}); len(g) != 1 || !g[0][0].Equal(t0.Add(time.Hour)) {
		t.Fatal(g)
	}
	if g := Gaps([]Manifest{m(0, 0), m(30, 0)}); len(g) != 0 {
		t.Fatal(g)
	}
}

func FuzzManifest(f *testing.F) {
	f.Add(`{"schemaVersion":"1","runId":"20260302T060000Z-00000000","collector":"c","started":"2026-03-02T06:00:00Z","sources":[{"name":"a","format":"events","status":"ok","file":"a.jsonl"}]}`)
	f.Fuzz(func(t *testing.T, s string) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := Load(dir)
		if err != nil {
			return
		}
		for _, p := range l.Files {
			if filepath.Dir(p) != dir {
				t.Fatal("a file outside the folder:", p)
			}
		}
	})
}

// The run that is kept is the newest one that is complete, whole and not dated
// after now. A removal that stops half way is tried again.
func TestPruneKeepsAUsableRun(t *testing.T) {
	out := t.TempDir()
	day := 24 * time.Hour
	whole := publish(t, out, OK, t0.Add(-30*day))
	broken := publish(t, out, OK, t0.Add(-20*day))
	future := publish(t, out, OK, t0.Add(20*day))
	files, err := filepath.Glob(filepath.Join(broken, "*.jsonl"))
	if err != nil || len(files) != 1 || os.Remove(files[0]) != nil {
		t.Fatal(files, err)
	}
	r, err := Start(out, t0)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if n, later, err := r.Prune(7*day, t0); n != 1 || len(later) != 1 || err != nil {
		t.Fatal(n, err)
	}
	for p, want := range map[string]bool{whole: true, broken: false, future: true} {
		if _, err := os.Lstat(p); (err == nil) != want {
			t.Error(p, "exists:", !want)
		}
	}
	if os.Geteuid() == 0 {
		return // root removes what it may not
	}
	stuck := publish(t, t.TempDir(), OK, t0.Add(-40*day))
	moved := filepath.Join(out, filepath.Base(stuck))
	if err := os.Rename(stuck, moved); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(moved, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o500); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(out, tempPrefix+moved[len(moved)-8:])
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(left, "sub"), 0o700) })
	for range 2 {
		if _, _, err := r.Prune(7*day, t0); err == nil {
			t.Fatal("a removal that failed was not reported")
		}
	}
}
