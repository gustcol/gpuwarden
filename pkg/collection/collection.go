// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package collection is the folder `gpuwarden collect` writes for one run and
// `gpuwarden correlate --collection` reads: one file per source and a
// manifest that says how complete each one is.
//
// The manifest guards against accidents (a failed source, a cut or missing
// file), not against somebody who can write to the folder.
package collection

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Manifest is manifest.json of a run folder.
type Manifest struct {
	SchemaVersion string `json:"schemaVersion"`
	// RunID is unique to the run, and in the name of its folder.
	RunID string `json:"runId"`
	// Collector says who collects. Gaps between runs are judged per collector.
	Collector string    `json:"collector"`
	Version   string    `json:"version"` // of gpuwarden
	Started   time.Time `json:"started"`
	Finished  time.Time `json:"finished"`
	// EverySeconds is how often runs are meant to happen, 0 when not stated.
	EverySeconds int64    `json:"everySeconds,omitempty"`
	Sources      []Source `json:"sources"`
}

// Source is what one configured source gave.
type Source struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Format string   `json:"format"` // FormatEvents or FormatFlows
	Layers []string `json:"layers"` // the layers of correlate it belongs to
	Status string   `json:"status"`
	Reason string   `json:"reason,omitempty"` // fixed words, no input text
	File   string   `json:"file,omitempty"`
	SHA256 string   `json:"sha256,omitempty"`
	// Records is 0 for a healthy source with nothing to report.
	Records int `json:"records"`
	// First and Last are the oldest and newest record time of the file.
	First *time.Time `json:"first,omitempty"`
	Last  *time.Time `json:"last,omitempty"`
	Live  bool       `json:"live,omitempty"` // read from the cluster or node during the run
	// AllowEmpty records that an input of 0 bytes was accepted because the
	// configuration calls it normal.
	AllowEmpty bool `json:"allowEmpty,omitempty"`
	// Warmup is set on a node source that has one scrape in the first run that
	// has it, which is how every collection starts.
	Warmup bool `json:"warmup,omitempty"`
}

// The values of Source.Status and Source.Format.
const (
	OK      = "ok"
	Partial = "partial"
	Failed  = "failed"

	FormatEvents = "events"
	FormatFlows  = "flows"
	FormatRDMA   = "rdma" // events that correlate reads with --rdma

	// PartialSuffix ends the name of a file that is not complete, so that
	// *.jsonl does not pick it up.
	PartialSuffix = ".partial"

	manifestName     = "manifest.json"
	lockName         = ".lock"
	runPrefix        = "run-"
	tempPrefix       = ".gpuwarden-run-"
	stampLayout      = "20060102T150405Z"
	maxManifestBytes = 1 << 20
	// MaxSources bounds a manifest and a configuration.
	MaxSources = 50
	maxFile    = 1 << 30
)

var (
	// SourceName is what a source may be called. It becomes part of a file name.
	SourceName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	fileName   = regexp.MustCompile(`^[a-z0-9][A-Za-z0-9-]{0,80}\.jsonl(\.partial)?$`)
	// CollectorName is what a collector may be called.
	CollectorName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	runID         = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$`)
	runName       = regexp.MustCompile(`^run-([0-9]{8}T[0-9]{6}Z)-[0-9a-f]{8}$`)
	tempName      = regexp.MustCompile(`^\.gpuwarden-run-[0-9a-f]{8}$`)
)

// ErrBusy says that another run holds the output folder.
var ErrBusy = errors.New("another collect run is writing to this folder")

// Run is a run being written.
type Run struct {
	Dir     string // the temporary folder; write the files here
	Stamp   string
	Started time.Time
	out, id string
	lock    *os.File
}

// Start locks the output folder and makes the temporary folder of a run. The
// lock ends with the process, so a killed run leaves none behind.
func Start(out string, now time.Time) (*Run, error) {
	if err := os.MkdirAll(out, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(out, lockName), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("cannot lock the output folder: %w", err)
	}
	var b [4]byte
	_, _ = rand.Read(b[:]) // never fails
	r := &Run{Stamp: now.UTC().Format(stampLayout), Started: now.UTC(), out: out, id: hex.EncodeToString(b[:]), lock: lock}
	r.Dir = filepath.Join(out, tempPrefix+r.id)
	if err := os.Mkdir(r.Dir, 0o700); err != nil {
		lock.Close()
		return nil, err
	}
	return r, nil
}

// ID is the run id of the manifest.
func (r *Run) ID() string { return r.Stamp + "-" + r.id }

// Publish writes the manifest and gives the folder its name. It returns that.
func (r *Run) Publish(m Manifest) (string, error) {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(r.Dir, manifestName), append(data, '\n'), 0o600); err != nil {
		return "", err
	}
	final := filepath.Join(r.out, runPrefix+r.Stamp+"-"+r.id)
	if err := os.Rename(r.Dir, final); err != nil {
		return "", err
	}
	r.Dir = final
	return final, nil
}

// Close removes what was not published and releases the lock.
func (r *Run) Close() {
	if tempName.MatchString(filepath.Base(r.Dir)) {
		_ = os.RemoveAll(r.Dir)
	}
	r.lock.Close()
}

// Prune removes published runs older than keep and temporary folders of runs
// that were killed. It keeps the newest run in which every source was ok,
// however old, and touches nothing that is not a run folder of this package.
// Links are not followed. keep 0 removes no published run. The caller holds
// the lock.
func (r *Run) Prune(keep time.Duration, now time.Time) (removed int, future []string, err error) {
	entries, err := os.ReadDir(r.out) // sorted by name, so by time
	if err != nil {
		return 0, nil, err
	}
	type old struct {
		path     string
		at       time.Time
		complete bool
	}
	var runs []old
	var errs []error
	for _, e := range entries {
		path := filepath.Join(r.out, e.Name())
		if !e.IsDir() { // a link to a folder is not one
			continue
		}
		if tempName.MatchString(e.Name()) && path != r.Dir {
			errs = append(errs, os.RemoveAll(path))
			continue
		}
		name := runName.FindStringSubmatch(e.Name())
		if name == nil {
			continue
		}
		at, err := time.Parse(stampLayout, name[1])
		if err != nil {
			continue
		}
		m, err := readManifest(path)
		if err != nil {
			continue // not ours, or damaged: a person has to look
		}
		if at.After(now) {
			future = append(future, e.Name())
		}
		complete := !at.After(now) && !slices.ContainsFunc(m.Sources, func(s Source) bool { return s.Status != OK })
		runs = append(runs, old{path, at, complete})
	}
	// The newest run that is complete and still has its files.
	newest := ""
	for _, x := range slices.Backward(runs) {
		if !x.complete {
			continue
		}
		if l, err := Load(x.path); err == nil && len(l.Broken) == 0 {
			newest = x.path
			break
		}
	}
	for _, x := range runs {
		if keep > 0 && now.Sub(x.at) > keep && x.path != newest && x.path != r.Dir {
			// Under a temporary name first: a removal that stops half way is
			// then tried again by every run.
			gone := filepath.Join(r.out, tempPrefix+x.path[len(x.path)-8:])
			err := os.Rename(x.path, gone)
			if err == nil {
				err = os.RemoveAll(gone)
			}
			if err != nil {
				errs = append(errs, err)
				continue
			}
			removed++
		}
	}
	return removed, future, errors.Join(errs...)
}

// readRegular reads a regular file, not through a link, of at most limit bytes.
func readRegular(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("the file is too large")
	}
	return data, err
}

func readManifest(dir string) (Manifest, error) {
	var m Manifest
	data, err := readRegular(filepath.Join(dir, manifestName), maxManifestBytes)
	if err != nil {
		return m, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&m); err != nil {
		return m, errors.New("the manifest cannot be read")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return m, errors.New("the manifest holds more than one value")
	}
	if m.SchemaVersion != "1" || m.Started.IsZero() || !runID.MatchString(m.RunID) || !CollectorName.MatchString(m.Collector) || len(m.Sources) == 0 || len(m.Sources) > MaxSources ||
		m.EverySeconds < 0 || m.EverySeconds > 366*24*3600 {
		return m, errors.New("the manifest is not one of this version")
	}
	seen := map[string]bool{}
	for _, s := range m.Sources {
		if !SourceName.MatchString(s.Name) || seen[s.Name] ||
			(s.Status != OK && s.Status != Partial && s.Status != Failed) ||
			(s.Format != FormatEvents && s.Format != FormatFlows && s.Format != FormatRDMA) ||
			(s.File == "") != (s.Status == Failed) ||
			(s.File != "" && (!fileName.MatchString(s.File) || strings.HasSuffix(s.File, PartialSuffix) != (s.Status == Partial))) {
			return m, errors.New("the manifest holds a source that cannot be right")
		}
		seen[s.Name] = true
	}
	return m, nil
}

// Loaded is a run folder as read back.
type Loaded struct {
	Manifest Manifest
	// Files has the path of each source whose file is there and unchanged.
	Files map[string]string
	// Broken says, by source, why its file cannot be used.
	Broken map[string]string
	// Unnamed counts the files of the folder that the manifest does not name.
	Unnamed int
}

// Load reads a run folder and checks every file against the manifest. The
// error means that nothing of the folder can be used.
func Load(dir string) (*Loaded, error) {
	m, err := readManifest(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("there is no manifest.json: not a run folder, or a run that did not finish")
	}
	if err != nil {
		return nil, err
	}
	l := &Loaded{Manifest: m, Files: map[string]string{}, Broken: map[string]string{}}
	named := map[string]bool{manifestName: true}
	for _, s := range m.Sources {
		if s.File == "" {
			continue
		}
		named[s.File] = true
		path := filepath.Join(dir, s.File)
		data, err := readRegular(path, maxFile)
		switch {
		case errors.Is(err, os.ErrNotExist):
			l.Broken[s.Name] = "its file is missing"
		case err != nil:
			l.Broken[s.Name] = "its file cannot be read"
		case Hash(data) != s.SHA256:
			l.Broken[s.Name] = "its file does not match the hash in the manifest"
		default:
			l.Files[s.Name] = path
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !named[e.Name()] {
			l.Unnamed++
		}
	}
	return l, nil
}

// Hash is the hash the manifest holds for a file.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Gaps returns the stretches without a run among runs that state how often
// they should happen: two that follow each other are more than one and a half
// times that apart. A run missing before the first or after the last one
// cannot be seen here.
func Gaps(runs []Manifest) [][2]time.Time {
	sorted := slices.Clone(runs)
	slices.SortFunc(sorted, func(a, b Manifest) int { return a.Started.Compare(b.Started) })
	var out [][2]time.Time
	for i := 1; i < len(sorted); i++ {
		a, b := sorted[i-1], sorted[i]
		every := max(a.EverySeconds, b.EverySeconds)
		if every > 0 && b.Started.Sub(a.Started) > time.Duration(every)*time.Second*3/2 {
			out = append(out, [2]time.Time{a.Started, b.Started})
		}
	}
	return out
}
