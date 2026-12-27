// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/noderecords"
	"github.com/gustcol/gpuwarden/pkg/records"
)

// nodeSources are the flags of gpuwarden events --from node.
type nodeSources struct {
	cadvisor, ss multiFlag
	cluster      prefixFlag
	cgroupRoot   string
	interval     time.Duration
	samples      int
}

type pollFile struct {
	at   time.Time
	file string
}

// polls returns the --ss files in time order.
func (s *nodeSources) polls() ([]pollFile, error) {
	var out []pollFile
	for _, v := range s.ss {
		at, file, ok := strings.Cut(v, "=")
		t, err := time.Parse(time.RFC3339, at)
		if !ok || err != nil || file == "" {
			return nil, errors.New("wants time=file, the time as 2026-03-02T06:00:00Z")
		}
		out = append(out, pollFile{t, file})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].at.Before(out[j].at) })
	return out, nil
}

// check says what is wrong with the flags before anything is read.
func (s *nodeSources) check(out string) (string, error) {
	polls, err := s.polls()
	if err != nil {
		return "--ss", err
	}
	inputs := slices.Clone([]string(s.cadvisor))
	for _, p := range polls {
		inputs = append(inputs, p.file)
	}
	for _, p := range inputs {
		if sameFile(p, out) {
			return p, errors.New("--out must not be an input")
		}
	}
	return "", nil
}

// records reads the sources. On an error it also says of what.
func (s *nodeSources) records(node string) ([]events.Event, records.Stats, string, error) {
	polls, err := s.polls()
	if err != nil {
		return nil, records.Stats{}, "--ss", err
	}
	var evs []events.Event
	var st noderecords.Stats
	// Every input is opened as a regular file: a pipe would block.
	read := func(path string, f func(io.Reader) error) error {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return errors.New("not a regular file")
		}
		r, err := os.Open(path)
		if err != nil {
			return err
		}
		defer r.Close()
		return f(r)
	}
	if len(s.cadvisor) > 0 {
		c := noderecords.NewCadvisor()
		for _, p := range s.cadvisor {
			if err := read(p, c.Add); err != nil {
				return nil, records.Stats{}, p, err
			}
		}
		evs = append(evs, c.Events(node)...)
		merge(&st, c.Stats)
	}
	if len(polls) > 0 {
		var ps []noderecords.Poll
		for _, p := range polls {
			err := read(p.file, func(r io.Reader) error {
				x, err := noderecords.ReadPoll(r, p.at, &st)
				ps = append(ps, x)
				return err
			})
			if err != nil {
				return nil, records.Stats{}, p.file, err
			}
		}
		flows, err := noderecords.PollEvents(node, ps, s.cluster, &st)
		if err != nil {
			return nil, records.Stats{}, "--ss", err
		}
		evs = append(evs, flows...)
	}
	if s.cgroupRoot != "" {
		var prev noderecords.Tree
		for i := range s.samples {
			if i > 0 {
				time.Sleep(s.interval)
			}
			cur, err := noderecords.ReadTree(s.cgroupRoot, time.Now(), &st)
			if err != nil {
				return nil, records.Stats{}, s.cgroupRoot, err
			}
			if i > 0 {
				evs = append(evs, noderecords.TreeEvents(node, prev, cur, &st)...)
			}
			prev = cur
		}
	}

	return evs, records.Stats{NotJudged: st.NotJudged, Notes: st.Notes}, "", nil
}

func merge(into *noderecords.Stats, from noderecords.Stats) {
	add := func(dst *map[string]int, src map[string]int) {
		for k, v := range src {
			if *dst == nil {
				*dst = map[string]int{}
			}
			(*dst)[k] += v
		}
	}
	add(&into.NotJudged, from.NotJudged)
	add(&into.Notes, from.Notes)
}
