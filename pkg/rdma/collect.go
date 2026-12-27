// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rdma

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// Input says where the records of one node are read from.
type Input struct {
	Root       string // root folder of the node, with sys and proc below it
	Node       string
	QP, CMID   string // saved output of rdma resource show, or empty
	Version    string // of the program, for the heartbeat
	CollectNow time.Time
}

// A resource list must be saved at most maxListAge before the run. An older
// one would be recorded as a fresh look at the node. Saving the lists and then
// collecting takes seconds, so 10 minutes leaves room for a script or a person
// and stays below the shortest gap correlate reports. maxAhead is for a file
// on a network file system whose clock differs. The lists of one run are
// therefore at most 11 minutes apart.
const maxListAge, maxAhead = 10 * time.Minute, time.Minute

// Collect reads the counters and the resource lists of a node, and ends the
// records with a heartbeat that says what was read. notJudged counts, by
// reason, what could not be read or told; without any, the records are
// complete.
func Collect(in Input) (evs []events.Event, notJudged map[string]int) {
	notJudged = map[string]int{}
	beat := &events.Heartbeat{AgentVersion: in.Version, Sources: map[string]string{}}
	state := func(source string, err error) {
		beat.Sources[source] = StateOK
		if err != nil {
			beat.Sources[source] = StateError
			notJudged[fmt.Sprintf("%s: %v", source, err)]++
		}
	}
	evs, err := ReadCounters(in.Root, in.Node, in.CollectNow)
	state(SourceCounters, err)
	// Only what the rules read: a file holds a limited number of records.
	evs = slices.DeleteFunc(evs, func(e events.Event) bool {
		n := e.RDMACounter.Name
		return !slices.Contains(AccessCounters, n) && !slices.Contains(LinkCounters, n)
	})
	var resources []events.Event
	for _, list := range []struct{ source, kind, path string }{{SourceQP, "qp", in.QP}, {SourceCMID, "cm_id", in.CMID}} {
		if list.path == "" {
			beat.Sources[list.source] = StateOff
			continue
		}
		got, err := readResources(list.path, list.kind, in.Node, in.CollectNow)
		state(list.source, err)
		resources = append(resources, got...)
	}
	// The lists of one run are one snapshot. The older time is the careful
	// one for telling a reused PID.
	if len(resources) > 0 {
		first := slices.MinFunc(resources, func(a, b events.Event) int { return a.Time.Compare(b.Time) }).Time
		for i := range resources {
			resources[i].Time = first
		}
	}
	if n := AddOwners(in.Root, resources); n > 0 {
		notJudged["resources whose owner could not be told (correlate does not judge them)"] += n
	}
	evs = append(evs, resources...)
	return append(evs, events.Event{Kind: events.KindHeartbeat, Source: "agent", Time: in.CollectNow, Node: in.Node, Heartbeat: beat}), notJudged
}

// readResources reads one saved output. Its modification time says when it
// was saved, which a reused PID is told apart by.
func readResources(path, kind, node string, now time.Time) ([]events.Event, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("not a file, so it is not known when it was saved")
	}
	if age := now.Sub(st.ModTime()); age > maxListAge || age < -maxAhead {
		return nil, fmt.Errorf("saved at %s, not within %v of this run, so it was not used", st.ModTime().UTC().Format(time.RFC3339), maxListAge)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxToolBytes+1))
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	return ParseResources(data, kind, node, st.ModTime().UTC())
}
