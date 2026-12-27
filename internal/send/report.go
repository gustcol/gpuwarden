// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package send delivers the findings of a run to a collector, a webhook or
// Alertmanager. It reads the OCSF file that scan, anomaly and correlate write
// with --ocsf, so that there is one record of a finding and one sending path
// for the three. docs/INTEGRATIONS.md says what each target receives.
package send

import (
	"bufio"
	"bytes"
	"container/heap"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

const (
	// The longest line that is read. A line is one event, and the writer bounds
	// every text and list of an event well below this.
	maxLine = 4 << 20

	productName     = "GPUWarden"
	complianceClass = 2003
	detectionClass  = 2004
)

// What is read and what is kept in memory to be sent. A file can be large
// because of what tenants made, so a limit never stops a delivery: the most
// severe findings within it are sent and the report says it is incomplete.
// They are variables for the tests.
var (
	maxInput int64 = 2 << 30
	maxKept        = 256 << 20
)

// Kinds of event. Passed rules and rules that do not apply are not sent.
const (
	KindFinding   = "finding"
	KindNotJudged = "not_judged"
	KindNote      = "note"
	KindRun       = "run"
	kindQuiet     = "" // pass and not applicable
)

// Event is one line of the OCSF file.
type Event struct {
	Raw  json.RawMessage // the line as it was written
	Kind string
	uid  string // of a finding: its fingerprint
}

// fields parses the line again when it is encoded, so that a large file is not
// held in memory twice. Read has checked it.
func (e Event) fields() fields {
	f, _ := parse(e.Raw)
	return f
}

func parse(raw []byte) (fields, error) {
	var f fields
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	err := dec.Decode(&f)
	return f, err
}

// fields are the parts of an event that the targets need.
type fields struct {
	ClassUID   int    `json:"class_uid"`
	Time       int64  `json:"time"`
	StartTime  int64  `json:"start_time"`
	SeverityID int    `json:"severity_id"`
	Severity   string `json:"severity"`
	StatusID   int    `json:"status_id"`
	StatusCode string `json:"status_code"`
	Message    string `json:"message"`
	Count      int    `json:"count"`
	Metadata   struct {
		LogName string `json:"log_name"`
		Product struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"product"`
	} `json:"metadata"`
	FindingInfo struct {
		UID      string `json:"uid"`
		Title    string `json:"title"`
		Analytic struct {
			UID string `json:"uid"`
		} `json:"analytic"`
	} `json:"finding_info"`
	Compliance struct {
		Control    string `json:"control"`
		StatusCode string `json:"status_code"`
	} `json:"compliance"`
	Resources []struct {
		Type      string `json:"type"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"resources"`
	Remediation struct {
		Desc string `json:"desc"`
	} `json:"remediation"`
	Evidences []any          `json:"evidences"`
	Unmapped  map[string]any `json:"unmapped"`
}

func (f fields) ruleID() string {
	if id := f.FindingInfo.Analytic.UID; id != "" {
		return id
	}
	return f.Compliance.Control
}

func (f fields) unmapped(key string) string {
	s, _ := f.Unmapped[key].(string)
	return s
}

// namespace is where the finding is: the affected namespace of a scan, the
// namespace of a detection, or that of its first resource that has one.
func (f fields) namespace() string {
	for _, key := range []string{"affected_namespace", "namespace"} {
		if ns := f.unmapped(key); ns != "" {
			return ns
		}
	}
	for _, r := range f.Resources {
		if r.Namespace != "" {
			return r.Namespace
		}
	}
	return ""
}

// group is whose share of the limit a finding takes: its namespace, and
// without one the tenant it names, which for a Slurm job is its account or
// user. The NUL keeps a tenant apart from a namespace of the same name.
func (f fields) group() string {
	if ns := f.namespace(); ns != "" {
		return ns
	}
	if tenant := f.unmapped("tenant"); tenant != "" {
		return "\x00" + tenant
	}
	return ""
}

// Report is what one file holds.
type Report struct {
	Command, Version string
	// At is the time of the run record, in milliseconds.
	At int64
	// Events are the findings, the most severe first and the namespaces taking
	// turns, each fingerprint once, then everything else that is sent, the run
	// record last.
	Events              []Event
	Findings, NotJudged int
	// Damaged counts lines that could not be read, as in a file that was cut.
	// Dropped counts events that did not fit in the limits.
	Damaged, Dropped int
	// Cut is set when the file is longer than what is read.
	Cut bool
	// Ran says that the file has exactly one run record and that it is last.
	Ran bool
	// Verdict is set when the run record says the run itself was incomplete,
	// or does not say.
	Verdict bool
	// Miscounted is set when the run record names another number of events
	// than the file holds, as when a cut run was joined to a whole one.
	Miscounted bool
}

// Whole says that the file could be taken as written: nothing damaged, left
// out or added.
func (r Report) Whole() bool {
	return r.Ran && !r.Cut && !r.Miscounted && r.Damaged == 0 && r.Dropped == 0
}

// Complete says that the run called itself complete and that the whole file is
// being sent. NotJudged does not decide it: a run can be complete and still
// say what it left unjudged, such as under a declaration.
func (r Report) Complete() bool { return r.Whole() && !r.Verdict }

// Ranks. A finding of a severity that is not known is not ranked low.
const (
	rankOther = 0
	ranks     = 6
)

// space holds the kept events of one namespace.
type space struct {
	name  string
	ranks [ranks][]Event
	size  int // bytes of the lines held
	at    int // place in the heap
}

// store holds the events that are kept, by namespace and then by rank, so that
// the findings of one tenant do not push out those of another.
type store struct {
	names   []*space // in the order they appear
	byName  map[string]*space
	largest spaces // the one that holds the most first
}

// count is the number of events held.
func (s *space) count() (n int) {
	for _, list := range s.ranks {
		n += len(list)
	}
	return n
}

func (s *space) lowest() int {
	for rank, list := range s.ranks {
		if len(list) > 0 {
			return rank
		}
	}
	return ranks
}

// spaces is a heap, because a file can name very many namespaces. First is the
// namespace that loses next: one with more than one event before one with a
// single event, and of those the one that holds the most bytes. Between single
// events the least severe goes.
type spaces []*space

func (h spaces) Len() int { return len(h) }
func (h spaces) Less(i, j int) bool {
	a, b := h[i], h[j]
	many := a.count() > 1
	if many != (b.count() > 1) {
		return many
	}
	if !many && a.lowest() != b.lowest() {
		return a.lowest() < b.lowest()
	}
	return a.size > b.size || (a.size == b.size && a.name < b.name)
}
func (h spaces) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].at, h[j].at = i, j
}
func (h *spaces) Push(x any) {
	s := x.(*space)
	s.at = len(*h)
	*h = append(*h, s)
}
func (h *spaces) Pop() any {
	old := *h
	s := old[len(old)-1]
	*h = old[:len(old)-1]
	return s
}

func (s *store) add(rank int, namespace string, e Event) {
	n := s.byName[namespace]
	if n == nil {
		if s.byName == nil {
			s.byName = map[string]*space{}
		}
		n = &space{name: namespace}
		s.byName[namespace] = n
		s.names = append(s.names, n)
		heap.Push(&s.largest, n)
	}
	n.ranks[rank] = append(n.ranks[rank], e)
	n.size += len(e.Raw)
	heap.Fix(&s.largest, n.at)
}

// drop gives up one event: of the namespace that loses next, the newest of its
// least severe rank.
func (s *store) drop() (Event, bool) {
	if len(s.largest) == 0 {
		return Event{}, false
	}
	n := s.largest[0]
	for rank, list := range n.ranks {
		if l := len(list); l > 0 {
			e := list[l-1]
			list[l-1] = Event{}
			n.ranks[rank] = list[:l-1]
			n.size -= len(e.Raw)
			heap.Fix(&s.largest, 0)
			return e, true
		}
	}
	return Event{}, false
}

// ordered gives the events from the most severe rank down. Within a rank the
// namespaces take turns, so that a delivery that stops half way has sent some
// of each.
func (s *store) ordered() []Event {
	var out []Event
	for rank := ranks - 1; rank >= 0; rank-- {
		var turn []*space
		for _, n := range s.names {
			if len(n.ranks[rank]) > 0 {
				turn = append(turn, n)
			}
		}
		for i := 0; len(turn) > 0; i++ {
			for _, n := range turn {
				out = append(out, n.ranks[rank][i])
			}
			turn = slices.DeleteFunc(turn, func(n *space) bool { return i+1 >= len(n.ranks[rank]) })
		}
	}
	return out
}

// line reads one line of at most maxLine bytes. long is set for a longer one,
// which is read to its end and not kept.
func line(in *bufio.Reader) (data []byte, long bool, err error) {
	for {
		part, err := in.ReadSlice('\n')
		if long = long || len(data)+len(part) > maxLine; long {
			data = nil
		} else {
			data = append(data, part...)
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return data, long, err
		}
	}
}

// Read reads a file written with --ocsf, one line at a time. A line that is
// not JSON or is too long is counted in Damaged and the rest is kept. A line
// of anything else refuses the whole file, so that the wrong file is not sent
// anywhere.
func Read(in io.Reader) (Report, error) {
	var r Report
	limited := &io.LimitedReader{R: in, N: maxInput + 1}
	br := bufio.NewReaderSize(limited, 64<<10)
	var kept store
	var run *Event
	size, runs, last, events := 0, 0, false, 0
	for n := 1; ; n++ {
		data, long, err := line(br)
		if err != nil && !errors.Is(err, io.EOF) {
			return Report{}, err
		}
		raw := bytes.TrimSpace(data)
		switch {
		case long || (len(raw) > 0 && !json.Valid(raw)):
			r.Damaged, last = r.Damaged+1, false
		case len(raw) > 0:
			f, perr := parse(raw)
			if perr != nil || f.Metadata.Product.Name != productName ||
				(f.ClassUID != complianceClass && f.ClassUID != detectionClass) {
				return Report{}, fmt.Errorf("line %d is not an event that GPUWarden wrote with --ocsf", n)
			}
			if r.Command == "" {
				r.Command, r.Version = f.Metadata.LogName, f.Metadata.Product.Version
			}
			e := Event{Raw: slices.Clone(raw), Kind: kindOf(f)}
			last = e.Kind == KindRun
			events++
			switch e.Kind {
			case kindQuiet:
				continue
			case KindRun:
				runs++
				incomplete, said := f.Unmapped["incomplete"].(bool)
				number, _ := f.Unmapped["events"].(json.Number)
				written, nerr := number.Int64()
				r.At, r.Verdict = f.Time, r.Verdict || incomplete || !said || nerr != nil
				r.Miscounted = r.Miscounted || (nerr == nil && written != int64(events))
				run = &e
				continue
			case KindFinding:
				r.Findings++
				rank := f.SeverityID
				if rank <= 0 || rank >= ranks {
					rank = ranks - 1
				}
				e.uid = f.FindingInfo.UID
				kept.add(rank, f.group(), e)
			case KindNotJudged:
				r.NotJudged++
				kept.add(rankOther, "", e)
			default:
				kept.add(rankOther, "", e)
			}
			size += len(e.Raw)
			for size > maxKept {
				dropped, ok := kept.drop()
				if !ok {
					break
				}
				size -= len(dropped.Raw)
				r.Dropped++
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if r.Command == "" {
		return Report{}, errors.New("no GPUWarden event in the file, so there is nothing to say about any run")
	}
	r.Cut = limited.N <= 0
	r.Ran = runs == 1 && last
	// A file with two runs in it can hold a finding twice. The most severe of
	// them comes first and is the one that is sent.
	sent := map[string]bool{}
	for _, e := range kept.ordered() {
		if e.uid != "" {
			if sent[e.uid] {
				r.Findings--
				continue
			}
			sent[e.uid] = true
		}
		r.Events = append(r.Events, e)
	}
	if run != nil {
		r.Events = append(r.Events, *run)
	}
	return r, nil
}

// kindOf sorts an event. A status that is not known counts as not judged.
func kindOf(f fields) string {
	code := f.StatusCode
	if f.ClassUID == complianceClass {
		code = f.Compliance.StatusCode
	}
	switch {
	case f.StatusID == 1 || code == "fail":
		return KindFinding
	case code == "pass" || code == "not_applicable":
		return kindQuiet
	case code == "note":
		return KindNote
	case code == "run":
		return KindRun
	}
	return KindNotJudged
}
