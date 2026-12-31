// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package follow runs rules of correlate over records as they arrive. It keeps
// the records of a window, analyzes them again on every tick with the code of a
// batch run, and keeps the list of open findings.
package follow

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Rules are the rules follow mode judges. All others are for a batch run.
var Rules = []string{correlate.IDOutsideJob}

// Options set how a Follower judges.
type Options struct {
	Config correlate.Config
	// Window is how much of each node's recording is judged.
	Window time.Duration
	// Lateness is how long after a record one of the same node may still
	// arrive. Only records older than the newest one by more are judged, and
	// never the newest ones, since their round may not be written in full.
	Lateness time.Duration
	// Stale is how long a node may send nothing before it counts as stopped.
	Stale time.Duration
	// MaxRecords bounds the records held, and with them the bytes of names and
	// lists that they do not share: see recordSize.
	MaxRecords int
	// Forget is how long a node that sends nothing is remembered. After it a
	// removed node no longer makes the input incomplete. It is at least Window.
	Forget time.Duration
	// MemoryFor, when set, is the memory in bytes that a run needs to hold this
	// many records. A window that does not fit is then said with it.
	MemoryFor func(records int) int64
	// Jump is how far apart two calls of Clock may be before the clock is
	// taken to have jumped. 0 is 10 minutes.
	Jump time.Duration
}

// Quiet is how long ago the last evidence of a finding must be, with the input
// complete, for the finding to end.
const Quiet = 15 * time.Minute

// The bounds on what the follower keeps beside the records.
const (
	maxOpen  = 10000
	maxNodes = 20000
	maxLine  = 1 << 20

	unkeptWhat = "finding(s) beyond the limit of open findings were not kept"
)

// Open is a finding that has not ended.
type Open struct {
	// Finding is the latest analysis. GPU, PID and process stay as they were
	// when it was raised, so that its identity does not change.
	Finding correlate.Finding `json:"finding"`
	Raised  time.Time         `json:"raised"`
	// Checked is false while the input is not complete: the finding is then
	// neither confirmed nor over.
	Checked bool `json:"checked"`
}

// Change is what a tick did to a finding.
type Change struct {
	Kind    string // raised, updated or ended
	Finding correlate.Finding
}

// Result is what one tick found.
type Result struct {
	Dataset *correlate.Dataset
	// Report is the analysis of the window, as a batch run over the same
	// records gives it.
	Report  correlate.Report
	Changes []Change
	Open    []Open // by key
	// JudgedUntil is the record time up to which every node that still sends
	// has been judged. It is zero when there is no record.
	JudgedUntil time.Time
	// Gaps say what is missing from the input. With one, nothing is clean.
	Gaps []string
	// Forgot are the nodes forgotten at this tick. Forgotten are all that were
	// forgotten and have not sent since.
	Forgot, Forgotten []string
	// Heavy names what held the most records when the limit last dropped some,
	// while that counts.
	Heavy []Heavy
}

// Heavy is a namespace or a node with many records in the window.
type Heavy struct {
	Kind, Name string // Kind is namespace or node
	Records    int
}

type node struct {
	Newest time.Time `json:"newest"` // of all records, also of an earlier process
	// Judged is the time up to which the records of the node have been judged.
	Judged time.Time `json:"judged"`
	// GPUSeen and ProcSeen are the newest times of a use record of the node and
	// of a record that its processes were read. Zero when it never sent one.
	GPUSeen  time.Time `json:"gpuSeen"`
	ProcSeen time.Time `json:"procSeen"`
	// Slurm is set by usage that names no pod and says so, which only an agent
	// run with --slurm-node writes. Such a node is not judged.
	Slurm bool `json:"slurm,omitempty"`
	// GPUFile and ProcFile are the files that last held use and process
	// records of the node. A heartbeat in another file does not speak for
	// them: that file may have stalled.
	GPUFile  string `json:"gpuFile,omitempty"`
	ProcFile string `json:"procFile,omitempty"`
	// Silent is the newest record time of a node that was found silent, and
	// Back the oldest time after it that has arrived since.
	Silent time.Time `json:"silent"`
	Back   time.Time `json:"back"`
	// unread is the time of the last record saying that processes of the node
	// could not be read.
	unread time.Time
}

// seen is what one file held of one node. It is kept over a restart, so that
// records that are gone from the file by then are missed.
type seen struct {
	First time.Time     `json:"first"`
	Last  time.Time     `json:"last"`
	Step  time.Duration `json:"step"` // the shortest between two times
	// Beats is set when the file held a heartbeat of the node: it is then the
	// stream the agent writes, not one kind of record split off it.
	Beats bool `json:"beats,omitempty"`
	// again and whole ask for a look for a hole: in front of the next new
	// record, and in front of the first record.
	again, whole bool
}

// hole is how far apart two times of a node in a file may be across a restart
// or a new file without a record being missed: four rounds, and a minute.
func (s *seen) hole() time.Duration { return max(4*s.Step, time.Minute) }

type source struct {
	label     string
	nodes     map[string]*seen
	rest      []byte // a line that is not complete yet
	long      bool   // rest belongs to a line that is too long
	lines     int
	truncated int
}

// trouble is something that was lost. It counts while the window may miss it.
type trouble struct {
	N     int       `json:"n"`
	First string    `json:"first"`
	Until time.Time `json:"until"`
	// From and To are the record times that are missing, when that is known.
	From, To time.Time
}

// Follower holds the window and the open findings.
type Follower struct {
	opt     Options
	sources []*source
	// recs holds the records of all files, of every type in one buffer: a
	// second one, or a copy for the analysis, would add as much memory again. A
	// record's Ref.Src is the index of its file.
	recs      []correlate.TRec
	shared    interner
	forgotten map[string]time.Time // by node, when it last sent
	nodes     map[string]*node
	open      map[string]*Open
	ended     map[string]time.Time // by key, the end of the finding when it ended
	lost      map[string]*trouble
	// down are inputs that cannot be read now.
	down map[string]string
	// floor is the time before which records are dropped to stay within the
	// limit, and judged the last time that JudgedUntil gave.
	floor, judged time.Time
	// extra is the bytes of names and lists that the held records keep.
	extra int
	// sampled is when a record of a pod that could not be read was last kept.
	sampled map[podState]time.Time
	// came is what was taken in for each minute of record time and each
	// namespace, see needs.
	came map[taken]int
	// alike folds process records that nothing tells apart, and over are the
	// pods and nodes that lost records as they held more than their part.
	alike             map[alike]lastRound
	over              map[holder]*trouble
	podPart, nodePart int
	// from is the oldest time that the floor dropped, and heavy what held the
	// most records then.
	heavy []Heavy
	// The last time Clock was given and the time it answered with.
	seenClock, used time.Time
	jumped          time.Duration
	// filling is set when there was no usable state: the window is not known to
	// be whole until it has been followed, or read, for its length.
	filling bool
	since   time.Time
}

// New returns a Follower for the files with these labels.
func New(opt Options, labels []string) *Follower {
	opt.Config.Only = Rules
	f := &Follower{opt: opt, nodes: map[string]*node{}, open: map[string]*Open{},
		ended: map[string]time.Time{}, lost: map[string]*trouble{}, down: map[string]string{}, filling: true,
		forgotten: map[string]time.Time{}, alike: map[alike]lastRound{}, sampled: map[podState]time.Time{}, came: map[taken]int{}, over: map[holder]*trouble{},
		// Far above what a node of 8 GPUs writes in the window.
		podPart: max(opt.MaxRecords/20, 50000), nodePart: max(opt.MaxRecords/10, 100000)}
	f.opt.Forget = max(opt.Forget, opt.Window)
	for _, l := range labels {
		f.sources = append(f.sources, &source{label: l, nodes: map[string]*seen{}})
	}
	return f
}

// Clock takes the time of the machine before files are read and Tick is
// called, and returns the time to use for both. After a jump it is the time of
// the call before, so that nothing is dropped, forgotten or expired on the
// word of a clock that may go back. The jump is then named as a gap.
func (f *Follower) Clock(now time.Time) time.Time {
	last, used := f.seenClock, f.used
	f.seenClock, f.used = now, now
	if last.IsZero() {
		return now
	}
	// Round(0) drops the monotonic reading, so that this is the wall clock.
	if d := now.Round(0).Sub(last.Round(0)); d < -time.Minute || d > f.jumpLimit() {
		f.jumped, f.used = d, used
		return used
	}
	if f.jumped != 0 {
		f.missing("jump(s) of the clock between two ticks", "by "+f.jumped.Round(time.Second).String(), used, now, now)
		f.jumped = 0
	}
	return now
}

func (f *Follower) jumpLimit() time.Duration { return cmp.Or(f.opt.Jump, 10*time.Minute) }

// Feed takes the bytes that were added to file i. They may end inside a line.
func (f *Follower) Feed(i int, data []byte, now time.Time) {
	s := f.sources[i]
	if s.long {
		j := bytes.IndexByte(data, '\n')
		if j < 0 {
			return
		}
		data, s.long = data[j+1:], false
		s.lines++
	}
	data = append(s.rest, data...)
	end := bytes.LastIndexByte(data, '\n') + 1
	s.rest = bytes.Clone(data[end:])
	if len(s.rest) > maxLine {
		s.rest, s.long = nil, true
		f.lose("line(s) that are too long were left out", 1, s.name(), now)
	}
	if end == 0 {
		return
	}
	recs, truncated, bad, err := correlate.ReadRecords(data[:end])
	if bad > 0 {
		f.lose("line(s) that cannot be read were left out", bad, fmt.Sprintf("%s: %v, counted from line %d", s.name(), err, s.lines+1), now)
	}
	s.truncated += truncated
	for _, r := range recs {
		r.Ref.Src, r.Ref.Line = i, s.lines+r.Ref.Line
		f.add(r, now)
	}
	s.lines += bytes.Count(data[:end], []byte{'\n'})
	f.capRecords(now, f.most())
	f.shared.turn(now, f.opt)
}

func (s *source) name() string { return filepath.Base(s.label) }

func (f *Follower) add(r correlate.TRec, now time.Time) {
	latest := now.Add(f.opt.Config.Skew)
	if f.jumped != 0 {
		// The time is that of the tick before: what was written since is not
		// from the future.
		latest = latest.Add(f.jumpLimit())
	}
	if r.Time.After(latest) {
		// One such record would move the node past all the others.
		f.lose("record(s) dated after now were left out (check the clock of the node)", 1, r.Node, now)
		return
	}
	n := f.nodes[r.Node]
	if n == nil {
		if len(f.nodes) >= maxNodes {
			f.lose("record(s) of nodes beyond the limit were left out", 1, r.Node, now)
			return
		}
		n = &node{}
		f.nodes[r.Node] = n
	}
	if now.Sub(r.Time) <= f.opt.Forget {
		delete(f.forgotten, r.Node)
	}
	n.Slurm = n.Slurm || r.Type == telemetry.TypeGPUUsage && r.NoPod
	if n.Slurm {
		n.Newest = later(n.Newest, r.Time)
		return
	}
	s := f.sources[r.Ref.Src]
	// fresh is a record that this file did not hold before, and late one that
	// is far behind the others of its file.
	x, fresh, late := s.nodes[r.Node], true, false
	if x == nil {
		x = &seen{First: r.Time, Last: r.Time}
		s.nodes[r.Node] = x
	} else {
		fresh = r.Time.After(x.Last) || r.Time.Before(x.First)
		late = r.Time.Before(x.Last.Add(-f.opt.Window))
		f.look(x, r, now)
	}
	x.Beats = x.Beats || r.Type == telemetry.TypeHeartbeat
	if !n.Silent.IsZero() && r.Time.After(n.Silent) && (n.Back.IsZero() || r.Time.Before(n.Back)) {
		n.Back = r.Time
	}
	n.Newest = later(n.Newest, r.Time)
	// An idle GPU that no pod holds has no usage record, and a node without pods
	// no record of its processes either. The heartbeat of the agent says that
	// the exporter and the processes were read, and there was none.
	label := f.sources[r.Ref.Src].label
	switch r.Type {
	case telemetry.TypeGPUUsage:
		n.GPUFile = label
	case telemetry.TypeGPUProcess:
		n.ProcFile = label
	}
	switch {
	case r.Type == telemetry.TypeGPUUsage:
		n.GPUSeen = later(n.GPUSeen, r.Time)
	case r.Type == telemetry.TypeSourceState && r.Source == telemetry.SourceProc && r.State == telemetry.StateOK:
		n.ProcSeen = later(n.ProcSeen, r.Time)
	case r.Type == telemetry.TypeHeartbeat && r.Heartbeat != nil:
		if r.Heartbeat.Sources[telemetry.SourceDCGM] == telemetry.StateOK && f.speaks(label, n.GPUFile, r.Node) {
			n.GPUSeen = later(n.GPUSeen, r.Time)
		}
		if r.Heartbeat.Sources[telemetry.SourceProc] == telemetry.StateOK && f.speaks(label, n.ProcFile, r.Node) {
			n.ProcSeen = later(n.ProcSeen, r.Time)
		}
	}
	switch {
	// The window that is judged next does not reach back to this time.
	case late || r.Time.Before(later(n.Newest, now.Add(-f.opt.Stale)).Add(-f.opt.Window)):
		switch {
		case r.Time.After(n.Judged):
			f.unjudged(n, r, now) // history, unless it was never judged
		case late || fresh:
			// Its time was judged, without it.
			f.missing("record(s) arrived after their time had been judged and had left the window", correlate.SafeText(r.Node)+" "+r.Source, r.Time, r.Time, now)
		}
	default:
		f.shorten(&r)
		if r.Type == telemetry.TypeGPUProcess && f.folded(&r) || f.repeated(n, &r) {
			return
		}
		// What the limit refuses is part of what the window takes.
		if r.Time.Before(f.floor) {
			f.came[taken{r.Time.Unix() / 60, r.Namespace}] += recordSize
			f.capped(1, r.Time, now)
			return
		}
		r.Held = int32(min(f.shared.record(&r), maxLine))
		f.extra += int(r.Held)
		f.came[taken{r.Time.Unix() / 60, r.Namespace}] += size(&r)
		f.keep(r)
	}
}

// look keeps what a file holds of a node, and names the hole that a restart or
// a new file left in it.
func (f *Follower) look(x *seen, r correlate.TRec, now time.Time) {
	if x.whole {
		x.whole = false
		// The window of the earlier run has to be in the file still.
		if want := later(x.First, now.Add(-f.opt.Window)); r.Time.Sub(want) > x.hole() {
			f.missing("stretch(es) of the window are no longer in the files", r.Node, want, r.Time, now)
		}
	}
	if x.again && r.Time.After(x.Last) {
		x.again = false
		if r.Time.Sub(x.Last) > x.hole() {
			f.missing("stretch(es) without a record where a file was replaced or the follower restarted", r.Node, x.Last, r.Time, now)
		}
	}
	if d := r.Time.Sub(x.Last); d > 0 {
		if x.Step == 0 || d < x.Step {
			x.Step = d
		}
		x.Last = r.Time
	}
	if r.Time.Before(x.First) {
		x.First = r.Time
	}
}

// unjudged says so when a record that is dropped is newer than what has been
// judged of its node: after a stop of the follower, for one.
func (f *Follower) unjudged(n *node, r correlate.TRec, now time.Time) {
	if !n.Judged.IsZero() && r.Time.After(n.Judged) {
		f.missing("record(s) had left the window before they could be judged", r.Node, n.Judged, r.Time, now)
	}
}

func (f *Follower) missing(what, first string, from, to, now time.Time) {
	f.lose(what, 1, first, now)
	t := f.lost[what]
	if t.From.IsZero() || from.Before(t.From) {
		t.From = from
	}
	t.To = later(t.To, to)
}

const cappedWhat = "record(s) were dropped to stay within the limit of records, the oldest of all nodes"

// capped counts records dropped for the limit, from the time of the oldest.
func (f *Follower) capped(n int, from, now time.Time) {
	var most []string
	for _, h := range f.heavy {
		most = append(most, fmt.Sprintf("%s %s %d", h.Kind, correlate.SafeText(h.Name), h.Records))
	}
	f.missing(cappedWhat, "most records in the window: "+strings.Join(most, ", "), from, f.floor, now)
	// missing counts one.
	f.lost[cappedWhat].N += n - 1
	f.lost[cappedWhat].First = "most records in the window: " + strings.Join(most, ", ")
}

// heaviest returns the three namespaces and the three nodes with the most
// records.
func (f *Follower) heaviest() (out []Heavy) {
	count := map[string]map[string]int{"namespace": {}, "node": {}}
	for i := range f.recs {
		r := &f.recs[i]
		if r.Namespace != "" {
			count["namespace"][r.Namespace] += size(r)
		}
		count["node"][r.Node] += size(r)
	}
	for _, kind := range []string{"namespace", "node"} {
		var all []Heavy
		for name, n := range count[kind] {
			all = append(all, Heavy{kind, name, n / recordSize})
		}
		slices.SortFunc(all, func(a, b Heavy) int { return cmp.Or(b.Records-a.Records, strings.Compare(a.Name, b.Name)) })
		out = append(out, all[:min(len(all), 3)]...)
	}
	return out
}

// most is how many records are held before the oldest are dropped, and room
// what a slice needs for them: the records of one more read come in first.
func (f *Follower) most() int { return f.opt.MaxRecords + f.opt.MaxRecords/10 }
func (f *Follower) room() int { return f.most() + 16384 }

// keep appends with little room to spare: the window holds about as many
// records from one tick to the next. A record is large, so each copy of the
// buffer on the way there counts, and it does not grow past the limit.
func (f *Follower) keep(r correlate.TRec) {
	if s := f.recs; len(s) == cap(s) {
		n := len(s) + len(s)/4 + 1024
		if len(s) < f.room() {
			n = min(n, f.room())
			// Growing a large buffer holds it twice. Past an eighth of the
			// room the records are taken in one step. Pages that are not
			// written yet take no memory.
			if n > f.room()/8 {
				n = f.room()
			}
		}
		f.recs = append(make([]correlate.TRec, 0, n), s...)
	}
	f.recs = append(f.recs, r)
}

// Reserve makes room for n records, to spare the copies while a long
// file is read at the start. As in keep, more than an eighth of the room is
// taken as all of it: a buffer of half the size would be held twice when the
// window grows past it.
func (f *Follower) Reserve(n int) {
	if n > f.room()/8 {
		n = f.room()
	}
	if n > cap(f.recs) {
		f.recs = append(make([]correlate.TRec, 0, n), f.recs...)
	}
}

// Reopened says that file i was read to its end and another file has taken its
// place.
func (f *Follower) Reopened(i int, now time.Time) {
	s := f.sources[i]
	for _, x := range s.nodes {
		x.again = true
	}
	if len(s.rest) > 0 || s.long {
		f.lose("unfinished last line(s) of a file that was replaced were left out", 1, s.name(), now)
	}
	s.rest, s.long, s.lines = nil, false, 0
}

// Truncated says that file i lost what had not been read of it.
func (f *Follower) Truncated(i int, now time.Time) {
	s := f.sources[i]
	for _, x := range s.nodes {
		x.again = true
	}
	s.rest, s.long, s.lines = nil, false, 0
	f.lose("time(s) a file was cut or written over before it was read", 1, s.name(), now)
}

// Down sets why file i cannot be read now, or "" when it can.
func (f *Follower) Down(i int, why string) {
	if why == "" {
		delete(f.down, f.sources[i].label)
		return
	}
	f.down[f.sources[i].label] = why
}

func (f *Follower) lose(what string, n int, first string, now time.Time) {
	t := f.lost[what]
	if t == nil {
		t = &trouble{First: first}
		f.lost[what] = t
	}
	t.N, t.Until = t.N+n, now.Add(f.opt.Window)
}

// capRecords drops the oldest records when there are more than over, until
// MaxRecords are left. It moves one time for all nodes and files, so that what
// is left of any round is whole: a use is never judged without the inventory of
// its time.
func (f *Follower) capRecords(now time.Time, over int) {
	if f.count() <= over {
		return
	}
	f.trim(now)
	if f.count() <= f.opt.MaxRecords {
		return
	}
	held := map[int64]int{}
	for i := range f.recs {
		held[f.recs[i].Time.UnixNano()] += size(&f.recs[i])
	}
	times := slices.Sorted(maps.Keys(held))
	left := 0
	for i := len(times) - 1; i >= 0; i-- {
		if left += held[times[i]]; left > f.opt.MaxRecords*recordSize {
			f.floor = later(f.floor, time.Unix(0, times[i]+1).UTC())
			break
		}
	}
	f.heavy = f.heaviest()
	dropped, from := 0, f.floor
	kept := f.recs[:0]
	for _, r := range f.recs {
		if r.Time.Before(f.floor) {
			dropped++
			if r.Time.Before(from) {
				from = r.Time
			}
			continue
		}
		kept = append(kept, r)
	}
	clear(f.recs[len(kept):])
	f.recs = kept
	f.weigh()
	f.capped(dropped, from, now)
}

// holder is a pod, or with no pod name a whole node, or the processes outside
// pods of a node.
type holder struct {
	node, namespace, pod string
	whole                bool
}

// alike is what two process records of one round have in common when nothing
// that is judged tells them apart: the workers of a data loader, for one.
type alike struct {
	node, namespace, pod, podUID, container, containerID string
	comm, exe, cgroup, match, devices, slurmJob, unit    string
	verified, mismatch                                   bool
	uid                                                  int
	mountNS                                              uint64
}

// lastRound is the newest round of an alike process, and how many it held.
type lastRound struct {
	time int64
	n    int
}

// folded reports that two processes like r are held for its round already.
// Two are kept, since a rule may ask whether a program ran more than once.
func (f *Follower) folded(r *correlate.TRec) bool {
	k := alike{node: r.Node, namespace: r.Namespace, pod: r.Pod, podUID: r.PodUID, container: r.Container, containerID: r.ContainerID,
		comm: r.Comm, exe: r.Exe, cgroup: r.Cgroup, match: r.Match, devices: strings.Join(r.Devices, "\x00"), slurmJob: r.SlurmJob,
		unit: r.SystemdUnit, verified: r.ExeVerified, mismatch: r.ExeMismatch, uid: -1, mountNS: r.MountNS}
	if r.UID != nil {
		k.uid = *r.UID
	}
	t := r.Time.UnixNano()
	// A flood of names must not fill the memory with what is only for folding.
	if len(f.alike) >= min(f.opt.MaxRecords/4, 100_000) {
		clear(f.alike)
	}
	l := f.alike[k]
	if l.time != t {
		f.alike[k] = lastRound{t, 1}
		return false
	}
	if l.n >= 2 {
		return true
	}
	f.alike[k] = lastRound{t, l.n + 1}
	return false
}

// podState is a pod whose processes could not be read, and how.
type podState struct {
	node, namespace, pod, podUID, state string
}

// sampleEvery is how often a record of a pod that cannot be read is kept.
const sampleEvery = 5 * time.Minute

// repeated reports a record that says again, so soon, that processes of a pod
// could not be read. What is judged by time is in the record of the whole node
// of the same round, which stays; this one only names the pod. Without it, the
// pods of one tenant would take the room of everyone's records.
func (f *Follower) repeated(n *node, r *correlate.TRec) bool {
	if r.Type != telemetry.TypeSourceState || r.Source != telemetry.SourceProc ||
		r.State == telemetry.StateOK && r.UnreadableProcesses == 0 || r.SlurmJob != "" {
		return false
	}
	if r.PodUID == "" && r.Pod == "" {
		n.unread = r.Time
		return false
	}
	if !n.unread.Equal(r.Time) {
		return false
	}
	k := podState{r.Node, r.Namespace, r.Pod, r.PodUID, r.State}
	if last, ok := f.sampled[k]; ok && !r.Time.Before(last) && r.Time.Sub(last) < sampleEvery {
		return true
	}
	if len(f.sampled) >= 100_000 {
		clear(f.sampled)
	}
	f.sampled[k] = r.Time
	return false
}

// trim drops the oldest process records of every pod that holds more than its
// part, and then of the largest pods of every node that does. It is for a
// window that is at its limit, so that a tenant who starts many processes does
// not push the records of others out. What it drops is said, and counts while
// the window would have held it.
func (f *Follower) trim(now time.Time) {
	pod := func(r *correlate.TRec) holder { return holder{node: r.Node, namespace: r.Namespace, pod: r.Pod} }
	total := f.processes(pod)
	most := map[holder]int{}
	for h, n := range total {
		if n > f.podPart*recordSize {
			most[h] = f.podPart * recordSize
		}
	}
	f.cutTo(most, pod, func(h holder) holder { return h }, now)

	// A pod that the pod list lacked is named by its UID alone, and is not one
	// with the processes outside pods.
	each := func(r *correlate.TRec) holder {
		h := pod(r)
		if h.pod == "" && r.PodUID != "" {
			h.pod = "uid " + r.PodUID
		}
		return h
	}
	nodes := map[string]map[holder]int{}
	for h, n := range f.processes(each) {
		if nodes[h.node] == nil {
			nodes[h.node] = map[holder]int{}
		}
		nodes[h.node][h] = n
	}
	most = map[holder]int{}
	for _, pods := range nodes {
		share, over := fairShare(slices.Sorted(maps.Values(pods)), f.nodePart*recordSize)
		if !over {
			continue
		}
		for h, n := range pods {
			if n > share {
				most[h] = share
			}
		}
	}
	f.cutTo(most, each, func(h holder) holder { return holder{node: h.node, whole: true} }, now)
	f.weigh()
}

// fairShare is what each of the sizes may keep, so that together they are at
// most all: those under it keep what they have. NVIDIA's persistence daemon,
// for one, holds little and must not lose its oldest records to a large pod of
// its node, or it would seem to have started later than it did. over says that
// some size is above it. sizes are in order.
func fairShare(sizes []int, all int) (share int, over bool) {
	for i, n := range sizes {
		if share = all / (len(sizes) - i); n > share {
			return share, true
		}
		all -= n
	}
	return 0, false
}

// processes is what the process records of each holder take.
func (f *Follower) processes(of func(*correlate.TRec) holder) map[holder]int {
	total := map[holder]int{}
	for i := range f.recs {
		if r := &f.recs[i]; r.Type == telemetry.TypeGPUProcess {
			total[of(r)] += size(r)
		}
	}
	return total
}

// cutTo drops the oldest rounds, whole, of the holders in most until each keeps
// no more than that, and notes the loss under what named gives.
func (f *Follower) cutTo(most map[holder]int, of func(*correlate.TRec) holder, named func(holder) holder, now time.Time) {
	if len(most) == 0 {
		return
	}
	held := map[holder]map[int64]int{}
	for i := range f.recs {
		r := &f.recs[i]
		if r.Type != telemetry.TypeGPUProcess {
			continue
		}
		if h := of(r); most[h] > 0 {
			if held[h] == nil {
				held[h] = map[int64]int{}
			}
			held[h][r.Time.UnixNano()] += size(r)
		}
	}
	floor := map[holder]int64{}
	for h, rounds := range held {
		left := 0
		times := slices.Sorted(maps.Keys(rounds))
		for i := len(times) - 1; i >= 0; i-- {
			if left += rounds[times[i]]; left > most[h] {
				floor[h] = times[i] + 1
				break
			}
		}
	}
	kept := f.recs[:0]
	for _, r := range f.recs {
		if h := of(&r); r.Type == telemetry.TypeGPUProcess && r.Time.UnixNano() < floor[h] {
			t := f.over[named(h)]
			if t == nil {
				t = &trouble{From: r.Time}
				f.over[named(h)] = t
			}
			if r.Time.Before(t.From) {
				t.From = r.Time
			}
			t.N, t.To, t.Until = t.N+1, later(t.To, r.Time), now.Add(f.opt.Window)
			continue
		}
		kept = append(kept, r)
	}
	clear(f.recs[len(kept):])
	f.recs = kept
}

// refused names the pods and nodes whose processes were not all kept.
func (f *Follower) refused(now time.Time) (out []string) {
	var said []holder
	for h, t := range f.over {
		if now.After(t.Until) {
			delete(f.over, h)
			continue
		}
		said = append(said, h)
	}
	slices.SortFunc(said, func(a, b holder) int {
		return cmp.Or(strings.Compare(a.node, b.node), strings.Compare(a.namespace, b.namespace), strings.Compare(a.pod, b.pod))
	})
	for _, h := range said[:min(len(said), 5)] {
		t := f.over[h]
		who, part := "node "+correlate.SafeText(h.node), f.nodePart
		if !h.whole {
			part = f.podPart
			if h.pod == "" {
				who = "the processes outside pods of " + who
			} else {
				who = "pod " + correlate.SafeText(h.namespace+"/"+h.pod) + " on " + who
			}
		}
		out = append(out, fmt.Sprintf("the window is at its limit of records and %s held more than its part of %d: %d of its oldest process records, from %s up to %s, were left out, so it is not judged in full%s",
			who, part, t.N, t.From.UTC().Format(time.RFC3339), t.To.UTC().Format(time.RFC3339), f.command(t.From, t.To)))
	}
	if n := len(said) - 5; n > 0 {
		out = append(out, fmt.Sprintf("%d more pod(s) or node(s) held more than their part of the record limit", n))
	}
	return out
}

// partial reports that process records of the pod of e, or of its node, were
// left out: nothing then shows that its use is over.
func (f *Follower) partial(e correlate.Entities) bool {
	return f.over[holder{node: e.Node, whole: true}] != nil ||
		f.over[holder{node: e.Node, namespace: e.Namespace, pod: e.Pod}] != nil
}

// shorten cuts a long path or name, with a mark. A path that the operator
// allows is kept whole, so that it still matches.
func (f *Follower) shorten(r *correlate.TRec) {
	for _, s := range []*string{&r.Exe, &r.Comm, &r.Cgroup} {
		if len(*s) > 2*longName && !slices.Contains(f.opt.Config.HostAllow, *s) {
			*s = strings.ToValidUTF8((*s)[:2*longName], "") + "...(cut)"
		}
	}
}

// longName is the length from which a name is not shared between records, and
// counts against the limit.
const longName = 256

// recordSize is what a record takes, about. The limit is MaxRecords of them,
// and what records hold beside themselves counts in the same bytes.
const recordSize = 704

func size(r *correlate.TRec) int { return recordSize + int(r.Held) }

// count is how many records the window counts as for the limit.
func (f *Follower) count() int { return len(f.recs) + f.extra/recordSize }

// weigh counts what the records that are held keep beside themselves.
func (f *Follower) weigh() {
	f.extra = 0
	for i := range f.recs {
		f.extra += int(f.recs[i].Held)
	}
}

// live reports that a node has sent something of late.
func (f *Follower) live(n *node, now time.Time) bool { return now.Sub(n.Newest) <= f.opt.Stale }

// cut is the time before which the records of a node are judged.
func (f *Follower) cut(n *node, now time.Time) time.Time {
	if f.live(n, now) {
		return n.Newest.Add(-f.opt.Lateness)
	}
	return n.Newest
}

// speaks reports that a heartbeat of node in the file label speaks for records
// the node had in file, or that it never had any. It does for the file itself,
// and for one that file was followed by: its records of the node began after
// those of file ended, as with one file a day, and file held heartbeats too, as
// a file of the agent does. Files that were written side by side do not speak
// for each other, as one of them may have stalled.
func (f *Follower) speaks(label, file, node string) bool {
	if file == "" || file == label {
		return true
	}
	var was, is *seen
	for _, src := range f.sources {
		switch src.label {
		case file:
			was = src.nodes[node]
		case label:
			is = src.nodes[node]
		}
	}
	return was != nil && is != nil && was.Beats && was.Last.Before(is.First)
}

// upTo is the time up to which the records of a node can be taken as judged.
// A node whose use or processes are no longer reported is blind: it is not
// judged past the last time they were.
func (f *Follower) upTo(n *node, now time.Time) (t time.Time, blind bool) {
	t = f.cut(n, now)
	c := t
	for _, seen := range []time.Time{n.GPUSeen, n.ProcSeen} {
		if !seen.IsZero() && c.Sub(seen) > f.opt.Stale {
			blind = true
			if seen.Before(t) {
				t = seen
			}
		}
	}
	return t, blind
}

// The parts of the window, in their order in the buffer: those of a Dataset
// that are judged, and the records that wait.
const (
	waiting = correlate.Parts
	parts   = correlate.Parts + 1
)

// window drops the records that left the window and puts the others in the
// order of their parts. It returns how many of each part are to be judged.
func (f *Follower) window(now time.Time) (judged [correlate.Parts]int) {
	kept := f.recs[:0]
	for _, r := range f.recs {
		n := f.nodes[r.Node]
		switch {
		case n == nil || n.Slurm:
		case r.Time.Before(later(n.Newest, now.Add(-f.opt.Stale)).Add(-f.opt.Window)):
			f.unjudged(n, r, now)
		default:
			kept = append(kept, r)
		}
	}
	clear(f.recs[len(kept):])
	f.recs = kept
	count := byPart(kept, func(r *correlate.TRec) int {
		if r.Time.Before(f.cut(f.nodes[r.Node], now)) {
			return correlate.PartOf(r)
		}
		return waiting
	})
	return [correlate.Parts]int(count[:correlate.Parts])
}

// byPart puts the records of each part together and returns how many each has.
// The records of a part keep their order. Each record moves once, within the
// buffer: a second buffer would take as much memory as the records in it.
func byPart(recs []correlate.TRec, part func(*correlate.TRec) int) (count [parts]int) {
	of := make([]uint8, len(recs))
	for i := range recs {
		of[i] = uint8(part(&recs[i]))
		count[of[i]]++
	}
	var next [parts]int
	for p := 1; p < parts; p++ {
		next[p] = next[p-1] + count[p-1]
	}
	to := make([]int32, len(recs))
	for i, p := range of {
		to[i] = int32(next[p])
		next[p]++
	}
	for i := range recs {
		for j := to[i]; int(j) != i; j = to[i] {
			recs[i], recs[j] = recs[j], recs[i]
			to[i], to[j] = to[j], j
		}
	}
	return count
}

// Tick judges the window and updates the open findings. The Dataset of the
// result holds the records of the Follower: it is to be read before the next
// Feed or Tick.
func (f *Follower) Tick(now time.Time) Result {
	if f.since.IsZero() {
		f.since = now
	}
	f.shared.turn(now, f.opt)
	f.capRecords(now, f.opt.MaxRecords)
	count := f.window(now)
	judged := count[0] + count[1] + count[2] + count[3]
	f.weigh()
	var oldest time.Time
	for i := range f.recs {
		if t := f.recs[i].Time; oldest.IsZero() || t.Before(oldest) {
			oldest = t
		}
	}
	for _, n := range f.nodes {
		t, _ := f.upTo(n, now)
		n.Judged = later(n.Judged, t)
	}
	labels, truncated := make([]string, len(f.sources)), 0
	for i, s := range f.sources {
		labels[i], truncated = s.label, truncated+s.truncated
	}
	ds := correlate.NewDataset()
	ds.Adopt(labels, f.recs[:judged], count, truncated)
	res := Result{Dataset: ds}
	res.Forgot = f.drop(now)
	needs := f.needs()
	res.Heavy = f.heavy
	res.Forgotten = slices.Sorted(maps.Keys(f.forgotten))
	res.Gaps, res.JudgedUntil = f.gaps(now, oldest)
	// With no node left to judge the value stays, and its age grows.
	if res.JudgedUntil.IsZero() {
		res.JudgedUntil = f.judged
	}
	if len(res.Gaps) > 0 {
		ds.Incomplete("", "follow", []correlate.Layer{correlate.Scheduler, correlate.GPU, correlate.Host}, strings.Join(res.Gaps, "; "))
	}
	res.Report = correlate.Analyze(ds, f.opt.Config)
	if len(res.Gaps) == 0 && f.nothingHeld(ds, now) {
		idleHost(&res.Report)
	}
	// And it does not move while nothing is judged.
	if judged == 0 || slices.ContainsFunc(res.Report.Rules, func(s correlate.RuleStatus) bool {
		return s.ID == correlate.IDOutsideJob && s.Status == correlate.StatusNotEvaluated
	}) {
		if f.judged.IsZero() {
			f.judged = oldest
		}
		res.JudgedUntil = f.judged
	}
	f.judged = res.JudgedUntil
	over := f.refused(now)
	unkept := f.lost[unkeptWhat] != nil
	res.Changes, res.Open = f.update(ds, res.Report, now)
	// The gaps were taken before: a first such loss is said at once.
	if !unkept && f.lost[unkeptWhat] != nil {
		over = append(over, unkeptWhat)
	}
	if needs != "" {
		over = append(over, needs)
	}
	// After update: a node that is not judged does not keep the findings of the
	// others from ending, and the run is still not complete.
	if why := f.notJudged(); why != "" {
		over = append(over, why)
	}
	if len(over) > 0 {
		res.Gaps = append(res.Gaps, over...)
		for i := range res.Report.Rules {
			if s := &res.Report.Rules[i]; s.Status == correlate.StatusEvaluated {
				s.Status, s.Reason = correlate.StatusDegraded, strings.Join(over, "; ")
			}
		}
	}
	return res
}

// taken is a minute of record time and a namespace, "" for none.
type taken struct {
	minute    int64
	namespace string
}

// needs says, while records are dropped for the limit, how many records the
// whole window takes and what to run with, or is "". It goes by what was taken
// in for each minute, dropped or not, over the minutes seen so far.
func (f *Follower) needs() string {
	var newest time.Time
	for _, n := range f.nodes {
		newest = later(newest, n.Newest)
	}
	from, last, sum := int64(math.MaxInt64), newest.Unix()/60, 0
	sent := map[string]int{}
	for k, n := range f.came {
		if k.minute < last-int64(f.opt.Window/time.Minute) {
			delete(f.came, k)
			continue
		}
		from, sum = min(from, k.minute), sum+n
		if k.namespace != "" {
			sent[k.namespace] += n
		}
	}
	if f.lost[cappedWhat] == nil && len(f.over) == 0 || sum == 0 {
		return ""
	}
	span := min(time.Duration(last-from+1)*time.Minute, f.opt.Window)
	// With a tenth to spare, in steps of 100,000.
	need := int(float64(sum/recordSize) * float64(f.opt.Window) / float64(span) * 1.1)
	need = (need/100_000 + 1) * 100_000
	if need <= f.opt.MaxRecords {
		return ""
	}
	said := fmt.Sprintf("the window of %s does not fit in the limit of %d records: it takes about %d. ", f.opt.Window, f.opt.MaxRecords, need)
	// One tenant can fill a window: more memory is then not what is needed.
	most := ""
	for _, name := range slices.Sorted(maps.Keys(sent)) {
		if most == "" || sent[name] > sent[most] {
			most = name
		}
	}
	if most != "" {
		said += fmt.Sprintf("Namespace %s sent the most, %d%% of what arrived: if one tenant is filling the window, look there first. Else ", correlate.SafeText(most), int(float64(sent[most])*100/float64(sum)))
	}
	said += fmt.Sprintf("set --max-records %d", need)
	if f.opt.MemoryFor != nil {
		said += fmt.Sprintf(" and give the follower at least %d GiB of memory", (f.opt.MemoryFor(need)+1<<30-1)>>30)
	}
	return said
}

// drop forgets the nodes that sent nothing for longer than Forget and returns
// those that were not forgotten before.
func (f *Follower) drop(now time.Time) (out []string) {
	for name, n := range f.nodes {
		if now.Sub(n.Newest) <= f.opt.Forget {
			continue
		}
		delete(f.nodes, name)
		if _, ok := f.forgotten[name]; !ok && len(f.forgotten) < maxNodes {
			out = append(out, name)
			f.forgotten[name] = n.Newest
		}
	}
	slices.Sort(out)
	return out
}

// notJudged names the Slurm nodes, or is "".
func (f *Follower) notJudged() string {
	var names []string
	for name, n := range f.nodes {
		if n.Slurm {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	slices.Sort(names)
	return fmt.Sprintf("%d node(s) run the agent with --slurm-node and nothing of them is judged: follow mode is for Kubernetes. Run gpuwarden correlate with the sacct output for them (%s)", len(names), few(names))
}

// view is what a node shows of the last Quiet that is judged of it.
type view struct {
	gpu, proc, beats []time.Time
	// bad is set by a source that was not read in full, and used by any GPU
	// use or process.
	bad, used bool
	active    []*correlate.TRec // use and processes
	minUtil   float64
	minFB     float64
	from, to  time.Time
}

// views collects the view of each of these nodes.
func (f *Follower) views(ds *correlate.Dataset, nodes map[string]bool, now time.Time) map[string]*view {
	out := map[string]*view{}
	for name := range nodes {
		to := f.cut(f.nodes[name], now)
		out[name] = &view{from: to.Add(-Quiet), to: to, minUtil: f.opt.Config.MinUtil, minFB: f.opt.Config.MinFBMiB}
	}
	at := func(r *correlate.TRec) *view {
		v := out[r.Node]
		if v == nil || r.Time.Before(v.from) {
			return nil
		}
		return v
	}
	if len(out) == 0 {
		return out
	}
	for i := range ds.Beats {
		r := &ds.Beats[i]
		if v := at(r); v != nil {
			v.beats = append(v.beats, r.Time)
			n, label := f.nodes[r.Node], f.sources[r.Ref.Src].label
			if r.Heartbeat.Sources[telemetry.SourceDCGM] == telemetry.StateOK && f.speaks(label, n.GPUFile, r.Node) {
				v.gpu = append(v.gpu, r.Time)
			}
			if r.Heartbeat.Sources[telemetry.SourceProc] == telemetry.StateOK && f.speaks(label, n.ProcFile, r.Node) {
				v.proc = append(v.proc, r.Time)
			}
			v.bad = v.bad || r.Heartbeat.Sources[telemetry.SourceProc] != telemetry.StateOK || r.Heartbeat.Sources[telemetry.SourceDCGM] != telemetry.StateOK
		}
	}
	for i := range ds.States {
		r := &ds.States[i]
		if v := at(r); v != nil {
			if r.State != telemetry.StateOK || r.UnreadableProcesses > 0 {
				v.bad = v.bad || r.Source == telemetry.SourceProc || r.Source == telemetry.SourceDCGM
			} else if r.Source == telemetry.SourceProc {
				v.proc = append(v.proc, r.Time)
			}
		}
	}
	for i := range ds.Telemetry {
		r := &ds.Telemetry[i]
		v := at(r)
		if v == nil {
			continue
		}
		switch r.Type {
		case telemetry.TypeGPUUsage:
			v.gpu = append(v.gpu, r.Time)
			if r.GPUUtilPercent != nil && *r.GPUUtilPercent >= v.minUtil || r.FBUsedMiB != nil && *r.FBUsedMiB >= v.minFB {
				v.used, v.active = true, append(v.active, r)
			} else if r.ZeroUnknown {
				// A zero the exporter did not measure is not proof.
				v.active = append(v.active, r)
			}
		case telemetry.TypeGPUProcess:
			v.proc = append(v.proc, r.Time)
			v.used, v.active = true, append(v.active, r)
		}
	}
	return out
}

// whole reports that times cover the view, with no hole in them.
func (v *view) whole(times []time.Time) bool {
	slices.SortFunc(times, time.Time.Compare)
	times = slices.CompactFunc(times, time.Time.Equal)
	if len(times) < 2 {
		return false
	}
	step := Quiet
	for i := 1; i < len(times); i++ {
		step = min(step, times[i].Sub(times[i-1]))
	}
	hole := max(4*step, time.Minute)
	if times[0].Sub(v.from) > hole || v.to.Sub(times[len(times)-1]) > hole {
		return false
	}
	for i := 1; i < len(times); i++ {
		if times[i].Sub(times[i-1]) > hole {
			return false
		}
	}
	return true
}

// over reports that the node shows that the use of e has stopped.
func (v *view) over(e correlate.Entities) bool {
	if v == nil || v.bad || !v.whole(v.gpu) || !v.whole(v.proc) {
		return false
	}
	return !slices.ContainsFunc(v.active, func(r *correlate.TRec) bool {
		return r.Namespace == e.Namespace && r.Pod == e.Pod
	})
}

// nothingHeld reports that the agents looked and no process holds a GPU: every
// node that sends had heartbeats all through the last Quiet of what is judged,
// each with both sources read, and no GPU was in use. Without a process there
// is no host record, and the host layer would read as absent.
func (f *Follower) nothingHeld(ds *correlate.Dataset, now time.Time) bool {
	if slices.ContainsFunc(ds.Telemetry, func(r correlate.TRec) bool { return r.Type == telemetry.TypeGPUProcess }) {
		return false
	}
	live := map[string]bool{}
	for name, n := range f.nodes {
		if !n.Slurm && f.live(n, now) {
			live[name] = true
		}
	}
	for _, v := range f.views(ds, live, now) {
		if v.bad || v.used || !v.whole(v.beats) {
			return false
		}
	}
	return len(live) > 0
}

// idleHost takes a rule that lacks only the host layer, because no process
// held a GPU, as evaluated.
func idleHost(rep *correlate.Report) {
	status := map[correlate.Layer]string{}
	for _, l := range rep.Layers {
		status[l.Layer] = l.Status
	}
	// A layer without a record is absent, or empty when its file was read.
	none := func(l correlate.Layer) bool {
		return status[l] == correlate.LayerAbsent || status[l] == correlate.LayerEmpty
	}
	if status[correlate.Scheduler] != correlate.LayerPresent || !none(correlate.Host) {
		return
	}
	for i := range rep.Rules {
		s := &rep.Rules[i]
		if s.ID == correlate.IDOutsideJob && (s.Status == correlate.StatusDegraded && s.Reason == "no host layer, so findings cannot rate above medium" ||
			s.Status == correlate.StatusNotEvaluated && none(correlate.GPU)) {
			s.Status, s.Reason = correlate.StatusEvaluated, ""
		}
	}
}

func (f *Follower) gaps(now, oldest time.Time) (out []string, judged time.Time) {
	var silent []string
	var stopped time.Time
	var blind []string
	slurm := 0
	for name, n := range f.nodes {
		if n.Slurm {
			slurm++
			continue
		}
		if !f.live(n, now) {
			n.Silent, n.Back = n.Newest, time.Time{}
			silent = append(silent, name)
			stopped = later(stopped, n.Newest)
			continue
		}
		f.back(name, n, now)
		c, cannot := f.upTo(n, now)
		if cannot {
			blind = append(blind, name)
		}
		if judged.IsZero() || c.Before(judged) {
			judged = c
		}
	}
	if judged.IsZero() {
		judged = stopped // nothing sends, so the lag grows
	}
	if len(silent) == len(f.nodes)-slurm {
		out = append(out, "no node has sent anything of late")
	}
	if len(silent) > 0 {
		slices.Sort(silent)
		out = append(out, fmt.Sprintf("%d node(s) sent nothing for more than %s (%s)", len(silent), f.opt.Stale, few(silent)))
	}
	if len(blind) > 0 {
		slices.Sort(blind)
		out = append(out, fmt.Sprintf("%d node(s) send records, and no GPU use or process records for more than %s (%s)", len(blind), f.opt.Stale, few(blind)))
	}
	for _, label := range slices.Sorted(maps.Keys(f.down)) {
		out = append(out, "cannot read "+correlate.SafeText(filepath.Base(label))+": "+correlate.SafeText(f.down[label]))
	}
	for _, what := range slices.Sorted(maps.Keys(f.lost)) {
		t := f.lost[what]
		if now.After(t.Until) {
			delete(f.lost, what)
			if what == cappedWhat {
				f.heavy = nil
			}
			continue
		}
		said := fmt.Sprintf("%d %s (first: %s", t.N, what, correlate.SafeText(t.First))
		if !t.To.IsZero() {
			if !t.From.IsZero() {
				said += ", from " + t.From.UTC().Format(time.RFC3339)
			}
			said += ", up to " + t.To.UTC().Format(time.RFC3339)
		}
		said += ")"
		if !t.To.IsZero() {
			said += f.command(t.From, t.To)
		}
		out = append(out, said)
	}
	if f.filling {
		whole := now.Add(-f.opt.Window)
		if now.Sub(f.since) >= f.opt.Window || !oldest.IsZero() && !oldest.After(whole.Add(f.opt.Stale)) {
			f.filling = false
		} else {
			out = append(out, "there was no state from an earlier run, and less than the window has been read")
		}
	}
	return out, judged
}

const awayWhat = "stretch(es) without a record from a node that was silent"

// back notes what a node that was silent did not send after all, for as long
// as the stretch lies in the window. A backlog that arrives in full leaves no
// note.
func (f *Follower) back(name string, n *node, now time.Time) {
	from, to := n.Silent, n.Back
	n.Silent, n.Back = time.Time{}, time.Time{}
	if from.IsZero() || to.Sub(from) <= f.opt.Stale {
		return
	}
	var until time.Time
	if t := f.lost[awayWhat]; t != nil {
		until = t.Until
	}
	f.missing(awayWhat, correlate.SafeText(name), from, to, now)
	f.lost[awayWhat].Until = later(until, to.Add(f.opt.Window))
}

// command is the batch run that judges a stretch from the files.
func (f *Follower) command(from, to time.Time) string {
	said := "; to judge it, if the files still hold it: gpuwarden correlate"
	for _, s := range f.sources[:min(len(f.sources), 4)] {
		said += " --telemetry " + correlate.SafeText(s.name())
	}
	if n := len(f.sources) - 4; n > 0 {
		said += fmt.Sprintf(" (and one --telemetry for each of the other %d files)", n)
	}
	if !from.IsZero() {
		said += " --from " + from.UTC().Format(time.RFC3339)
	}
	return said + " --to " + to.UTC().Add(time.Second).Format(time.RFC3339)
}

func key(x correlate.Finding) string {
	e := x.Entities
	return strings.Join([]string{x.ID, e.Node, e.Namespace, e.Pod, e.PodUID}, "\x00")
}

func (f *Follower) update(ds *correlate.Dataset, rep correlate.Report, now time.Time) (changes []Change, open []Open) {
	complete := !slices.ContainsFunc(rep.Rules, func(s correlate.RuleStatus) bool { return s.Status != correlate.StatusEvaluated })
	for _, x := range rep.Findings {
		k := key(x)
		o := f.open[k]
		if o == nil {
			if end, ok := f.ended[k]; ok && !x.Window.End.After(end) {
				continue
			}
			if len(f.open) >= maxOpen {
				f.lose(unkeptWhat, 1, x.Entities.Node, now)
				continue
			}
			delete(f.ended, k)
			f.open[k] = &Open{Finding: x, Raised: now}
			changes = append(changes, Change{"raised", x})
			continue
		}
		was := o.Finding
		// A finding keeps its highest rating while it is open: with less to
		// see, it is not less.
		if x.Severity.Rank() < was.Severity.Rank() {
			x.Severity, x.Confidence = was.Severity, was.Confidence
			x.Notes = append(slices.Clone(x.Notes), "rated higher from records that have left the window")
		}
		x.Entities.GPU, x.Entities.PID, x.Entities.Process = was.Entities.GPU, was.Entities.PID, was.Entities.Process
		// When it began does not move as old records leave the window.
		x.DetectableAt = was.DetectableAt
		if was.Window.Start.Before(x.Window.Start) {
			x.Window.Start = was.Window.Start
		}
		o.Finding = x
		if x.Severity.Rank() > was.Severity.Rank() {
			changes = append(changes, Change{"updated", x})
		}
	}
	quiet := func(o *Open, n *node) bool {
		return f.cut(n, now).Sub(o.Finding.Window.End) >= Quiet && now.Sub(o.Raised) >= Quiet
	}
	ending := map[string]bool{}
	for _, o := range f.open {
		if n := f.nodes[o.Finding.Entities.Node]; complete && n != nil && f.live(n, now) && quiet(o, n) {
			ending[o.Finding.Entities.Node] = true
		}
	}
	views := f.views(ds, ending, now)
	for _, k := range slices.Sorted(maps.Keys(f.open)) {
		o := f.open[k]
		n := f.nodes[o.Finding.Entities.Node]
		o.Checked = complete && n != nil && f.live(n, now) && !f.partial(o.Finding.Entities)
		// No record of use is not proof that it stopped: the node itself has to
		// show that its use was read all the quiet time, and none of it was
		// this one.
		if o.Checked && quiet(o, n) && views[o.Finding.Entities.Node].over(o.Finding.Entities) {
			changes = append(changes, Change{"ended", o.Finding})
			f.ended[k] = o.Finding.Window.End
			delete(f.open, k)
			continue
		}
		open = append(open, *o)
	}
	// What ended long ago cannot come out of the window again.
	maps.DeleteFunc(f.ended, func(_ string, end time.Time) bool { return now.Sub(end) > f.opt.Window+f.opt.Stale+Quiet })
	slices.SortStableFunc(changes, func(a, b Change) int { return cmp.Compare(key(a.Finding), key(b.Finding)) })
	return changes, open
}

// state is what a restart needs. Records are not kept: the files are read
// again.
type state struct {
	Version int                  `json:"version"`
	Nodes   map[string]*node     `json:"nodes"`
	Open    map[string]*Open     `json:"open"`
	Ended   map[string]time.Time `json:"ended"`
	Filling bool                 `json:"filling,omitempty"`
	Lost    map[string]*trouble  `json:"lost,omitempty"`
	// Forgotten is kept so that a node is named as forgotten only once.
	Forgotten map[string]time.Time `json:"forgotten,omitempty"`
	// Files holds, by label and node, what each file held.
	Files  map[string]map[string]*seen `json:"files,omitempty"`
	Judged time.Time                   `json:"judged"`
}

// State encodes what Restore takes.
func (f *Follower) State() ([]byte, error) {
	files := map[string]map[string]*seen{}
	for _, s := range f.sources {
		files[s.label] = s.nodes
	}
	return json.Marshal(state{1, f.nodes, f.open, f.ended, f.filling, f.lost, f.forgotten, files, f.judged})
}

// Restore continues from the state of an earlier run. A state with a time after
// latest was not written by one. On an error the Follower is as New made it.
func (f *Follower) Restore(data []byte, latest time.Time) error {
	var s state
	if err := json.Unmarshal(data, &s); err != nil {
		return errors.New("the state cannot be read")
	}
	if s.Version != 1 || len(s.Nodes) > maxNodes || len(s.Open) > maxOpen || len(s.Forgotten) > maxNodes {
		return errors.New("the state is not one this version wrote")
	}
	for k, n := range s.Nodes {
		if n == nil || k == "" {
			return errors.New("the state is not one this version wrote")
		}
	}
	for k, o := range s.Open {
		if o == nil || k != key(o.Finding) {
			return errors.New("the state is not one this version wrote")
		}
	}
	for _, t := range s.Lost {
		if t == nil {
			return errors.New("the state is not one this version wrote")
		}
	}
	for _, nodes := range s.Files {
		if len(nodes) > maxNodes {
			return errors.New("the state is not one this version wrote")
		}
		for _, x := range nodes {
			if x == nil {
				return errors.New("the state is not one this version wrote")
			}
		}
	}
	times := []time.Time{s.Judged}
	for _, n := range s.Nodes {
		times = append(times, n.Newest, n.Judged, n.GPUSeen, n.ProcSeen, n.Silent, n.Back)
	}
	for _, t := range s.Ended {
		times = append(times, t)
	}
	for _, o := range s.Open {
		times = append(times, o.Raised, o.Finding.Window.End)
	}
	for _, nodes := range s.Files {
		for _, x := range nodes {
			times = append(times, x.First, x.Last)
		}
	}
	if slices.ContainsFunc(times, latest.Before) {
		return errors.New("the state holds times that have not come yet")
	}
	for _, src := range f.sources {
		for name, x := range s.Files[src.label] {
			x.again, x.whole = true, true
			src.nodes[name] = x
		}
	}
	f.judged = s.Judged
	maps.Copy(f.lost, s.Lost)
	maps.Copy(f.forgotten, s.Forgotten)
	maps.Copy(f.nodes, s.Nodes)
	// A file that is not given any more cannot stall.
	given := func(file string) bool {
		return slices.ContainsFunc(f.sources, func(src *source) bool { return src.label == file })
	}
	for _, n := range f.nodes {
		if !given(n.GPUFile) {
			n.GPUFile = ""
		}
		if !given(n.ProcFile) {
			n.ProcFile = ""
		}
	}
	maps.Copy(f.open, s.Open)
	maps.Copy(f.ended, s.Ended)
	f.filling = s.Filling
	return nil
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func few(names []string) string {
	for i := range names {
		names[i] = correlate.SafeText(names[i])
	}
	if len(names) > 5 {
		return strings.Join(names[:5], ", ") + ", ..."
	}
	return strings.Join(names, ", ")
}
