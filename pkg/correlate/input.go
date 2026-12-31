// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// Limits on input. Every file is untrusted.
const (
	MaxFileBytes  = 1 << 30 // largest file read
	maxLineBytes  = 4 << 20 // longest telemetry or flow line, as in telemetry.ReadAll
	maxSacctLine  = 64 << 10
	maxRecords    = 20_000_000 // records per layer file
	maxNameBytes  = 1024       // longest name taken from a record
	maxPathBytes  = 4096       // longest comm, exe or device path kept (PATH_MAX); longer ones are cut
	maxJobNodes   = 10_000     // nodes one sacct NodeList may expand to
	maxTotalNodes = 1_000_000  // node entries of all jobs of one sacct file
	maxFlowBytes  = 1 << 50    // largest byte counter in a flow record
	maxFlowSecond = 86400      // longest flow record, seconds
	maxSampling   = 1 << 30    // largest sampling interval of a flow record
)

// truncMark ends a value that was cut to maxPathBytes.
const truncMark = "...[truncated]"

// FlowSchemaVersion is the schemaVersion of a flow record.
const FlowSchemaVersion = "1"

// Ref points at a source record: a file and a line in it.
type Ref struct {
	Src  int // index into Dataset.Sources
	Line int
}

// TRec is a telemetry record with where it came from.
type TRec struct {
	telemetry.Record
	Ref Ref
	// Held is set by follow mode: the bytes of names and lists that the record
	// holds beside itself and shares with no record before it.
	Held int32
	// dropped counts the GPU values of a gpu_usage record that were out of
	// range and left out.
	dropped int
	// capped is set when a utilization above 100 was read as 100.
	capped bool
}

// Flow is one network flow record (docs/flows-schema.md). It says that the
// source, a pod or a node, exchanged bytes with a peer during an interval.
type Flow struct {
	SchemaVersion   string    `json:"schemaVersion"`
	Type            string    `json:"type"` // "flow"
	Time            time.Time `json:"time"` // start of the interval
	DurationSeconds float64   `json:"durationSeconds,omitempty"`
	Node            string    `json:"node"`
	Namespace       string    `json:"namespace,omitempty"`
	Pod             string    `json:"pod,omitempty"`
	Peer            string    `json:"peer,omitempty"` // address or name of the other end
	PeerPort        int       `json:"peerPort,omitempty"`
	PeerScope       string    `json:"peerScope"` // "cluster" or "external"
	PeerNode        string    `json:"peerNode,omitempty"`
	PeerNamespace   string    `json:"peerNamespace,omitempty"`
	PeerPod         string    `json:"peerPod,omitempty"`
	Protocol        string    `json:"protocol,omitempty"`
	BytesOut        int64     `json:"bytesOut"` // from the source to the peer
	BytesIn         int64     `json:"bytesIn"`
	// Sampling says how the bytes were counted: 1 every packet, N one packet
	// or record in N, 0 the writer does not know. Left out, nothing is stated.
	Sampling *int64 `json:"sampling,omitempty"`
	// Partial is set by a converter that could not use some of its input.
	Partial bool `json:"partial,omitempty"`
	// PeerName is the DNS name the source knows for Peer. It is only kept in
	// a report when it is on one of the operator's lists.
	PeerName string `json:"peerName,omitempty"`

	// NoOut and NoIn are set when the source has no byte count for that
	// direction. The counter is then 0 and means nothing.
	NoOut bool `json:"-"`
	NoIn  bool `json:"-"`
	// JobID and PodUID name the source when the record has no pod name, and
	// Polled says it comes from polling sockets. Only --events sets them.
	JobID  string `json:"-"`
	PodUID string `json:"-"`
	Polled bool   `json:"-"`
	// unplaced is a peer that is not known to be inside or outside.
	unplaced bool
	// unknownPod is a socket of a pod that cannot be named.
	unknownPod bool

	Ref Ref `json:"-"`
}

// Flow record types.
const (
	TypeFlow    = "flow"
	TypeContact = "contact"
)

// MarshalJSON leaves the byte counts out of a contact, a record of a source
// that counts no bytes. A build from before the type refuses the file, so that
// none reads it as a transfer of 0 bytes.
func (f Flow) MarshalJSON() ([]byte, error) {
	type plain Flow
	if f.Type != TypeContact {
		return json.Marshal(plain(f))
	}
	return json.Marshal(struct {
		plain
		BytesOut *int64 `json:"bytesOut,omitempty"`
		BytesIn  *int64 `json:"bytesIn,omitempty"`
	}{plain: plain(f)})
}

// Peer scopes.
const (
	ScopeCluster  = "cluster"
	ScopeExternal = "external"
)

// Job is an allocation the scheduler layer knows: a Slurm job from sacct or a
// pod from the telemetry inventory.
type Job struct {
	Kind   string // "slurm" or "pod"
	ID     string // sacct JobID, or namespace/pod
	Name   string
	User   string
	Tenant string // Slurm account (the user if there is none), or the namespace
	Nodes  []string
	GPUs   int       // GPUs allocated; -1 when sacct did not say
	Start  time.Time // first moment the job holds its nodes
	End    time.Time // zero while the job is still running
	State  string
	Ref    Ref
	// Cluster is the Cluster column of sacct.
	Cluster string
	// Partition is the Partition column of sacct. No rule reads it.
	Partition string
	// Account is the Account column of sacct, which may be empty. Tenant
	// falls back to the user; this does not. hasAccount says that the file
	// had the column.
	Account    string
	hasAccount bool
	// Conflict is set when the sacct output holds rows for this JobID that
	// contradict each other. Such a job proves nothing either way.
	Conflict bool

	// pods only
	Namespace, Pod   string
	UID              string
	UnresolvedClaims int
	Shared           bool // holds shards or MPS, which sacct does not count as GPUs
	OwnerKind        string
	// notDaemonSet is set when a record of the pod does not say that a
	// DaemonSet owns it; otherOwner is what the first such record says.
	notDaemonSet bool
	otherOwner   string
}

// platformOwner is the owner that decides whether a platform declaration
// covers the pod: DaemonSet only when every record of it says so.
func (j *Job) platformOwner() string {
	if j.notDaemonSet {
		return j.otherOwner
	}
	return j.OwnerKind
}

// Dataset is everything that was read. Build it with NewDataset and the Add
// and Load methods.
type Dataset struct {
	Sources   []string // file labels used in references
	Telemetry []TRec
	// States are the source_state records. They are no rounds and no
	// evidence, so the rules do not see them.
	States []TRec
	// Beats are the heartbeat records, kept apart like the states. Only
	// XLR-040 reads them.
	Beats    []TRec
	badBeats int   // heartbeat records XLR-040 cannot read
	Jobs     []Job // from sacct only; pods are derived from Telemetry
	Flows    []Flow
	Usage    []UsageRec // CPU use records of --events
	// Events are the login and job records of --events, for XLR-007.
	Events    []AccountRecord
	badEvents string // why a file of events was not read
	// accountsGap says which login or job records are known to be missing.
	accountsGap string
	// askAccounts and askCPU ask for XLR-007 and XLR-030. loginsRead says that
	// a source of logins was read in full, even if it held none.
	askAccounts, askCPU, loginsRead bool
	// collected says that a collection was given: XLR-007 and XLR-030 are then
	// always listed. loginSource and nodeSource say that it has their source.
	collected, loginSource, nodeSource bool
	// records of --events that no rule reads
	eventTotals, eventOther int
	eventNode               int // CPU use and flow records of --events

	sacctRead    bool // a sacct file was read, even if it held no job
	sacctSkipped int  // sacct rows that could not be read and were left out
	sacctName    bool // a sacct file has a JobName column
	// sacctUnstarted counts the rows of jobs that never started.
	sacctUnstarted int
	sacctLost      int
	mergedJobs     []*Job         // Jobs after mergeJobs, made on first use
	mergedFrom     int            // len(Jobs) when mergedJobs was made
	conflicts      int            // job ids whose rows contradict each other
	lastSacct      int            // source of the sacct file read last
	spans          []statedSpan   // periods stated for the sacct files
	hidden         map[int]string // by source: requeued jobs that may hide a run
	proven         map[int]bool   // by source: files that show -D was used
	exported       map[int]export // by source: the header of an export
	cluster        string         // the first cluster a sacct or scontrol file names
	named, bare    bool           // sacct files with and without their cluster
	refused        error          // why no sacct file is used
	skippedAt      []string
	sacctCut       []string // sacct files whose last line was not used, see readSacct
	truncated      int      // gpu_process records with a comm, exe or device path that was cut
	problems       map[Layer]string
	notes          map[Layer][]string // see Note
	scontrol       scontrolData       // only with scontrol input
	metrics        []metricsSnapshot
	metricsGiven   bool
	given          map[string]bool // "telemetry", "sacct", "flows": an input was given
	removed        map[Layer]bool
	rdma           rdmaData // only with RDMA input
}

// NewDataset returns an empty dataset.
func NewDataset() *Dataset {
	return &Dataset{problems: map[Layer]string{}, given: map[string]bool{}, removed: map[Layer]bool{}}
}

// source registers a file label and returns its index. Only the base name is
// kept, with control characters replaced.
func (d *Dataset) source(path string) int {
	d.Sources = append(d.Sources, SafeText(filepath.Base(path)))
	return len(d.Sources) - 1
}

// RefString renders a reference as "file:line".
func (d *Dataset) RefString(r Ref) string {
	if r.Src < 0 || r.Src >= len(d.Sources) {
		return "?"
	}
	return d.Sources[r.Src] + ":" + strconv.Itoa(r.Line)
}

// SafeText replaces control characters, so a name taken from input cannot
// forge lines, send escape sequences to a terminal or reorder the text.
func SafeText(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20, r == 0x7f, r >= 0x80 && r < 0xa0, r == 0x2028, r == 0x2029:
			return '?'
		case r == 0x061c, r == 0x200e, r == 0x200f, r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return '?' // bidirectional controls can reorder what a terminal shows
		}
		return r
	}, s)
}

func (d *Dataset) fail(what string, layers []Layer, err error) {
	for _, l := range layers {
		if d.problems[l] == "" {
			d.problems[l] = what + ": " + err.Error()
		}
	}
}

func openLimited(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New(pathErr(err))
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, errors.New(pathErr(err))
	}
	if st.IsDir() {
		f.Close()
		return nil, errors.New("is a directory")
	}
	if st.Size() > MaxFileBytes {
		f.Close()
		return nil, fmt.Errorf("file is larger than %d MiB and was not read", MaxFileBytes>>20)
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, MaxFileBytes+1), f}, nil
}

// pathErr drops the path from an os error: the caller names the file.
func pathErr(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// LoadTelemetry reads an agent telemetry file. A file that cannot be read
// returns the error and marks the scheduler, gpu and host layers: unreadable
// when nothing else was loaded for them, degraded otherwise. Either way the
// report is incomplete.
func (d *Dataset) LoadTelemetry(path string) error {
	d.given["telemetry"] = true
	layers := []Layer{Scheduler, GPU, Host}
	f, err := openLimited(path)
	if err != nil {
		d.fail(SafeText(filepath.Base(path)), layers, err)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	defer f.Close()
	src := d.source(path)
	recs, cut, err := readTelemetry(f, src)
	if err != nil {
		d.fail(d.Sources[src], layers, err)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	for _, r := range recs {
		d.addRecord(r)
	}
	d.truncated += cut
	return nil
}

func (d *Dataset) addRecord(r TRec) {
	if r.Type == telemetry.TypeSourceState {
		d.States = append(d.States, r)
		return
	}
	if r.Type == telemetry.TypeHeartbeat {
		if !beatReadable(r.Heartbeat) {
			d.badBeats++
		} else {
			d.Beats = append(d.Beats, r)
		}
		return
	}
	d.Telemetry = append(d.Telemetry, r)
}

// hostView reads how far the host view covers from the records in place: a
// copy of those of a large window is a large part of its memory.
func (d *Dataset) hostView() *telemetry.ProcView {
	v := &telemetry.ProcView{}
	for i := range d.States {
		v.Add(&d.States[i].Record)
	}
	for i := range d.Telemetry {
		v.Add(&d.Telemetry[i].Record)
	}
	return v
}

// LoadSacct reads saved sacct output. Times without a zone are read in loc.
func (d *Dataset) LoadSacct(path string, loc *time.Location) error {
	d.given["sacct"] = true
	f, err := openLimited(path)
	if err != nil {
		d.fail(SafeText(filepath.Base(path)), []Layer{Scheduler}, err)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	defer f.Close()
	src := d.source(path)
	if err := d.addSacctFrom(src, f, loc); err != nil {
		d.fail(d.Sources[src], []Layer{Scheduler}, err)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	return nil
}

// addHint keeps what one file says about -D.
func (d *Dataset) addHint(src int, hint dupHint) {
	if hint.cut {
		d.sacctCut = append(d.sacctCut, d.Sources[src])
	}
	d.countUnwritten(hint)
	switch {
	case hint.proof:
		if d.proven == nil {
			d.proven = map[int]bool{}
		}
		d.proven[src] = true
	case len(hint.single) > 0:
		if d.hidden == nil {
			d.hidden = map[int]string{}
		}
		d.hidden[src] = fmt.Sprintf("%d requeued job(s) in %s have one run only (job %s first) and nothing shows that sacct was run with -D, so earlier runs may be missing",
			len(hint.single), d.Sources[src], hint.single[0])
	}
}

// onStatement reports whether a period rests on the operator's word.
func (d *Dataset) onStatement() bool {
	return slices.ContainsFunc(d.spans, func(w statedSpan) bool {
		_, exported := d.exported[w.src]
		return !exported
	})
}

func (d *Dataset) addJobs(src int, jobs []Job, skipped []int, named bool) {
	d.Jobs = append(d.Jobs, jobs...)
	d.sacctRead = true
	d.lastSacct = src
	d.sacctName = d.sacctName || named
	d.sacctSkipped += len(skipped)
	for _, line := range skipped {
		if len(d.skippedAt) < 5 {
			d.skippedAt = append(d.skippedAt, d.RefString(Ref{src, line}))
		}
	}
}

// oneCluster says why the jobs of a sacct file, with what was read before,
// may be of two clusters. Node names repeat between clusters and the other
// records name none, so then nobody is named, whichever file came first.
func (d *Dataset) oneCluster(jobs []Job) error {
	named := false
	for _, j := range jobs {
		if j.Cluster == "" {
			continue
		}
		named = true
		if d.cluster == "" {
			d.cluster = j.Cluster
		}
		if j.Cluster != d.cluster {
			return twoClusters(d.cluster, j.Cluster)
		}
	}
	if named && d.scontrol.mixed {
		return errScontrolClusters
	}
	d.named = d.named || named
	d.bare = d.bare || (!named && len(jobs) > 0)
	if d.named && d.bare {
		return errors.New("one sacct file names its cluster and another does not name its cluster, so both cannot be told to be of one; no job of either is used (add Cluster to sacct -o)")
	}
	return nil
}

func twoClusters(a, b string) error {
	return fmt.Errorf("the input names two clusters, %s and %s, so no job of either is used; give the files of the cluster whose nodes were recorded", SafeText(a), SafeText(b))
}

// refuseSacct drops what every sacct file said, and every later one too.
func (d *Dataset) refuseSacct(why error) {
	d.refused = why
	d.dropSacct()
}

// dropSacct forgets what every sacct file said.
func (d *Dataset) dropSacct() {
	d.Jobs, d.spans, d.hidden, d.proven, d.exported = nil, nil, nil, nil, nil
	d.sacctRead, d.sacctName, d.sacctSkipped, d.skippedAt, d.sacctCut = false, false, 0, nil, nil
}

// LoadFlows reads a flow file.
func (d *Dataset) LoadFlows(path string) error {
	d.given["flows"] = true
	f, err := openLimited(path)
	if err != nil {
		d.fail(SafeText(filepath.Base(path)), []Layer{Network}, err)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	defer f.Close()
	src := d.source(path)
	flows, err := ReadFlows(f, src)
	if err != nil {
		d.fail(d.Sources[src], []Layer{Network}, err)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	d.Flows = append(d.Flows, flows...)
	return nil
}

// AddTelemetry adds records that are already in memory (tests and the
// synthetic scenarios). Line numbers count from 1 in the order given.
func (d *Dataset) AddTelemetry(label string, recs []telemetry.Record) {
	d.given["telemetry"] = true
	src := d.source(label)
	for i, r := range recs {
		d.addRecord(TRec{Record: r, Ref: Ref{src, i + 1}})
	}
}

// AddFlows adds flows that are already in memory.
func (d *Dataset) AddFlows(label string, flows []Flow) {
	d.given["flows"] = true
	src := d.source(label)
	for i, f := range flows {
		f.Ref = Ref{src, i + 1}
		d.Flows = append(d.Flows, f)
	}
}

// AddSacct parses sacct text that is already in memory.
func (d *Dataset) AddSacct(label, text string, loc *time.Location) error {
	d.given["sacct"] = true
	src := d.source(label)
	if err := d.addSacctFrom(src, strings.NewReader(text), loc); err != nil {
		d.fail(d.Sources[src], []Layer{Scheduler}, err)
		return err
	}
	return nil
}

// Without returns a copy of the dataset with one layer taken out, as if it
// had never been collected. The evaluation uses it for the ablation.
func (d *Dataset) Without(l Layer) *Dataset {
	c := &Dataset{
		Sources: d.Sources, sacctRead: d.sacctRead, sacctSkipped: d.sacctSkipped, sacctName: d.sacctName, skippedAt: d.skippedAt, sacctCut: d.sacctCut, truncated: d.truncated, scontrol: d.scontrol,
		problems: map[Layer]string{}, notes: d.notes, given: d.given, removed: map[Layer]bool{l: true}, rdma: d.rdma.without(l),
	}
	for k, v := range d.problems {
		c.problems[k] = v
	}
	for k := range d.removed {
		c.removed[k] = true
	}
	drop := map[string]bool{}
	switch l {
	case Scheduler:
		drop[telemetry.TypePod] = true
		c.sacctRead, c.sacctSkipped, c.sacctName, c.skippedAt, c.sacctCut = false, 0, false, nil, nil
		c.scontrol = scontrolData{}
	case GPU:
		drop[telemetry.TypeGPUUsage] = true
	case Host:
		drop[telemetry.TypeGPUProcess] = true
	}
	if l != Scheduler {
		c.metrics, c.metricsGiven = d.metrics, d.metricsGiven
		c.Jobs, c.spans, c.hidden, c.proven, c.exported = d.Jobs, d.spans, d.hidden, d.proven, d.exported
		c.cluster, c.named, c.bare, c.refused = d.cluster, d.named, d.bare, d.refused
	}
	if l != Network {
		c.Flows = d.Flows
		c.eventTotals, c.eventOther = d.eventTotals, d.eventOther
	}
	// Logins and jobs are not a layer.
	c.Events, c.badEvents, c.eventNode = d.Events, d.badEvents, d.eventNode
	c.accountsGap, c.askAccounts, c.askCPU, c.loginsRead = d.accountsGap, d.askAccounts, d.askCPU, d.loginsRead
	c.collected, c.loginSource, c.nodeSource = d.collected, d.loginSource, d.nodeSource
	if l != Host {
		c.States, c.Beats, c.badBeats = d.States, d.Beats, d.badBeats
		c.Usage = d.Usage
	}
	for _, r := range d.Telemetry {
		if !drop[r.Type] {
			c.Telemetry = append(c.Telemetry, r)
		}
	}
	return c
}

// Status says what was read for a layer.
func (d *Dataset) Status(l Layer) LayerStatus {
	st := LayerStatus{Layer: l, Notes: slices.Clone(d.notes[l])}
	count := func(typ string) int {
		n := 0
		for _, r := range d.Telemetry {
			if r.Type == typ {
				n++
			}
		}
		return n
	}
	var input []string
	switch l {
	case Scheduler:
		st.Records = count(telemetry.TypePod) + len(d.Jobs)
		input = []string{"telemetry", "sacct"}
	case GPU:
		st.Records = count(telemetry.TypeGPUUsage)
		input = []string{"telemetry"}
	case Host:
		st.Records = count(telemetry.TypeGPUProcess)
		input = []string{"telemetry"}
	case Network:
		st.Records = len(d.Flows)
		input = []string{"flows"}
		// An events file is a network input only when it holds connections.
		if len(d.Flows) > 0 || d.problems[Network] != "" {
			input = append(input, "events")
		}
	}
	given := false
	for _, in := range input {
		if d.given[in] {
			given = true
			st.Sources = append(st.Sources, in)
		}
	}
	if l == Scheduler && d.metricsGiven {
		st.Sources = append(st.Sources, "slurm-metrics")
	}
	switch {
	case d.removed[l]:
		st.Status, st.Records, st.Reason = LayerAbsent, 0, "layer left out"
	case !given:
		st.Status, st.Reason = LayerAbsent, "no input was given for this layer"
	case d.problems[l] != "" && st.Records == 0:
		st.Status, st.Reason = LayerUnreadable, d.problems[l]
	case d.problems[l] != "":
		// Something was read for the layer, but not everything that was given.
		st.Status, st.Reason = LayerDegraded, "an input was not readable: "+d.problems[l]
	case st.Records == 0 && l == Scheduler && d.sacctSkipped > 0:
		// Rows were there and none could be used, which is not an empty day.
		st.Status, st.Reason = LayerUnreadable, d.skippedNote()
		st.Notes = append(st.Notes, st.Reason)
	case st.Records == 0:
		st.Status = LayerEmpty
		switch l {
		case Host:
			st.Reason = "the telemetry holds no gpu_process record (the agent ran without --host-pid, or no process held a GPU)"
		case GPU:
			st.Reason = "the telemetry holds no gpu_usage record (the agent ran without --dcgm-url, could not read GPU metrics from the exporter, or no pod used a GPU; see the agent log)"
		case Scheduler:
			st.Reason = "no pod record and no sacct job was read"
		default:
			st.Reason = "the file holds no flow record"
		}
	default:
		st.Status = LayerPresent
	}
	// Unread processes leave a hole in the host layer. With no process record
	// at all there is no layer to run a rule on.
	if l == Host && !d.removed[l] {
		view := d.hostView()
		gaps := view.Gaps()
		for _, p := range gaps.Pods {
			st.UnreadPods = append(st.UnreadPods, SafeText(p))
		}
		if note := SafeText(view.NoStateNote()); note != "" {
			st.Notes = append(st.Notes, note)
		}
		if gap := SafeText(gaps.String()); gap != "" {
			switch st.Status {
			case LayerPresent:
				st.Status, st.Reason = LayerDegraded, gap
			case LayerDegraded:
				st.Reason += "; " + gap
			case LayerEmpty:
				st.Status, st.Reason = LayerUnreadable, gap
			}
			st.Notes = append(st.Notes, gap)
		}
	}
	if l == Network && !d.removed[l] {
		st.Notes = append(st.Notes, d.eventNotes()...)
	}
	// Also for a day without jobs, which leaves the layer empty.
	if l == Scheduler && !d.removed[l] {
		st.Notes = append(st.Notes, d.exportNotes()...)
	}
	if st.Status == LayerPresent || st.Status == LayerDegraded {
		// Each of these leaves the layer usable and the report incomplete.
		degrade := func(note string) {
			if st.Status == LayerPresent {
				st.Status, st.Reason = LayerDegraded, note
			} else {
				st.Reason += "; " + note
			}
		}
		if l == Scheduler && d.sacctSkipped > 0 {
			note := d.skippedNote()
			degrade(note)
			st.Notes = append(st.Notes, note)
		}
		if l == Scheduler && d.onStatement() {
			st.Notes = append(st.Notes, "what the sacct output leaves out rests on your statement that the export is complete from its start to its end, was made with -D and was saved at or after the end")
		}
		if l == Scheduler && d.sacctName {
			degrade("the sacct output has a JobName column: a job name is free text, and one with a line break can add a row that was never a job. Save the output without JobName (-o " + SacctFormat + ")")
		}
		if l == Scheduler {
			if d.merged(); d.conflicts > 0 {
				n := d.conflicts
				st.Notes = append(st.Notes, fmt.Sprintf("%d job id(s) have rows that contradict each other; what they would explain is not judged", n))
			}
		}
		if l == GPU {
			if note := d.droppedNote(); note != "" {
				degrade(note)
				st.Notes = append(st.Notes, note)
			}
			n := 0
			for _, r := range d.Telemetry {
				if r.capped {
					n++
				}
			}
			if n > 0 {
				st.Notes = append(st.Notes, fmt.Sprintf("%d utilization value(s) above 100 were read as 100", n))
			}
		}
		if l == Host && d.truncated > 0 {
			st.Notes = append(st.Notes, fmt.Sprintf("%d record(s) had a comm, exe or device path longer than %d bytes; the value was cut and ends in %q", d.truncated, maxPathBytes, truncMark))
		}
	}
	return st
}

// skippedNote says which sacct rows were left out.
func (d *Dataset) skippedNote() string {
	note := fmt.Sprintf("%d row(s) of the sacct output could not be read and were left out (%s), so a job may be missing", d.sacctSkipped, strings.Join(d.skippedAt, ", "))
	if len(d.sacctCut) > 0 {
		note += fmt.Sprintf("; the last line of %s has no line break, so it may be cut off and was not used", strings.Join(d.sacctCut[:min(len(d.sacctCut), 5)], ", "))
	}
	return note
}

// droppedNote says how many GPU values were left out, and where the first of
// them are. It is empty when none were.
func (d *Dataset) droppedNote() string {
	n := 0
	var at []string
	for _, r := range d.Telemetry {
		if r.dropped == 0 {
			continue
		}
		n += r.dropped
		if len(at) < 5 {
			at = append(at, d.RefString(r.Ref))
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d GPU value(s) were out of range and left out (%s), so GPU use may be underreported", n, strings.Join(at, ", "))
}

func lineScanner(r io.Reader, max int) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), max)
	return sc
}

func scanErr(err error, n int) error {
	if errors.Is(err, bufio.ErrTooLong) {
		return fmt.Errorf("line %d: line is too long", n+1)
	}
	return err
}

func tooLong(vs ...string) bool {
	for _, v := range vs {
		if len(v) > maxNameBytes {
			return true
		}
	}
	return false
}

// ReadTelemetry reads agent JSON lines like telemetry.ReadAll, and keeps the
// line number of every record. Blank lines are skipped. Invalid JSON, another
// schemaVersion, a record without time or node, or a name longer than 1024
// bytes is an error that names the line and does not quote it. Records of a
// type this version does not know are skipped.
//
// A gpuUtilPercent above 100 is read as 100 and counted in a note of the gpu
// layer. A negative one, or an fbUsedMiB outside 0 to 1e9, is left out and
// counted, and the gpu layer is degraded. Neither fails the file.
//
// comm, exe and device paths come from the tenant's process. A value longer
// than 4096 bytes does not fail the file: it is cut and marked.
func ReadTelemetry(r io.Reader, src int) ([]TRec, error) {
	recs, _, err := readTelemetry(r, src)
	return recs, err
}

// cut shortens a tenant-controlled value to maxPathBytes on a rune boundary.
func cut(v string) (string, bool) {
	if len(v) <= maxPathBytes {
		return v, false
	}
	v = v[:maxPathBytes]
	for i := 0; i < utf8.UTFMax && len(v) > 0; i++ {
		if r, size := utf8.DecodeLastRuneInString(v); r != utf8.RuneError || size > 1 {
			break
		}
		v = v[:len(v)-1] // a rune that was cut in the middle
	}
	return v + truncMark, true
}

func readTelemetry(r io.Reader, src int) (out []TRec, truncated int, err error) {
	sc := lineScanner(r, maxLineBytes)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec telemetry.Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, 0, fmt.Errorf("line %d: %s", n, jsonErr(err))
		}
		if rec.SchemaVersion != telemetry.SchemaVersion {
			return nil, 0, fmt.Errorf("line %d: schemaVersion is not supported (want %q)", n, telemetry.SchemaVersion)
		}
		if rec.Time.IsZero() || rec.Node == "" {
			return nil, 0, fmt.Errorf("line %d: record has no time or no node", n)
		}
		if tooLong(rec.Node, rec.Namespace, rec.Pod, rec.PodUID, rec.Container, rec.GPU, rec.GPUUUID, rec.ContainerID) {
			return nil, 0, fmt.Errorf("line %d: a field is too long", n)
		}
		dropped, capped := 0, false
		if u := rec.GPUUtilPercent; u != nil && *u > 100 {
			*u, capped = 100, true
		} else if u != nil && !(*u >= 0) {
			rec.GPUUtilPercent = nil
			dropped++
		}
		if m := rec.FBUsedMiB; m != nil && !(*m >= 0 && *m <= 1e9) {
			rec.FBUsedMiB = nil
			dropped++
		}
		if rec.Type != telemetry.TypeGPUUsage {
			dropped, capped = 0, false
		}
		switch rec.Type {
		case telemetry.TypePod, telemetry.TypeGPUUsage, telemetry.TypeGPUProcess, telemetry.TypeSourceState:
		case telemetry.TypeHeartbeat:
			if beatTooLong(rec.Heartbeat) {
				return nil, 0, fmt.Errorf("line %d: a field is too long", n)
			}
		default:
			continue
		}
		wasCut := false
		for _, v := range []*string{&rec.Comm, &rec.Exe} {
			var c bool
			*v, c = cut(*v)
			wasCut = wasCut || c
		}
		if len(rec.Devices) > maxPathBytes {
			rec.Devices, wasCut = rec.Devices[:maxPathBytes], true
		}
		for i := range rec.Devices {
			var c bool
			rec.Devices[i], c = cut(rec.Devices[i])
			wasCut = wasCut || c
		}
		if wasCut {
			truncated++
		}
		if len(out) >= maxRecords {
			return nil, 0, fmt.Errorf("line %d: more than %d records", n, maxRecords)
		}
		rec.Time = rec.Time.UTC()
		out = append(out, TRec{Record: rec, Ref: Ref{src, n}, dropped: dropped, capped: capped})
	}
	if err := sc.Err(); err != nil {
		return nil, 0, scanErr(err, n)
	}
	return out, truncated, nil
}

// jsonErr keeps the kind of a JSON error and drops anything that could quote
// the input.
func jsonErr(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("invalid JSON at byte %d", se.Offset)
	case errors.As(err, &te):
		return fmt.Sprintf("field %q has the wrong type", SafeText(te.Field))
	}
	return "invalid record"
}

// ReadFlows reads flow JSON lines (docs/flows-schema.md). Blank lines are
// skipped. Any line that is not a valid flow record is an error that names
// the line.
func ReadFlows(r io.Reader, src int) ([]Flow, error) {
	var out []Flow
	sc := lineScanner(r, maxLineBytes)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		// The byte counters are read through pointers: a record without one
		// has an unknown count, not a count of 0.
		var rec struct {
			Flow
			BytesOut *int64 `json:"bytesOut"`
			BytesIn  *int64 `json:"bytesIn"`
		}
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("line %d: %s", n, jsonErr(err))
		}
		f := rec.Flow
		f.NoOut, f.NoIn = rec.BytesOut == nil, rec.BytesIn == nil
		if !f.NoOut {
			f.BytesOut = *rec.BytesOut
		}
		if !f.NoIn {
			f.BytesIn = *rec.BytesIn
		}
		if f.Type == TypeContact && (rec.BytesOut != nil || rec.BytesIn != nil) {
			return nil, fmt.Errorf("line %d: a contact record has no byte counts", n)
		}
		if err := checkFlow(f); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if len(out) >= maxRecords {
			return nil, fmt.Errorf("line %d: more than %d records", n, maxRecords)
		}
		f.Time = f.Time.UTC()
		f.Ref = Ref{src, n}
		out = append(out, f)
	}
	if err := sc.Err(); err != nil {
		return nil, scanErr(err, n)
	}
	return out, nil
}

func checkFlow(f Flow) error {
	switch {
	case f.SchemaVersion != FlowSchemaVersion:
		return fmt.Errorf("schemaVersion is not supported (want %q)", FlowSchemaVersion)
	case f.Type != TypeFlow && f.Type != TypeContact:
		return errors.New(`type must be "flow" or "contact"`)
	case f.Time.IsZero() || f.Node == "":
		return errors.New("record has no time or no node")
	case f.PeerScope != ScopeCluster && f.PeerScope != ScopeExternal:
		return errors.New(`peerScope must be "cluster" or "external"`)
	case f.BytesOut < 0 || f.BytesIn < 0 || f.BytesOut > maxFlowBytes || f.BytesIn > maxFlowBytes:
		return errors.New("byte counters must be between 0 and 2^50")
	case !(f.DurationSeconds >= 0) || f.DurationSeconds > maxFlowSecond:
		return errors.New("durationSeconds must be between 0 and 86400")
	case f.Sampling != nil && (*f.Sampling < 0 || *f.Sampling > maxSampling):
		return errors.New("sampling must be between 0 and 2^30")
	case f.PeerPort < 0 || f.PeerPort > 65535:
		return errors.New("peerPort must be between 0 and 65535")
	case (f.Pod == "") != (f.Namespace == ""), (f.PeerPod == "") != (f.PeerNamespace == ""):
		return errors.New("namespace and pod must be given together")
	case tooLong(f.Node, f.Namespace, f.Pod, f.Peer, f.PeerNode, f.PeerNamespace, f.PeerPod, f.PeerName, f.Protocol):
		return errors.New("a field is too long")
	}
	return nil
}

// SacctFormat is the field list the sacct reader is written for:
//
//	sacct -a -D -X -P -S <start> -E <end> -o JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES
//
// JobName is left out on purpose. It is the one column a user chooses
// freely, no rule reads it, and sacct escapes neither the delimiter nor a
// line break in it, so a name could add a row that was never a job.
const SacctFormat = "JobID,User,Account,Partition,State,Start,End,NodeList,AllocTRES"

const sacctTime = "2006-01-02T15:04:05"

// SacctJobs returns the jobs of all sacct files, with repeated rows merged.
// A job with Conflict set has rows that contradict each other.
func (d *Dataset) SacctJobs() []*Job { return d.merged() }

// SacctUnstarted is the number of sacct rows of jobs that never started,
// which are no jobs for the rules.
func (d *Dataset) SacctUnstarted() int { return d.sacctUnstarted }

// SacctLost is the number of rows without a start or a node list whose state
// says the job ran.
func (d *Dataset) SacctLost() int { return d.sacctLost }

func (d *Dataset) countUnwritten(hint dupHint) {
	d.sacctUnstarted += hint.unstarted
	d.sacctLost += hint.lost
}

// ranState says whether a job in this state has run.
func ranState(state string) bool {
	switch strings.ToUpper(state) {
	case "RUNNING", "COMPLETING", "COMPLETED", "SUSPENDED", "TIMEOUT", "OUT_OF_MEMORY", "PREEMPTED":
		return true
	}
	return false
}

// SacctSkipped is the number of sacct rows that could not be read.
func (d *Dataset) SacctSkipped() int { return d.sacctSkipped }

// ReadSacct reads `sacct --parsable2` (or --parsable) output with a header
// line. See readSacct; rows that are skipped there are skipped silently here.
func ReadSacct(r io.Reader, src int, loc *time.Location) ([]Job, error) {
	jobs, _, _, _, err := readSacct(r, src, loc)
	return jobs, err
}

// dupHint is what a sacct file says about -D, which lists every record of a
// job ID.
type dupHint struct {
	single []string // requeued jobs with one run only
	proof  bool     // a job with two runs
	// cut is set when the last line could not be proven whole.
	cut bool
	// unstarted counts the rows of jobs that never started.
	unstarted int
	// lost counts those of a job that ran all the same.
	lost int
}

// sacctColumns are the columns readSacct reads.
var sacctColumns = []string{"jobid", "jobname", "user", "account", "partition", "state", "start", "end", "nodelist", "alloctres", "cluster", "restarts"}

// readSacct reads sacct output with a header line. Columns are found by
// name, in any order and any case. JobID, State, Start, End and NodeList are
// required; JobName, User, Account, Partition, AllocTRES, Restarts and Cluster
// are used when present.
//
// Job steps (a JobID with a dot, such as 12.batch) are skipped, so output
// without -X also works. Jobs that never started (Start is Unknown or None,
// or no node was assigned) are skipped. End Unknown means the job is still
// running. Times carry no zone in sacct output; they are read in loc.
//
// A file with a JobName column still loads, and named is true: the caller
// has to treat the scheduler layer as degraded, because a name with a line
// break can forge a row. When JobName is the last column a row is split into
// exactly as many fields as the header has, so the name may contain the
// delimiter. In any other order a row with more fields than the header is
// ambiguous. Such a
// row, and a row with a job id, a time or a node list that cannot be read,
// does not fail the file: it is left out and its line number is returned in
// skipped, because one job name must not cost every other job. The caller
// has to treat the result as incomplete then. A missing header, a line that
// is too long and too many node entries fail the file.
//
// A file that was cut can end in a row that still reads, with another GPU
// count (16 cut to 1). sacct ends every line with a line break, so a last line
// without one is left out, unless it can be proven whole: with --parsable
// every line also ends with the delimiter, and a row that has it and all its
// fields was written to the end. And when the last column is one that is not
// read here, a row with all its delimiters has every column that is read. In
// any other --parsable2 row nothing shows where the last field ends.
func readSacct(r io.Reader, src int, loc *time.Location) (out []Job, skipped []int, named bool, hint dupHint, err error) {
	// A job is told apart by its number, user, account and cluster.
	type jobKey struct{ id, user, account, cluster string }
	var again []jobKey // rows that say the job was requeued
	first, twice := map[jobKey]time.Time{}, map[jobKey]bool{}
	if loc == nil {
		loc = time.UTC
	}
	var col map[string]int
	ncol, trailing, nameLast, nodes := 0, false, false, 0
	spare := false // the last column is one that is not read
	sc := lineScanner(r, maxSacctLine)
	unterminated := false // the line just read has no line break
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		adv, token, err := bufio.ScanLines(data, atEOF)
		unterminated = adv > 0 && data[adv-1] != '\n'
		return adv, token, err
	})
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, exportMark) {
			return nil, nil, false, dupHint{}, fmt.Errorf("line %d: a line of the export script without the header of an export before it; the file was cut apart or joined", n)
		}
		if col == nil {
			if !utf8.ValidString(line) {
				return nil, nil, false, dupHint{}, fmt.Errorf("line %d: the header is not valid UTF-8", n)
			}
			trailing = strings.HasSuffix(line, "|") // --parsable ends every line with the delimiter
			if trailing {
				line = strings.TrimSuffix(line, "|")
			}
			names := strings.Split(line, "|")
			ncol = len(names)
			col = map[string]int{}
			for i, name := range names {
				col[strings.ToLower(strings.TrimSpace(name))] = i
			}
			for _, need := range []string{"jobid", "state", "start", "end", "nodelist"} {
				if _, ok := col[need]; !ok {
					return nil, nil, false, dupHint{}, fmt.Errorf("line %d: the header has no %s column (expected the header of sacct -P -o %s)", n, need, SacctFormat)
				}
			}
			if i, ok := col["jobname"]; ok {
				named, nameLast = true, i == ncol-1
			}
			spare = !slices.Contains(sacctColumns, strings.ToLower(strings.TrimSpace(names[ncol-1])))
			if unterminated && !trailing {
				// No row follows a header that was cut.
				hint.cut = true
				skipped = append(skipped, n)
			}
			continue
		}
		whole := trailing && strings.HasSuffix(line, "|") || spare && strings.Count(line, "|") >= ncol-1
		if unterminated && !whole {
			hint.cut = true
			skipped = append(skipped, n)
			continue
		}
		if len(skipped) >= maxRecords {
			return nil, nil, false, dupHint{}, fmt.Errorf("line %d: too many rows that cannot be read", n)
		}
		if !utf8.ValidString(line) {
			skipped = append(skipped, n)
			continue
		}
		if trailing {
			line = strings.TrimSuffix(line, "|")
		}
		var f []string
		if nameLast {
			f = strings.SplitN(line, "|", ncol) // the rest of the line is the name
		} else {
			f = strings.Split(line, "|")
		}
		if len(f) != ncol {
			skipped = append(skipped, n)
			continue
		}
		get := func(name string) string {
			i, ok := col[name]
			if !ok {
				return ""
			}
			return strings.TrimSpace(f[i])
		}
		id := get("jobid")
		alloc, _, isStep := strings.Cut(id, ".")
		if alloc == "" || len(id) > 128 || strings.Trim(alloc, "0123456789_+[]-,%") != "" {
			skipped = append(skipped, n)
			continue
		}
		if isStep {
			continue // a step: the allocation line carries what is needed
		}
		start, started, err1 := parseSacctTime(get("start"), loc)
		end, _, err2 := parseSacctTime(get("end"), loc)
		if err1 != nil || err2 != nil {
			skipped = append(skipped, n)
			continue
		}
		state, _, _ := strings.Cut(get("state"), " ") // "CANCELLED by 1000"
		k := jobKey{id, get("user"), get("account"), get("cluster")}
		if r, _ := strconv.Atoi(get("restarts")); r > 0 || strings.EqualFold(state, "REQUEUED") {
			again = append(again, k)
		}
		// Without -D one job has one row, apart from the earlier sizes of a
		// resized job. Two runs of one job show that -D was used.
		if !strings.EqualFold(state, "RESIZING") && k.user != "" && k.account != "" {
			if s, ok := first[k]; !ok {
				first[k] = start
			} else if !s.Equal(start) {
				twice[k], hint.proof = true, true
			}
		}
		nodelist := get("nodelist")
		if !started || nodelist == "" || strings.EqualFold(nodelist, "None assigned") {
			if ranState(state) {
				hint.lost++
			} else {
				hint.unstarted++
			}
			continue
		}
		names, err := expandNodes(nodelist)
		name := get("jobname")
		if len(name) > maxNameBytes {
			name = name[:maxNameBytes] // the name is not used by any rule
		}
		j := Job{
			Kind: "slurm", ID: id, Name: strings.ToValidUTF8(name, "?"), User: get("user"), Tenant: get("account"),
			Nodes: names, GPUs: tresGPUs(get("alloctres")), Shared: tresShared(get("alloctres")), Start: start, End: end, State: state, Ref: Ref{src, n}, Cluster: get("cluster"),
			Partition: get("partition"),
		}
		j.Account = j.Tenant
		_, j.hasAccount = col["account"]
		if j.Tenant == "" {
			j.Tenant = j.User
		}
		if err != nil || (!end.IsZero() && end.Before(start)) || tooLong(j.User, j.Tenant, j.State, j.Cluster, j.Partition) {
			skipped = append(skipped, n)
			continue
		}
		if nodes += len(names); nodes > maxTotalNodes {
			return nil, nil, false, dupHint{}, fmt.Errorf("line %d: more than %d node entries in the file", n, maxTotalNodes)
		}
		if len(out) >= maxRecords {
			return nil, nil, false, dupHint{}, fmt.Errorf("line %d: more than %d jobs", n, maxRecords)
		}
		out = append(out, j)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, false, dupHint{}, scanErr(err, n)
	}
	if col == nil {
		return nil, nil, false, dupHint{}, errors.New("no header line")
	}
	for _, k := range again {
		if !twice[k] {
			hint.single = append(hint.single, k.id)
			twice[k] = true // counted once
		}
	}
	return out, skipped, named, hint, nil
}

// parseSacctTime reads a sacct time. ok is false for Unknown, None and the
// empty string, which sacct prints when the time does not exist yet.
func parseSacctTime(s string, loc *time.Location) (t time.Time, ok bool, err error) {
	switch strings.ToLower(s) {
	case "", "unknown", "none":
		return time.Time{}, false, nil
	}
	t, err = time.ParseInLocation(sacctTime, s, loc)
	if err != nil {
		return time.Time{}, false, err
	}
	return t.UTC(), true, nil
}

// expandNodes expands a NodeList such as "gpu[01-04,07],cpu1" and refuses
// lists that would expand to more than maxJobNodes names. Ranges keep their
// zero padding. Brackets do not nest in a Slurm host list, so a "[" inside a
// group and a "]" without a group are errors. The cap is enforced while
// expanding and checked again at the end.
func expandNodes(list string) ([]string, error) {
	if len(list) > 8192 {
		return nil, errors.New("NodeList is too long")
	}
	tooMany := fmt.Errorf("NodeList expands to more than %d nodes", maxJobNodes)
	var out []string
	// One comma separated piece is a sequence of literals and bracket groups.
	cur := []string{""}
	flush := func() error {
		for _, name := range cur {
			if name == "" {
				return errors.New("NodeList has an empty name")
			}
		}
		if len(out)+len(cur) > maxJobNodes {
			return tooMany
		}
		out = append(out, cur...)
		cur = []string{""}
		return nil
	}
	for i := 0; i < len(list); i++ {
		switch c := list[i]; c {
		case ',':
			if err := flush(); err != nil {
				return nil, err
			}
		case ']':
			return nil, errors.New("NodeList has a ] without a [")
		case '[':
			end := strings.IndexAny(list[i+1:], "[]")
			if end < 0 || list[i+1+end] == '[' {
				return nil, errors.New("NodeList has a bracket that is nested or not closed")
			}
			var vals []string
			for _, item := range strings.Split(list[i+1:i+1+end], ",") {
				a, b, isRange := strings.Cut(item, "-")
				if !isRange {
					b = a
				}
				lo, err1 := strconv.Atoi(a)
				hi, err2 := strconv.Atoi(b)
				if err1 != nil || err2 != nil || lo < 0 || hi < lo || strings.ContainsAny(item, "+ ") {
					return nil, errors.New("NodeList has a range that cannot be read")
				}
				if hi-lo >= maxJobNodes || (len(vals)+hi-lo+1)*len(cur) > maxJobNodes {
					return nil, tooMany
				}
				for v := lo; v <= hi; v++ {
					vals = append(vals, fmt.Sprintf("%0*d", len(a), v))
				}
			}
			next := make([]string, 0, len(cur)*len(vals))
			for _, p := range cur {
				for _, v := range vals {
					next = append(next, p+v)
				}
			}
			cur = next
			i += end + 1
		default:
			if c <= ' ' || c == 0x7f {
				return nil, errors.New("NodeList has a character that is not allowed")
			}
			for j := range cur {
				cur[j] += string(c)
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(out) == 0 || len(out) > maxJobNodes {
		return nil, tooMany
	}
	return out, nil
}

// tresGPUs reads the GPU count from an AllocTRES value such as
// "billing=8,cpu=8,gres/gpu=2,mem=64G,node=1". It returns 0 when the value
// names resources but no GPU, and -1 when the value is empty or not
// readable, so the count is unknown. Typed entries (gres/gpu:a100=2) are
// used only when the plain gres/gpu entry is missing.
func tresGPUs(tres string) int {
	plain, typed, anyTyped, any := -1, 0, false, false
	for _, kv := range strings.Split(tres, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok || k == "" {
			continue
		}
		any = true
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 1_000_000 {
			if k == "gres/gpu" || strings.HasPrefix(k, "gres/gpu:") {
				return -1
			}
			continue
		}
		switch {
		case k == "gres/gpu":
			plain = n
		case strings.HasPrefix(k, "gres/gpu:"):
			typed, anyTyped = typed+n, true
		}
	}
	switch {
	case plain >= 0:
		return plain
	case anyTyped:
		return typed
	case any:
		return 0
	}
	return -1
}

// tresShared reports whether an AllocTRES value names shards or MPS.
func tresShared(tres string) bool {
	return strings.Contains(tres, "gres/shard") || strings.Contains(tres, "gres/mps")
}

// sameRun reports whether two rows describe one run of one job: the same
// start, nodes, tenant and GPU count. The end may differ, see mergeJobs.
func sameRun(a, b *Job) bool {
	if !a.Start.Equal(b.Start) || a.Tenant != b.Tenant || a.GPUs != b.GPUs || len(a.Nodes) != len(b.Nodes) {
		return false
	}
	for i := range a.Nodes {
		if a.Nodes[i] != b.Nodes[i] {
			return false
		}
	}
	return true
}

// mergeJobs folds the rows of all sacct files into one list.
//
// Ordinary repeats are merged: the same row twice (two files that overlap
// in time), and a job that was running in one snapshot and has an end in a
// later one. A requeued job has several runs under one JobID that do not
// overlap in time; they are kept as they are, however many there are. Steps
// never get here.
//
// Anything else under one JobID is a contradiction: runs that overlap in
// time on other nodes or for another tenant, or one run with two ends. All
// rows of such a job are marked, and the rules do not judge what they would
// explain, because a made-up row is one way to get there.
//
// Repeats are found by a map and overlaps by sorting the runs of each JobID,
// so a file with one JobID repeated a million times costs about what any
// other file costs.
func mergeJobs(jobs []Job) []*Job {
	out, _ := mergeCounted(jobs)
	return out
}

// mergeCounted is mergeJobs, and counts its steps for the test of the cost.
func mergeCounted(jobs []Job) (out []*Job, steps int) {
	type run struct {
		id, tenant, nodes string
		start             int64
		gpus              int
	}
	byRun := map[run]*Job{}
	byID := map[string][]*Job{}
	conflict := map[string]bool{}
	out = make([]*Job, 0, len(jobs))
	for i := range jobs {
		j := jobs[i] // a copy: the dataset keeps what was read
		steps++
		k := run{j.ID, j.Tenant, strings.Join(j.Nodes, ","), j.Start.UnixNano(), j.GPUs}
		// One run that one row gives shards or MPS and another does not:
		// which row comes first must not decide.
		if e := byRun[k]; e != nil && e.Shared != j.Shared {
			conflict[j.ID] = true
		}
		switch e := byRun[k]; {
		case e == nil:
			byRun[k] = &j
			byID[j.ID] = append(byID[j.ID], &j)
			out = append(out, &j)
		case e.End.Equal(j.End) || j.End.IsZero():
		case e.End.IsZero():
			e.End = j.End // the later snapshot knows the end
		default:
			conflict[j.ID] = true // one run, two ends
		}
	}
	for id, runs := range byID {
		slices.SortFunc(runs, func(a, b *Job) int {
			steps++
			if c := a.Start.Compare(b.Start); c != 0 {
				return c
			}
			return jobEnd(a).Compare(jobEnd(b))
		})
		var until time.Time // the latest end of the runs before
		for _, r := range runs {
			steps++
			if r.Start.Before(until) {
				conflict[id] = true // two runs at the same time
			}
			until = maxTime(until, jobEnd(r))
		}
	}
	for _, j := range out {
		j.Conflict = conflict[j.ID]
	}
	return out, steps
}

// merged returns the jobs of all sacct files, merged once.
func (d *Dataset) merged() []*Job {
	if d.mergedFrom != len(d.Jobs) || d.mergedJobs == nil {
		d.mergedJobs, d.mergedFrom = mergeJobs(d.Jobs), len(d.Jobs)
		seen := map[string]bool{}
		for _, j := range d.mergedJobs {
			if j.Conflict {
				seen[j.ID] = true
			}
		}
		d.conflicts = len(seen)
	}
	return d.mergedJobs
}

// ExpandNodeList expands a node list as the operator writes it on the
// command line: names and Slurm host list expressions, separated by commas.
func ExpandNodeList(list string) ([]string, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	return expandNodes(strings.TrimSpace(list))
}

// Incomplete marks layers whose input is known to be missing or not whole, as
// the manifest of a collection says. input is the input name of the layers,
// such as "flows", when a file was expected there, or "".
func (d *Dataset) Incomplete(input, what string, layers []Layer, reason string) {
	if input != "" {
		d.given[input] = true
	}
	d.fail(what, layers, errors.New(reason))
}

// IncompleteRDMA marks the RDMA records as known to be missing or not whole.
// The RDMA rules then say so.
func (d *Dataset) IncompleteRDMA(what, reason string) {
	d.given["rdma"] = true
	if d.rdma.problem == "" {
		d.rdma.problem = what + ": " + reason
	}
}

// IncompleteAccounts marks the login and job records as known to be missing
// or not whole. XLR-007 then says so.
func (d *Dataset) IncompleteAccounts(what, reason string) {
	if d.accountsGap == "" {
		d.accountsGap = what + ": " + reason
	}
}

// Collected says that a collection was given. XLR-007 and XLR-030 are then
// listed, and without a source for them they are not evaluated, which alone
// does not make the report incomplete.
func (d *Dataset) Collected() { d.collected = true }

// ExpectLogins says that there is a source of logins, so XLR-007 is asked
// for. read is set when it was read in full: no login in it then means that
// there was none.
func (d *Dataset) ExpectLogins(read bool) {
	d.loginSource = true
	d.loginsRead = d.loginsRead || read
}

// ExpectNode says that there is a source of node records.
func (d *Dataset) ExpectNode() { d.nodeSource = true }

// ExpectUsage asks for XLR-030 although there may be no CPU use record, such
// as when the source of them failed or is gone.
func (d *Dataset) ExpectUsage() { d.askCPU = true }

// Note adds a note to the status of a layer.
func (d *Dataset) Note(l Layer, note string) {
	if d.notes == nil {
		d.notes = map[Layer][]string{}
	}
	d.notes[l] = append(d.notes[l], note)
}
