// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Readers for saved output of two scontrol commands. The formats were taken
// from the Slurm source (src/scontrol/info_job.c, src/plugins/data_parser and
// src/stepmgr/gres_stepmgr.c), see docs/CORRELATE.md. They have read the
// output of a Slurm 25.11.9 with made-up GPU devices, not of one with GPUs.
//
// Jobs are read from the JSON form only. The text form of scontrol show job
// prints job names and comments as the user wrote them, line breaks included,
// so a user can write a whole record into it. In JSON they stay inside their
// strings.

const (
	maxScontrolRecords = 1_000_000
	// Slurm formats the index list of one node into 128 bytes and cuts what
	// does not fit, so a list this long may have lost its end.
	maxIdxText = 126
	maxGPUs    = 1024 // GPUs (or MIG instances) one node may list

	scontrolCommand = "scontrol -d show job --json"
)

var (
	errMixedClusters    = errors.New("the scontrol input holds jobs of more than one cluster")
	errScontrolClusters = errors.New("the scontrol input holds jobs of two clusters, so no job of the sacct files is used either")
)

// ScontrolGres is what one job holds on one node.
type ScontrolGres struct {
	GPUs   []int // Slurm GRES indices of the whole GPUs, sorted
	Known  bool  // GPUs is the complete list; an empty one means no GPU
	Shared bool  // the job holds shards or MPS, so a GPU has other users
	// ShareIdx are the GPUs the shards or MPS are on, where scontrol says.
	ShareIdx []int
	MIGType  bool // a GPU type is a MIG profile name
}

// ScontrolJob is one job of `scontrol -d show job --json`.
type ScontrolJob struct {
	RawID     uint32 // job_id, the number in a job_<id> cgroup
	ID        string // the JobID sacct prints: 12, 10_3 or 12+1
	SLUID     string // names the job cgroup from Slurm 26.05 on, may be empty
	User      string
	Account   string
	State     string
	Start     time.Time // zero while the job has not started
	End       time.Time // of a running job this is the time limit, not an end
	Cluster   string
	Running   bool // it holds its nodes now: running or suspended
	Suspended bool // the job is or was suspended
	Nodes     []string
	Alloc     map[string]ScontrolGres
	Ref       Ref
}

var (
	sluidRe   = regexp.MustCompile(`^s[0-9A-HJKMNP-TV-Z]{13}$`)
	migTypeRe = regexp.MustCompile(`[0-9]+g\.[0-9]+gb`)
)

// jsonNumber is how data_parser prints a number that may be unset.
type jsonNumber struct {
	Set      bool  `json:"set"`
	Infinite bool  `json:"infinite"`
	Number   int64 `json:"number"`
}

func (n *jsonNumber) value() int64 {
	if n == nil || !n.Set || n.Infinite || n.Number < 0 {
		return 0
	}
	return n.Number
}

type jsonJob struct {
	JobID        *uint32     `json:"job_id"`
	Cluster      string      `json:"cluster"`
	ArrayJobID   *jsonNumber `json:"array_job_id"`
	ArrayTaskID  *jsonNumber `json:"array_task_id"`
	HetJobID     *jsonNumber `json:"het_job_id"`
	HetJobOffset *jsonNumber `json:"het_job_offset"`
	StepID       struct {
		SLUID string `json:"sluid"`
	} `json:"step_id"`
	UserName     string      `json:"user_name"`
	Account      string      `json:"account"`
	JobState     []string    `json:"job_state"`
	StartTime    *jsonNumber `json:"start_time"`
	EndTime      *jsonNumber `json:"end_time"`
	SuspendTime  *jsonNumber `json:"suspend_time"`
	PreSusTime   *jsonNumber `json:"pre_sus_time"`
	Nodes        string      `json:"nodes"`
	GresDetail   []string    `json:"gres_detail"`
	TresAlloc    string      `json:"tres_alloc_str"`
	JobResources *struct {
		Nodes *struct {
			Allocation []struct {
				Name string `json:"name"`
			} `json:"allocation"`
		} `json:"nodes"`
	} `json:"job_resources"`
}

// ReadScontrolJobs reads saved `scontrol -d show job --json` output of Slurm
// 24.11 or later (data_parser v0.0.41 on). A job that does not have the
// expected shape is left out and the line it starts on is returned in
// rejected, and so are both of two jobs with one job_id.
func ReadScontrolJobs(r io.Reader, src int, loc *time.Location) (jobs []ScontrolJob, rejected []int, err error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, nil, err
	}
	bad := func(what string) error { return fmt.Errorf("%s (expected the output of %s)", what, scontrolCommand) }
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, nil, bad("not a JSON object")
	}
	line, at, records, nodes, seenJobs := 1, 0, 0, 0, false
	cluster := ""
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, nil, bad("invalid JSON")
		}
		switch key {
		case "jobs":
			if t, err := dec.Token(); seenJobs || err != nil || t != json.Delim('[') {
				return nil, nil, bad(`"jobs" is not one list`)
			}
			seenJobs = true
			for dec.More() {
				var raw json.RawMessage
				if err := dec.Decode(&raw); err != nil {
					return nil, nil, bad("invalid JSON")
				}
				start := int(dec.InputOffset()) - len(raw)
				line, at = line+bytes.Count(data[at:start], []byte("\n")), start
				if records++; records > maxScontrolRecords {
					return nil, nil, fmt.Errorf("line %d: more than %d records", line, maxScontrolRecords)
				}
				var id struct {
					JobID *uint32 `json:"job_id"`
				}
				// scontrol leaves these out of its text as well.
				if json.Unmarshal(raw, &id) == nil && id.JobID != nil && *id.JobID == 0 {
					continue
				}
				j, ok := parseScontrolJob(raw)
				if !ok {
					rejected = append(rejected, line)
					continue
				}
				if nodes += len(j.Nodes); nodes > maxTotalNodes {
					return nil, nil, fmt.Errorf("line %d: more than %d node entries in the file", line, maxTotalNodes)
				}
				if j.Cluster != "" && cluster != "" && j.Cluster != cluster {
					return nil, nil, fmt.Errorf("line %d: %w", line, errMixedClusters)
				}
				if j.Cluster != "" {
					cluster = j.Cluster
				}
				j.Ref = Ref{src, line}
				jobs = append(jobs, j)
			}
			if _, err := dec.Token(); err != nil {
				return nil, nil, bad("invalid JSON")
			}
		case "errors":
			var list []json.RawMessage
			if err := dec.Decode(&list); err != nil || len(list) > 0 {
				return nil, nil, bad("scontrol reported errors")
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, nil, bad("invalid JSON")
			}
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, nil, bad("the JSON is cut off")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, bad("more than one JSON document")
	}
	if !seenJobs {
		return nil, nil, bad(`no "jobs" list`)
	}
	// scontrol lists a job once.
	count := map[uint32]int{}
	for _, j := range jobs {
		count[j.RawID]++
	}
	jobs = slices.DeleteFunc(jobs, func(j ScontrolJob) bool {
		if count[j.RawID] == 1 {
			return false
		}
		rejected = append(rejected, j.Ref.Line)
		return true
	})
	slices.Sort(rejected)
	return jobs, rejected, nil
}

func parseScontrolJob(raw []byte) (j ScontrolJob, ok bool) {
	var in jsonJob
	if json.Unmarshal(raw, &in) != nil || in.JobID == nil || len(in.JobState) == 0 {
		return j, false
	}
	j.RawID, j.Cluster, j.Alloc = *in.JobID, in.Cluster, map[string]ScontrolGres{}
	j.ID = strconv.FormatUint(uint64(*in.JobID), 10)
	switch {
	case in.ArrayJobID.value() != 0:
		// The record of the tasks that still wait has no task id.
		if in.ArrayTaskID != nil && in.ArrayTaskID.Set {
			j.ID = fmt.Sprintf("%d_%d", in.ArrayJobID.value(), in.ArrayTaskID.value())
		}
	case in.HetJobID.value() != 0:
		j.ID = fmt.Sprintf("%d+%d", in.HetJobID.value(), in.HetJobOffset.value())
	}
	if in.StepID.SLUID != "" && sluidRe.MatchString(in.StepID.SLUID) {
		j.SLUID = in.StepID.SLUID
	}
	j.User, j.Account, j.State = in.UserName, in.Account, in.JobState[0]
	j.Running = slices.Contains(in.JobState, "RUNNING") || slices.Contains(in.JobState, "SUSPENDED")
	j.Suspended = slices.Contains(in.JobState, "SUSPENDED") || in.SuspendTime.value() != 0 || in.PreSusTime.value() != 0
	if t := in.StartTime.value(); t != 0 {
		j.Start = time.Unix(t, 0).UTC()
	}
	if t := in.EndTime.value(); t != 0 {
		j.End = time.Unix(t, 0).UTC()
	}
	if tooLong(j.User, j.Account, j.State, j.ID, j.Cluster) {
		return j, false
	}
	if in.Nodes != "" {
		var err error
		if j.Nodes, err = expandNodes(in.Nodes); err != nil {
			return j, false
		}
	}
	if in.JobResources == nil || in.JobResources.Nodes == nil || len(in.JobResources.Nodes.Allocation) == 0 {
		// A running job without them was saved without -d.
		return j, !j.Running
	}
	alloc := in.JobResources.Nodes.Allocation
	// gres_detail has one entry per node of the allocation, in its order, or
	// none at all for a job without GRES.
	if len(in.GresDetail) != 0 && len(in.GresDetail) != len(alloc) {
		return j, false
	}
	listed := strings.Contains(in.TresAlloc, "gres/gpu") || strings.Contains(in.TresAlloc, "gres/shard") || strings.Contains(in.TresAlloc, "gres/mps")
	for i, n := range alloc {
		if _, twice := j.Alloc[n.Name]; twice || !slices.Contains(j.Nodes, n.Name) {
			return j, false
		}
		// slurmctld drops the detail of a job that has ended, so only a
		// running job without it is known to hold nothing.
		g := ScontrolGres{Known: j.Running && !listed}
		if len(in.GresDetail) != 0 {
			if g, ok = parseNodeGres(in.GresDetail[i]); !ok {
				return j, false
			}
		}
		j.Alloc[n.Name] = g
	}
	return j, true
}

// parseNodeGres reads one entry of gres_detail, for example
// "gpu:a100:2(IDX:0,2),nic:1(IDX:0)". ok is false when the value does not
// have that shape. Known is false when it does but the GPU indices cannot be
// told from it: a count without indices, or a list that does not match its
// count.
func parseNodeGres(v string) (g ScontrolGres, ok bool) {
	g.Known = true
	if v == "" || v == "(null)" {
		return g, true
	}
	used := map[int]bool{}
	for v != "" {
		open := strings.IndexByte(v, '(')
		if open < 0 {
			return g, false
		}
		length := strings.IndexByte(v[open:], ')')
		if length < 0 {
			return g, false
		}
		head, in := v[:open], v[open+1:open+length]
		v = v[open+length+1:]
		if v != "" {
			if v[0] != ',' || len(v) == 1 {
				return g, false
			}
			v = v[1:]
		}
		parts := strings.Split(head, ":")
		name := parts[0]
		if name == "" || len(parts) > 3 {
			return g, false
		}
		if name == "shard" || name == "mps" {
			g.Shared = true
			g.ShareIdx = append(g.ShareIdx, shareIndices(in)...)
			continue
		}
		if name != "gpu" {
			continue
		}
		if migTypeRe.MatchString(head) {
			g.MIGType = true
		}
		idx, isIdx := strings.CutPrefix(in, "IDX:")
		if !isIdx || len(parts) < 2 || len(idx) >= maxIdxText {
			g.Known = false // "(CNT:2)", shared details, or a list that may be cut
			continue
		}
		count, err := strconv.Atoi(parts[len(parts)-1])
		if err != nil || count < 0 {
			return g, false
		}
		list, ok := parseIndexList(idx)
		if !ok || len(list) != count {
			g.Known = false
			continue
		}
		for _, i := range list {
			if used[i] {
				return g, false
			}
			used[i] = true
		}
		g.GPUs = append(g.GPUs, list...)
	}
	slices.Sort(g.GPUs)
	if !g.Known {
		g.GPUs = nil
	}
	return g, true
}

// parseIndexList reads "0-2,5" as Slurm's bit_fmt writes it: rising and
// without overlap.
func parseIndexList(s string) ([]int, bool) {
	var out []int
	next := 0
	for _, item := range strings.Split(s, ",") {
		a, b, isRange := strings.Cut(item, "-")
		if !isRange {
			b = a
		}
		lo, err1 := strconv.ParseUint(a, 10, 16)
		hi, err2 := strconv.ParseUint(b, 10, 16)
		if err1 != nil || err2 != nil || int(lo) < next || hi < lo || hi >= maxGPUs {
			return nil, false
		}
		for i := int(lo); i <= int(hi); i++ {
			out = append(out, i)
		}
		next = int(hi) + 1
	}
	return out, true
}

// ListPid is one line of `scontrol listpids`: a process of a job step on the
// node the command ran on.
type ListPid struct {
	PID   int
	JobID uint32
	Step  string
	Ref   Ref
}

// idleNode is what scontrol listpids prints instead of its table on a node
// without job steps.
const idleNode = "No job steps exist on this node."

// ReadListPids reads saved `scontrol listpids` output of one node: its table,
// or idleNode alone. A line that cannot be read is returned in rejected, and
// so is every line of a PID that is listed under two jobs.
func ReadListPids(r io.Reader, src int) (out []ListPid, rejected []int, err error) {
	sc := lineScanner(r, maxSacctLine)
	n, header, idle := 0, false, false
	jobOf := map[int]uint32{}
	twice := map[int]bool{}
	for sc.Scan() {
		n++
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if !header {
			if strings.Join(f, " ") == idleNode {
				idle = true
				continue
			}
			if idle {
				return nil, nil, fmt.Errorf("line %d: more follows %q", n, idleNode)
			}
			if strings.Join(f, " ") != "PID JOBID STEPID LOCALID GLOBALID" {
				return nil, nil, fmt.Errorf("line %d: expected the header of scontrol listpids", n)
			}
			header = true
			continue
		}
		if len(f) != 5 || tooLong(f[2]) || !utf8.ValidString(f[2]) {
			rejected = append(rejected, n)
			continue
		}
		job, err2 := strconv.ParseUint(f[1], 10, 32)
		// With Contain in PrologFlags the extern step has a task without a
		// process, printed as PID -1. It names nobody.
		if f[0] == "-1" && f[2] == "extern" && err2 == nil && job != 0 {
			continue
		}
		pid, err1 := strconv.ParseUint(f[0], 10, 31)
		if err1 != nil || err2 != nil || pid == 0 || job == 0 {
			rejected = append(rejected, n)
			continue
		}
		if len(out) >= maxRecords {
			return nil, nil, fmt.Errorf("line %d: more than %d records", n, maxRecords)
		}
		p := ListPid{PID: int(pid), JobID: uint32(job), Step: f[2], Ref: Ref{src, n}}
		if old, ok := jobOf[p.PID]; ok && old != p.JobID {
			twice[p.PID] = true
		}
		jobOf[p.PID] = p.JobID
		out = append(out, p)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, scanErr(err, n)
	}
	if !header && !idle {
		return nil, nil, errors.New("no header line")
	}
	out = slices.DeleteFunc(out, func(p ListPid) bool {
		if !twice[p.PID] {
			return false
		}
		rejected = append(rejected, p.Ref.Line)
		return true
	})
	slices.Sort(rejected)
	return out, rejected, nil
}

// scontrolData is what the two optional scontrol inputs hold.
type scontrolData struct {
	given    bool
	jobs     []ScontrolJob
	pids     map[string][]ListPid // by node
	rejected int                  // records and lines that could not be read
	at       []string             // a few of them
	problem  string               // a file that could not be read
	cluster  string
	mixed    bool // jobs of two clusters: none of them is used
}

func (d *Dataset) reject(src int, lines []int) {
	d.scontrol.rejected += len(lines)
	for _, l := range lines {
		if len(d.scontrol.at) < 5 {
			d.scontrol.at = append(d.scontrol.at, d.RefString(Ref{src, l}))
		}
	}
}

func (d *Dataset) scontrolFailed(path string, err error) error {
	if d.scontrol.problem == "" {
		d.scontrol.problem = SafeText(filepath.Base(path)) + ": " + err.Error()
	}
	return fmt.Errorf("%s: %w", SafeText(path), err)
}

// AddScontrolJobs parses `scontrol -d show job --json` text that is in memory.
func (d *Dataset) AddScontrolJobs(label, text string, loc *time.Location) error {
	d.scontrol.given = true
	return d.readScontrolJobs(label, strings.NewReader(text), loc)
}

// LoadScontrolJobs reads saved `scontrol -d show job --json` output.
func (d *Dataset) LoadScontrolJobs(path string, loc *time.Location) error {
	d.scontrol.given = true
	f, err := openLimited(path)
	if err != nil {
		return d.scontrolFailed(path, err)
	}
	defer f.Close()
	return d.readScontrolJobs(path, f, loc)
}

func (d *Dataset) readScontrolJobs(path string, r io.Reader, loc *time.Location) error {
	src := d.source(path)
	jobs, rejected, err := ReadScontrolJobs(r, src, loc)
	if errors.Is(err, errMixedClusters) {
		// Refused as a whole, with what other files said.
		d.scontrol.mixed, d.scontrol.jobs, d.scontrol.problem = true, nil, errMixedClusters.Error()
		if why := d.scontrolAgainstSacct(src); why != nil {
			return why
		}
	}
	if err != nil {
		return d.scontrolFailed(path, err)
	}
	// Job numbers of two clusters collide, and nothing says which cluster
	// the telemetry and sacct are about.
	for _, j := range jobs {
		if j.Cluster == "" {
			continue
		}
		if d.scontrol.cluster == "" {
			d.scontrol.cluster = j.Cluster
		}
		d.scontrol.mixed = d.scontrol.mixed || j.Cluster != d.scontrol.cluster
	}
	d.scontrol.jobs = append(d.scontrol.jobs, jobs...)
	if d.scontrol.mixed {
		d.scontrol.jobs, d.scontrol.problem = nil, errMixedClusters.Error()
	}
	d.reject(src, rejected)
	if d.cluster == "" {
		d.cluster = d.scontrol.cluster
	}
	return d.scontrolAgainstSacct(src)
}

// scontrolAgainstSacct refuses the sacct files when scontrol reports another
// cluster than the one they name.
func (d *Dataset) scontrolAgainstSacct(src int) error {
	other := d.scontrol.cluster != "" && d.scontrol.cluster != d.cluster
	if !d.named || d.refused != nil || (!other && !d.scontrol.mixed) {
		return nil
	}
	why := errScontrolClusters
	if other {
		why = twoClusters(d.cluster, d.scontrol.cluster)
	}
	d.refuseSacct(why)
	d.scontrol.jobs, d.scontrol.problem = nil, why.Error()
	d.fail(d.Sources[src], []Layer{Scheduler}, why)
	return why
}

// AddListPids parses `scontrol listpids` text of one node.
func (d *Dataset) AddListPids(node, label, text string) error {
	d.scontrol.given = true
	return d.readListPids(node, label, strings.NewReader(text))
}

// LoadListPids reads saved `scontrol listpids` output of the named node.
func (d *Dataset) LoadListPids(node, path string) error {
	d.scontrol.given = true
	f, err := openLimited(path)
	if err != nil {
		return d.scontrolFailed(path, err)
	}
	defer f.Close()
	return d.readListPids(node, path, f)
}

func (d *Dataset) readListPids(node, path string, r io.Reader) error {
	src := d.source(path)
	pids, rejected, err := ReadListPids(r, src)
	if err != nil {
		return d.scontrolFailed(path, err)
	}
	if d.scontrol.pids == nil {
		d.scontrol.pids = map[string][]ListPid{}
	}
	d.scontrol.pids[node] = append(d.scontrol.pids[node], pids...)
	d.reject(src, rejected)
	return nil
}

// shareIndices reads the GPUs from the details of a shard or MPS entry:
// "IDX:0-1", or what each GPU of the node gives in their order, "2/4,0/4".
func shareIndices(in string) []int {
	if len(in) >= maxIdxText {
		return nil
	}
	if idx, ok := strings.CutPrefix(in, "IDX:"); ok {
		list, ok := parseIndexList(idx)
		if !ok {
			return nil
		}
		return list
	}
	var out []int
	for i, part := range strings.Split(in, ",") {
		used, _, ok := strings.Cut(part, "/")
		if c, err := strconv.Atoi(used); ok && err == nil && c > 0 {
			out = append(out, i)
		}
	}
	return out
}
