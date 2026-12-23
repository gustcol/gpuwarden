// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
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
// from the Slurm source (src/scontrol/info_job.c and
// src/stepmgr/gres_stepmgr.c), see docs/CORRELATE.md. They have not met the
// output of a live cluster.
//
// scontrol prints a job name, a command, a comment and paths as the user gave
// them, line breaks included. So a record is used only when it has the shape
// scontrol writes; anything else is counted and left out, never repaired.

const (
	maxScontrolRecords = 1_000_000
	// Slurm formats the index list of one node into 128 bytes and cuts what
	// does not fit, so a list this long may have lost its end.
	maxIdxText = 126
	maxGPUs    = 1024 // GPUs (or MIG instances) one node may list
)

// ScontrolGres is what one job holds on one node.
type ScontrolGres struct {
	GPUs    []int // Slurm GRES indices of the whole GPUs, sorted
	Known   bool  // GPUs is the complete list; an empty one means no GPU
	Shared  bool  // the job holds shards or MPS, so a GPU has other users
	MIGType bool  // a GPU type is a MIG profile name
}

// ScontrolJob is one record of `scontrol show job -d`.
type ScontrolJob struct {
	RawID     uint32 // JobId, the number in a job_<id> cgroup
	ID        string // the JobID sacct prints: 12, 10_3 or 12+1
	SLUID     string // names the job cgroup from Slurm 26.05 on, may be empty
	User      string
	Account   string
	State     string
	Start     time.Time // zero while the job has not started
	End       time.Time // of a running job this is the time limit, not an end
	Suspended bool      // the job is or was suspended
	Nodes     []string  // NodeList
	Alloc     map[string]ScontrolGres
	Ref       Ref
}

var (
	scontrolHead = regexp.MustCompile(`^JobId=([0-9]{1,10}) (?:ArrayJobId=([0-9]{1,10}) ArrayTaskId=(\S+) (?:ArrayTaskThrottle=[0-9]+ )?|HetJobId=([0-9]{1,10}) HetJobOffset=([0-9]{1,6}) )?JobName=`)
	scontrolNode = regexp.MustCompile(`^Nodes=(\S+) CPU_IDs=\S* Mem=[0-9]+ GRES=(\S*)$`)
	sluidRe      = regexp.MustCompile(`^s[0-9A-HJKMNP-TV-Z]{13}$`)
	migTypeRe    = regexp.MustCompile(`[0-9]+g\.[0-9]+gb`)
	userIDRe     = regexp.MustCompile(`^UserId=(.*?)\([0-9]+\) GroupId=`)
)

// trustedKeys start the lines the reader takes values from. Each may appear
// once in a record ("Nodes=" once per group of nodes), before the first line
// that holds text of the user. The number is the order scontrol writes them.
var trustedKeys = []struct {
	prefix string
	order  int
}{
	{"SLUID=", 1}, {"UserId=", 2}, {"Priority=", 3}, {"JobState=", 4}, {"StartTime=", 5},
	{"SuspendTime=", 6}, {"NodeList=", 7}, {"JOB_GRES=", 8}, {"Nodes=", 9},
}

// ReadScontrolJobs reads saved `scontrol show job -d` output (all jobs, not
// the one line form of -o). Times are read in loc. A record that does not
// have the expected shape is left out and the line it starts on is returned
// in rejected, and so are both of two records with one JobId.
func ReadScontrolJobs(r io.Reader, src int, loc *time.Location) (jobs []ScontrolJob, rejected []int, err error) {
	if loc == nil {
		loc = time.UTC
	}
	sc := lineScanner(r, maxLineBytes)
	var rec []string
	start, n, records, nodes := 0, 0, 0, 0
	sawJob, noJobs := false, false
	flush := func() error {
		if len(rec) == 0 {
			return nil
		}
		if records++; records > maxScontrolRecords {
			return fmt.Errorf("line %d: more than %d records", start, maxScontrolRecords)
		}
		j, ok := parseScontrolJob(rec, loc)
		rec = rec[:0]
		if !ok {
			rejected = append(rejected, start)
			return nil
		}
		if nodes += len(j.Nodes); nodes > maxTotalNodes {
			return fmt.Errorf("line %d: more than %d node entries in the file", start, maxTotalNodes)
		}
		j.Ref = Ref{src, start}
		jobs = append(jobs, j)
		return nil
	}
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case strings.TrimSpace(line) == "":
			if err := flush(); err != nil {
				return nil, nil, err
			}
		case strings.HasPrefix(line, "JobId="):
			if err := flush(); err != nil {
				return nil, nil, err
			}
			sawJob, start = true, n
			rec = append(rec, line)
		case len(rec) == 0:
			if line == "No jobs in the system" {
				noJobs = true
				continue
			}
			// Text outside a record: what is left of a value with a line break.
			rejected = append(rejected, n)
		default:
			rec = append(rec, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, scanErr(err, n)
	}
	if err := flush(); err != nil {
		return nil, nil, err
	}
	if !sawJob && !noJobs {
		return nil, nil, errors.New("no job record (expected the output of scontrol show job -d)")
	}
	// scontrol lists a job once. A second record with the same id is one
	// that somebody wrote into a name or a comment, or the other one is.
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

func parseScontrolJob(lines []string, loc *time.Location) (j ScontrolJob, ok bool) {
	for _, l := range lines {
		if !utf8.ValidString(l) {
			return j, false
		}
	}
	m := scontrolHead.FindStringSubmatch(lines[0])
	if m == nil || len(lines) < 2 {
		return j, false
	}
	raw, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil || raw == 0 {
		return j, false
	}
	j.RawID, j.ID, j.Alloc = uint32(raw), m[1], map[string]ScontrolGres{}
	switch {
	case m[2] != "":
		// A pending array prints a task list here; it holds nothing yet.
		j.ID = m[2] + "_" + m[3]
	case m[4] != "":
		j.ID = m[4] + "+" + m[5]
	}
	// The name may hold anything, so the next line has to be one that
	// scontrol writes after it.
	second := strings.TrimLeft(lines[1], " ")
	if !strings.HasPrefix(second, "SLUID=") && !strings.HasPrefix(second, "HetJobIdSet=") && !strings.HasPrefix(second, "UserId=") {
		return j, false
	}
	seen := map[string]bool{}
	order, free := 0, false
	var nodeLines []string
	for _, l := range lines[1:] {
		if !strings.HasPrefix(l, "   ") {
			return j, false // every line after the first is indented
		}
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "Command=") || strings.HasPrefix(l, "SubmitLine=") || strings.HasPrefix(l, "WorkDir=") {
			free = true
			continue
		}
		for _, k := range trustedKeys {
			if !strings.HasPrefix(l, k.prefix) {
				continue
			}
			again := k.prefix == "Nodes=" && order == k.order
			if free || (!again && (seen[k.prefix] || k.order <= order)) {
				return j, false
			}
			seen[k.prefix], order = true, k.order
			val := l[len(k.prefix):]
			switch k.prefix {
			case "SLUID=":
				if !sluidRe.MatchString(val) {
					return j, false
				}
				j.SLUID = val
			case "UserId=":
				u := userIDRe.FindStringSubmatch(l)
				if u == nil {
					return j, false
				}
				j.User = u[1]
			case "Priority=":
				_, rest, found := strings.Cut(l, " Account=")
				if !found {
					return j, false
				}
				j.Account, _, _ = strings.Cut(rest, " QOS=")
				if j.Account == "(null)" {
					j.Account = ""
				}
			case "JobState=":
				j.State, _, _ = strings.Cut(val, " ")
			case "StartTime=":
				f := strings.Fields(l)
				if len(f) < 2 || !strings.HasPrefix(f[1], "EndTime=") {
					return j, false
				}
				var err1, err2 error
				j.Start, _, err1 = parseSacctTime(strings.TrimPrefix(f[0], "StartTime="), loc)
				j.End, _, err2 = parseSacctTime(strings.TrimPrefix(f[1], "EndTime="), loc)
				if err1 != nil || err2 != nil {
					return j, false
				}
			case "SuspendTime=":
				f := strings.Fields(l)
				j.Suspended = len(f) < 2 || f[0] != "SuspendTime=None" || f[1] != "SecsPreSuspend=0"
			case "NodeList=":
				list, _, _ := strings.Cut(val, " ") // " SchedNodeList=" may follow
				if list != "" && list != "(null)" {
					if j.Nodes, err = expandNodes(list); err != nil {
						return j, false
					}
				}
			case "Nodes=":
				nodeLines = append(nodeLines, l)
			}
		}
	}
	for _, need := range []string{"UserId=", "Priority=", "JobState=", "StartTime=", "NodeList="} {
		if !seen[need] {
			return j, false
		}
	}
	if tooLong(j.User, j.Account, j.State, j.ID) {
		return j, false
	}
	for _, l := range nodeLines {
		m := scontrolNode.FindStringSubmatch(l)
		if m == nil {
			return j, false
		}
		names, err := expandNodes(m[1])
		if err != nil {
			return j, false
		}
		g, ok := parseNodeGres(m[2])
		if !ok {
			return j, false
		}
		for _, name := range names {
			if _, twice := j.Alloc[name]; twice || !slices.Contains(j.Nodes, name) {
				return j, false
			}
			j.Alloc[name] = g
		}
	}
	return j, true
}

// parseNodeGres reads the GRES value of one "Nodes=" line, for example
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

// ReadListPids reads saved `scontrol listpids` output of one node. A line
// that cannot be read is returned in rejected, and so is every line of a PID
// that is listed under two jobs.
func ReadListPids(r io.Reader, src int) (out []ListPid, rejected []int, err error) {
	sc := lineScanner(r, maxSacctLine)
	n, header := 0, false
	jobOf := map[int]uint32{}
	twice := map[int]bool{}
	for sc.Scan() {
		n++
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if !header {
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
		pid, err1 := strconv.ParseUint(f[0], 10, 31)
		job, err2 := strconv.ParseUint(f[1], 10, 32)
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
	if !header {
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

// AddScontrolJobs parses `scontrol show job -d` text that is in memory.
func (d *Dataset) AddScontrolJobs(label, text string, loc *time.Location) error {
	d.scontrol.given = true
	return d.readScontrolJobs(label, strings.NewReader(text), loc)
}

// LoadScontrolJobs reads saved `scontrol show job -d` output.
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
	if err != nil {
		return d.scontrolFailed(path, err)
	}
	d.scontrol.jobs = append(d.scontrol.jobs, jobs...)
	d.reject(src, rejected)
	return nil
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
