// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package records

import (
	"bytes"
	"encoding/hex"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// PSCommand saves what PS reads. It asks for no name and no command line.
// cgroup is a column of procps-ng ps: https://man7.org/linux/man-pages/man1/ps.1.html
const PSCommand = "TZ=UTC0 LC_ALL=C ps -e -ww -o pid=,ppid=,uid=,lstart=,cgroup="

const reasonNoJob = "processes whose Slurm job cannot be told"

// PS reads the output of PSCommand on one node: the processes that ran then,
// with their start and the Slurm job of their cgroup. pids is saved
// `scontrol listpids` output of the same node and moment, or nil.
//
// Anything after the cgroup column is dropped unread.
func PS(node string, r, pids io.Reader) ([]events.Event, Stats, error) {
	var st Stats
	jobOf := map[int]uint32{}
	if pids != nil {
		data, err := readWhole(pids, maxDocumentBytes)
		if err != nil {
			return nil, st, err
		}
		// A row with all five fields has whole ids, line break or not: two
		// columns that are not read follow them.
		list, rejected, err := correlate.ReadListPids(bytes.NewReader(data), 0)
		if err != nil {
			return nil, st, err
		}
		for range rejected {
			st.notJudged("scontrol listpids " + reasonBadLine)
		}
		for _, p := range list {
			jobOf[p.PID] = p.JobID
		}
	}
	var out []events.Event
	at := map[int]int{} // index in out, -1 for a PID listed twice
	err := eachLine(r, &st, func(_ int, line []byte) error {
		f := strings.Fields(string(line))
		if len(f) == 0 {
			return nil
		}
		if len(f) < 9 {
			st.notJudged("ps " + reasonBadLine)
			return nil
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		uid, err3 := strconv.Atoi(f[2])
		start, err4 := time.Parse("Mon Jan 2 15:04:05 2006", strings.Join(f[3:8], " "))
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil || pid <= 0 || ppid < 0 || uid < 0 {
			st.notJudged("ps " + reasonBadLine)
			return nil
		}
		if i, ok := at[pid]; ok {
			if i >= 0 {
				out[i].Proc = nil
				at[pid] = -1
			}
			st.notJudged("PIDs listed twice were left out")
			return nil
		}
		e := events.Event{Kind: events.KindProc, Source: "proc", Time: start, Node: text(node),
			Proc: &events.Proc{PID: pid, PPID: ppid, UID: &uid}}
		// A cgroup name may hold a space; then the column cannot be read.
		cg := ""
		if len(f) == 9 || len(f) == 10 && f[9] == "(deleted)" { // a removed cgroup
			cg = f[8]
		}
		job := ""
		switch {
		case cg == "":
			st.notJudged("processes whose cgroup column cannot be read")
		case strings.HasPrefix(cg, "0::"): // cgroup v2: one path
			if job = telemetry.ParseSlurmCgroup(cg); job == "" {
				e.Proc.Cgroup = "host"
				// Only a kubelet's own path is cut: elsewhere the first
				// container may hold a whole nested cluster.
				pod := cg
				if kubeletCgroup(cg) {
					pod = upToContainer(cg)
				}
				switch uid, _ := telemetry.ParseCgroup(pod); {
				case kubeletCgroup(cg) && uid == "" && staticPod.MatchString(pod):
					e.Proc.Cgroup = "kubepods"
					st.note("processes of static pods, whose cgroup holds no pod uid, have no podUid")
				case uid == "":
				case kubeletCgroup(cg):
					e.Proc.Cgroup, e.PodUID = "kubepods", uid
				case !strings.HasPrefix(cg, "0::/user.slice/"):
					e.Proc.Cgroup = ""
					st.notJudged("processes in a pod cgroup that is not where the kubelet makes them")
				}
			}
		case !strings.Contains(cg, ","): // cgroup v1, one hierarchy
			job = telemetry.ParseSlurmCgroup(cg)
		default:
			// ps joins the hierarchies of cgroup v1 with commas, and a path
			// a user made can hold one, so the list cannot be split safely.
			if strings.Contains(cg, "kubepods") {
				st.note("pods on cgroup v1 have no cgroup value")
			}
			// slurmd has slurm in its own path, so only a job's counts.
			if _, named := jobOf[pid]; !named && slurmV1Job.MatchString(cg) {
				st.notJudged("processes of a cgroup v1 list, which is not read, that no scontrol listpids line names")
			}
		}
		if n, ok := jobOf[pid]; ok {
			listed := strconv.FormatUint(uint64(n), 10)
			if job != "" && job != listed {
				st.notJudged("processes whose cgroup and listpids name different jobs")
				job = ""
			} else {
				// Slurm without cgroup tracking looks like this, and so
				// does a PID that was reused between the two files.
				if job == "" && strings.HasPrefix(cg, "0::") {
					st.notJudged("processes that listpids gives a job and whose cgroup is not a Slurm one")
				}
				job = listed
			}
		}
		if job != "" {
			e.Proc.Cgroup = "slurm"
			// From Slurm 26.05 the directory may be named by a SLUID, which
			// is not the job id sacct prints.
			if strings.HasPrefix(job, "s") {
				st.notJudged(reasonNoJob)
			} else {
				e.JobID = "slurm:" + job
			}
		}
		at[pid] = len(out)
		var err error
		out, err = add(out, e, &st)
		return err
	})
	if err != nil {
		return nil, st, err
	}
	kept := out[:0]
	for _, e := range out {
		if e.Proc != nil {
			kept = append(kept, e)
		}
	}
	return kept, st, nil
}

// A static pod is named by 32 hex digits, not by a uid.
var (
	staticPod      = regexp.MustCompile(`pod[0-9a-f]{32}(?:\.slice)?(?:/|$)`)
	containerScope = regexp.MustCompile(`[-/][0-9a-f]{64}(?:\.scope)?(?:/|$)`)
)

// upToContainer cuts a cgroup path after its container. What is below is made
// from inside the container and can be named like another pod.
func upToContainer(cg string) string {
	if m := containerScope.FindStringIndex(cg); m != nil {
		return cg[:m[1]]
	}
	return cg
}

// This filter goes away once telemetry.ParseCgroup refuses nested names.
var slurmV1Job = regexp.MustCompile(`:/slurm(?:_[^/,]+)?/uid_[0-9]+/job_[0-9]+`)

// kubeletCgroup says whether a cgroup v2 path starts where only root makes
// cgroups. A user can make a directory named like a pod's further down.
func kubeletCgroup(cg string) bool {
	if strings.HasPrefix(cg, "0::/kubepods") || strings.HasPrefix(cg, "0::/kubelet") {
		return true
	}
	// With --cgroup-root the systemd driver names the slices after it. Only
	// root makes a slice at the top; those of users are under user.slice.
	seg := strings.Split(strings.TrimPrefix(cg, "0::/"), "/")
	if len(seg) < 2 {
		return false
	}
	root, ok := strings.CutSuffix(seg[0], ".slice")
	return ok && root != "user" && !strings.HasPrefix(root, "user-") && seg[1] == root+"-kubepods.slice"
}

// An auditd record of the system call. Only SYSCALL records are read: EXECVE
// and PROCTITLE records hold the command line.
// https://github.com/linux-audit/audit-documentation/wiki/SPEC-Writing-Good-Events
var auditSyscall = regexp.MustCompile(`^(?:node=[^ ]+ )?type=SYSCALL msg=audit\(([0-9]{1,11})\.([0-9]{3}):[0-9]+\): (.*)$`)

// The numbers of execve and execveat, by the arch field.
// https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl
// https://github.com/torvalds/linux/blob/master/scripts/syscall.tbl
var execCalls = map[string]map[string]bool{
	// The last two are the x32 calls, 520 and 545 with the x32 bit 0x40000000.
	"c000003e": {"59": true, "322": true, "1073742344": true, "1073742369": true}, // x86_64
	"c00000b7": {"221": true, "281": true},                                        // aarch64
	"40000003": {"11": true, "358": true},                                         // i386
}

// Auditd reads an audit log of one node and returns a process start for every
// execve that succeeded. It needs an audit rule for execve. The log does not
// say which job a process belongs to.
func Auditd(node string, logs []io.Reader) ([]events.Event, Stats, error) {
	var st Stats
	var out []events.Event
	dup := repeats{}
	for _, r := range logs {
		err := eachLine(r, &st, func(_ int, line []byte) error {
			// With name_format set, a record starts with its node.
			rest, name := line, ""
			if after, ok := bytes.CutPrefix(line, []byte("node=")); ok {
				n, tail, _ := bytes.Cut(after, []byte(" "))
				rest, name = tail, string(n)
			}
			if bytes.HasPrefix(rest, []byte("type=")) && !bytes.HasPrefix(rest, []byte("type=SYSCALL ")) {
				return nil // another record, whatever words are inside it
			}
			m := auditSyscall.FindSubmatch(line)
			if m == nil {
				if bytes.Contains(line, []byte("SYSCALL")) || bytes.Contains(line, []byte("syscall=")) {
					st.notJudged("system call records whose header cannot be read")
				}
				return nil
			}
			// The line holds the time and the serial number of the record.
			if dup.seen(line, &st) {
				return nil
			}
			if name != "" && name != node {
				st.notJudged("audit records of another node than --node")
				return nil
			}
			// The enriched format adds more fields after a 0x1d byte.
			body, _, _ := strings.Cut(string(m[3]), "\x1d")
			f := map[string]string{}
			for _, kv := range strings.Fields(body) {
				k, v, ok := strings.Cut(kv, "=")
				if _, dup := f[k]; ok && !dup {
					f[k] = v
				}
			}
			calls, known := execCalls[f["arch"]]
			if !known {
				st.notJudged("system call records of an architecture that is not known")
				return nil
			}
			if f["syscall"] == "" || calls[f["syscall"]] && f["success"] == "" {
				st.notJudged("audit " + reasonBadLine)
				return nil
			}
			if !calls[f["syscall"]] || f["success"] != "yes" {
				return nil
			}
			sec, _ := strconv.ParseInt(string(m[1]), 10, 64)
			ms, _ := strconv.Atoi(string(m[2]))
			pid, err1 := strconv.Atoi(f["pid"])
			ppid, err2 := strconv.Atoi(f["ppid"])
			uid, err3 := strconv.Atoi(f["uid"])
			if err1 != nil || err2 != nil || err3 != nil || pid <= 0 || ppid < 0 || uid < 0 || int64(uid) > math.MaxUint32 {
				st.notJudged("audit " + reasonBadLine)
				return nil
			}
			p := &events.Proc{PID: pid, PPID: ppid, UID: &uid}
			if exe, ok := auditString(f["exe"]); ok {
				p.Binary = text(exe)
			} else {
				st.notJudged("process starts whose program path cannot be read")
			}
			var err error
			out, err = add(out, events.Event{Kind: events.KindProc, Source: "auditd", Time: time.Unix(sec, int64(ms)*1e6).UTC(), Node: text(node), Proc: p}, &st)
			return err
		})
		if err != nil {
			return nil, st, err
		}
	}
	return out, st, nil
}

// auditString reads a value the kernel writes as "text", or in hex when it
// holds a space, a quote or a control character.
func auditString(v string) (string, bool) {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	} else {
		b, err := hex.DecodeString(v)
		if err != nil || len(b) == 0 {
			return "", false
		}
		v = string(b)
	}
	return v, v != "" && len(v) <= 4096 && utf8.ValidString(v)
}
