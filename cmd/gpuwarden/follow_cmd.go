// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/findingmetrics"
	"github.com/gustcol/gpuwarden/pkg/follow"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
)

const followUsage = `usage: gpuwarden correlate --follow --telemetry <agent.jsonl>... [--state <file>] [--ocsf <file>]
                           [--metrics <file> [--metrics-namespaces]] [--window 2h] [--interval 1m] [--lateness 2m]
                           [--max-records 1500000] [--forget-after 24h] [--resend-after 1h] [--skew 30s] [--min-rounds 3] [--host-allow /path,name]
                           [--platform-namespaces a,b]

Reads the telemetry files of gpuwarden agent as they grow and runs XLR-001 (GPU
use without an allocation) over the last --window, every --interval, until it is
stopped. Kubernetes only. All other rules and inputs are for a run without
--follow (docs/CORRELATE.md#follow-mode).

  --state     file that keeps the open findings over a restart. Without it, a
              restart reports them as new.
  --ocsf      file that is replaced after each change with the open findings and
              what was not judged, for gpuwarden send.
  --metrics   file that is rewritten after each tick.
  --forget-after  how long a node that sends nothing keeps the input
              incomplete. After it the node is forgotten, and counted.
  --resend-after  how often --ocsf is rewritten when nothing but times and
              counts have changed.
  --lateness  how long after a record one of the same node may still arrive.`

type stretch struct{ from, to *string }

// stretchFlags are --from and --to of a batch run.
func stretchFlags(fs *flag.FlagSet) stretch {
	return stretch{fs.String("from", "", ""), fs.String("to", "", "")}
}

// times reads them. others is how many inputs other than telemetry were given.
func (s stretch) times(others int) (from, to time.Time, err error) {
	if *s.from == "" && *s.to == "" {
		return from, to, nil
	}
	if others > 0 {
		return from, to, errors.New("--from and --to need --telemetry alone: they do not cut other inputs")
	}
	for _, v := range []struct {
		text string
		t    *time.Time
	}{{*s.from, &from}, {*s.to, &to}} {
		if v.text == "" {
			continue
		}
		if *v.t, err = time.Parse(time.RFC3339, v.text); err != nil {
			return from, to, errors.New("--from and --to are RFC 3339 times, such as 2026-03-01T10:00:00Z")
		}
	}
	return from, to, nil
}

// wantsFollow reports --follow among the arguments.
func wantsFollow(args []string) bool {
	for _, a := range args {
		if a == "--" {
			break
		}
		if name, value, set := strings.Cut(a, "="); (name == "--follow" || name == "-follow") && (!set || value == "true") {
			return true
		}
	}
	return false
}

// How much of a telemetry file is read at once, and how much of its start
// tells it from another file.
const (
	followChunk = 1 << 20
	followHead  = 256
)

type tail struct {
	path   string
	f      *os.File
	offset int64
	head   string // of the first followHead bytes read
	last   string // of the followHead bytes before offset
}

// filePos is where a file was read to, kept in the state file.
type filePos struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	Head   string `json:"head"`
	Last   string `json:"last"`
}

type followState struct {
	Follower json.RawMessage `json:"follower"`
	Files    []filePos       `json:"files"`
}

// maxStateBytes is far more than 10000 open findings take.
const maxStateBytes = 256 << 20

type followRun struct {
	f          *follow.Follower
	tails      []*tail
	resume     map[string]filePos
	cfg        correlate.Config
	state      string
	ocsf       string
	metrics    string
	nsMetr     bool
	written    string // what the OCSF file of the last write said
	wrote      time.Time
	resend     time.Duration
	said       string // the gaps last printed
	out        io.Writer
	errOut     io.Writer
	maxRecords int
	memory     int64 // the memory limit of the container, or 0
	warned     time.Time
}

// sumAt is the hash of up to followHead bytes of f from at.
func sumAt(f *os.File, at, offset int64) string {
	buf := make([]byte, min(offset-at, followHead))
	n, _ := f.ReadAt(buf, at)
	sum := sha256.Sum256(buf[:n])
	return hex.EncodeToString(sum[:])
}

func headOf(f *os.File, offset int64) string { return sumAt(f, 0, offset) }

func lastOf(f *os.File, offset int64) string { return sumAt(f, max(0, offset-followHead), offset) }

// same reports that f holds what was read, up to offset: its start and what is
// before offset are the same.
func same(f *os.File, offset int64, head, last string) bool {
	fi, err := f.Stat()
	return err == nil && fi.Size() >= offset && headOf(f, offset) == head && lastOf(f, offset) == last
}

func pathError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// read feeds what was added to file i.
func (r *followRun) read(i int, now time.Time) {
	t := r.tails[i]
	// An open file is read to its end first, also when it has been renamed.
	err := r.drain(i, now)
	if err == nil {
		var at fs.FileInfo
		// Stat before Open: opening a pipe would wait for a writer.
		if at, err = os.Stat(t.path); err == nil && !at.Mode().IsRegular() {
			err = errors.New("it is not a regular file")
		}
		if err == nil && t.f != nil {
			if open, serr := t.f.Stat(); serr != nil || !os.SameFile(at, open) {
				var next *os.File
				if next, err = os.Open(t.path); err == nil {
					t.f.Close()
					// A copy that took the file's place, as rsync leaves one, is
					// read on from where the reading was.
					if t.offset > 0 && same(next, t.offset, t.head, t.last) {
						t.f = next
						err = r.drain(i, now)
					} else {
						next.Close()
						t.f, t.offset = nil, 0
						r.f.Reopened(i, now)
					}
				}
			}
		}
		if err == nil && t.f == nil {
			if t.f, err = os.Open(t.path); err == nil {
				t.offset, t.head = 0, ""
				if p, ok := r.resume[t.path]; ok && p.Offset > 0 {
					delete(r.resume, t.path)
					if !same(t.f, p.Offset, p.Head, p.Last) {
						r.f.Truncated(i, now)
					}
				}
				err = r.drain(i, now)
			}
		}
	}
	if err != nil {
		r.f.Down(i, pathError(err))
		return
	}
	r.f.Down(i, "")
}

func (r *followRun) drain(i int, now time.Time) error {
	t := r.tails[i]
	if t.f == nil {
		return nil
	}
	fi, err := t.f.Stat()
	if err != nil {
		return err
	}
	if t.offset > 0 && !same(t.f, t.offset, t.head, t.last) {
		r.f.Truncated(i, now)
		t.offset = 0
	}
	// Up to the size seen now, so that a fast writer does not hold the tick.
	buf := make([]byte, followChunk)
	for t.offset < fi.Size() {
		n, err := t.f.ReadAt(buf[:min(int64(len(buf)), fi.Size()-t.offset)], t.offset)
		if n > 0 {
			r.f.Feed(i, buf[:n], now)
			t.offset += int64(n)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if n == 0 {
			break
		}
	}
	t.head, t.last = headOf(t.f, t.offset), lastOf(t.f, t.offset)
	return nil
}

// tick reads the files, judges and writes. A write that fails is said and tried
// again at the next tick: the metrics then grow old, which the alerts see.
func (r *followRun) tick(now time.Time) {
	now = r.f.Clock(now)
	// The first tick reads long files, and the agents keep writing: a line is
	// taken at the time it is read, or it would be dated after now.
	began := time.Now()
	for i := range r.tails {
		r.read(i, now.Add(time.Since(began)))
	}
	now = now.Add(time.Since(began))
	res := r.f.Tick(now)
	for _, c := range res.Changes {
		x := c.Finding.Entities
		who := x.Node
		if x.Pod != "" {
			who += " " + x.Namespace + "/" + x.Pod
		}
		fmt.Fprintf(r.out, "%s %s %s %s %s\n", now.UTC().Format(time.RFC3339), c.Kind, c.Finding.ID, c.Finding.Severity, correlate.SafeText(who))
	}
	for _, n := range res.Forgot {
		fmt.Fprintf(r.errOut, "note: node %s sent nothing for longer than --forget-after and is forgotten: its silence no longer counts\n", correlate.SafeText(n))
	}
	// Said when what is missing changes, and else as often as findings are sent
	// again: the counts of a loss grow with every tick.
	warning := strings.Join(res.Gaps, "; ")
	if said := moving.ReplaceAllString(warning, "$1$2"); said != r.said || said != "" && now.Sub(r.warned) >= r.resend {
		if said == "" {
			fmt.Fprintln(r.errOut, "note: the input is complete again")
		} else {
			fmt.Fprintln(r.errOut, "warning: not judged in full:", warning)
		}
		r.said, r.warned = said, now
	}

	rep := res.Report
	rep.Findings = make([]correlate.Finding, 0, len(res.Open))
	for _, o := range res.Open {
		x := o.Finding
		if !o.Checked {
			x.Notes = append(slices.Clone(x.Notes), "open, not checked at present: the input is not complete")
		}
		rep.Findings = append(rep.Findings, x)
	}
	failed := func(what string, err error) {
		if err != nil {
			fmt.Fprintf(r.errOut, "error: could not write %s: %v\n", what, err)
		}
	}
	if r.ocsf != "" {
		// Written at once when the findings or what is missing change, and
		// else at most every --resend-after, so that a target that does not
		// deduplicate is not sent an open finding every tick.
		if said := saying(res); said != r.written || now.Sub(r.wrote) >= r.resend {
			data, err := ocsf.Correlate(rep, ocsf.Run{Version: version, At: now, Only: follow.Rules}, r.declared(res.Forgotten)...)
			if err = writeOCSF(r.ocsf, data, err); err == nil {
				r.written, r.wrote = said, now
			}
			failed("the OCSF file", err)
		}
	}
	if r.metrics != "" {
		run := correlateRun(res.Dataset, rep)
		run.Command, run.Time, run.Namespaces, run.JudgedUntil = "correlate", now, r.nsMetr, res.JudgedUntil
		n := len(res.Forgotten)
		run.Forgotten = &n
		for _, h := range res.Heavy {
			t := findingmetrics.Top{Name: h.Name, Records: h.Records, Node: h.Kind == "node"}
			run.Heavy = append(run.Heavy, t)
		}
		failed("the metrics file", findingmetrics.WriteFile(r.metrics, findingmetrics.Render(run)))
	}
	if r.state != "" {
		failed("the state file", r.save())
	}
}

// moving are the times and counts of a gap. The number in a name stays.
var moving = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]+Z|(^| )[0-9]+( |,|\)|;|$)`)

// saying is what a result says, without what only moves: the open findings with
// their severity, the status of the rules and the kind of each gap.
func saying(res follow.Result) string {
	var b strings.Builder
	for _, o := range res.Open {
		x := o.Finding.Entities
		fmt.Fprintf(&b, "%q %q %q %q %q %s %t\n", o.Finding.ID, x.Node, x.Namespace, x.Pod, x.PodUID, o.Finding.Severity, o.Checked)
	}
	for _, s := range res.Report.Rules {
		fmt.Fprintln(&b, s.ID, s.Status)
	}
	for _, g := range res.Gaps {
		fmt.Fprintln(&b, moving.ReplaceAllString(g, "$1$2"))
	}
	fmt.Fprintf(&b, "%q", res.Forgotten)
	return b.String()
}

func (r *followRun) declared(forgotten []string) []ocsf.Gap {
	out := []ocsf.Gap{{Code: "note", About: "follow", Title: "follow mode judges " + strings.Join(follow.Rules, ", ") + " only",
		Detail: "The other rules are not part of follow mode. Run gpuwarden correlate without --follow for them."}}
	if len(forgotten) > 0 {
		out = append(out, ocsf.Gap{Code: "note", About: "forgotten-nodes", Title: fmt.Sprintf("%d node(s) are forgotten", len(forgotten)),
			Detail: "These nodes sent nothing for longer than --forget-after and are no longer waited for: " + strings.Join(forgotten, ", ")})
	}
	if len(r.cfg.HostAllow) > 0 {
		out = append(out, ocsf.Declared("host-allow", r.cfg.HostAllow, "these host processes may hold a GPU outside a job"))
	}
	if len(r.cfg.PlatformNamespaces) > 0 {
		out = append(out, ocsf.Declared("platform-namespaces", r.cfg.PlatformNamespaces, "XLR-001 does not take the process of a DaemonSet pod there as use without an allocation"))
	}
	return out
}

func (r *followRun) save() error {
	inner, err := r.f.State()
	if err != nil {
		return err
	}
	st := followState{Follower: inner, Files: []filePos{}}
	for _, t := range r.tails {
		if t.f != nil {
			st.Files = append(st.Files, filePos{t.path, t.offset, t.head, t.last})
		} else if p, ok := r.resume[t.path]; ok {
			st.Files = append(st.Files, p)
		}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// It names pods and nodes: CreateTemp makes it readable by its owner only.
	tmp, err := os.CreateTemp(filepath.Dir(r.state), ".gpuwarden-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // nothing to remove after the rename
	_, err = tmp.Write(data)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), r.state)
}

// restore takes the state of an earlier run. A file that is not there, or
// cannot be used, leaves an empty start, which the run then says.
func (r *followRun) restore() error {
	f, err := os.Open(r.state)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxStateBytes {
		return errors.New("it is not a state file")
	}
	// What it holds can hide a finding, so only its owner may have written it.
	if owner, ok := fi.Sys().(*syscall.Stat_t); !ok || int(owner.Uid) != os.Getuid() || fi.Mode().Perm()&0o022 != 0 {
		return errors.New("it is not owned by the user of this run, or others can write to it")
	}
	var st followState
	dec := json.NewDecoder(f)
	if err := dec.Decode(&st); err != nil || st.Files == nil {
		return errors.New("it cannot be read")
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("it holds more than a state")
	}
	if err := r.f.Restore(st.Follower, time.Now().Add(r.cfg.Skew)); err != nil {
		return err
	}
	for _, p := range st.Files {
		r.resume[p.Path] = p
	}
	return nil
}

// newFollow reads the flags. The second result is the exit code when there is
// nothing to run.
func newFollow(args []string, out, errOut io.Writer) (*followRun, time.Duration, int) {
	fs := flag.NewFlagSet("correlate --follow", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Bool("follow", true, "")
	var telem multiFlag
	fs.Var(&telem, "telemetry", "")
	var platformNS nameList
	fs.Var(&platformNS, "platform-namespaces", "")
	d := correlate.DefaultConfig()
	state := fs.String("state", "", "")
	ocsfPath := fs.String("ocsf", "", "")
	metrics := fs.String("metrics", "", "")
	nsMetrics := fs.Bool("metrics-namespaces", false, "")
	window := fs.Duration("window", 2*time.Hour, "")
	interval := fs.Duration("interval", time.Minute, "")
	lateness := fs.Duration("lateness", 2*time.Minute, "")
	maxRecords := fs.Int("max-records", 1_500_000, "")
	skew := fs.Duration("skew", d.Skew, "")
	minRounds := fs.Int("min-rounds", d.MinRounds, "")
	hostAllow := fs.String("host-allow", "", "")
	forget := fs.Duration("forget-after", 24*time.Hour, "")
	resend := fs.Duration("resend-after", time.Hour, "")
	fail := func(a ...any) (*followRun, time.Duration, int) {
		fmt.Fprintln(errOut, append([]any{"error:"}, a...)...)
		return nil, 0, 2
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fmt.Fprintln(out, asProg(followUsage))
			return nil, 0, 0
		}
		// An input that follow mode cannot judge is refused, not left out.
		return fail(correlate.SafeText(err.Error()) + ": --follow takes only the flags of correlate --follow --help")
	}
	switch {
	case fs.NArg() > 0 || len(telem) == 0:
		return fail("--follow needs --telemetry <agent.jsonl>")
	case *window < 30*time.Minute || *window > 24*time.Hour:
		return fail("--window must be between 30m and 24h")
	case *interval < time.Second || *interval > 10*time.Minute:
		return fail("--interval must be between 1s and 10m")
	case *lateness < 0 || *lateness > *window/4:
		return fail("--lateness must be between 0 and a quarter of --window")
	case *forget < *window || *forget > 30*24*time.Hour:
		return fail("--forget-after must be at least --window and at most 720h")
	case *resend < time.Minute || *resend > 24*time.Hour:
		return fail("--resend-after must be between 1m and 24h")
	case *maxRecords < 1000 || *maxRecords > 50_000_000:
		return fail("--max-records must be between 1000 and 50000000")
	case *nsMetrics && *metrics == "":
		return fail("--metrics-namespaces needs --metrics <file>")
	}
	cfg := d
	cfg.Skew, cfg.MinRounds = *skew, *minRounds
	cfg.PlatformNamespaces, cfg.HostAllow = platformNS.list(), splitList(*hostAllow)
	if err := cfg.Validate(); err != nil {
		return fail(err)
	}
	// No file that is written may be one that is read, or written twice. A
	// file read twice would count every record twice.
	for i, p := range telem {
		if err := distinct(p, telem[:i]...); err != nil {
			return fail(err)
		}
	}
	paths := slices.Clone(telem)
	for _, p := range []string{*state, *metrics, *ocsfPath} {
		if p == "" {
			continue
		}
		if err := distinct(p, paths...); err != nil {
			return fail(err)
		}
		paths = append(paths, p)
	}
	if err := prepareOCSF(*ocsfPath); err != nil {
		return fail(err)
	}
	limit, read := followContainerMemory(cgroupMemoryMax, cgroupV1MemoryMax)
	if !read && inContainer() {
		fmt.Fprintln(errOut, "warning: the memory limit of the container cannot be read, so the limit of records is not lowered to fit it: see the size in docs/CORRELATE.md#follow-mode, or set --max-records")
	}
	if limit > 0 {
		set := false
		fs.Visit(func(f *flag.Flag) { set = set || f.Name == "max-records" })
		fit := fitRecords(limit / 3 * 4)
		if fit == 0 && !(set && *maxRecords < minFitRecords) {
			fmt.Fprintf(errOut, "error: the memory limit of the container, %d MiB, is too small to follow: give it at least 256 MiB, and for a cluster see the size in docs/CORRELATE.md#follow-mode\n", limit/3*4>>20)
			return nil, 0, 2
		}
		if fit > 0 && fit < *maxRecords {
			if set {
				fmt.Fprintf(errOut, "warning: the memory limit of the container holds about %d records, and --max-records is %d: it may be killed\n", fit, *maxRecords)
			} else {
				fmt.Fprintf(errOut, "warning: the memory limit of the container holds about %d records, so that is the limit, not %d. With more, records are dropped and the run says so\n", fit, *maxRecords)
				*maxRecords = fit
			}
		}
	}
	labels := make([]string, len(telem))
	r := &followRun{cfg: cfg, state: *state, ocsf: *ocsfPath, metrics: *metrics, nsMetr: *nsMetrics,
		resume: map[string]filePos{}, resend: *resend, maxRecords: *maxRecords, out: out, errOut: errOut}
	// limit is three quarters of it.
	r.memory = limit / 3 * 4
	for i, p := range telem {
		labels[i] = p
		r.tails = append(r.tails, &tail{path: p})
	}
	r.f = follow.New(follow.Options{Config: cfg, Window: *window, Lateness: *lateness,
		Stale: max(5*time.Minute, *lateness+3*time.Minute), MaxRecords: *maxRecords, MemoryFor: memoryFor, Forget: *forget, Jump: max(10*time.Minute, 3**interval)}, labels)
	// An agent line is rarely shorter than this.
	var size int64
	for _, p := range telem {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			size += fi.Size()
		}
	}
	r.f.Reserve(int(min(size/300, int64(*maxRecords)*2)))
	if *state != "" {
		if err := r.restore(); err != nil {
			fmt.Fprintf(errOut, "warning: --state: %v, so the open findings start empty\n", correlate.SafeText(pathError(err)))
		}
	}
	return r, *interval, 0
}

// cgroupV1MemoryMax is where a container with cgroup v1 sees its memory limit:
// https://docs.kernel.org/admin-guide/cgroup-v1/memory.html
const cgroupV1MemoryMax = "/sys/fs/cgroup/memory/memory.limit_in_bytes"

// followContainerMemory is three quarters of the memory limit of the
// container, or 0, and whether a limit file could be read. Without a limit
// cgroup v2 says max and v1 gives a huge number, which lowers nothing. A
// follower also reads v1, where the scans do not: it would be killed without a
// word. With v1 the goal of the garbage collector is set here.
func followContainerMemory(v2, v1 string) (int64, bool) {
	if _, err := os.ReadFile(v2); err == nil {
		return memoryLimit(v2), true
	}
	_, err := os.ReadFile(v1)
	n := memoryLimit(v1)
	if n > 0 && os.Getenv("GOMEMLIMIT") == "" && n < debug.SetMemoryLimit(-1) {
		debug.SetMemoryLimit(n)
	}
	return n, err == nil
}

// inContainer reports the marks that Docker, Podman and Kubernetes leave.
func inContainer() bool {
	for _, mark := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(mark); err == nil {
			return true
		}
	}
	return os.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

// minFitRecords is the least a window is of use with: about 2 hours of 30 GPUs.
const minFitRecords = 50_000

// fitRecords is how many records a container with this much memory holds. A
// record takes about 700 bytes in the window, and judging the window makes
// about as much again. At 2000 bytes a record, containers of 512 MiB to 3 GiB
// peaked under 85 percent of their limit on the loads of docs/CORRELATE.md.
// The answer is 0 when not even minFitRecords fit.
func fitRecords(memory int64) int {
	n := (memory - baseMemory) / recordMemory
	if n < minFitRecords {
		return 0
	}
	return int(n)
}

// What the follower takes at the peak: some memory for itself and for each
// record it holds.
const (
	baseMemory   = 150 << 20
	recordMemory = 2000
)

// memoryFor is the memory with which this many records fit.
func memoryFor(records int) int64 { return baseMemory + int64(records)*recordMemory }

// followMemoryGoal gives the garbage collector its goal, unless GOMEMLIMIT is
// set. With a container limit it is 85 percent of it: a goal close to what is
// held, as when a tenant makes new names all the time, keeps the collector
// busy, and a tick then takes many times as long. Without one it goes with the
// record limit, so that GOGC alone does not let the heap of a full window peak
// far over it, and a smaller goal from before stays.
func followMemoryGoal(maxRecords int, container int64) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}
	if container > 0 {
		debug.SetMemoryLimit(container / 100 * 85)
		return
	}
	if goal := max(int64(maxRecords)*1750, 256<<20); goal < debug.SetMemoryLimit(-1) {
		debug.SetMemoryLimit(goal)
	}
}

func runFollow(args []string) int {
	r, interval, code := newFollow(args, os.Stdout, os.Stderr)
	if r == nil {
		return code
	}
	// A process that runs all the time gives memory back sooner than a batch
	// run: the window is most of what it holds, and it does not change much.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(40)
	}
	followMemoryGoal(r.maxRecords, r.memory)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(r.errOut, "following %d file(s): %s every %s; other rules are not part of follow mode\n",
		len(r.tails), strings.Join(follow.Rules, ", "), interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		r.tick(time.Now())
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
		}
	}
}
