// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/rdma"
	"github.com/gustcol/gpuwarden/pkg/records"
)

const eventsUsage = `usage: gpuwarden events --from <source> --in <file>... --out <events.jsonl>
                        [--audit <audit.log>]... [--node name] [--listpids <file>]
                        [--sacct-tz UTC] [--log-year n] [--log-tz UTC] [--allow-skipped]
       gpuwarden events --from rdma --node <name> --out <rdma.jsonl>
                        [--qp <qp.json>] [--cm-id <cmid.json>] [--root /]
       gpuwarden events --from node --node <name> --out <events.jsonl> [--cadvisor <file>]...
                        [--cgroup-root /sys/fs/cgroup [--interval 60s] [--samples 2]]
                        [--ss <time>=<file>]... [--cluster-cidr list]... [--allow-skipped]

Turns saved scheduler and host output into event records (docs/events-schema.md,
"Saved records"). It reads the files it is given and contacts nothing. No
command line, environment variable or annotation is kept. Only tetragon has run
on the output of a real cluster (a small lab).

  --from  sacct          sacct output, as for correlate --sacct
          kube           kubectl get pods,jobs -A -o json. --audit adds who created them
          sshd-journal   journalctl -o json --all: accepted logins written by sshd
          sshd-log       /var/log/secure or auth.log: accepted logins, marked unverified
          ps             output of: ` + records.PSCommand + `
          auditd         audit.log with a rule for execve: process starts
          tetragon       the JSON export of Cilium Tetragon: process starts and exits
          rdma           the RDMA port counters of this node and, from saved
                         iproute2 output, the owner of each queue pair and
                         connection ID
          node           CPU use per pod and Slurm job, bytes sent per pod and
                         connections of one node (docs/CORRELATE.md#node-records).
                         Numbers, addresses and Kubernetes names only
  --in        may be repeated, except for ps. Not used with rdma and node
  --audit     Kubernetes audit log (JSON lines), with --from kube
  --node      the node a ps or auditd file was saved on or the node records are
              of, or this node for rdma, spelled as in the other inputs
  --listpids  scontrol listpids output of the same node and moment, with --from ps
  --log-year  year of the first line of an sshd-log file without a year
  --out       where to write, or - for stdout. A regular file, readable by you only (0600)
  --qp        saved output of rdma resource show qp -j
  --cm-id     saved output of rdma resource show cm_id -j
  --root      the root folder of the node, to read sys and proc below it (default /)

For --from node, give at least one of these:

  --cadvisor      saved answer of the kubelet's /metrics/cadvisor. Give two or more,
                  taken at different times
  --cgroup-root   a cgroup v2 root, read --samples times, --interval apart
  --ss            output of: ss -tniO --cgroup, as time=file, for example
                  2026-03-02T06:00:00Z=ss-0600.txt. Give two or more. In a pod
                  network namespace that is the sockets of the pod only. Connections
                  that open and close between two polls are not seen
  --cluster-cidr  address ranges inside the cluster, so that peers in them are not
                  "outside"

For --from rdma, run on the node, in the host PID namespace, one after another:

  rdma resource show qp -j > qp.json
  rdma resource show cm_id -j > cmid.json
  gpuwarden events --from rdma --node node-1 --qp qp.json --cm-id cmid.json --out rdma-0900.jsonl

A process is looked up by its PID, and a list saved more than 10 minutes before
the run is not used. Run it at least twice over time, one file each, since a
counter only says something by how much it grew, and pass each file to
correlate with its own --rdma. It runs no program and was not tried on a real
RDMA device (docs/CORRELATE.md#rdma-records).

Exit codes:
  0  everything was read
  2  usage error, or an input or the output could not be read or written
  3  incomplete: something could not be read or cannot be told, or no event was
     written (--allow-skipped accepts the first, not the second)`

func runEvents(args []string) int { return eventsRun(args, os.Stderr, nil, new(bool)) }

// eventsRun is runEvents with its messages sent to msg. objects, when given,
// are Kubernetes objects in memory, used in place of --in with --from kube.
// incomplete is set when something in the input is not in the output.
func eventsRun(args []string, msg io.Writer, objects []io.Reader, incomplete *bool) int {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "")
	var in, audit multiFlag
	fs.Var(&in, "in", "")
	fs.Var(&audit, "audit", "")
	out := fs.String("out", "", "")
	node := fs.String("node", "", "")
	listpids := fs.String("listpids", "", "")
	qp := fs.String("qp", "", "")
	cmid := fs.String("cm-id", "", "")
	root := fs.String("root", "", "")
	sacctTZ := fs.String("sacct-tz", "UTC", "")
	logTZ := fs.String("log-tz", "UTC", "")
	logYear := fs.Int("log-year", 0, "")
	allowSkipped := fs.Bool("allow-skipped", false, "")
	var src nodeSources
	fs.Var(&src.cadvisor, "cadvisor", "")
	fs.Var(&src.ss, "ss", "")
	fs.Var(&src.cluster, "cluster-cidr", "")
	fs.StringVar(&src.cgroupRoot, "cgroup-root", "", "")
	fs.DurationVar(&src.interval, "interval", time.Minute, "")
	fs.IntVar(&src.samples, "samples", 2, "")
	usageError := func(what string) int {
		fmt.Fprintln(msg, "error:", safeText(what))
		fmt.Fprintln(msg, asProg(eventsUsage))
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(asProg(eventsUsage))
			return 0
		}
		return usageError(err.Error())
	}
	live := *from == "rdma"
	noIn := live || *from == "node"
	hostFile := *from == "ps" || *from == "auditd" || noIn
	nodeFlag := false
	fs.Visit(func(f *flag.Flag) {
		nodeFlag = nodeFlag || slices.Contains([]string{"cadvisor", "ss", "cluster-cidr", "cgroup-root", "interval", "samples"}, f.Name)
	})
	switch {
	case fs.NArg() > 0 || *out == "" || (noIn && (len(in) > 0 || objects != nil)) || (!noIn && len(in) == 0 && objects == nil):
		return usageError("--from and --out are required, and --in except with --from rdma and node")
	case nodeFlag && *from != "node":
		return usageError("--cadvisor, --cgroup-root, --interval, --samples, --ss and --cluster-cidr go with --from node")
	case *from == "node" && len(src.cadvisor) == 0 && len(src.ss) == 0 && src.cgroupRoot == "":
		return usageError("--from node needs --cadvisor, --cgroup-root or --ss")
	case src.interval < time.Second || src.interval > time.Hour || src.samples < 2 || src.samples > 10_000:
		return usageError("--interval is from 1s to 1h, and --samples from 2 to 10000")
	case !live && (*qp != "" || *cmid != "" || *root != ""):
		return usageError("--qp, --cm-id and --root go with --from rdma")
	case len(audit) > 0 && *from != "kube":
		return usageError("--audit goes with --from kube")
	case hostFile != (*node != "") || len(*node) > 253:
		return usageError("--node is required with --from ps, auditd, rdma and node, and only there")
	case *listpids != "" && *from != "ps":
		return usageError("--listpids goes with --from ps")
	case *from == "ps" && len(in) != 1:
		return usageError("--from ps takes one --in")
	case *logYear != 0 && (*from != "sshd-log" || *logYear < 1970 || *logYear > 9999):
		return usageError("--log-year goes with --from sshd-log")
	}
	sacctLoc, err := time.LoadLocation(*sacctTZ)
	if err != nil {
		return usageError("--sacct-tz: " + err.Error())
	}
	logLoc, err := time.LoadLocation(*logTZ)
	if err != nil {
		return usageError("--log-tz: " + err.Error())
	}
	fail := func(path string, err error) int {
		fmt.Fprintf(msg, "error: %s: %s\n", safeText(path), safeText(err.Error()))
		return 2
	}
	if err := checkOutput(*out); err != nil {
		return fail(*out, err)
	}
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	var failed string
	open := func(paths []string) []io.Reader {
		var rs []io.Reader
		for _, p := range paths {
			if sameFile(p, *out) {
				failed, err = p, errors.New("--out must not be an input")
				return nil
			}
			st, serr := os.Stat(p)
			if serr == nil && !st.Mode().IsRegular() {
				serr = errors.New("not a regular file")
			}
			if serr != nil {
				failed, err = p, serr
				return nil
			}
			f, oerr := os.Open(p)
			if oerr != nil {
				failed, err = p, oerr
				return nil
			}
			files = append(files, f)
			rs = append(rs, f)
		}
		return rs
	}
	inputs, audits := append(open(in), objects...), open(audit)
	var pids []io.Reader
	if *listpids != "" {
		pids = open([]string{*listpids})
	}
	for _, list := range []string{*qp, *cmid} {
		if list != "" && sameFile(list, *out) {
			return fail(list, errors.New("--out must not be an input"))
		}
	}
	if failed != "" {
		return fail(failed, err)
	}
	if *from == "node" {
		if what, err := src.check(*out); err != nil {
			return fail(what, err)
		}
	}

	var evs []events.Event
	var st records.Stats
	switch *from {
	case "sacct":
		evs, st, err = records.Sacct(in, sacctLoc)
	case "kube":
		evs, st, err = records.Kube(inputs, audits)
	case "sshd-journal":
		evs, st, err = records.SSHDJournal(inputs)
	case "sshd-log":
		evs, st, err = records.SSHDLog(inputs, *logYear, logLoc)
	case "ps":
		var list io.Reader
		if len(pids) > 0 {
			list = pids[0]
		}
		evs, st, err = records.PS(*node, inputs[0], list)
	case "auditd":
		evs, st, err = records.Auditd(*node, inputs)
	case "rdma":
		if *root == "" {
			*root = "/"
		}
		evs, st.NotJudged = rdma.Collect(rdma.Input{Root: *root, Node: *node, QP: *qp, CMID: *cmid, Version: version, CollectNow: time.Now().UTC()})
	case "node":
		var what string
		if evs, st, what, err = src.records(*node); err != nil {
			return fail(what, err)
		}
	case "tetragon":
		evs, st, err = records.Tetragon(inputs)
	default:
		return usageError("--from must be sacct, kube, sshd-journal, sshd-log, ps, auditd, rdma, node or tetragon")
	}
	if err != nil {
		return fail(*from, err)
	}
	*incomplete = st.Incomplete()
	events.SortByTime(evs)
	if err := writeEvents(*out, evs); err != nil {
		return fail(*out, err)
	}
	fmt.Fprintf(msg, "gpuwarden events: wrote %d\n", len(evs))
	group := func(title string, m map[string]int) {
		if len(m) == 0 {
			return
		}
		fmt.Fprintln(msg, title)
		for _, r := range slices.Sorted(maps.Keys(m)) {
			fmt.Fprintf(msg, "  %8d  %s\n", m[r], safeText(r))
		}
	}
	group("not judged:", st.NotJudged)
	group("notes:", st.Notes)
	switch {
	case len(evs) == 0:
		fmt.Fprintln(msg, "error: no event was written; exit 3 (incomplete)")
		return 3
	case st.Incomplete() && !*allowSkipped:
		fmt.Fprintln(msg, "error: the output is not everything in the input; exit 3 (use --allow-skipped to accept that)")
		return 3
	}
	return 0
}

// writeEvents writes to a temporary file first, so that a run that fails
// leaves no half written file.
func writeEvents(path string, evs []events.Event) error {
	write := func(w io.Writer) error {
		ew := events.NewWriter(w)
		for _, e := range evs {
			if err := ew.Write(e); err != nil {
				return err
			}
		}
		return nil
	}
	if path == "-" {
		return write(os.Stdout)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".events-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone already after a successful rename
	err = write(f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
