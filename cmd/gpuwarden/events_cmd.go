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
	"github.com/gustcol/gpuwarden/pkg/records"
)

const eventsUsage = `usage: gpuwarden events --from <source> --in <file>... --out <events.jsonl>
                        [--audit <audit.log>]... [--node name] [--listpids <file>]
                        [--sacct-tz UTC] [--log-year n] [--log-tz UTC] [--allow-skipped]

Turns saved scheduler and host output into event records (docs/events-schema.md,
"Saved records"). It reads the files it is given and contacts nothing. No
command line, environment variable or annotation is kept. None of these readers
has run on the output of a real cluster.

  --from  sacct          sacct output, as for correlate --sacct
          kube           kubectl get pods,jobs -A -o json. --audit adds who created them
          sshd-journal   journalctl -o json --all: accepted logins written by sshd
          sshd-log       /var/log/secure or auth.log: accepted logins, marked unverified
          ps             output of: ` + records.PSCommand + `
          auditd         audit.log with a rule for execve: process starts
  --in        may be repeated, except for ps
  --audit     Kubernetes audit log (JSON lines), with --from kube
  --node      the node a ps or auditd file was saved on
  --listpids  scontrol listpids output of the same node and moment, with --from ps
  --log-year  year of the first line of an sshd-log file without a year
  --out       where to write, or - for stdout. A regular file, readable by you only (0600)

Exit codes:
  0  everything was read
  2  usage error, or an input or the output could not be read or written
  3  incomplete: something could not be read or cannot be told, or no event was
     written (--allow-skipped accepts the first, not the second)`

func runEvents(args []string) int {
	fs := flag.NewFlagSet("events", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	from := fs.String("from", "", "")
	var in, audit multiFlag
	fs.Var(&in, "in", "")
	fs.Var(&audit, "audit", "")
	out := fs.String("out", "", "")
	node := fs.String("node", "", "")
	listpids := fs.String("listpids", "", "")
	sacctTZ := fs.String("sacct-tz", "UTC", "")
	logTZ := fs.String("log-tz", "UTC", "")
	logYear := fs.Int("log-year", 0, "")
	allowSkipped := fs.Bool("allow-skipped", false, "")
	usageError := func(msg string) int {
		fmt.Fprintln(os.Stderr, "error:", safeText(msg))
		fmt.Fprintln(os.Stderr, asProg(eventsUsage))
		return 2
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println(asProg(eventsUsage))
			return 0
		}
		return usageError(err.Error())
	}
	hostFile := *from == "ps" || *from == "auditd"
	switch {
	case fs.NArg() > 0 || len(in) == 0 || *out == "":
		return usageError("--from, --in and --out are required")
	case len(audit) > 0 && *from != "kube":
		return usageError("--audit goes with --from kube")
	case hostFile != (*node != "") || len(*node) > 253:
		return usageError("--node is required with --from ps and auditd, and only there")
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
		fmt.Fprintf(os.Stderr, "error: %s: %s\n", safeText(path), safeText(err.Error()))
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
	inputs, audits := open(in), open(audit)
	var pids []io.Reader
	if *listpids != "" {
		pids = open([]string{*listpids})
	}
	if failed != "" {
		return fail(failed, err)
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
	default:
		return usageError("--from must be sacct, kube, sshd-journal, sshd-log, ps or auditd")
	}
	if err != nil {
		return fail(*from, err)
	}
	events.SortByTime(evs)
	if err := writeEvents(*out, evs); err != nil {
		return fail(*out, err)
	}
	fmt.Fprintf(os.Stderr, "gpuwarden events: wrote %d\n", len(evs))
	group := func(title string, m map[string]int) {
		if len(m) == 0 {
			return
		}
		fmt.Fprintln(os.Stderr, title)
		for _, r := range slices.Sorted(maps.Keys(m)) {
			fmt.Fprintf(os.Stderr, "  %8d  %s\n", m[r], safeText(r))
		}
	}
	group("not judged:", st.NotJudged)
	group("notes:", st.Notes)
	switch {
	case len(evs) == 0:
		fmt.Fprintln(os.Stderr, "error: no event was written; exit 3 (incomplete)")
		return 3
	case st.Incomplete() && !*allowSkipped:
		fmt.Fprintln(os.Stderr, "error: the output is not everything in the input; exit 3 (use --allow-skipped to accept that)")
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
