// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/internal/unseen"
	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/baseline"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/lists"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
)

// multiFlag collects a flag that may be given more than once.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

const correlateUsage = `usage: gpuwarden correlate [--telemetry <agent.jsonl>]... [--sacct <sacct.txt>]... [--flows <flows.jsonl>]... [--events <events.jsonl>]... [--collection <run folder>]...
                           [--scontrol-jobs <jobs.txt>]... [--scontrol-pids node=<pids.txt>]... [--gpu-index-nodes list]
                           [--gpu-constrained-nodes list]
                           [--skew 30s] [--sacct-tz UTC] [--sacct-span S/E] [--slurm-metrics <file>]... [--platform-tenants a,b] [--slurm-nodes list] [--host-allow /path,name]
                           [--platform-namespaces a,b]
                           [--from T] [--to T] [--known-peers addr,addr:port] [--min-rounds 3] [--outflow-gib 5]
                           [--lists <lists.yaml>]... [--rdma <rdma.jsonl>]...
                           [--format text|json] [--json <file>] [--ocsf <file>] [--fail-on low|medium|high] [--allow-skipped]
                           [--metrics <file> [--metrics-namespaces]]
       gpuwarden correlate --follow --telemetry <agent.jsonl>... [--state <file>] [--ocsf <file>] (--help for the rest)

Joins saved records from four layers and runs the cross-layer rules XLR-001 to
XLR-005 (docs/CORRELATE.md), XLR-006 when --lists holds GPU shares, XLR-007 and
XLR-030 with --events, XLR-020 to XLR-022 with --rdma, and XLR-040 on the
heartbeat records of the agent. It
reads the files it is given and contacts nothing. At least one input is
required. Every input flag may be repeated.

  --telemetry  agent telemetry (JSON lines of gpuwarden agent): pod inventory (scheduler
               layer), gpu_usage (gpu layer), gpu_process (host layer)
  --from, --to judge only the telemetry of this stretch (RFC 3339 times), as for a gap that
               --follow named. Only with --telemetry.
  --sacct      file of deploy/slurm/gpuwarden-sacct-export.sh, which states its own period,
               or saved output of: sacct -a -D -X -P -o ` + correlate.SacctFormat + `,Cluster
  --sacct-span <start>/<end>, the values given to sacct -S and -E, once for each --sacct file
               made by hand, in the same order. It states that the file is complete from start to end,
               was exported with -D and was saved at or after end. A file whose modification
               time is before end is refused. A sacct file cannot show which jobs it leaves
               out, so without this no job is named from sacct alone and no tenant is judged
               to be within its GPU share from sacct.
  --slurm-metrics file with a header line and the saved answer of /metrics/jobs and
               /metrics/jobs-users-accts of slurmctld (Slurm 25.11 or newer). Checks that
               the sacct output does not lack running jobs (docs/CORRELATE.md#slurm-metrics).
  --flows      flow records, JSON lines (docs/flows-schema.md). gpuwarden flows converts NetObserv exports.
  --rdma       RDMA records of gpuwarden events --from rdma (port counters and resource owners).
  --events     records of gpuwarden events (docs/events-schema.md). Of --from node: CPU use per
               pod and job (XLR-030) and connections. Logins and jobs: XLR-007 flags a job at
               an unusual hour or size shortly after a login from a source that is new for the
               user. A file for one rule does not ask for the other.
  --collection a run folder of gpuwarden collect, not the folder that holds the runs. Its
               flow, event and RDMA files are read; a failed, partial or missing source makes
               this run incomplete (docs/COLLECT.md).
  --scontrol-jobs saved output of: scontrol -d show job --json (Slurm 24.11 or later; the
               text form is refused). With --sacct, XLR-001 then judges GPU use per job on Slurm.
  --scontrol-pids saved output of scontrol listpids on one node, as node=file. It names the job
               of a process whose record has no job cgroup.
  --gpu-constrained-nodes nodes, as for --slurm-nodes, where Slurm runs with ConstrainDevices=yes
               (cgroup.conf). Only there is a job's use compared with what it was given: without it
               a program may open every GPU, and these cases are counted as not judged.
  --gpu-index-nodes nodes on which Slurm GPU index N is /dev/nvidiaN and DCGM GPU N (check with
               slurmd -G and nvidia-smi). Without it GPUs are only counted.
  --slurm-nodes nodes you declare to be Slurm nodes without a pod inventory, as names or a host
               list (gpu[01-04],login1). Checks that need the inventory are reported as not
               applicable for them and no longer make the run incomplete. Nothing is inferred
               from missing data: an undeclared node without inventory keeps the run at exit 3.
  --ocsf       also write OCSF 1.3.0 events, one JSON object per line: a Detection Finding
               for each finding and for each rule or layer that was not judged in full.
  --metrics    also write rule ids, severities and counts in the Prometheus text format. A rule
               that was not evaluated is listed as such and reports no count, and the run is
               marked incomplete, also with --allow-skipped. --metrics-namespaces adds counts
               by tenant namespace, which anyone who can read the metrics then sees.
  --baseline   a file that keeps what XLR-007 learns: user names, networks (/24 or /48), the
               days they logged in, and the hours and GPU counts of jobs. Made and rewritten
               by the run, mode 0600. Without it only the events of this run are the history.
               Run one at a time on one file.
  --baseline-days how long the history is kept (30 to 366, default 90).
  --login-domain  a domain to remove, with its "@", from the end of login names, when
               logins say user@domain and jobs say user. It may be repeated.
  --known-sources a file of sources you vouch for, lines of: user address-or-prefix
               ("*" as the user means everybody).
  --lists      your own lists of mining pool endpoints, process names and agreed GPU shares
               (YAML, docs/GUIDE.md). A match only adds to the findings. Nothing is downloaded.
  --known-peers peers you expect, as address or address:port. XLR-002 leaves them out, and
               XLR-004 does not count one without a pod or node as an end it could not resolve.
               Name your trackers and metrics servers here: a steady job that pushes to one
               looks like a miner to XLR-002. Name only an address that is yours alone: a
               miner behind the same address drops to low (docs/CORRELATE.md#gpu-miners).
  --platform-namespaces namespaces you declare to be platform components, as for scan. XLR-001
               then does not take the GPU process of a DaemonSet pod there, such as a device
               plugin or exporter, as use without an allocation; a note names the pod. GPU usage
               attributed to it and every other rule still count. Name only namespaces that
               tenants cannot create pods in. Comma list, repeatable.
  --host-allow host processes that may hold a GPU outside a job. An absolute path matches the
               executable. A bare name matches comm only for records without exe, and is reported.

Exit codes:
  0  no finding at or above --fail-on (default: never), every input was read in full, and every
     rule ran with all its layers over the same nodes and time and judged every record.
     It does not mean that nothing happened: see the limits in docs/CORRELATE.md.
  1  a finding at or above --fail-on
  2  usage error
  3  incomplete: an input could not be read or rows of it were left out, or a rule was not
     evaluated or ran degraded (a layer is absent, empty or covers other nodes or another
     time, or records could not be judged). --allow-skipped accepts that, unless no rule ran at all.`

func runCorrelate(args []string) (code int) {
	if wantsFollow(args) {
		return runFollow(args)
	}
	fs := flag.NewFlagSet("correlate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var telem multiFlag
	fs.Var(&telem, "telemetry", "")
	var sacct, flows, rdmaFiles, eventFiles multiFlag
	fs.Var(&rdmaFiles, "rdma", "")
	fs.Var(&eventFiles, "events", "")
	historyPath := fs.String("baseline", "", "")
	historyDays := fs.Int("baseline-days", 90, "")
	knownSources := fs.String("known-sources", "", "")
	var loginDomains multiFlag
	fs.Var(&loginDomains, "login-domain", "")
	fs.Var(&sacct, "sacct", "")
	fs.Var(&flows, "flows", "")
	var collections multiFlag
	fs.Var(&collections, "collection", "")
	var slurmMetrics multiFlag
	fs.Var(&slurmMetrics, "slurm-metrics", "")
	var sacctSpans multiFlag
	fs.Var(&sacctSpans, "sacct-span", "")
	known := fs.String("known-peers", "", "")
	var listFiles multiFlag
	fs.Var(&listFiles, "lists", "")
	var slurmNodes multiFlag
	fs.Var(&slurmNodes, "slurm-nodes", "")
	var scontrolJobs, scontrolPids, indexNodes, confinedNodes multiFlag
	fs.Var(&scontrolJobs, "scontrol-jobs", "")
	fs.Var(&scontrolPids, "scontrol-pids", "")
	fs.Var(&indexNodes, "gpu-index-nodes", "")
	fs.Var(&confinedNodes, "gpu-constrained-nodes", "")
	var platformNS nameList
	fs.Var(&platformNS, "platform-namespaces", "")
	d := correlate.DefaultConfig()
	skew := fs.Duration("skew", d.Skew, "")
	tz := fs.String("sacct-tz", "UTC", "")
	platform := fs.String("platform-tenants", "", "")
	hostAllow := fs.String("host-allow", "", "")
	format := fs.String("format", "text", "")
	jsonPath := fs.String("json", "", "")
	ocsfPath := fs.String("ocsf", "", "")
	failOn := fs.String("fail-on", "", "")
	allowSkipped := fs.Bool("allow-skipped", false, "")
	outflowGiB := fs.Float64("outflow-gib", float64(d.OutflowBytes)/(1<<30), "")
	minRounds := fs.Int("min-rounds", d.MinRounds, "")
	stretch := stretchFlags(fs)
	metrics := metricsFlags(fs, "correlate")
	defer func() { code = metrics.finish(code) }()
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			fmt.Println(asProg(correlateUsage))
			return 0
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		fmt.Fprintln(os.Stderr, asProg(correlateUsage))
		return 2
	}
	if slices.ContainsFunc(loginDomains, func(d string) bool { return d == "" || strings.Contains(d, "@") }) {
		fmt.Fprintln(os.Stderr, "error: --login-domain takes a domain, without the \"@\"")
		return 2
	}
	if len(eventFiles) == 0 && len(collections) == 0 && (*historyPath != "" || *knownSources != "" || len(loginDomains) > 0) {
		fmt.Fprintln(os.Stderr, "error: --baseline, --known-sources and --login-domain need --events or --collection")
		return 2
	}
	if *historyDays < 30 || *historyDays > 366 {
		fmt.Fprintln(os.Stderr, "error: --baseline-days must be between 30 and 366")
		return 2
	}
	if fs.NArg() > 0 || (len(telem) == 0 && len(sacct) == 0 && len(flows) == 0 && len(rdmaFiles) == 0 && len(eventFiles) == 0 && len(collections) == 0) || (*format != "text" && *format != "json") {
		fmt.Fprintln(os.Stderr, asProg(correlateUsage))
		return 2
	}
	var threshold anomaly.Severity
	if *failOn != "" {
		threshold = anomaly.Severity(*failOn)
		if threshold.Rank() == 0 {
			fmt.Fprintln(os.Stderr, "error: --fail-on must be low, medium or high (leave it out to never fail on findings)")
			return 2
		}
	}
	from, to, err := stretch.times(len(sacct) + len(flows) + len(rdmaFiles) + len(eventFiles) + len(collections))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	loc, err := time.LoadLocation(*tz)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: --sacct-tz must be an IANA zone name such as UTC or Europe/Amsterdam")
		return 2
	}
	spans, err := parseSacctSpans(sacctSpans, len(sacct), loc, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: --sacct-span:", err)
		return 2
	}
	cfg := d
	cfg.Skew, cfg.MinRounds = *skew, *minRounds
	cfg.PlatformNamespaces = platformNS.list()
	cfg.PlatformTenants, cfg.HostAllow, cfg.KnownPeers = splitList(*platform), splitList(*hostAllow), splitList(*known)
	if !(*outflowGiB > 0) || *outflowGiB > 1<<20 {
		fmt.Fprintln(os.Stderr, "error: --outflow-gib must be greater than 0")
		return 2
	}
	cfg.OutflowBytes = int64(*outflowGiB * (1 << 30))
	for _, list := range slurmNodes {
		names, err := correlate.ExpandNodeList(list)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: --slurm-nodes:", err)
			return 2
		}
		cfg.SlurmNodes = append(cfg.SlurmNodes, names...)
	}
	for _, list := range indexNodes {
		names, err := correlate.ExpandNodeList(list)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: --gpu-index-nodes:", err)
			return 2
		}
		cfg.GPUIndexNodes = append(cfg.GPUIndexNodes, names...)
	}
	for _, list := range confinedNodes {
		names, err := correlate.ExpandNodeList(list)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: --gpu-constrained-nodes:", err)
			return 2
		}
		cfg.GPUConstrainedNodes = append(cfg.GPUConstrainedNodes, names...)
	}
	if len(scontrolJobs)+len(scontrolPids) > 0 && (len(sacct) == 0 || len(scontrolJobs) == 0) {
		fmt.Fprintln(os.Stderr, "error: --scontrol-jobs needs --sacct, and --scontrol-pids needs --scontrol-jobs")
		return 2
	}
	if len(slurmMetrics) > 0 && len(sacct) == 0 {
		fmt.Fprintln(os.Stderr, "error: --slurm-metrics needs --sacct: it is a check of the sacct output")
		return 2
	}
	for _, v := range scontrolPids {
		if node, path, ok := strings.Cut(v, "="); !ok || node == "" || path == "" {
			fmt.Fprintln(os.Stderr, "error: --scontrol-pids wants node=file")
			return 2
		}
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	inputs := slices.Concat(telem, rdmaFiles, sacct, slurmMetrics, flows, scontrolJobs, listFiles, eventFiles,
		multiFlag{*jsonPath, *metrics.path, *historyPath, *knownSources})
	for _, v := range scontrolPids {
		_, file, _ := strings.Cut(v, "=")
		inputs = append(inputs, file)
	}
	runs, err := readCollections(collections)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", correlate.SafeText(err.Error()))
		return 2
	}
	inputs = append(inputs, runs.files()...)
	if err := prepareOCSF(*ocsfPath, inputs...); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}

	// A list file is configuration, not a record: a wrong path or a mistake
	// in it stops the run.
	if len(listFiles) > 0 {
		if cfg.Lists, err = lists.Load(listFiles...); err != nil {
			fmt.Fprintln(os.Stderr, "error: --lists:", correlate.SafeText(err.Error()))
			return 2
		}
		for _, w := range cfg.Lists.Warnings {
			fmt.Fprintln(os.Stderr, "warning: --lists:", correlate.SafeText(w))
		}
	}

	// A file that cannot be read does not stop the run: its layer is marked
	// unreadable and the rules that need it are reported as not evaluated.
	ds := correlate.NewDataset()
	warn := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning:", correlate.SafeText(err.Error()))
		}
	}
	once := &inputsSeen{msg: os.Stderr}
	for _, p := range telem {
		if once.again("telemetry", p) {
			continue
		}
		warn(ds.LoadTelemetry(p))
	}
	// An export of the script states its own period. --sacct-span is for the
	// hand-made files, in their order, or for every file.
	perFile := len(spans) == len(sacct)
	handMade, unread := 0, false
	for i, p := range sacct {
		// With --sacct-span each file has its own stated period.
		if len(spans) == 0 && once.again("sacct", p) {
			continue
		}
		if err := ds.LoadSacct(p, loc); err != nil {
			warn(err)
			unread = true
			continue
		}
		_, export := ds.Export()
		var span correlate.Window
		switch {
		case perFile && len(spans) > 0:
			span = spans[i]
		case !export && !unread && handMade < len(spans):
			span = spans[handMade]
		}
		if !export {
			handMade++
		}
		if span.End.IsZero() {
			continue
		}
		if !export {
			if fi, err := os.Stat(p); err == nil && fi.ModTime().Before(span.End) {
				fmt.Fprintf(os.Stderr, "error: --sacct-span: %s was saved at %s, before the stated end %s, so it cannot be complete up to it (a copy that does not keep the modification time changes this)\n",
					correlate.SafeText(filepath.Base(p)), fi.ModTime().UTC().Format(time.RFC3339), span.End.Format(time.RFC3339))
				return 2
			}
		}
		if err := ds.StateSacctSpan(span); err != nil {
			fmt.Fprintln(os.Stderr, "error: --sacct-span:", correlate.SafeText(err.Error()))
			return 2
		}
		if export {
			continue
		}
		for _, note := range []string{ds.LateStart(span), ds.HiddenRuns()} {
			if note != "" {
				fmt.Fprintln(os.Stderr, "warning: --sacct-span:", correlate.SafeText(note))
			}
		}
	}
	// After a file that could not be read the order says nothing; the run is
	// incomplete then anyway.
	if len(spans) > 0 && !perFile && !unread && handMade != len(spans) {
		fmt.Fprintln(os.Stderr, "error: --sacct-span:", spanCount(len(sacct), len(spans)))
		return 2
	}
	for _, p := range slurmMetrics {
		if once.again("slurm-metrics", p) {
			continue
		}
		warn(ds.LoadSlurmMetrics(p))
	}
	for _, p := range flows {
		if once.again("flows", p) {
			continue
		}
		warn(ds.LoadFlows(p))
	}
	for _, p := range rdmaFiles {
		if once.again("rdma", p) {
			continue
		}
		warn(ds.LoadRDMA(p))
	}
	for _, p := range eventFiles {
		if once.again("events", p) {
			continue
		}
		warn(ds.LoadEvents(p))
	}
	for _, p := range scontrolJobs {
		if once.again("scontrol-jobs", p) {
			continue
		}
		warn(ds.LoadScontrolJobs(p, loc))
	}
	for _, v := range scontrolPids {
		node, path, _ := strings.Cut(v, "=")
		if once.again("scontrol-pids "+node, path) {
			continue
		}
		warn(ds.LoadListPids(node, path))
	}
	if *knownSources != "" {
		// Configuration, as the lists are.
		if cfg.KnownSources, err = correlate.LoadKnownSources(*knownSources); err != nil {
			fmt.Fprintln(os.Stderr, "error: --known-sources:", correlate.SafeText(err.Error()))
			return 2
		}
	}
	cfg.LoginDomains = loginDomains
	if *historyPath != "" {
		// A history that cannot be read must not be written over.
		if _, serr := os.Stat(*historyPath); errors.Is(serr, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "note: %s does not exist, so a new history is started\n", correlate.SafeText(*historyPath))
		}
		if cfg.History, err = baseline.Load(*historyPath); err != nil {
			fmt.Fprintln(os.Stderr, "error:", correlate.SafeText(err.Error()))
			return 2
		}
	}
	collectionIncomplete := runs.load(ds, once, os.Stderr)
	ds.Between(from, to)
	rep := correlate.Analyze(ds, cfg)
	if *historyPath != "" {
		ds.PruneHistory(cfg.History, time.Duration(*historyDays)*24*time.Hour, time.Now())
		if err := cfg.History.Save(*historyPath); err != nil {
			fmt.Fprintln(os.Stderr, "error:", correlate.SafeText(err.Error()))
			return 2
		}
	}
	run := correlateRun(ds, rep)
	if collectionIncomplete {
		// A rule counts as evaluated only when nothing is known to be missing,
		// so that no alert is taken for resolved.
		run.Complete, run.Partial, run.Evaluated = false, append(run.Partial, run.Evaluated...), nil
	}
	metrics.set(run)
	out := correlateJSON{Report: rep, Tool: toolInfo{"gpuwarden", version}}

	if *jsonPath != "" {
		f, err := os.Create(*jsonPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		err = writeCorrelateJSON(f, out)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	if *ocsfPath != "" {
		var declared []ocsf.Gap
		for _, d := range []struct {
			option string
			values []string
			effect string
		}{
			{"host-allow", cfg.HostAllow, "these host processes may hold a GPU outside a job"},
			{"platform-tenants", cfg.PlatformTenants, "these tenants may talk to every tenant (XLR-004), and XLR-006 leaves them out"},
			{"known-peers", cfg.KnownPeers, "XLR-002 leaves these peers out, and XLR-004 does not count them as ends it could not resolve"},
			{"platform-namespaces", cfg.PlatformNamespaces, "XLR-001 does not take the process of a DaemonSet pod there as use without an allocation"},
		} {
			if len(d.values) > 0 {
				declared = append(declared, ocsf.Declared(d.option, d.values, d.effect))
			}
		}
		data, err := ocsf.Correlate(rep, ocsf.Run{Version: version, At: time.Now()}, declared...)
		if err := writeOCSF(*ocsfPath, data, err); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	}
	if *format == "json" {
		if err := writeCorrelateJSON(os.Stdout, out); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
	} else {
		printCorrelate(os.Stdout, rep)
	}

	if threshold != "" {
		for _, f := range rep.Findings {
			if f.Severity.Rank() >= threshold.Rank() {
				return 1
			}
		}
	}
	switch {
	case rep.NothingEvaluated():
		fmt.Fprintln(os.Stderr, "error: no rule could be evaluated, so nothing was checked; exit 3 (incomplete)")
		return 3
	case (rep.Incomplete() || collectionIncomplete) && !*allowSkipped:
		fmt.Fprintln(os.Stderr, "error: an input was not read in full, or some rules were not evaluated or ran degraded, so a clean result proves nothing for them; exit 3 (use --allow-skipped to accept that)")
		return 3
	}
	return 0
}

type toolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// correlateJSON is the JSON report (docs/correlate.schema.json).
type correlateJSON struct {
	correlate.Report
	Tool toolInfo `json:"tool"`
}

func writeCorrelateJSON(w io.Writer, out correlateJSON) error {
	return writeJSON(w, out)
}

// writeJSON writes v as indented JSON that is safe to read in a terminal.
func writeJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(unseen.JSON(data), '\n'))
	return err
}

// printCorrelate writes the text report. Every string that comes from input
// passes through safeText.
func printCorrelate(w io.Writer, rep correlate.Report) {
	fmt.Fprintf(w, "gpuwarden %s  correlate  skew=%gs\n\n", version, rep.SkewSeconds)
	for _, h := range rep.Hints {
		fmt.Fprintf(w, "hint: %s\n\n", safeText(h))
	}
	fmt.Fprintln(w, "Layers:")
	for _, l := range rep.Layers {
		line := fmt.Sprintf("  %-10s %-10s %d records", l.Layer, l.Status, l.Records)
		if l.Reason != "" {
			line += "  (" + safeText(l.Reason) + ")"
		}
		fmt.Fprintln(w, line)
		for _, n := range l.Notes {
			fmt.Fprintln(w, "      note: "+safeText(n))
		}
	}
	fmt.Fprintln(w, "\nRules:")
	for _, r := range rep.Rules {
		state := strings.ToUpper(strings.ReplaceAll(r.Status, "_", " "))
		line := fmt.Sprintf("  %s %-14s %d findings  %s (%s)", r.ID, state, r.Findings, r.Title, r.Scenario)
		fmt.Fprintln(w, line)
		if r.Reason != "" {
			fmt.Fprintln(w, "      "+safeText(r.Reason))
		}
		for _, n := range r.NotApplicable {
			fmt.Fprintln(w, "      not applicable: "+safeText(n))
		}
		for _, n := range r.Notes {
			fmt.Fprintln(w, "      note: "+safeText(n))
		}
	}
	fmt.Fprintf(w, "\n%d findings\n", len(rep.Findings))
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "\n[%s] %s %s  confidence %.2f  %s\n", strings.ToUpper(string(f.Severity)), f.ID, f.Title, f.Confidence, safeText(entityText(f.Entities)))
		fmt.Fprintf(w, "  window %s to %s, detectable at %s\n", f.Window.Start.Format(time.RFC3339), f.Window.End.Format(time.RFC3339), f.DetectableAt.Format(time.RFC3339))
		for _, e := range f.Evidence {
			fmt.Fprintf(w, "  %-9s %s\n", e.Layer, safeText(e.Reason))
			if len(e.Refs) > 0 {
				fmt.Fprintf(w, "            records: %d, for example %s\n", e.Records, safeText(strings.Join(e.Refs, ", ")))
			}
		}
		for _, n := range f.Notes {
			fmt.Fprintln(w, "  note: "+safeText(n))
		}
	}
}

func entityText(e correlate.Entities) string {
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	add("user", e.User)
	add("node", e.Node)
	add("tenant", e.Tenant)
	add("job", e.Job)
	if e.Pod != "" {
		add("pod", e.Namespace+"/"+e.Pod)
	}
	add("podUid", e.PodUID)
	add("gpu", e.GPU)
	add("process", e.Process)
	add("device", e.Device)
	add("counter", e.Counter)
	if e.PID != nil {
		add("pid", fmt.Sprint(*e.PID))
	}
	add("peer", e.Peer)
	add("peerTenant", e.PeerTenant)
	add("peerJob", e.PeerJob)
	return strings.Join(parts, " ")
}

func spanCount(files, spans int) error {
	return fmt.Errorf("give one --sacct-span for each --sacct file that was made by hand, in the same order (%d --sacct-span and %d --sacct given)", spans, files)
}

// parseSacctSpans reads the --sacct-span values, one for each sacct file in
// the same order: the values given to sacct -S and -E, read in the zone of the
// file. Relative forms such as now-1days cannot be read back later.
func parseSacctSpans(values []string, files int, loc *time.Location, now time.Time) ([]correlate.Window, error) {
	if len(values) == 0 {
		return nil, nil
	}
	if len(values) > files {
		return nil, spanCount(files, len(values))
	}
	read := func(s string) (time.Time, bool) {
		for _, form := range []string{"2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02"} {
			if t, err := time.ParseInLocation(form, s, loc); err == nil {
				return t.UTC(), true
			}
		}
		return time.Time{}, false
	}
	var out []correlate.Window
	for _, v := range values {
		from, to, _ := strings.Cut(v, "/")
		start, ok1 := read(from)
		end, ok2 := read(to)
		switch {
		case !ok1 || !ok2:
			return nil, errors.New("want <start>/<end>, each as 2006-01-02T15:04:05 or 2006-01-02 (midnight)")
		case !end.After(start):
			return nil, errors.New("the end is not after the start")
		case end.After(now):
			return nil, errors.New("the end is in the future, and no file lists what has not happened; give the time sacct ran")
		}
		out = append(out, correlate.Window{Start: start, End: end})
	}
	return out, nil
}
