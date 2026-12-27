// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/ocsf"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func runAgent(args []string) int {
	fs := flag.NewFlagSet(prog+" agent", flag.ExitOnError)
	node := fs.String("node", firstNonEmpty(os.Getenv("NODE_NAME"), hostname()), "node name (default $NODE_NAME, then the hostname)")
	interval := fs.Duration("interval", 15*time.Second, "collection interval")
	dcgm := fs.String("dcgm-url", "", "DCGM exporter metrics URL, for example http://localhost:9400/metrics")
	out := fs.String("out", "-", "JSON lines output: a file (appended) or - for stdout")
	listen := fs.String("listen", ":9402", "address for /metrics (the agent's own counters); empty disables")
	hostPID := fs.Bool("host-pid", false, "scan /proc for processes that hold /dev/nvidia* open (needs hostPID to see other pods)")
	procRoot := fs.String("proc-root", "/proc", "proc mount to scan with --host-pid")
	kube := fs.String("kube", "auto", "pod inventory from the API server: auto (when in a cluster), on, off")
	slurmNode := fs.Bool("slurm-node", false, "this is a Slurm node and not in Kubernetes: also record the use of GPUs that no pod is named for")
	podsFile := fs.String("pods-file", "", "read the pod inventory from a PodList JSON file instead of the API server")
	once := fs.Bool("once", false, "collect one round and exit")
	_ = fs.Parse(args)

	// correlate does not read a heartbeat with any other interval.
	if *interval <= 0 || *interval > 24*time.Hour {
		fmt.Fprintln(os.Stderr, "error: --interval must be over 0 and at most 24h")
		return 2
	}
	var w io.Writer = os.Stdout
	if *out != "-" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		defer f.Close()
		w = f
	}
	var pods telemetry.PodSource
	switch {
	case *podsFile != "":
		pods = telemetry.FilePods(*podsFile)
	case *kube == "on" || (*kube == "auto" && os.Getenv("KUBERNETES_SERVICE_HOST") != ""):
		kp, err := telemetry.InClusterPods(*node)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		pods = kp
	case *kube != "auto" && *kube != "off":
		fmt.Fprintln(os.Stderr, "error: --kube must be auto, on or off")
		return 2
	}
	if *dcgm == "" && !*hostPID && pods == nil {
		fmt.Fprintln(os.Stderr, "error: nothing to collect; set --dcgm-url, --host-pid or a pod inventory")
		return 2
	}
	if *slurmNode && (*kube == "on" || pods != nil) {
		fmt.Fprintln(os.Stderr, "error: --slurm-node is for a node with no pod inventory; leave out --kube on and --pods-file")
		return 2
	}
	if *slurmNode && *dcgm == "" {
		fmt.Fprintln(os.Stderr, "error: --slurm-node records GPU use from the DCGM exporter; set --dcgm-url")
		return 2
	}
	a := telemetry.NewAgent(telemetry.Config{
		Node: *node, Interval: *interval, DCGMURL: *dcgm, HostPID: *hostPID, ProcRoot: *procRoot,
		Pods: pods, Out: w, Version: version, SlurmNode: *slurmNode,
		Logf: func(f string, v ...any) { fmt.Fprintf(os.Stderr, "gpuwarden agent: "+f+"\n", v...) },
	})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *listen != "" && !*once {
		mux := http.NewServeMux()
		mux.Handle("/metrics", a.Metrics.Handler())
		srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, "gpuwarden agent: metrics server:", err)
			}
		}()
		defer srv.Close()
	}
	if err := a.Run(ctx, *once); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

func runAnomaly(args []string) (code int) {
	fs := flag.NewFlagSet(prog+" anomaly", flag.ExitOnError)
	in := fs.String("in", "", "telemetry JSON lines file (- for stdin)")
	format := fs.String("format", "text", "text or json")
	failOn := fs.String("fail-on", "", "exit 1 when a finding is at least this severe: low, medium or high. Default: never (exit 0 even with high findings)")
	d := anomaly.DefaultConfig()
	window := fs.Int("window", d.Window, "samples kept per baseline")
	minSamples := fs.Int("min-samples", d.MinSamples, "samples needed before the baseline is used")
	k := fs.Float64("k", d.K, "spike threshold in robust standard deviations (MAD based)")
	ignore := fs.String("ignore-namespaces", "", "comma separated namespaces that every rule skips. Risky: a tenant who can create such a namespace hides its GPU use. Default: none")
	idleAfter := fs.Duration("idle-after", d.IdleAfter, "report a pod that holds GPUs idle for this long (ANM-008)")
	idleUtil := fs.Float64("idle-util", d.IdleUtil, "GPU utilization in percent below which a sample is idle (ANM-008)")
	var platformNS nameList
	fs.Var(&platformNS, "platform-namespaces", "namespaces you declare to be platform components, as for scan: a DaemonSet pod there that holds a device and requests no GPU is listed in a note instead of ANM-002. Every other rule still runs for it. Name only namespaces that tenants cannot create pods in; comma list, repeatable")
	hostAllow := fs.String("host-allow", "", "comma separated comm names or exe paths of host processes that may hold a GPU device (ANM-006). Default: none")
	ocsfPath := fs.String("ocsf", "", "also write OCSF 1.3.0 events to this file, one JSON object per line")
	metrics := metricsFlags(fs, "anomaly")
	_ = fs.Parse(args)
	defer func() { code = metrics.finish(code) }()
	if *in == "" || (*format != "text" && *format != "json") {
		fmt.Fprintln(os.Stderr, asProg("usage: gpuwarden anomaly --in <telemetry.jsonl> [--format text|json] [--ocsf <file>] [--fail-on low|medium|high] [--platform-namespaces <list>] [--idle-after 1h] [--idle-util 1] [--metrics <file> [--metrics-namespaces]]  (default fail-on: never)"))
		return 2
	}
	switch {
	case *window < 1:
		fmt.Fprintf(os.Stderr, "error: --window must be at least 1 (got %d)\n", *window)
		return 2
	case *minSamples < 1:
		fmt.Fprintf(os.Stderr, "error: --min-samples must be at least 1 (got %d)\n", *minSamples)
		return 2
	case !(*k > 0) || math.IsInf(*k, 0):
		fmt.Fprintf(os.Stderr, "error: --k must be a number greater than 0 (got %v)\n", *k)
		return 2
	case *idleAfter <= 0:
		fmt.Fprintf(os.Stderr, "error: --idle-after must be greater than 0 (got %v)\n", *idleAfter)
		return 2
	case !(*idleUtil > 0 && *idleUtil <= 100):
		fmt.Fprintf(os.Stderr, "error: --idle-util must be above 0 and at most 100 (got %v)\n", *idleUtil)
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
	if err := prepareOCSF(*ocsfPath, *in, *metrics.path); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	var r io.Reader = os.Stdin
	if *in != "-" {
		f, err := os.Open(*in)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		defer f.Close()
		r = f
	}
	recs, err := telemetry.ReadAll(r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	says := func(r telemetry.Record) bool {
		return r.Type != telemetry.TypeSourceState && r.Type != telemetry.TypeHeartbeat
	}
	if !slices.ContainsFunc(recs, says) {
		why := "no telemetry records were read"
		if len(recs) > 0 {
			why = "only source_state and heartbeat records were read"
			if gap := telemetry.ProcGaps(recs).String(); gap != "" {
				why += " (" + gap + ")"
			}
		}
		fmt.Fprintln(os.Stderr, "warning: "+safeText(why)+", so nothing was checked; exit 3 (incomplete)")
		if err := anomalyOCSF(*ocsfPath, true, nil, anomaly.Assess(recs, d), nil,
			[]ocsf.Gap{{Code: "not_judged", About: "records", Title: "Nothing was checked", Detail: why + ", so nothing was checked"}}); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 2
		}
		return 3
	}
	cfg := d
	cfg.Window, cfg.MinSamples, cfg.K = *window, *minSamples, *k
	cfg.IdleAfter, cfg.IdleUtil = *idleAfter, *idleUtil
	cfg.IgnoreNamespaces = splitList(*ignore)
	cfg.HostAllow = splitList(*hostAllow)
	cfg.PlatformNamespaces = platformNS.list()
	findings, declared := anomaly.AnalyzeDeclared(recs, cfg)
	metrics.set(anomalyRun(recs, cfg, findings))

	// The findings cannot speak for processes that were not read.
	var notes []string
	var unjudged []ocsf.Gap // the same, for --ocsf
	gaps := telemetry.ProcGaps(recs)
	if gap := gaps.String(); gap != "" {
		notes = append(notes, "the host view is incomplete: "+gap+". ANM-002, ANM-006 and ANM-007 did not judge them.")
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "host-view", Title: "The host view is incomplete", Detail: notes[len(notes)-1]})
	}
	if gap := telemetry.KubeGapNote(recs); gap != "" {
		notes = append(notes, gap)
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "pod-inventory", Title: "The pod inventory is incomplete", Detail: gap})
	}
	for _, gap := range anomaly.Unjudged(recs) {
		notes = append(notes, gap)
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "unlisted-pods", Title: "Pods that a cut pod list does not have were not judged", Detail: gap})
	}
	notes = append(notes, telemetry.LargeNotes(recs)...)
	if note := anomaly.PlatformNote(declared); note != "" {
		notes = append(notes, note)
	}
	if note := telemetry.NoStateNote(recs); note != "" {
		notes = append(notes, note)
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "source-state", Title: "Source states are missing", Detail: note})
	}
	if len(cfg.IgnoreNamespaces) > 0 {
		names := strings.Join(slices.Sorted(slices.Values(cfg.IgnoreNamespaces)), ",")
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "ignored-namespaces/" + names, Title: "Namespaces were left out",
			Detail: "ANM-001, ANM-002, ANM-005 and ANM-007 skipped the namespaces of --ignore-namespaces: " + names +
				". ANM-003, ANM-004 and ANM-006 do not apply the list."})
	}
	if len(cfg.HostAllow) > 0 {
		unjudged = append(unjudged, ocsf.Declared("host-allow", cfg.HostAllow, "ANM-006 does not report these host processes"))
	}
	if len(cfg.PlatformNamespaces) > 0 {
		effect := "ANM-002 does not report a DaemonSet pod there that holds a device and requests no GPU"
		if note := anomaly.PlatformNote(declared); note != "" {
			effect += ". " + note
		}
		unjudged = append(unjudged, ocsf.Declared("platform-namespaces", cfg.PlatformNamespaces, effect))
	}
	cover := anomaly.Assess(recs, cfg)
	for _, n := range []struct {
		pods  []string
		about string
		text  string
	}{
		{cover.IdleNotJudged, "samples", "utilization samples are missing for %d pod(s) that held GPUs (%s), so ANM-008 did not judge all of their time. That is not a sign that they were busy or idle."},
		{cover.IdleSparse, "rounds", "ANM-008 did not judge all of the time of %d pod(s) that held GPUs (%s): collection rounds are more than " + anomaly.IdleMaxStep.String() + " apart there, and time across such a step is not counted."},
		{cover.IdleRecreated, "recreated", "%d pod(s) (%s) were idle but were created again each time before one of them had held its GPUs for " + idleAfter.String() + ", so ANM-008 did not judge them."},
	} {
		if len(n.pods) > 0 {
			notes = append(notes, fmt.Sprintf(n.text, len(n.pods), strings.Join(n.pods[:min(len(n.pods), 3)], ", ")))
			unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: anomaly.IDIdle + "/" + n.about, Title: anomaly.IDIdle + " did not judge all pods", Detail: notes[len(notes)-1]})
		}
	}
	if pods := cover.UsageUnknown; len(pods) > 0 {
		notes = append(notes, fmt.Sprintf("%d pod(s) (%s) have usage values that are unknown, so the rules that read GPU usage did not judge them: the exporter gave 0 for them and wrote the GPU's load on a line without a pod.", len(pods), strings.Join(pods[:min(len(pods), 3)], ", ")))
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "usage/unmeasured", Title: "GPU usage was unknown", Detail: notes[len(notes)-1]})
	}
	if nodes := cover.UsageBlind; len(nodes) > 0 {
		notes = append(notes, fmt.Sprintf("every GPU usage value of %d node(s) is unknown (%s), so GPU use there was not checked at all and this is not a full check of them.", len(nodes), strings.Join(nodes[:min(len(nodes), 3)], ", ")))
		unjudged = append(unjudged, ocsf.Gap{Code: "not_judged", About: "usage/blind-nodes", Title: "GPU usage of whole nodes was unknown", Detail: notes[len(notes)-1]})
	}
	hasUsage := slices.ContainsFunc(recs, func(r telemetry.Record) bool { return r.Type == telemetry.TypeGPUUsage })
	idleReason := "no pod that held GPUs has " + idleAfter.String() + " of utilization samples in this recording. A shorter recording cannot show an idle pod."
	hasGPUPod := slices.ContainsFunc(recs, func(r telemetry.Record) bool { return r.GPURequest != nil && *r.GPURequest > 0 })
	named := len(cover.IdleNotJudged)+len(cover.IdleSparse)+len(cover.IdleRecreated) > 0
	if hasUsage && hasGPUPod && !named && slices.Contains(cover.NotEvaluated, anomaly.IDIdle) {
		notes = append(notes, anomaly.IDIdle+" not evaluated: "+idleReason)
	}
	type skipped struct {
		Rule   string `json:"rule"`
		Reason string `json:"reason"`
	}
	var notEvaluated []skipped
	reasons := map[string]string{} // for --ocsf
	for _, id := range cover.NotEvaluated {
		reason := "the recording lacks the records this rule needs."
		switch id {
		case anomaly.IDIdle:
			reason = idleReason
		case anomaly.IDXid:
			reason = cover.XidReason
		}
		notEvaluated = append(notEvaluated, skipped{id, reason})
		reasons[id] = reason
	}
	if cover.XidReason != "" {
		reasons[anomaly.IDXid] = cover.XidReason
	}
	if err := anomalyOCSF(*ocsfPath, false, findings, cover, reasons, unjudged); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	// Without any DCGM data ANM-009 is unjudged like the other usage rules,
	// and there is nothing of its own to say in a note.
	if cover.XidReason != "" && hasUsage {
		state := "not evaluated"
		if !slices.Contains(cover.NotEvaluated, anomaly.IDXid) {
			state = "only partly evaluated"
		}
		notes = append(notes, anomaly.IDXid+" "+state+": "+cover.XidReason)
	}
	if *format == "json" {
		if findings == nil {
			findings = []anomaly.Finding{}
		}
		out := map[string]any{"schemaVersion": "1", "records": len(recs), "findings": findings}
		if notes != nil {
			out["notes"] = notes
		}
		if len(gaps.Pods) > 0 {
			out["unreadPods"] = gaps.Pods
		}
		if notEvaluated != nil {
			out["notEvaluated"] = notEvaluated
		}
		if len(declared) > 0 {
			out["declaredPlatformPods"] = declared
		}
		_ = writeJSON(os.Stdout, out)
	} else {
		fmt.Printf("%d records, %d findings\n", len(recs), len(findings))
		for _, n := range notes {
			fmt.Printf("\nnote: %s\n", safeText(n))
		}
		for _, f := range findings {
			where := f.Namespace
			if f.Pod != "" {
				where += "/" + f.Pod
			}
			fmt.Printf("\n[%s] %s score %.0f  %s on %s\n  %s\n  first %s, last %s, seen %d times\n",
				strings.ToUpper(string(f.Severity)), f.ID, f.Score, safeText(where), safeText(f.Node), safeText(f.Reason),
				f.FirstSeen.Format(time.RFC3339), f.LastSeen.Format(time.RFC3339), f.Count)
		}
	}
	if threshold != "" {
		for _, f := range findings {
			if f.Severity.Rank() >= threshold.Rank() {
				return 1
			}
		}
	}
	return 0
}

// anomalyOCSF writes the events of an anomaly run, when asked for. incomplete
// says that the command exits 3.
func anomalyOCSF(path string, incomplete bool, findings []anomaly.Finding, coverage anomaly.Coverage, reasons map[string]string, gaps []ocsf.Gap) error {
	if path == "" {
		return nil
	}
	data, err := ocsf.Anomaly(findings, coverage, reasons, gaps, ocsf.Run{Version: version, At: time.Now(), Incomplete: incomplete})
	return writeOCSF(path, data, err)
}

func hostname() string {
	h, _ := os.Hostname()
	return h
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// safeText escapes control characters so record fields cannot forge lines in
// the text output.
func safeText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}
