// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/pkg/anomaly"
	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/findingmetrics"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

const (
	metricsUsage   = "write the result to this file in the Prometheus text format (docs/INTEGRATIONS.md)"
	metricsNSUsage = "with --metrics: also count findings by tenant namespace. Whoever can read the metrics sees the namespace names"
)

// metricsOut writes the --metrics file of one command when the command ends,
// however it ends. A command that never reaches set() writes a run that is not
// complete and has no findings.
type metricsOut struct {
	command    string
	path       *string
	namespaces *bool
	run        *findingmetrics.Run
}

func metricsFlags(fs *flag.FlagSet, command string) *metricsOut {
	return &metricsOut{command: command, path: fs.String("metrics", "", metricsUsage),
		namespaces: fs.Bool("metrics-namespaces", false, metricsNSUsage)}
}

func (m *metricsOut) set(r findingmetrics.Run) { m.run = &r }

// finish writes the file and returns the exit code of the command. A write
// that fails must not leave a clean exit: the file on disk is then from an
// earlier run.
func (m *metricsOut) finish(code int) int {
	if *m.path == "" {
		if *m.namespaces && code != 2 {
			fmt.Fprintln(os.Stderr, "error: --metrics-namespaces needs --metrics <file>")
			return 2
		}
		return code
	}
	// -h: nothing ran.
	if m.run == nil && code == 0 {
		return code
	}
	r := findingmetrics.Run{}
	if m.run != nil {
		r = *m.run
	}
	r.Command, r.Time, r.Namespaces = m.command, time.Now(), *m.namespaces
	// Exit 2 says the command could not do its job, whatever it had checked.
	if code == 2 {
		r.Complete = false
	}
	if err := findingmetrics.WriteFile(*m.path, findingmetrics.Render(r)); err != nil {
		fmt.Fprintf(os.Stderr, "error: could not write the metrics file, so it does not show this run: %v\n", err)
		if code == 0 {
			return 2
		}
	}
	return code
}

// scanRun turns a scan into metrics. inputsRead is false when files were
// skipped: then no rule saw all its input and none may report 0.
func scanRun(rs []rules.Rule, findings []rules.Finding, skips []rules.Skip, inputsRead bool) findingmetrics.Run {
	r := findingmetrics.Run{
		Complete:   inputsRead && !rules.Incomplete(skips),
		Severities: []string{"critical", "high", "medium", "low"},
	}
	for _, f := range findings {
		r.Findings = append(r.Findings, findingmetrics.Finding{Rule: f.RuleID, Severity: f.Severity, Namespace: report.AffectedNamespace(f)})
	}
	judged := map[string]bool{} // rules that may not report 0
	for _, s := range skips {
		// A note on what a passing setting does not cover leaves the rule
		// evaluated.
		if s.Reason == rules.SkipNotCovered {
			continue
		}
		if judged[s.RuleID] {
			continue // one series per rule, however many reasons it has
		}
		judged[s.RuleID] = true
		switch {
		case s.Reason == rules.SkipPlatform, s.Reason == rules.SkipNoClaim:
			r.NotApplicable = append(r.NotApplicable, s.RuleID)
		case s.Reason == rules.SkipNotCollected && !s.Partial:
			r.NotEvaluated = append(r.NotEvaluated, s.RuleID)
		default:
			r.Partial = append(r.Partial, s.RuleID)
		}
	}
	if inputsRead {
		for _, rule := range rs {
			if !judged[rule.ID] {
				r.Evaluated = append(r.Evaluated, rule.ID)
			}
		}
	}
	return r
}

func anomalyRun(recs []telemetry.Record, cfg anomaly.Config, findings []anomaly.Finding) findingmetrics.Run {
	c := anomaly.Assess(recs, cfg)
	// A GPU shows no Xid value until its first fault, so missing values are
	// the normal state and do not make the run incomplete. ANM-009 is still
	// reported as partial or not evaluated, and a DCGM that was not read
	// leaves other rules unjudged.
	other := func(id string) bool { return id != anomaly.IDXid }
	r := findingmetrics.Run{
		Complete:   !slices.ContainsFunc(c.Partial, other) && !slices.ContainsFunc(c.NotEvaluated, other),
		Severities: []string{"high", "medium", "low"},
		Evaluated:  c.Evaluated, Partial: c.Partial, NotEvaluated: c.NotEvaluated,
	}
	var in newest
	for _, rec := range recs {
		if rec.Type != telemetry.TypeSourceState {
			in.add(rec.Time)
		}
	}
	r.Inputs = []findingmetrics.Input{{Newest: in.t}}
	r.Complete = r.Complete && !in.onlyFuture()
	for _, f := range findings {
		r.Findings = append(r.Findings, findingmetrics.Finding{Rule: f.ID, Severity: string(f.Severity), Namespace: f.Namespace})
	}
	return r
}

// newest keeps the latest record time it sees. Times ahead of this clock are
// ignored: one of them would make an old recording look current for ever.
type newest struct {
	t     time.Time
	ahead bool // a time ahead of the clock was seen
}

func (n *newest) add(t time.Time) {
	switch {
	case t.After(time.Now().Add(5 * time.Minute)):
		n.ahead = true
	case t.After(n.t):
		n.t = t
	}
}

// onlyFuture means the input has times and none can be true, so its age cannot
// be told.
func (n newest) onlyFuture() bool { return n.ahead && n.t.IsZero() }

// layerTimes is the newest record of each layer that was read. The scheduler
// layer has two sources, so the sacct file gets a time of its own: fresh pod
// records must not hide an old one. ok is false when the times of a layer are
// all in the future.
func layerTimes(ds *correlate.Dataset) (inputs []findingmetrics.Input, ok bool) {
	var sched, sacct, gpu, host, network newest
	for _, r := range ds.Telemetry {
		switch r.Type {
		case telemetry.TypePod:
			sched.add(r.Time)
		case telemetry.TypeGPUUsage:
			gpu.add(r.Time)
		case telemetry.TypeGPUProcess:
			host.add(r.Time)
		}
	}
	for _, j := range ds.Jobs {
		sacct.add(j.Start)
		sacct.add(j.End)
	}
	for _, f := range ds.Flows {
		network.add(f.Time.Add(time.Duration(f.DurationSeconds * float64(time.Second))))
	}
	ok = true
	for _, l := range []struct {
		name string
		n    newest
	}{
		{string(correlate.Scheduler), sched}, {"sacct", sacct}, {string(correlate.GPU), gpu},
		{string(correlate.Host), host}, {string(correlate.Network), network},
	} {
		inputs = append(inputs, findingmetrics.Input{Layer: l.name, Newest: l.n.t})
		ok = ok && !l.n.onlyFuture()
	}
	return inputs, ok
}

func correlateRun(ds *correlate.Dataset, rep correlate.Report) findingmetrics.Run {
	inputs, timesOK := layerTimes(ds)
	r := findingmetrics.Run{
		Complete:   timesOK && !rep.Incomplete() && !rep.NothingEvaluated(),
		Severities: []string{"high", "medium", "low"},
		Inputs:     inputs,
	}
	inputsRead := true
	for _, l := range rep.Layers {
		if l.Status == correlate.LayerDegraded || l.Status == correlate.LayerUnreadable {
			inputsRead = false
		}
	}
	for _, s := range rep.Rules {
		switch s.Status {
		case correlate.StatusEvaluated:
			if inputsRead {
				r.Evaluated = append(r.Evaluated, s.ID)
			}
		case correlate.StatusDegraded:
			r.Partial = append(r.Partial, s.ID)
		default:
			r.NotEvaluated = append(r.NotEvaluated, s.ID)
		}
	}
	// Only the Kubernetes namespace. The tenant of a finding can be a Slurm
	// account or user, which is never published.
	for _, f := range rep.Findings {
		r.Findings = append(r.Findings, findingmetrics.Finding{Rule: f.ID, Severity: string(f.Severity), Namespace: f.Entities.Namespace})
	}
	return r
}

const exporterUsage = `usage: gpuwarden exporter --file <metrics file> [--listen :9403]

Serves the file written by --metrics on /metrics and nothing else, over plain
HTTP with no authentication. It reads the file on each request, so it shows the
latest run. It needs no access to the cluster.`

func runExporter(args []string) int {
	fs := flag.NewFlagSet(prog+" exporter", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "", "")
	listen := fs.String("listen", ":9403", "")
	err := fs.Parse(args)
	if err == flag.ErrHelp {
		fmt.Println(exporterUsage)
		return 0
	}
	if err != nil || fs.NArg() > 0 || *file == "" {
		fmt.Fprintln(os.Stderr, exporterUsage)
		return 2
	}
	srv := &http.Server{
		Handler:           findingmetrics.Handler(*file),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := net.Listen("tcp", *listen)
	if err == nil {
		err = serveUntil(ctx, srv, ln)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// serveUntil serves until ctx ends and then returns only when the requests in
// flight are answered, or after five seconds.
func serveUntil(ctx context.Context, srv *http.Server, ln net.Listener) error {
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(c)
}
