// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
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
		judged[s.RuleID] = true
		switch {
		case s.Reason == rules.SkipPlatform:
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
	r := findingmetrics.Run{
		Complete:   len(c.Partial) == 0 && len(c.NotEvaluated) == 0,
		Severities: []string{"high", "medium", "low"},
		Evaluated:  c.Evaluated, Partial: c.Partial, NotEvaluated: c.NotEvaluated,
	}
	for _, f := range findings {
		r.Findings = append(r.Findings, findingmetrics.Finding{Rule: f.ID, Severity: string(f.Severity), Namespace: f.Namespace})
	}
	return r
}

func correlateRun(rep correlate.Report) findingmetrics.Run {
	r := findingmetrics.Run{
		Complete:   !rep.Incomplete() && !rep.NothingEvaluated(),
		Severities: []string{"high", "medium", "low"},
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
	fs := flag.NewFlagSet("exporter", flag.ContinueOnError)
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
		Addr: *listen, Handler: findingmetrics.Handler(*file),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}
