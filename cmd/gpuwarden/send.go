// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/internal/send"
)

const sendUsage = `usage: gpuwarden send --in <ocsf file> [--otlp <url>] [--webhook <url>] [--alertmanager <url>]

Sends what scan, anomaly or correlate wrote with --ocsf. Nothing is sent without a target.
  --in <file>             the file written with --ocsf
  --otlp <url>            OpenTelemetry collector, OTLP/HTTP with JSON; a URL without a path gets /v1/logs
  --webhook <url>         POST a JSON document with the findings (docs/INTEGRATIONS.md)
  --alertmanager <url>    Prometheus Alertmanager; /api/v2/alerts is added to the URL
  --otlp-token-file, --webhook-token-file, --alertmanager-token-file <file>
                          bearer token of that target. Without the flag it is read from
                          GPUWARDEN_OTLP_TOKEN, GPUWARDEN_WEBHOOK_TOKEN, GPUWARDEN_ALERTMANAGER_TOKEN
  --ca-file <file>        PEM certificates of a private CA, trusted beside the system's
  --insecure-http         allow plain http to a host that is not loopback
  --cluster <name>        name of the cluster; set it when several clusters send to one place
  --alert-ttl <duration>  how long an alert stays active if it is not sent again (default 24h)
  --timeout <duration>    time limit of one request (default 10s)
  --max-time <duration>   time limit of one target; targets are sent to side by side (default 2m)

Exit codes:
  0  every target accepted everything. This is about delivery, not about the findings
  2  usage error, or the file could not be read; nothing was sent
  3  delivered, but the file is damaged, has no single run record at its end, does not hold
     the number of events the run wrote, or is over a limit, so some of it may be missing
  4  a target did not accept everything`

const minAlertTTL = time.Minute

// The largest token and CA file.
const (
	maxTokenFile = 8 << 10
	maxCAFile    = 1 << 20
)

func readBounded(path string, limit int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err == nil && len(data) > limit {
		err = fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return data, err
}

func runSend(args []string) int {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	in := fs.String("in", "", "")
	kinds := []string{send.OTLP, send.Webhook, send.Alertmanager}
	urls, tokenFiles := map[string]*string{}, map[string]*string{}
	for _, k := range kinds {
		urls[k], tokenFiles[k] = fs.String(k, "", ""), fs.String(k+"-token-file", "", "")
	}
	caFile := fs.String("ca-file", "", "")
	insecure := fs.Bool("insecure-http", false, "")
	cluster := fs.String("cluster", "", "")
	ttl := fs.Duration("alert-ttl", 24*time.Hour, "")
	timeout := fs.Duration("timeout", 10*time.Second, "")
	maxTime := fs.Duration("max-time", 2*time.Minute, "")
	usageError := func(format string, a ...any) int {
		fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
		return 2
	}
	// The error of the flag package quotes values, and a URL or a token given
	// by mistake must not be printed.
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		fmt.Println(asProg(sendUsage))
		return 0
	case err != nil || fs.NArg() > 0:
		return usageError("unknown flag, missing value or extra argument\n%s", asProg(sendUsage))
	}
	if *in == "" {
		return usageError("--in is needed\n%s", asProg(sendUsage))
	}
	if *ttl < minAlertTTL {
		return usageError("--alert-ttl must be at least %s: an alert that has ended before it arrives is accepted and not kept", minAlertTTL)
	}
	if *timeout <= 0 || *maxTime <= 0 {
		return usageError("--timeout and --max-time must be greater than 0")
	}
	// The end of an alert is set when sending starts, so it has to be later
	// than the last request can be.
	if *urls[send.Alertmanager] != "" && *ttl-*maxTime < minAlertTTL {
		return usageError("--alert-ttl must be at least %s longer than --max-time", minAlertTTL)
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	var targets []send.Target
	for _, k := range kinds {
		if !given[k] {
			if given[k+"-token-file"] {
				return usageError("--%s-token-file needs --%s", k, k)
			}
			continue
		}
		token := os.Getenv("GPUWARDEN_" + strings.ToUpper(k) + "_TOKEN")
		if given[k+"-token-file"] {
			data, err := readBounded(*tokenFiles[k], maxTokenFile)
			if err != nil {
				return usageError("--%s-token-file: %v", k, err)
			}
			if token = string(bytes.TrimSpace(data)); token == "" {
				return usageError("--%s-token-file: the file is empty", k)
			}
		}
		t, err := send.NewTarget(k, *urls[k], strings.TrimSpace(token), *insecure)
		if err != nil {
			return usageError("--%s: %v", k, err)
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return usageError("no target: give --otlp, --webhook or --alertmanager")
	}
	var ca []byte
	if given["ca-file"] {
		var err error
		if ca, err = readBounded(*caFile, maxCAFile); err != nil {
			return usageError("--ca-file: %v", err)
		}
		if ca == nil {
			ca = []byte{}
		}
	}
	client, err := send.NewClient(ca, *timeout)
	if err != nil {
		return usageError("--ca-file: %v", err)
	}

	// Only a regular file: a pipe or a device could keep the command waiting.
	if st, err := os.Stat(*in); err != nil {
		return usageError("--in: %v", err)
	} else if !st.Mode().IsRegular() {
		return usageError("--in: %s is not a regular file", *in)
	}
	f, err := os.Open(*in)
	if err != nil {
		return usageError("--in: %v", err)
	}
	defer f.Close()
	rep, err := send.Read(f)
	if err != nil {
		return usageError("--in: %v", err)
	}
	complete := ""
	if !rep.Complete() {
		complete = "; the report is incomplete, and what is sent says so"
	}
	fmt.Fprintf(os.Stderr, "%d findings, %d things not judged%s\n", rep.Findings, rep.NotJudged, complete)

	meta := send.Meta{Cluster: *cluster, Now: time.Now()}
	code := 0
	if !rep.Whole() {
		fmt.Fprintf(os.Stderr, "error: %s is not whole: %d lines could not be read, %d events did not fit in the limits, one run record at the end: %t, as many events as the run wrote: %t, longer than what is read: %t\n",
			*in, rep.Damaged, rep.Dropped, rep.Ran, !rep.Miscounted, rep.Cut)
		code = 3
	}
	// Each target has its own goroutine and time limit, so that a slow one does
	// not use up the time of another.
	type outcome struct {
		res send.Result
		err error
	}
	done := make([]chan outcome, len(targets))
	for i, t := range targets {
		if !t.Encrypted() && *insecure {
			fmt.Fprintf(os.Stderr, "warning: %s: findings and any token go unencrypted\n", t)
		}
		done[i] = make(chan outcome, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), *maxTime)
			defer cancel()
			res, err := client.Send(ctx, t, rep, meta, *ttl)
			done[i] <- outcome{res, err}
		}()
	}
	for i, t := range targets {
		o := <-done[i]
		if o.res.Warning != "" {
			fmt.Fprintf(os.Stderr, "warning: %s: the collector said: %s\n", t, o.res.Warning)
		}
		if o.err != nil {
			fmt.Fprintf(os.Stderr, "error: %s: not delivered: %v; %d of %d requests accepted\n", t, o.err, o.res.Requests, o.res.Total)
			code = 4
			continue
		}
		fmt.Fprintf(os.Stderr, "%s: accepted %d records in %d requests\n", t, o.res.Sent, o.res.Requests)
	}
	return code
}
