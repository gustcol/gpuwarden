// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/pkg/collect"
)

// createOutput makes the --json file, never over an old one. Tests replace it.
var createOutput = func(path string) (io.WriteCloser, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
}

// attestRoots replaces the pinned AMD roots in tests. There is no flag for it.
var attestRoots []attest.AMDRoot

func attestCmd(args []string) int {
	// Without this, a closed pipe on stdout kills the process, and a result
	// file would stay behind. With it the write fails and ends with 2.
	brokenPipe := make(chan os.Signal, 1)
	signal.Notify(brokenPipe, syscall.SIGPIPE)
	defer signal.Stop(brokenPipe)
	if len(args) > 0 {
		switch args[0] {
		case "nonce":
			return attestNonce(args[1:])
		case "verify":
			return attestVerify(args[1:])
		case "help", "-h", "--help", "-help":
			return help()
		}
	}
	attestUsage(os.Stderr)
	return 2
}

// writeFailed reports output that did not get out: never exit 0 after that.
func writeFailed(err error) int {
	fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
	return 2
}

func help() int {
	if err := attestUsage(os.Stdout); err != nil {
		return writeFailed(err)
	}
	return 0
}

func attestUsage(w io.Writer) error {
	_, err := fmt.Fprintln(w, asProg(`Usage:
  gpuwarden attest nonce --out <nonce.json> [--report-data <file>]
  gpuwarden attest verify --nonce <nonce.json> [--snp-report <file> --certs <file or folder>]
                 [--nras-token <file> --nvidia-keys <jwks.json> --nvidia-root <pem>]
                 [--policy <policy.json>] [--max-age <duration>] [--json <file>]

Checks attestation evidence offline against a nonce issued here. It makes no
network connection and collects no evidence: see docs/GUIDE.md. No NVIDIA root
is built in: a token result is only as good as the --nvidia-root certificate
you name.

Exit codes of verify:
  0  everything asked for was verified
  1  the evidence fails a check
  2  usage error, or the policy or the output file cannot be used
  3  something needed is missing, unreadable or not judged`))
	return err
}

// parseAttestFlags refuses a flag given twice: only one of the two files would
// be checked, and the result would read as if both were.
func parseAttestFlags(fs *flag.FlagSet, args []string, repeatable ...string) (code int, ok bool) {
	fs.SetOutput(io.Discard)
	seen := map[string]bool{}
	for _, a := range args {
		name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || fs.Lookup(name) == nil {
			continue
		}
		again := seen[name]
		seen[name] = true
		for _, r := range repeatable {
			again = again && name != r
		}
		if again {
			fmt.Fprintf(os.Stderr, "error: --%s was given twice\n", name)
			return 2, false
		}
	}
	err := fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return help(), false
	case err != nil:
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2, false
	case fs.NArg() > 0:
		fmt.Fprintf(os.Stderr, "error: unexpected argument %s\n", collect.Quoted(fs.Arg(0)))
		return 2, false
	}
	empty := ""
	fs.Visit(func(f *flag.Flag) {
		if f.Value.String() == "" {
			empty = f.Name
		}
	})
	if empty != "" {
		fmt.Fprintf(os.Stderr, "error: --%s is empty\n", empty)
		return 2, false
	}
	return 0, true
}

func attestNonce(args []string) int {
	fs := flag.NewFlagSet("attest nonce", flag.ContinueOnError)
	out := fs.String("out", "", "new file for the nonce and its time")
	reportData := fs.String("report-data", "", "new file for the 64 bytes of an SEV-SNP report request")
	if code, ok := parseAttestFlags(fs, args); !ok {
		return code
	}
	if *out == "" {
		fmt.Fprintln(os.Stderr, "error: --out is required")
		return 2
	}
	n, err := attest.NewNonce(*out, *reportData, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
		return 2
	}
	if _, err := fmt.Printf("%x\n", n.Value); err != nil {
		return writeFailed(err)
	}
	return 0
}

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func attestVerify(args []string) int {
	fs := flag.NewFlagSet("attest verify", flag.ContinueOnError)
	in := attest.Input{AMDRoots: attestRoots}
	var certs listFlag
	fs.StringVar(&in.NonceFile, "nonce", "", "file written by attest nonce")
	fs.StringVar(&in.SNPReport, "snp-report", "", "SEV-SNP attestation report, 1184 bytes")
	fs.Var(&certs, "certs", "VCEK or VLEK certificate, PEM or DER, or a folder; may be repeated")
	fs.StringVar(&in.Token, "nras-token", "", "NRAS response or nvattest JSON output")
	fs.StringVar(&in.NVIDIAKeys, "nvidia-keys", "", "saved NRAS JWKS")
	fs.StringVar(&in.NVIDIARoot, "nvidia-root", "", "CA certificate you trust for NRAS signing keys")
	policyPath := fs.String("policy", "", "JSON policy")
	maxAge := fs.Duration("max-age", 0, "oldest accepted nonce (default 1h; cannot loosen the policy's maxAge)")
	jsonPath := fs.String("json", "", "also write the result as JSON to this new file")
	if code, ok := parseAttestFlags(fs, args, "certs"); !ok {
		return code
	}
	in.CertPaths = certs
	usage := ""
	maxAgeSet := false
	fs.Visit(func(f *flag.Flag) { maxAgeSet = maxAgeSet || f.Name == "max-age" })
	switch {
	case in.NonceFile == "":
		usage = "--nonce is required"
	case maxAgeSet && *maxAge <= 0:
		usage = "--max-age must be positive"
	case in.SNPReport == "" && len(in.CertPaths) > 0:
		usage = "--certs needs --snp-report"
	case in.Token == "" && (in.NVIDIAKeys != "" || in.NVIDIARoot != ""):
		usage = "--nvidia-keys and --nvidia-root need --nras-token"
	}
	if usage != "" {
		fmt.Fprintln(os.Stderr, "error:", usage)
		return 2
	}
	if *policyPath != "" {
		p, err := attest.LoadPolicy(*policyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", collect.Escaped(err.Error()))
			return 2
		}
		in.Policy = p
	}
	if in.SNPReport == "" && in.Token == "" && in.Policy.SNP == nil && in.Policy.NVIDIA == nil {
		fmt.Fprintln(os.Stderr, "error: nothing to verify: give --snp-report or --nras-token")
		return 2
	}
	// The JSON file is created before the checks, and never over an old one: a
	// stale "verified" must not survive a run that could not write.
	var jsonFile io.WriteCloser
	if *jsonPath != "" {
		f, err := createOutput(*jsonPath)
		if err != nil {
			return writeFailed(err)
		}
		jsonFile = f
	}
	in.MaxAge, in.Now = *maxAge, time.Now()
	res := attest.Verify(in)
	// The JSON goes first: the text must not say "verified" when the run then
	// ends with 2. A result file that says more than the exit code is removed.
	discard := func(err error) int {
		if jsonFile != nil {
			if rmErr := os.Remove(*jsonPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
				err = errors.Join(err, rmErr)
			}
		}
		return writeFailed(err)
	}
	if jsonFile != nil {
		enc := json.NewEncoder(jsonFile)
		enc.SetIndent("", "  ")
		err := enc.Encode(struct {
			Version string `json:"version"`
			attest.Result
		}{version, res})
		if err = errors.Join(err, jsonFile.Close()); err != nil {
			return discard(err)
		}
	}
	var text bytes.Buffer
	printAttest(&text, res)
	if _, err := os.Stdout.Write(text.Bytes()); err != nil {
		return discard(err)
	}
	return res.ExitCode
}

func printAttest(w io.Writer, res attest.Result) {
	names := map[string]string{"sev-snp": "AMD SEV-SNP report", "nvidia-token": "NVIDIA attestation token"}
	for _, s := range res.Evidence {
		fmt.Fprintln(w, names[s.Kind])
		for _, it := range s.Items {
			level := ""
			if it.Level != "" {
				level = " [" + it.Level + "]"
			}
			fmt.Fprintf(w, "  %-11s  %s (%s): %s%s\n", it.Status, collect.Escaped(it.ID), it.Reason, collect.Escaped(it.Detail), level)
		}
	}
	fmt.Fprintf(w, "Result: %s (exit %d)\n", res.Result, res.ExitCode)
	fmt.Fprintln(w, "Not shown by any result:")
	for _, n := range res.NotShown {
		fmt.Fprintln(w, "  -", n)
	}
}
