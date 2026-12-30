// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/nodecheck"
)

const maxNodeCheckTimeout = 30 * time.Second

// alwaysExitZero looks for --always-exit-zero before the flags are parsed. In
// a Slurm Prolog or Epilog a non-zero exit drains the node, so a mistake in
// the other flags must not cause one.
func alwaysExitZero(args []string) bool {
	on := false
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if name != "always-exit-zero" {
			continue
		}
		v, err := strconv.ParseBool(value)
		on = !hasValue || err != nil || v
	}
	return on
}

func nodeCheck(args []string) (code int) {
	reportOnly := alwaysExitZero(args)
	defer func() {
		if recover() != nil {
			fmt.Println("GPUWARDEN UNKNOWN - node-check failed inside gpuwarden")
			code = 3
		}
		if reportOnly {
			code = 0
		}
	}()

	fs := flag.NewFlagSet("node-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	format := fs.String("format", nodecheck.FormatNagios, "nagios, json, npd (Node Problem Detector) or nhc (LBNL Node Health Check)")
	root := fs.String("root", "/", "folder that holds proc, sys, dev and etc, for a container that mounts the node's / elsewhere")
	timeout := fs.Duration("timeout", nodecheck.DefaultTimeout, "checks still running after this are UNKNOWN (at most 30s)")
	failOn := fs.String("fail-on", "", "npd and nhc only: lowest state reported as a problem: critical (default), warning, unknown or never")
	fs.Bool("always-exit-zero", false, "report, but always exit 0, for Slurm Prolog, Epilog and HealthCheckProgram")
	confDir := fs.String("slurm-conf-dir", "", "folder with slurm.conf and cgroup.conf (default: the usual ones)")
	minUID := fs.Uint("min-uid", nodecheck.DefaultMinUID, "users below this ID are system accounts")
	allow := fs.String("allow-uid", "", "comma list of user IDs that may be on the node without a job")
	ending := fs.String("ending-job", "", "ID of the job whose Epilog is running, so it no longer counts as running")
	skip := fs.String("skip", "", "comma list of checks not to run: "+strings.Join(nodecheck.IDs(), ", "))
	details := fs.Bool("details", false, "add process IDs, user IDs and file names (json format)")
	expect := fs.Bool("expect-confidential", false, "this node should have a confidential computing setup, so a missing part is CRITICAL")
	confCompute := fs.String("conf-compute-file", "", "file with saved output of nvidia-smi conf-compute -q and -d, at most 24 hours old")
	gpuMemory := fs.String("gpu-memory-file", "", "file with saved output of nvidia-smi --query-gpu (columns in docs/GUIDE.md), at most 24 hours old; turns on gpu-memory, and gpu-iommu for GPUs that are not bound to VFIO")

	usageError := func(msg string) int {
		fmt.Fprintln(os.Stderr, "error:", msg)
		fmt.Println("GPUWARDEN UNKNOWN - usage error, see gpuwarden node-check -h")
		return 3 // 2 would read as CRITICAL
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Println("Usage: gpuwarden node-check [options]\n\nChecks tenant isolation on this node. Reads local files only and changes nothing.\nThe cc checks show what the node reports about confidential computing. Root on\nthe node can fake it, so it is no proof.\n\nA slurmd or slurmstepd in a container is not taken as this node's. Where Slurm\nitself runs in containers, gpu-fencing and the leftover checks show as not\napplicable, or as UNKNOWN where the node has job cgroups and no slurmd.\n\nExit codes: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN (npd and nhc: see docs/GUIDE.md).\n\nOptions:")
			fs.SetOutput(os.Stdout)
			fs.PrintDefaults()
			return 0
		}
		return usageError(err.Error())
	}
	if fs.NArg() > 0 {
		return usageError("node-check takes no arguments")
	}
	formats := []string{nodecheck.FormatNagios, nodecheck.FormatJSON, nodecheck.FormatNPD, nodecheck.FormatNHC}
	if !slices.Contains(formats, *format) {
		return usageError("--format must be nagios, json, npd or nhc")
	}
	if *failOn != "" {
		if *format != nodecheck.FormatNPD && *format != nodecheck.FormatNHC {
			return usageError("--fail-on only applies to --format npd and nhc")
		}
		if !slices.Contains([]string{"critical", "warning", "unknown", "never"}, *failOn) {
			return usageError("--fail-on must be critical, warning, unknown or never")
		}
	}
	if *timeout <= 0 || *timeout > maxNodeCheckTimeout {
		return usageError("--timeout must be above 0 and at most 30s")
	}
	if *minUID == 0 || *minUID > 1<<32-1 {
		return usageError("--min-uid must be a user ID above 0")
	}
	opt := nodecheck.Options{Root: *root, Timeout: *timeout, SlurmConfDir: *confDir,
		MinUID: uint32(*minUID), EndingJob: *ending, Details: *details,
		ExpectConfidential: *expect, ConfComputeFile: *confCompute,
		GPUMemoryFile: *gpuMemory}
	if strings.Trim(*ending, "0123456789") != "" {
		return usageError("--ending-job must be a job ID")
	}
	for _, v := range splitList(*allow) {
		uid, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return usageError("--allow-uid takes user IDs")
		}
		opt.AllowUIDs = append(opt.AllowUIDs, uint32(uid))
	}
	for _, id := range splitList(*skip) {
		if !slices.Contains(nodecheck.IDs(), id) {
			return usageError("--skip names no known check: " + strconv.QuoteToASCII(id))
		}
		opt.Skip = append(opt.Skip, id)
	}

	rep := nodecheck.Run(opt)
	rep.Version = version
	if *format == nodecheck.FormatJSON {
		data, err := nodecheck.JSON(rep)
		if err != nil {
			return usageError(err.Error())
		}
		_, _ = os.Stdout.Write(data)
	} else {
		fmt.Println(nodecheck.Line(rep, *format))
	}
	return nodecheck.ExitCode(rep, *format, *failOn)
}
