// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNodeCheckExitCodes(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "nope")
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"nothing to read":        {[]string{"--root", missing}, 3},
		"report only":            {[]string{"--root", missing, "--always-exit-zero"}, 0},
		"bad flag":               {[]string{"--no-such-flag"}, 3},
		"bad flag, report only":  {[]string{"--no-such-flag", "--always-exit-zero"}, 0},
		"bad value, report only": {[]string{"-always-exit-zero", "--timeout", "soon"}, 0},
		"bad format":             {[]string{"--format", "xml"}, 3},
		"bad check name":         {[]string{"--skip", "nope"}, 3},
		"bad job":                {[]string{"--ending-job", "x;y"}, 3},
		"fail-on with nagios":    {[]string{"--fail-on", "warning"}, 3},
		"extra argument":         {[]string{"now"}, 3},
		"help":                   {[]string{"-h"}, 0},
		"npd unknown":            {[]string{"--root", missing, "--format", "npd"}, 3},
		"nhc unknown":            {[]string{"--root", missing, "--format", "nhc"}, 0},
		"confidential flags":     {[]string{"--root", missing, "--expect-confidential", "--conf-compute-file", missing}, 3},
	} {
		if got := run(append([]string{"node-check"}, tc.args...)); got != tc.code {
			t.Errorf("%s: exit %d, want %d", name, got, tc.code)
		}
	}
}

// The example hooks must not drain a node by accident.
func TestNodeCheckExampleHooks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	dir, err := filepath.Abs("../../deploy/node-check")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	fake := filepath.Join(bin, "gpuwarden")
	write := func(body string) {
		if err := os.WriteFile(fake, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bash := func(script string) (string, error) {
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "GPUWARDEN_BIN=" + fake, "GPUWARDEN_LOGGER=true", "SLURM_JOB_ID=42", "GPUWARDEN_RUN=" + bin}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// Prolog, Epilog and HealthCheckProgram scripts exit 0 whatever happens.
	for _, script := range []string{"slurm-prolog.sh", "slurm-epilog.sh", "slurm-healthcheck.sh"} {
		for _, body := range []string{"echo CRITICAL; exit 2", "kill -9 $$"} {
			write(body)
			if out, err := bash(filepath.Join(dir, script)); err != nil {
				t.Errorf("%s with %q: %v %s", script, body, err, out)
			}
		}
		if err := os.Remove(fake); err != nil {
			t.Fatal(err)
		}
		if out, err := bash(filepath.Join(dir, script)); err != nil {
			t.Errorf("%s without the binary: %v %s", script, err, out)
		}
	}
	var npd struct {
		PluginConfig struct {
			SkipInitialStatus bool `json:"skip_initial_status"`
		} `json:"pluginConfig"`
		Conditions []struct{ Reason string } `json:"conditions"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "npd-gpuwarden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &npd); err != nil {
		t.Errorf("npd-gpuwarden.json: %v", err)
	}
	// Without this, Node Problem Detector reports the condition as False when
	// it starts, before the check has run.
	if !npd.PluginConfig.SkipInitialStatus {
		t.Error("npd-gpuwarden.json: skip_initial_status is not true")
	}
	// Node Problem Detector also gives this reason to an Unknown condition.
	if len(npd.Conditions) != 1 || npd.Conditions[0].Reason != "GPUIsolationNodeCheck" {
		t.Errorf("npd-gpuwarden.json: the default reason must not read as a pass: %v", npd.Conditions)
	}

	nhc := `die() { echo "DIE $*"; return 1; }; log() { echo "LOG $*"; }; . ` + filepath.Join(dir, "gpuwarden.nhc") + `; check_gpuwarden_node; echo "rc=$?"`
	for body, wants := range map[string][]string{
		`echo "args: $*"`:      {"rc=0", "--format nhc --fail-on never"},
		"echo BAD; exit 1":     {"DIE 1 check_gpuwarden_node:  BAD", "rc=1"},
		"echo crashed; exit 2": {"LOG", "rc=0"},
	} {
		write(body)
		out, _ := bash(nhc)
		for _, w := range wants {
			if !strings.Contains(out, w) {
				t.Errorf("nhc with %q: %q lacks %q", body, out, w)
			}
		}
	}
}

// A process stuck in the kernel cannot be killed. The hooks must not wait for
// it, nor for a logger that hangs.
func TestNodeCheckHooksDoNotWaitForAStuckProcess(t *testing.T) {
	dir, err := filepath.Abs("../../deploy/node-check")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The child keeps the output open after the parent is gone, as a process
	// that SIGKILL cannot end would.
	stuck := script("stuck", "sleep 40 & exec sleep 40")
	quick := script("quick", "echo CRITICAL")
	hang := script("logger", "exec sleep 40")
	nhc := `die() { :; }; log() { :; }; . ` + filepath.Join(dir, "gpuwarden.nhc") + `; check_gpuwarden_node`
	for _, tc := range []struct{ name, command, bin, logger string }{
		{"prolog", filepath.Join(dir, "slurm-prolog.sh"), stuck, "true"},
		{"epilog", filepath.Join(dir, "slurm-epilog.sh"), stuck, "true"},
		{"healthcheck", filepath.Join(dir, "slurm-healthcheck.sh"), stuck, "true"},
		{"nhc", nhc, stuck, "true"},
		{"logger", filepath.Join(dir, "slurm-epilog.sh"), quick, hang},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.Command("bash", "-c", tc.command)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "GPUWARDEN_BIN=" + tc.bin, "GPUWARDEN_LOGGER=" + tc.logger, "GPUWARDEN_WAIT=1", "GPUWARDEN_RUN=" + t.TempDir()}
			start := time.Now()
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("%v: %s", err, out)
			}
			if took := time.Since(start); took > 9*time.Second {
				t.Errorf("waited %v", took)
			}
		})
	}
}

func TestNodeCheckHooksSayWhenTheyCannotRun(t *testing.T) {
	dir, err := filepath.Abs("../../deploy/node-check")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ran := filepath.Join(bin, "ran")
	check := script("check", "touch "+ran+"; echo 'gpuwarden node-check OK'")
	logger := script("logger", `echo "LOG $*"`)
	nhc := `die() { echo "DIE $*"; }; log() { echo "LOG $*"; }; . ` + filepath.Join(dir, "gpuwarden.nhc") + `; check_gpuwarden_node`
	commands := map[string]string{"nhc": nhc}
	for _, name := range []string{"slurm-prolog.sh", "slurm-epilog.sh", "slurm-healthcheck.sh"} {
		commands[name] = filepath.Join(dir, name)
	}
	run := func(command, runDir string) string {
		t.Helper()
		cmd := exec.Command("bash", "-c", command)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "GPUWARDEN_BIN=" + check, "GPUWARDEN_LOGGER=" + logger, "GPUWARDEN_RUN=" + runDir}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%v: %s", err, out)
		}
		return string(out)
	}
	// An earlier run that could not be killed, stood in for by this process.
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Skip("needs /proc")
	}
	_, rest, _ := strings.Cut(string(stat), ") ")
	stuck := fmt.Sprintf("%d %s\n", os.Getpid(), strings.Fields(rest)[19])

	for name, command := range commands {
		if out := run(command, filepath.Join(bin, "none")); !strings.Contains(out, "LOG ") || !strings.Contains(out, "could not") {
			t.Errorf("%s without a run folder: %q", name, out)
		}
		runDir := t.TempDir()
		marker := filepath.Join(runDir, "gpuwarden-node-check.stuck")
		if err := os.WriteFile(marker, []byte(stuck), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Remove(ran)
		if out := run(command, runDir); !strings.Contains(out, "stuck") {
			t.Errorf("%s with a stuck run: %q", name, out)
		}
		if _, err := os.Stat(ran); err == nil {
			t.Errorf("%s ran the check next to a stuck one", name)
		}
		// The marker of a process that is gone, or whose ID was given again.
		if err := os.WriteFile(marker, []byte(fmt.Sprintf("%d 1\n", os.Getpid())), 0o600); err != nil {
			t.Fatal(err)
		}
		run(command, runDir)
		if _, err := os.Stat(ran); err != nil {
			t.Errorf("%s did not run after the stuck one was gone", name)
		}
		// A marker without a start time says nothing.
		if err := os.WriteFile(marker, []byte("999999999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Remove(ran)
		run(command, runDir)
		if _, err := os.Stat(ran); err != nil {
			t.Errorf("%s took a marker without a start time for a stuck check", name)
		}
	}

	// A check that survives SIGKILL is remembered. A kill that does nothing
	// stands in for the kernel.
	hang := script("hang", "exec sleep 8")
	for name, command := range commands {
		runDir := t.TempDir()
		cmd := exec.Command("bash", "-c", `kill() { :; }; export -f kill; `+command)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "GPUWARDEN_BIN=" + hang, "GPUWARDEN_LOGGER=true", "GPUWARDEN_RUN=" + runDir, "GPUWARDEN_WAIT=1"}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(runDir, "gpuwarden-node-check.stuck")); err != nil {
			t.Errorf("%s did not remember the stuck check", name)
		}
	}
}

// "no output" alone reads like a check that had nothing to say. One that took
// too long and was killed is said to be that.
func TestNodeCheckHooksSayWhenTheCheckWasKilled(t *testing.T) {
	dir, err := filepath.Abs("../../deploy/node-check")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	script := func(name, body string) string {
		p := filepath.Join(bin, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	logger := script("logger", `echo "LOG $*"`)
	silent := script("silent", "exec sleep 8")
	// What it wrote before it was killed is not the result of the check.
	partial := script("partial", "echo 'GPUWARDEN OK'; exec sleep 8")
	nhc := `die() { echo "DIE $*"; }; log() { echo "LOG $*"; }; . ` + filepath.Join(dir, "gpuwarden.nhc") + `; check_gpuwarden_node`
	for _, name := range []string{"slurm-prolog.sh", "slurm-epilog.sh", "slurm-healthcheck.sh", "nhc"} {
		command := filepath.Join(dir, name)
		if name == "nhc" {
			command = nhc
		}
		for _, check := range []string{silent, partial} {
			cmd := exec.Command("bash", "-c", command)
			cmd.Env = []string{"PATH=/usr/bin:/bin", "GPUWARDEN_BIN=" + check, "GPUWARDEN_LOGGER=" + logger, "GPUWARDEN_WAIT=1", "GPUWARDEN_RUN=" + t.TempDir()}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Errorf("%s: %v: %s", name, err, out)
			}
			if !strings.Contains(string(out), "killed after 1 s") {
				t.Errorf("%s with %s: %q", name, filepath.Base(check), out)
			}
		}
	}
}
