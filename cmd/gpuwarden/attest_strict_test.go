// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

type attestRun struct {
	t    *testing.T
	dir  string
	good []string
}

func (r attestRun) save(name string, data []byte) string {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		r.t.Fatal(err)
	}
	return path
}

func (r attestRun) exit(want int, args ...string) (stdout, stderr string) {
	r.t.Helper()
	got, out, errOut := capture(r.t, func() int { return run(append([]string{"attest"}, args...)) })
	if got != want {
		r.t.Errorf("attest %v: exit %d, want %d\n%s%s", args, got, want, out, errOut)
	}
	return out, errOut
}

func newAttestRun(t *testing.T) attestRun {
	t.Helper()
	r := attestRun{t: t, dir: t.TempDir()}
	nonceFile := filepath.Join(r.dir, "nonce.json")
	now := time.Now()
	n, err := attest.NewNonce(nonceFile, "", now)
	if err != nil {
		t.Fatal(err)
	}
	nv := attesttest.NewNVIDIA(t, now, "NVIDIA Attestation Service GPU Test", now.Add(time.Hour))
	devices := map[string]map[string]any{"GPU-0": attesttest.DeviceClaims(now, n.Value[:])}
	r.good = []string{"verify", "--nonce", nonceFile,
		"--nras-token", r.save("token.json", nv.Bundle(t, now, n.Value[:], devices, nil)),
		"--nvidia-keys", r.save("jwks.json", nv.JWKS(t)), "--nvidia-root", r.save("root.pem", attesttest.PEM(nv.Root))}
	return r
}

func TestAttestTokenOutputNamesTheAnchor(t *testing.T) {
	r := newAttestRun(t)
	out, _ := r.exit(0, append(r.good, "--json", filepath.Join(r.dir, "result.json"))...)
	data, err := os.ReadFile(filepath.Join(r.dir, "result.json"))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"text": out, "JSON": string(data)} {
		if strings.Contains(text, "proven by attestation") || !strings.Contains(text, "signed under the anchor you gave") {
			t.Errorf("%s:\n%s", name, text)
		}
	}
	var doc struct {
		CheckedAt string
		Files     []attest.File
	}
	if json.Unmarshal(data, &doc) != nil || doc.CheckedAt == "" || len(doc.Files) != 4 {
		t.Errorf("JSON: %s", data)
	}
}

func TestAttestOutputErrors(t *testing.T) {
	r := newAttestRun(t)
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Log("no /dev/full here")
	} else {
		defer full.Close()
		jsonPath := filepath.Join(r.dir, "result.json")
		for _, args := range [][]string{r.good, append(r.good, "--json", jsonPath),
			{"nonce", "--out", filepath.Join(r.dir, "n2.json")}} {
			old := os.Stdout
			os.Stdout = full
			code, _, stderr := capture2(t, args)
			os.Stdout = old
			if code != 2 || !strings.Contains(stderr, "error:") {
				t.Errorf("%v on a full disk: exit %d %q", args, code, stderr)
			}
		}
		if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
			t.Error("a result file was left that says more than the exit code")
		}
	}
	old := createOutput
	defer func() { createOutput = old }()
	createOutput = func(string) (io.WriteCloser, error) { return failingFile{}, nil }
	out, errOut := r.exit(2, append(r.good, "--json", filepath.Join(r.dir, "none.json"))...)
	if strings.Contains(out, "verified") || !strings.Contains(errOut, "disk is full") {
		t.Errorf("%q %q", out, errOut)
	}
}

// capture2 runs attest with stderr captured and stdout left as it is.
func capture2(t *testing.T, args []string) (int, string, string) {
	t.Helper()
	old := os.Stderr
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = write
	code := run(append([]string{"attest"}, args...))
	os.Stderr = old
	write.Close()
	data, _ := io.ReadAll(read)
	return code, "", string(data)
}

type failingFile struct{}

func (failingFile) Write([]byte) (int, error) { return 0, errors.New("disk is full") }
func (failingFile) Close() error              { return nil }

func TestAttestArguments(t *testing.T) {
	r := newAttestRun(t)
	nonce := r.good[2]
	with := func(policy string) []string {
		return append(r.good, "--policy", r.save("p.json", []byte(policy)))
	}
	r.exit(2, with(`{"version":1,"snp":{"gpus":1}}`)...)
	r.exit(2, with(`{"version":1,"nvidia":{"allowVlek":true}}`)...)
	r.exit(2, with(`{"version":1,"gpus":1}`)...)
	r.exit(2, with(`{"version":1,"nvidia":{"minTcb":{"snp":1}}}`)...)
	r.exit(2, append(r.good, "--certs", r.good[8])...)
	// A policy that asks for a token, without one.
	out, _ := r.exit(3, "verify", "--nonce", nonce, "--policy", r.save("p.json", []byte(`{"version":1,"nvidia":{"gpus":1}}`)))
	if !strings.Contains(out, "no token was given") {
		t.Error(out)
	}
	for _, flag := range []string{"--nvidia-keys", "--nvidia-root"} {
		r.exit(2, "verify", "--nonce", nonce, "--policy", r.save("p.json", []byte(`{"version":1,"nvidia":{}}`)), flag, r.good[8])
	}
	// Files that cannot be read, and things that are not files.
	for _, bad := range []string{filepath.Join(r.dir, "none"), r.dir, os.DevNull} {
		for _, at := range []int{2, 4, 6, 8} {
			args := append([]string(nil), r.good...)
			args[at] = bad
			r.exit(3, args...)
		}
		r.exit(2, append(r.good, "--policy", bad)...)
		r.exit(3, "verify", "--nonce", nonce, "--snp-report", bad)
	}
}

// A reader that is gone ends the run with 2, not with a signal that leaves a
// "verified" result file behind.
func TestAttestClosedPipe(t *testing.T) {
	if args := os.Getenv("GPUWARDEN_ATTEST_ARGS"); args != "" {
		os.Exit(run(strings.Split(args, "\n")))
	}
	r := newAttestRun(t)
	jsonPath := filepath.Join(r.dir, "result.json")
	for _, args := range [][]string{append(r.good, "--json", jsonPath), {"nonce", "--out", filepath.Join(r.dir, "n2.json")}} {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		read.Close()
		cmd := exec.Command(os.Args[0], "-test.run=^TestAttestClosedPipe$")
		cmd.Env = append(os.Environ(), "GPUWARDEN_ATTEST_ARGS="+strings.Join(append([]string{"attest"}, args...), "\n"))
		var stderr strings.Builder
		cmd.Stdout, cmd.Stderr = write, &stderr
		err = cmd.Run()
		write.Close()
		if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(stderr.String(), "error:") {
			t.Errorf("%v: exit %d (%v) %q", args, code, err, stderr.String())
		}
	}
	if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
		t.Error("the result file was left")
	}
}

type closeFails struct{}

func (closeFails) Write(p []byte) (int, error) { return len(p), nil }
func (closeFails) Close() error                { return errors.New("close failed") }

func TestAttestCloseError(t *testing.T) {
	r := newAttestRun(t)
	old := createOutput
	defer func() { createOutput = old }()
	createOutput = func(string) (io.WriteCloser, error) { return closeFails{}, nil }
	out, errOut := r.exit(2, append(r.good, "--json", filepath.Join(r.dir, "none.json"))...)
	if strings.Contains(out, "verified") || !strings.Contains(errOut, "close failed") {
		t.Errorf("%q %q", out, errOut)
	}
}

func TestAttestHelpNamesTheAnchor(t *testing.T) {
	r := newAttestRun(t)
	for _, args := range [][]string{{"help"}, {"verify", "-h"}} {
		if out, _ := r.exit(0, args...); !strings.Contains(out, "only as good as the --nvidia-root") {
			t.Errorf("%v:\n%s", args, out)
		}
	}
}
