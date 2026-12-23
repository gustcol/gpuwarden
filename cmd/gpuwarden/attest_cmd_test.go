// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

func TestAttestCommand(t *testing.T) {
	dir := t.TempDir()
	at := func(name string) string { return filepath.Join(dir, name) }
	save := func(name string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(at(name), data, 0o644); err != nil {
			t.Fatal(err)
		}
		return at(name)
	}
	exit := func(want int, args ...string) string {
		t.Helper()
		got, out, _ := capture(t, func() int { return run(append([]string{"attest"}, args...)) })
		if got != want {
			t.Errorf("attest %v: exit %d, want %d\n%s", args, got, want, out)
		}
		return out
	}

	nonceFile := at("nonce.json")
	printed := strings.TrimSpace(exit(0, "nonce", "--out", nonceFile, "--report-data", at("request.bin")))
	exit(2, "nonce", "--out", nonceFile)
	exit(2, "nonce")
	n, err := attest.LoadNonce(nonceFile)
	if err != nil || hex.EncodeToString(n.Value[:]) != printed {
		t.Fatalf("%q %v", printed, err)
	}

	now := time.Now()
	nv := attesttest.NewNVIDIA(t, now, "NVIDIA Attestation Service GPU Test", now.Add(time.Hour))
	devices := map[string]map[string]any{"GPU-0": attesttest.DeviceClaims(now, n.Value[:])}
	token := save("token.json", nv.Bundle(t, now, n.Value[:], devices, nil))
	keys, root := save("jwks.json", nv.JWKS(t)), save("root.pem", attesttest.PEM(nv.Root))
	good := []string{"verify", "--nonce", nonceFile, "--nras-token", token, "--nvidia-keys", keys, "--nvidia-root", root}

	out := exit(0, append(good, "--json", at("result.json"))...)
	for _, want := range []string{"Result: verified (exit 0)", "that the GPU in the token belongs to the guest", "[signed under the anchor you gave]", "not checked"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if word := regexp.MustCompile(`(?i)\b(secure|private|encrypted)\b`).FindString(out); word != "" {
		t.Errorf("the output says %q:\n%s", word, out)
	}
	var doc struct {
		Result   string
		ExitCode int
		NotShown []string
	}
	data, err := os.ReadFile(at("result.json"))
	if err != nil || json.Unmarshal(data, &doc) != nil || doc.Result != "verified" || len(doc.NotShown) == 0 {
		t.Errorf("JSON: %s %v", data, err)
	}
	// An old result is never replaced.
	exit(2, append(good, "--json", at("result.json"))...)

	exit(3, "verify", "--nonce", nonceFile, "--nras-token", token)
	exit(3, "verify", "--nonce", nonceFile, "--nras-token", at("none.json"))
	exit(3, "verify", "--nonce", at("none.json"), "--nras-token", token, "--nvidia-keys", keys, "--nvidia-root", root)
	exit(3, append(good, "--policy", save("both.json", []byte(`{"version":1,"snp":{}}`)))...)
	exit(1, append(good, "--policy", save("floor.json", []byte(`{"version":1,"nvidia":{"gpus":2}}`)))...)
	exit(2, append(good, "--policy", save("typo.json", []byte(`{"version":1,"nvida":{}}`)))...)
	exit(2, append(good, "--policy", at("none.json"))...)
	exit(2, append(good, "--nras-token", token)...)
	exit(2, append(good, "extra")...)
	exit(2, append(good, "--unknown")...)
	exit(2, append(good, "--max-age", "-1h")...)
	exit(2, append(good, "--policy", "")...)
	exit(2, "verify", "--nras-token", token)
	exit(2, "verify", "--nonce", nonceFile)
	exit(2, "verify", "--nonce", nonceFile, "--certs", root)
	exit(2, "verify", "--nonce", nonceFile, "--nvidia-root", root)
	exit(2, "verify", "--nonce", nonceFile, "--snp-report", "")
	exit(2)
	exit(2, "collect")
	exit(0, "-h")
	exit(0, "verify", "-h")
}
