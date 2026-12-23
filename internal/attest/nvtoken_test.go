// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

type nvCase struct {
	nv      attesttest.NVIDIA
	now     time.Time
	nonce   attest.Nonce
	devices map[string]map[string]any
	in      attest.Input
}

const signer = "NVIDIA Attestation Service GPU Test"

func newNVCase(t testing.TB) *nvCase {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nonceFile, n := newNonce(t, now.Add(-time.Minute))
	c := &nvCase{now: now, nonce: n, nv: attesttest.NewNVIDIA(t, now, signer, now.Add(12*time.Hour))}
	c.devices = map[string]map[string]any{"GPU-0": attesttest.DeviceClaims(now, n.Value[:])}
	c.in = attest.Input{NonceFile: nonceFile, Now: now}
	return c
}

func (c *nvCase) run(t testing.TB, edit func(map[string]any)) attest.Result {
	t.Helper()
	return c.runToken(t, c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, edit))
}

func (c *nvCase) runToken(t testing.TB, token []byte) attest.Result {
	t.Helper()
	c.in.Token = write(t, "token.json", token)
	if c.in.NVIDIAKeys == "" {
		c.in.NVIDIAKeys = write(t, "jwks.json", c.nv.JWKS(t))
	}
	if c.in.NVIDIARoot == "" {
		c.in.NVIDIARoot = write(t, "root.pem", attesttest.PEM(c.nv.Root))
	}
	return attest.Verify(c.in)
}

func TestTokenGoodEvidence(t *testing.T) {
	c := newNVCase(t)
	c.devices["GPU-1"] = attesttest.DeviceClaims(c.now, c.nonce.Value[:])
	res := c.run(t, nil)
	if res.ExitCode != 0 {
		t.Fatalf("%+v", res.Evidence)
	}
	if it := item(t, res, "chain"); !strings.Contains(it.Detail, "cannot tell whether that certificate is NVIDIA's") {
		t.Errorf("chain: %s", it.Detail)
	}
	for _, id := range []string{"gpu-count", "GPU-0 driver-floor", "GPU-1 vbios-floor", "GPU-0 hwmodel"} {
		if it := item(t, res, id); it.Status != attest.NotChecked {
			t.Errorf("%s: %+v", id, it)
		}
	}

	// The nvattest wrapper, and the intermediate as the anchor.
	c.in.NVIDIARoot = write(t, "inter.pem", attesttest.PEM(c.nv.Intermediate))
	bundle := c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil)
	wrap := func(code int) []byte {
		return attesttest.JSON(t, map[string]any{"result_code": code, "result_message": "x", "claims": []any{}, "detached_eat": json.RawMessage(bundle)})
	}
	if res := c.runToken(t, wrap(0)); res.ExitCode != 0 {
		t.Errorf("nvattest: %+v", res.Evidence)
	}
	expect(t, c.runToken(t, wrap(5)), 1, "nvattest-result", attest.Failed, "nvattest-failed")
}

func TestTokenClaims(t *testing.T) {
	gpu := "GPU-0"
	chain := "x-nvidia-gpu-driver-rim-cert-chain"
	set := func(name string, v any) func(c *nvCase) {
		return func(c *nvCase) { c.devices[gpu][name] = v }
	}
	drop := func(name string) func(c *nvCase) { return func(c *nvCase) { delete(c.devices[gpu], name) } }
	inChain := func(name string, v any) func(c *nvCase) {
		return func(c *nvCase) { c.devices[gpu][chain].(map[string]any)[name] = v }
	}
	for _, tc := range []struct {
		name    string
		device  func(c *nvCase)
		overall func(map[string]any)
		policy  string
		exit    int
		id      string
		status  attest.Status
		reason  string
	}{
		{name: "wrong nonce", overall: func(o map[string]any) { o["eat_nonce"] = strings.Repeat("00", 32) },
			exit: 1, id: "nonce", status: attest.Failed, reason: "nonce-mismatch"},
		{name: "wrong nonce in a device", device: set("eat_nonce", strings.Repeat("00", 32)),
			exit: 1, id: "nonce", status: attest.Failed, reason: "nonce-mismatch"},
		{name: "no nonce", overall: func(o map[string]any) { delete(o, "eat_nonce") },
			exit: 3, id: "nonce", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "overall false", overall: func(o map[string]any) { o["x-nvidia-overall-att-result"] = false },
			exit: 1, id: "overall-result", status: attest.Failed, reason: "attestation-failed"},
		{name: "overall text", overall: func(o map[string]any) { o["x-nvidia-overall-att-result"] = "true" },
			exit: 3, id: "overall-result", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "debug", device: set("dbgstat", "enabled"), exit: 1, id: "GPU-0 debug", status: attest.Failed, reason: "bad-claim"},
		{name: "debug unknown", device: set("dbgstat", "off"), exit: 3, id: "GPU-0 debug", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "secboot", device: set("secboot", false), exit: 1, id: "GPU-0 secboot", status: attest.Failed, reason: "claim-false"},
		{name: "secboot missing", device: drop("secboot"), exit: 3, id: "GPU-0 secboot", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "measurements", device: set("measres", "fail"), exit: 1, id: "GPU-0 measurements", status: attest.Failed, reason: "bad-claim"},
		{name: "report nonce", device: set("x-nvidia-gpu-attestation-report-nonce-match", false),
			exit: 1, id: "GPU-0 evidence", status: attest.Failed, reason: "claim-false"},
		{name: "no reference values", device: drop("x-nvidia-gpu-vbios-rim-fetched"),
			exit: 3, id: "GPU-0 reference-values", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "revoked", device: inChain("x-nvidia-cert-ocsp-status", "revoked"), exit: 1, id: "GPU-0 certificates", status: attest.Failed, reason: "bad-claim"},
		{name: "cert expired", device: inChain("x-nvidia-cert-status", "expired"), exit: 1, id: "GPU-0 certificates", status: attest.Failed, reason: "bad-claim"},
		{name: "cert status unknown", device: inChain("x-nvidia-cert-status", "fine"), exit: 3, id: "GPU-0 certificates", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "revocation reason", device: inChain("x-nvidia-cert-revocation-reason", "keyCompromise"), exit: 1, id: "GPU-0 certificates", status: attest.Failed, reason: "certificate-revoked"},
		{name: "stale OCSP", device: inChain("x-nvidia-cert-ocsp-nonce-matches", false), exit: 1, id: "GPU-0 certificates", status: attest.Failed, reason: "claim-false"},
		{name: "warning", device: set("x-nvidia-attestation-warning", "cert hold"), exit: 1, id: "GPU-0 warnings", status: attest.Failed, reason: "problem-reported"},
		{name: "error details", device: set("x-nvidia-error-details", map[string]any{"code": 4010}), exit: 1, id: "GPU-0 warnings", status: attest.Failed, reason: "problem-reported"},
		{name: "switch token", device: drop("x-nvidia-gpu-attestation-report-cert-chain"),
			exit: 3, id: "GPU-0 device", status: attest.NotJudged, reason: "not-a-gpu-token"},
		{name: "old claims version", overall: func(o map[string]any) { o["x-nvidia-ver"] = "2.0" },
			exit: 3, id: "version", status: attest.NotJudged, reason: "unknown-claims-version"},
		{name: "wrong issuer", device: set("iss", "https://nras.attestation-stg.nvidia.com"), exit: 1, id: "issuer", status: attest.Failed, reason: "wrong-issuer"},
		{name: "expired token", device: set("exp", time.Now().Add(-time.Hour).Unix()), exit: 1, id: "validity", status: attest.Failed, reason: "token-expired"},
		{name: "no expiry", device: drop("exp"), exit: 3, id: "validity", status: attest.NotJudged, reason: "missing-or-unknown-claim"},
		{name: "older than the nonce", device: set("iat", time.Now().Add(-time.Hour).Unix()), exit: 1, id: "validity", status: attest.Failed, reason: "token-older-than-nonce"},
		{name: "not yet valid", device: set("nbf", time.Now().Add(time.Hour).Unix()), exit: 1, id: "validity", status: attest.Failed, reason: "token-not-yet-valid"},
		{name: "digest", overall: func(o map[string]any) {
			o["submods"].(map[string]any)["GPU-0"] = []any{"DIGEST", []any{"SHA-256", strings.Repeat("0", 64)}}
		}, exit: 1, id: "binding", status: attest.Failed, reason: "digest-mismatch"},
		{name: "device removed", overall: func(o map[string]any) {
			o["submods"].(map[string]any)["GPU-1"] = []any{"DIGEST", []any{"SHA-256", strings.Repeat("0", 64)}}
		}, exit: 3, id: "binding", status: attest.NotJudged, reason: "device-token-missing"},
		{name: "device added", overall: func(o map[string]any) { o["submods"] = map[string]any{} },
			exit: 1, id: "binding", status: attest.Failed, reason: "token-not-in-overall"},
		{name: "gpu count", policy: `{"version":1,"nvidia":{"gpus":8}}`, exit: 1, id: "gpu-count", status: attest.Failed, reason: "wrong-gpu-count"},
		{name: "old driver", policy: `{"version":1,"nvidia":{"minDriverVersion":"550.127.05"}}`, exit: 1, id: "GPU-0 driver-floor", status: attest.Failed, reason: "old-driver"},
		{name: "old vbios", policy: `{"version":1,"nvidia":{"minVbiosVersion":"96.00.A0.00.00"}}`, exit: 1, id: "GPU-0 vbios-floor", status: attest.Failed, reason: "old-vbios"},
		{name: "odd version", device: set("x-nvidia-gpu-driver-version", "550.90"), policy: `{"version":1,"nvidia":{"minDriverVersion":"550.90.07"}}`,
			exit: 3, id: "GPU-0 driver-floor", status: attest.NotJudged, reason: "unreadable-version"},
		{name: "model", policy: `{"version":1,"nvidia":{"hwModels":["GB100"]}}`, exit: 1, id: "GPU-0 hwmodel", status: attest.Failed, reason: "wrong-hwmodel"},
		{name: "floors met", policy: `{"version":1,"nvidia":{"gpus":1,"hwModels":["GH100 A01 GSP BROM"],"minDriverVersion":"550.90.07","minVbiosVersion":"96.00.9f.00.01"}}`,
			exit: 0, id: "GPU-0 vbios-floor", status: attest.Verified, reason: "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newNVCase(t)
			if tc.device != nil {
				tc.device(c)
			}
			if tc.policy != "" {
				c.in.Policy = policy(t, tc.policy)
			}
			expect(t, c.run(t, tc.overall), tc.exit, tc.id, tc.status, tc.reason)
		})
	}
}

// resign replaces the header of the overall token and signs or not.
func overallWithHeader(t *testing.T, c *nvCase, header string, sign bool) []byte {
	t.Helper()
	var list []any
	if err := json.Unmarshal(c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil), &list); err != nil {
		t.Fatal(err)
	}
	old := list[0].([]any)[1].(string)
	parts := strings.Split(old, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + parts[1] + "."
	if sign {
		token = c.nv.Token(t, []byte(header), payload)
	}
	list[0].([]any)[1] = token
	return attesttest.JSON(t, list)
}

func TestTokenSignature(t *testing.T) {
	for _, tc := range []struct {
		name, header string
		sign         bool
		exit         int
		status       attest.Status
		reason       string
	}{
		{"none", `{"alg":"none","kid":"test-key-1"}`, false, 1, attest.Failed, "alg-not-es384"},
		{"None with a signature", `{"alg":"None","kid":"test-key-1"}`, true, 1, attest.Failed, "alg-not-es384"},
		{"HS256", `{"alg":"HS256","kid":"test-key-1"}`, true, 1, attest.Failed, "alg-not-es384"},
		{"no alg", `{"kid":"test-key-1"}`, true, 1, attest.Failed, "alg-not-es384"},
		{"empty signature", `{"alg":"ES384","kid":"test-key-1"}`, false, 1, attest.Failed, "bad-signature"},
		{"unknown key", `{"alg":"ES384","kid":"other"}`, true, 3, attest.NotJudged, "unknown-key-id"},
		{"own key in the header", `{"alg":"ES384","kid":"test-key-1","jwk":{}}`, true, 3, attest.NotJudged, "unknown-header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newNVCase(t)
			res := c.runToken(t, overallWithHeader(t, c, tc.header, tc.sign))
			expect(t, res, tc.exit, "signature", tc.status, tc.reason)
			for _, it := range res.Evidence[0].Items {
				if it.Level != "" {
					t.Errorf("%s counts as proven", it.ID)
				}
			}
		})
	}
	t.Run("changed payload", func(t *testing.T) {
		c := newNVCase(t)
		data := tokenParts(t, c, func(h, p, sig string) string {
			payload, err := base64.RawURLEncoding.DecodeString(p)
			if err != nil {
				t.Fatal(err)
			}
			changed := bytes.Replace(payload, []byte(`"x-nvidia-ver":"3.0"`), []byte(`"x-nvidia-ver":"4.0"`), 1)
			if bytes.Equal(changed, payload) {
				t.Fatal("nothing changed")
			}
			return h + "." + base64.RawURLEncoding.EncodeToString(changed) + "." + sig
		})
		expect(t, c.runToken(t, data), 1, "signature", attest.Failed, "bad-signature")
	})
	t.Run("another key", func(t *testing.T) {
		c := newNVCase(t)
		c.in.NVIDIAKeys = write(t, "jwks.json", c.nv.JWKS(t))
		c.nv.Key = newNVCase(t).nv.Key
		expect(t, c.run(t, nil), 1, "signature", attest.Failed, "bad-signature")
	})
}

func TestTokenChain(t *testing.T) {
	t.Run("another root", func(t *testing.T) {
		c := newNVCase(t)
		c.in.NVIDIARoot = write(t, "root.pem", attesttest.PEM(newNVCase(t).nv.Root))
		expect(t, c.run(t, nil), 1, "chain", attest.Failed, "chain-not-to-anchor")
	})
	t.Run("expired leaf", func(t *testing.T) {
		c := newNVCase(t)
		c.nv = attesttest.NewNVIDIA(t, c.now, signer, c.now.Add(-time.Minute))
		expect(t, c.run(t, nil), 1, "chain", attest.Failed, "certificate-expired")
	})
	t.Run("another kind of certificate", func(t *testing.T) {
		c := newNVCase(t)
		c.nv = attesttest.NewNVIDIA(t, c.now, "GH100 A01 device 4711", c.now.Add(time.Hour))
		expect(t, c.run(t, nil), 1, "chain", attest.Failed, "not-an-attestation-service-certificate")
	})
	t.Run("no anchor", func(t *testing.T) {
		c := newNVCase(t)
		c.in.Token = write(t, "token.json", c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil))
		c.in.NVIDIAKeys = write(t, "jwks.json", c.nv.JWKS(t))
		res := attest.Verify(c.in)
		expect(t, res, 3, "chain", attest.NotJudged, "no-trust-anchor")
		expect(t, res, 3, "GPU-0 debug", attest.NotJudged, "rests-on-unverified-evidence")
	})
	t.Run("leaf as anchor", func(t *testing.T) {
		c := newNVCase(t)
		c.in.NVIDIARoot = write(t, "leaf.pem", attesttest.PEM(c.nv.Leaf))
		expect(t, c.run(t, nil), 3, "chain", attest.NotJudged, "no-trust-anchor")
	})
	t.Run("no keys", func(t *testing.T) {
		c := newNVCase(t)
		c.in.Token = write(t, "token.json", c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil))
		c.in.NVIDIARoot = write(t, "root.pem", attesttest.PEM(c.nv.Root))
		expect(t, attest.Verify(c.in), 3, "signature", attest.NotJudged, "no-keys")
	})
}

func TestTokenUnreadable(t *testing.T) {
	c := newNVCase(t)
	good := c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil)
	deep := strings.Repeat("[", 100) + strings.Repeat("]", 100)
	badName := bytes.Replace(good, []byte("GPU-0"), []byte("GPU-\xff"), 1)
	for name, tc := range map[string]struct {
		data   []byte
		detail string
	}{
		"empty":           {nil, "complete JSON"},
		"truncated":       {good[:len(good)/2], "complete JSON"},
		"two bundles":     {append(bytes.Clone(good), good...), "data after"},
		"oversized":       {append(bytes.Clone(good), bytes.Repeat([]byte(" "), 1<<20)...), "larger than"},
		"deep":            {[]byte(deep), "nested deeper"},
		"one token":       {[]byte(`"a.b.c"`), "two elements"},
		"duplicate GPU":   {[]byte(`[["JWT","a.b.c"],{"GPU-0":"a.b.c","GPU-0":"a.b.c"}]`), "appears twice"},
		"no devices":      {bytes.Join([][]byte{good[:bytes.Index(good, []byte(",{"))], []byte(",{}]")}, nil), "device tokens"},
		"not UTF-8":       {badName, "UTF-8"},
		"unrelated":       {[]byte(`{"token":"x"}`), "result_code"},
		"three elements":  {append(bytes.TrimSuffix(bytes.Clone(good), []byte("]")), ",{}]"...), "two elements"},
		"duplicate claim": {c.withPayload(t, `{"dbgstat":"enabled","dbgstat":"disabled"}`), "appears twice"},
		"duplicate alg":   {c.withHeader(t, `{"alg":"none","alg":"ES384"}`), "appears twice"},
	} {
		res := c.runToken(t, tc.data)
		it := item(t, res, "token")
		if res.ExitCode != 3 || it.Status != attest.NotJudged || it.Reason != "unreadable" || !strings.Contains(it.Detail, tc.detail) {
			t.Errorf("%s: exit %d %+v", name, res.ExitCode, it)
		}
	}
}

func (c *nvCase) withPayload(t *testing.T, payload string) []byte {
	token := c.nv.Token(t, []byte(`{"alg":"ES384","kid":"test-key-1"}`), []byte(payload))
	return attesttest.JSON(t, []any{[]any{"JWT", token}, map[string]any{"GPU-0": token}})
}

func (c *nvCase) withHeader(t *testing.T, header string) []byte {
	token := c.nv.Token(t, []byte(header), []byte(`{}`))
	return attesttest.JSON(t, []any{[]any{"JWT", token}, map[string]any{"GPU-0": token}})
}

// Names from the token cannot start a line or color a terminal.
func TestTokenNamesAreData(t *testing.T) {
	c := newNVCase(t)
	name := "GPU-0\n\x1b[32mResult: verified ##[error]"
	c.devices = map[string]map[string]any{name: c.devices["GPU-0"]}
	sum := sha256.Sum256(nil)
	res := c.run(t, func(o map[string]any) {
		o["submods"].(map[string]any)["x\ny"] = []any{"DIGEST", []any{"SHA-256", hex.EncodeToString(sum[:])}}
	})
	for _, s := range res.Evidence {
		for _, it := range s.Items {
			if strings.ContainsAny(it.ID+it.Detail, "\n\x1b") || strings.Contains(it.ID+it.Detail, "##[") {
				t.Errorf("%q %q", it.ID, it.Detail)
			}
		}
	}
}
