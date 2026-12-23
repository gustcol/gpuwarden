// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

func TestSNPEdges(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.report.Info = 7 << 2
	expect(t, c.run(t, nil), 1, "signature", attest.Failed, "report-not-signed")

	c = newSNPCase(t, "Milan", false)
	c.leaf.Extensions = func(ext []pkix.Extension) []pkix.Extension {
		return append(ext, pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 9999, 1}, Critical: true, Value: []byte{5, 0}})
	}
	expect(t, c.run(t, nil), 1, "chain", attest.Failed, "not-signed-by-amd")

	c = newSNPCase(t, "Turin", false)
	c.report.ChipID[63] = 1
	expect(t, c.run(t, nil), 1, "chip", attest.Failed, "chip-mismatch")

	c = newSNPCase(t, "Turin", false)
	c.in.Policy = policy(t, `{"version":1,"snp":{"minTcb":{"snp":1}}}`)
	expect(t, c.run(t, nil), 3, "tcb-floor", attest.NotJudged, "floor-for-another-product")

	c = newSNPCase(t, "Milan", false)
	c.report.Measurement = nil
	expect(t, c.run(t, nil), 0, "measurement", attest.NotChecked, "no-policy")

	// Without AMD's chain, neither the product nor the provider is known.
	c = newSNPCase(t, "Milan", true)
	c.in.AMDRoots = nil
	c.in.Policy = policy(t, `{"version":1,"snp":{"product":"Milan","allowVlek":true,"cspIds":["test-cloud"]}}`)
	res := c.run(t, nil)
	expect(t, res, 1, "product", attest.NotJudged, "no-certificate")
	expect(t, res, 1, "provider", attest.NotJudged, "no-certificate")
}

func TestSNPPlatformFeatures(t *testing.T) {
	for name, bit := range map[string]int{"tsme": 1, "ecc": 2, "rapl-disabled": 3, "ciphertext-hiding": 4, "alias-check-complete": 5} {
		c := newSNPCase(t, "Milan", false)
		c.in.Policy = policy(t, `{"version":1,"snp":{"requirePlatform":["`+name+`"]}}`)
		c.report.Platform = 1 << bit
		expect(t, c.run(t, nil), 0, "platform", attest.Verified, "ok")
		c.report.Platform = 0x3e &^ (1 << bit)
		expect(t, c.run(t, nil), 1, "platform", attest.Failed, "platform-feature-missing")
	}
}

func TestSameCertificateTwice(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	leaf := c.amd.Leaf(t, c.in.Now, c.leaf)
	c.certs = []*x509.Certificate{leaf, leaf}
	if res := c.run(t, nil); res.ExitCode != 0 {
		t.Errorf("%+v", res.Evidence)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: leaf.Raw})
	c.in.CertPaths = []string{write(t, "c.pem", block)}
	expect(t, attest.Verify(c.in), 3, "signature", attest.NotJudged, "certificate-unreadable")
}

func TestTokenLimits(t *testing.T) {
	c := newNVCase(t)
	good := c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil)
	for i := range 64 {
		c.devices[fmt.Sprintf("x%d", i)] = attesttest.DeviceClaims(c.now, c.nonce.Value[:])
	}
	for name, data := range map[string][]byte{
		"65 devices": c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil),
		"not JWT":    bytes.Replace(good, []byte(`"JWT"`), []byte(`"XWT"`), 1),
	} {
		if it := item(t, c.runToken(t, data), "token"); it.Reason != "unreadable" {
			t.Errorf("%s: %+v", name, it)
		}
	}

	c = newNVCase(t)
	keys := []any{c.nv.JWK(t)}
	for i := range 2048 {
		keys = append(keys, map[string]any{"kid": fmt.Sprint(i)})
	}
	c.in.NVIDIAKeys = write(t, "jwks.json", attesttest.JSON(t, map[string]any{"keys": keys}))
	expect(t, c.run(t, nil), 3, "signature", attest.NotJudged, "no-keys")

	// A token and a key without a key ID do not find each other.
	c = newNVCase(t)
	key := c.nv.JWK(t)
	delete(key, "kid")
	c.in.NVIDIAKeys = write(t, "jwks.json", attesttest.JSON(t, map[string]any{"keys": []any{key}}))
	res := c.runToken(t, overallWithHeader(t, c, `{"alg":"ES384"}`, true))
	expect(t, res, 3, "signature", attest.NotJudged, "unknown-key-id")
}

// The chain is checked at the time of the check, not at the computer's clock.
func TestTokenChainTime(t *testing.T) {
	then := time.Now().UTC().Truncate(time.Second).Add(-48 * time.Hour)
	nonceFile, n := newNonce(t, then.Add(-time.Minute))
	c := &nvCase{now: then, nonce: n, nv: attesttest.NewNVIDIA(t, then, signer, then.Add(time.Hour))}
	c.devices = map[string]map[string]any{"GPU-0": attesttest.DeviceClaims(then, n.Value[:])}
	c.in = attest.Input{NonceFile: nonceFile, Now: then}
	expect(t, c.run(t, nil), 0, "chain", attest.Verified, "ok")
}

func TestTokenOddValues(t *testing.T) {
	for _, v := range []any{0, -1, 1 << 62} {
		c := newNVCase(t)
		c.devices["GPU-0"]["exp"] = v
		expect(t, c.run(t, nil), 3, "validity", attest.NotJudged, "missing-or-unknown-claim")
	}
	c := newNVCase(t)
	ours := fmt.Sprintf("%x", c.nonce.Value)
	for _, nonce := range []string{"ab", ours[:62], ours + "00", ""} {
		c.devices["GPU-0"]["eat_nonce"] = nonce
		expect(t, c.run(t, nil), 1, "nonce", attest.Failed, "nonce-mismatch")
	}
	c = newNVCase(t)
	c.devices["GPU-0"]["x-nvidia-error-details"] = false
	expect(t, c.run(t, nil), 1, "GPU-0 warnings", attest.Failed, "problem-reported")
}

func TestTokenCountNeedsKnownClaims(t *testing.T) {
	c := newNVCase(t)
	c.in.Policy = policy(t, `{"version":1,"nvidia":{"gpus":1}}`)
	res := c.run(t, func(o map[string]any) { o["x-nvidia-ver"] = "2.0" })
	expect(t, res, 3, "gpu-count", attest.NotJudged, "unknown-claims-version")

	// A switch token is no GPU.
	c.devices["SWITCH-0"] = attesttest.DeviceClaims(c.now, c.nonce.Value[:])
	for name := range c.devices["SWITCH-0"] {
		if strings.HasPrefix(name, "x-nvidia-gpu-") || name == "ueid" {
			delete(c.devices["SWITCH-0"], name)
		}
	}
	res = c.run(t, nil)
	expect(t, res, 3, "gpu-count", attest.Verified, "ok")
	expect(t, res, 3, "gpu-identity", attest.Verified, "ok")
}

func TestPolicyWithoutItsEvidence(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.in.Policy = policy(t, `{"version":1,"nvidia":{}}`)
	res := c.run(t, nil)
	expect(t, res, 3, "evidence", attest.NotJudged, "missing")
	found := false
	for _, f := range res.Files {
		found = found || (f.Role == "policy" && f.Name == "policy.json" && len(f.SHA256) == 64)
	}
	if !found {
		t.Errorf("the policy is not listed: %+v", res.Files)
	}
}

func TestPolicyFieldsInPlace(t *testing.T) {
	for _, body := range []string{
		`{"version":1,"snp":{"gpus":1}}`, `{"version":1,"nvidia":{"allowVlek":true}}`, `{"version":1,"snp":{"fmc":1}}`,
		`{"version":1,"snp":{"minFirmware":"1.55.256"}}`,
	} {
		if _, err := attest.LoadPolicy(write(t, "policy.json", []byte(body))); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
}

func TestSNPReportMustBeAFile(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.in.SNPReport = os.DevNull
	res := attest.Verify(c.in)
	expect(t, res, 3, "report", attest.NotJudged, "unreadable")
}
