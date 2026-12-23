// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest_test

import (
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

// Token items rest on the operator's anchor, so they never say "proven by
// attestation", and the chain line says no level at all.
func TestTokenLevel(t *testing.T) {
	res := newNVCase(t).run(t, nil)
	if res.ExitCode != 0 {
		t.Fatalf("%+v", res.Evidence)
	}
	for _, it := range res.Evidence[0].Items {
		want := attest.AnchorLevel
		if it.ID == "chain" || it.ID == "age" || it.Status != attest.Verified {
			want = ""
		}
		if it.Level != want {
			t.Errorf("%s has level %q, want %q", it.ID, it.Level, want)
		}
	}
}

func TestTokenGPUIdentity(t *testing.T) {
	eight := `{"version":1,"nvidia":{"gpus":8}}`
	same := newNVCase(t)
	for _, n := range []string{"1", "2", "3", "4", "5", "6", "7"} {
		claims := attesttest.DeviceClaims(same.now, same.nonce.Value[:])
		claims["ueid"], claims["jti"] = same.devices["GPU-0"]["ueid"], n
		same.devices["GPU-"+n] = claims
	}
	same.in.Policy = policy(t, eight)
	res := same.run(t, nil)
	expect(t, res, 1, "gpu-identity", attest.Failed, "repeated-gpu")
	if it := item(t, res, "gpu-count"); it.Status == attest.Verified {
		t.Errorf("one GPU eight times counts: %+v", it)
	}
	for _, ueid := range []any{nil, "", 7} {
		c := newNVCase(t)
		c.devices["GPU-0"]["ueid"] = ueid
		if ueid == nil {
			delete(c.devices["GPU-0"], "ueid")
		}
		c.in.Policy = policy(t, `{"version":1,"nvidia":{"gpus":1}}`)
		res := c.run(t, nil)
		expect(t, res, 3, "gpu-identity", attest.NotJudged, "missing-or-unknown-claim")
		if it := item(t, res, "gpu-count"); it.Status == attest.Verified {
			t.Errorf("%v: %+v", ueid, it)
		}
	}
}

func TestTokenGPUCount(t *testing.T) {
	for count, want := range map[string]int{"1": 1, "2": 0, "3": 1} {
		c := newNVCase(t)
		c.devices["GPU-1"] = attesttest.DeviceClaims(c.now, c.nonce.Value[:])
		c.in.Policy = policy(t, `{"version":1,"nvidia":{"gpus":`+count+`}}`)
		if res := c.run(t, nil); res.ExitCode != want {
			t.Errorf("2 tokens, gpus %s: exit %d", count, res.ExitCode)
		}
	}
}

// Each claim that must be true, one by one.
func TestTokenEveryClaim(t *testing.T) {
	claims := map[string][]string{
		"evidence": {"attestation-report-parsed", "attestation-report-signature-verified", "attestation-report-nonce-match",
			"attestation-report-cert-chain-fwid-match", "arch-check"},
		"reference-values": {"driver-rim-fetched", "driver-rim-schema-validated", "driver-rim-signature-verified",
			"driver-rim-version-match", "driver-rim-measurements-available", "vbios-rim-fetched", "vbios-rim-schema-validated",
			"vbios-rim-signature-verified", "vbios-rim-version-match", "vbios-rim-measurements-available", "vbios-index-no-conflict"},
	}
	for id, names := range claims {
		for _, name := range names {
			name = "x-nvidia-gpu-" + name
			c := newNVCase(t)
			c.devices["GPU-0"][name] = false
			expect(t, c.run(t, nil), 1, "GPU-0 "+id, attest.Failed, "claim-false")
			delete(c.devices["GPU-0"], name)
			expect(t, c.run(t, nil), 3, "GPU-0 "+id, attest.NotJudged, "missing-or-unknown-claim")
		}
	}
	for _, chain := range []string{"attestation-report", "driver-rim", "vbios-rim"} {
		name := "x-nvidia-gpu-" + chain + "-cert-chain"
		for _, v := range []struct {
			field  string
			value  any
			exit   int
			reason string
		}{
			{"x-nvidia-cert-status", "expired", 1, "bad-claim"}, {"x-nvidia-cert-status", "invalid", 1, "bad-claim"},
			{"x-nvidia-cert-status", "revoked", 1, "bad-claim"}, {"x-nvidia-cert-status", nil, 3, "missing-or-unknown-claim"},
			{"x-nvidia-cert-ocsp-status", "unknown", 1, "bad-claim"}, {"x-nvidia-cert-ocsp-status", nil, 3, "missing-or-unknown-claim"},
			{"x-nvidia-cert-revocation-reason", "cert_hold", 1, "certificate-revoked"},
			{"x-nvidia-cert-ocsp-nonce-matches", false, 1, "claim-false"}, {"x-nvidia-cert-ocsp-response-valid", false, 1, "claim-false"},
			{"x-nvidia-cert-ocsp-response-valid", "true", 3, "missing-or-unknown-claim"},
		} {
			c := newNVCase(t)
			c.devices["GPU-0"][name].(map[string]any)[v.field] = v.value
			if it := item(t, c.run(t, nil), "GPU-0 certificates"); it.Reason != v.reason {
				t.Errorf("%s %s=%v: %+v", chain, v.field, v.value, it)
			}
		}
		c := newNVCase(t)
		delete(c.devices["GPU-0"], name)
		if res := c.run(t, nil); res.ExitCode != 3 {
			t.Errorf("no %s: exit %d", name, res.ExitCode)
		}
		c = newNVCase(t)
		for _, field := range []string{"x-nvidia-cert-ocsp-nonce-matches", "x-nvidia-cert-ocsp-response-valid"} {
			delete(c.devices["GPU-0"][name].(map[string]any), field)
			expect(t, c.run(t, nil), 0, "GPU-0 ocsp-freshness", attest.NotChecked, "not-in-token")
		}
	}
	for _, name := range []string{"x-nvidia-attestation-warning", "x-nvidia-error-details",
		"x-nvidia-mismatch-measurement-records", "x-nvidia-mismatch-opaque-data-records"} {
		c := newNVCase(t)
		c.devices["GPU-0"][name] = []any{map[string]any{"index": 1}}
		expect(t, c.run(t, nil), 1, "GPU-0 warnings", attest.Failed, "problem-reported")
	}
}

// NVIDIA's guide gives the warning claim as true or false.
func TestTokenWarning(t *testing.T) {
	for _, tc := range []struct {
		value  any
		exit   int
		reason string
	}{{false, 0, "ok"}, {nil, 0, "ok"}, {true, 1, "problem-reported"}, {"", 1, "problem-reported"}, {0, 1, "problem-reported"}} {
		c := newNVCase(t)
		c.devices["GPU-0"]["x-nvidia-attestation-warning"] = tc.value
		res := c.run(t, nil)
		if it := item(t, res, "GPU-0 warnings"); res.ExitCode != tc.exit || it.Reason != tc.reason {
			t.Errorf("%v: exit %d %+v", tc.value, res.ExitCode, it)
		}
	}
}

func TestTokenClaimsVersion(t *testing.T) {
	v4 := func(o map[string]any) { o["x-nvidia-ver"] = "4.0" }
	c := newNVCase(t)
	expect(t, c.run(t, v4), 3, "version", attest.NotJudged, "unknown-claims-version")
	c.devices["GPU-0"]["x-nvidia-gpu-claims-version"] = "4.0"
	expect(t, c.run(t, v4), 0, "version", attest.Verified, "ok")
	for _, other := range []any{"3.0", 4, nil} {
		c.devices["GPU-0"]["x-nvidia-gpu-claims-version"] = other
		expect(t, c.run(t, v4), 3, "version", attest.NotJudged, "unknown-claims-version")
	}
}

func TestTokenMissingIsSaid(t *testing.T) {
	c := newNVCase(t)
	for _, name := range []string{"hwmodel", "x-nvidia-gpu-driver-version", "x-nvidia-gpu-vbios-version"} {
		delete(c.devices["GPU-0"], name)
	}
	res := c.run(t, nil)
	for _, id := range []string{"GPU-0 hwmodel", "GPU-0 driver-floor", "GPU-0 vbios-floor"} {
		if it := item(t, res, id); !strings.Contains(it.Detail, "missing") || strings.Contains(it.Detail, `""`) {
			t.Errorf("%s: %s", id, it.Detail)
		}
	}
	c.in.Policy = policy(t, `{"version":1,"nvidia":{"hwModels":["x"],"minDriverVersion":"1.0.0","minVbiosVersion":"1.0"}}`)
	res = c.run(t, nil)
	for _, id := range []string{"GPU-0 hwmodel", "GPU-0 driver-floor", "GPU-0 vbios-floor"} {
		if it := item(t, res, id); it.Status != attest.NotJudged || !strings.Contains(it.Detail, "missing") {
			t.Errorf("%s: %+v", id, it)
		}
	}
}

func TestTokenEachGate(t *testing.T) {
	gates := []string{"token", "signature", "chain", "issuer", "version", "binding", "validity", "nonce", "age"}
	device := func(name string, v any) func(c *nvCase) []byte {
		return func(c *nvCase) []byte {
			c.devices["GPU-0"][name] = v
			return c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil)
		}
	}
	plain := func(c *nvCase) []byte { return c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil) }
	for broken, make := range map[string]func(c *nvCase) []byte{
		"signature": func(c *nvCase) []byte {
			var list []any
			if err := json.Unmarshal(plain(c), &list); err != nil {
				t.Fatal(err)
			}
			token := list[0].([]any)[1].(string)
			last := token[strings.LastIndexByte(token, '.')+1:]
			sig, _ := base64.RawURLEncoding.DecodeString(last)
			sig[10] ^= 1
			list[0].([]any)[1] = strings.TrimSuffix(token, last) + base64.RawURLEncoding.EncodeToString(sig)
			return attesttest.JSON(t, list)
		},
		"chain": func(c *nvCase) []byte {
			c.in.NVIDIARoot = write(t, "root.pem", attesttest.PEM(newNVCase(t).nv.Root))
			return plain(c)
		},
		"issuer":   device("iss", "https://example.com"),
		"version":  device("x-nvidia-gpu-claims-version", "9"),
		"validity": device("exp", time.Now().Add(-time.Hour).Unix()),
		"nonce":    device("eat_nonce", strings.Repeat("11", 32)),
		"binding": func(c *nvCase) []byte {
			return c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, func(o map[string]any) {
				o["submods"].(map[string]any)["GPU-0"] = []any{"DIGEST", []any{"SHA-256", ""}}
			})
		},
		"age": func(c *nvCase) []byte { c.in.MaxAge = 30 * time.Second; return plain(c) },
	} {
		c := newNVCase(t)
		res := c.runToken(t, make(c))
		if it := item(t, res, "GPU-0 debug"); it.Status != attest.NotJudged || it.Reason != "rests-on-unverified-evidence" || it.Level != "" {
			t.Errorf("%s broken: %+v", broken, it)
		}
		for _, gate := range gates {
			if it := item(t, res, gate); gate != broken && (it.Status != attest.Verified || it.Level != "") {
				t.Errorf("%s broken: %s %+v", broken, gate, it)
			}
		}
	}
}

// The overall token of c with its parts changed after signing.
func tokenParts(t *testing.T, c *nvCase, edit func(header, payload, sig string) string) []byte {
	t.Helper()
	var list []any
	if err := json.Unmarshal(c.nv.Bundle(t, c.now, c.nonce.Value[:], c.devices, nil), &list); err != nil {
		t.Fatal(err)
	}
	p := strings.Split(list[0].([]any)[1].(string), ".")
	list[0].([]any)[1] = edit(p[0], p[1], p[2])
	return attesttest.JSON(t, list)
}

func TestTokenEncoding(t *testing.T) {
	for name, edit := range map[string]func(h, p, s string) string{
		"padding":        func(h, p, s string) string { return h + "." + p + "." + s + "==" },
		"line break":     func(h, p, s string) string { return h + "." + p + "." + s[:8] + "\n" + s[8:] },
		"other alphabet": func(h, p, s string) string { return h + "." + p + ".+/" + s[2:] },
		"two parts":      func(h, p, _ string) string { return h + "." + p },
		"four parts":     func(h, p, s string) string { return h + "." + p + "." + s + "." },
		// The last character of a 2-byte header carries unused bits.
		"unused bits": func(_, p, s string) string { return "e31." + p + "." + s },
	} {
		c := newNVCase(t)
		res := c.runToken(t, tokenParts(t, c, edit))
		if it := item(t, res, "token"); res.ExitCode != 3 || it.Reason != "unreadable" {
			t.Errorf("%s: exit %d %+v", name, res.ExitCode, it)
		}
	}
	for name, header := range map[string]string{
		"lower case": `{"alg":"es384","kid":"test-key-1"}`, "space": `{"alg":"ES384 ","kid":"test-key-1"}`,
		"array": `{"alg":["ES384"],"kid":"test-key-1"}`, "upper case key": `{"ALG":"ES384","kid":"test-key-1"}`,
	} {
		c := newNVCase(t)
		if it := item(t, c.runToken(t, overallWithHeader(t, c, header, true)), "signature"); it.Reason != "alg-not-es384" {
			t.Errorf("%s: %+v", name, it)
		}
	}
	for _, h := range []string{"crit", "jwk", "jku", "x5c", "x5u", "b64"} {
		c := newNVCase(t)
		header := `{"alg":"ES384","kid":"test-key-1","` + h + `":true}`
		expect(t, c.runToken(t, overallWithHeader(t, c, header, true)), 3, "signature", attest.NotJudged, "unknown-header")
	}
	c := newNVCase(t)
	long := tokenParts(t, c, func(h, p, s string) string {
		sig, _ := base64.RawURLEncoding.DecodeString(s)
		return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(append(sig, 0))
	})
	res := c.runToken(t, long)
	expect(t, res, 1, "signature", attest.Failed, "bad-signature")
	if it := item(t, res, "signature"); !strings.Contains(it.Detail, "96 bytes") {
		t.Errorf("%s", it.Detail)
	}
}

func TestTokenKeys(t *testing.T) {
	type jwks struct {
		name string
		make func(t *testing.T, c *nvCase) []any
		exit int
	}
	one := func(field string, v any) func(*testing.T, *nvCase) []any {
		return func(t *testing.T, c *nvCase) []any {
			k := c.nv.JWK(t)
			if v == nil {
				delete(k, field)
			} else {
				k[field] = v
			}
			return []any{k}
		}
	}
	other := base64.RawURLEncoding.EncodeToString(make([]byte, 48))
	der := func(c *x509.Certificate) string { return base64.StdEncoding.EncodeToString(c.Raw) }
	for _, tc := range []jwks{
		{"as made", one("kid", attesttest.KeyID), 0},
		{"use and alg that fit", func(t *testing.T, c *nvCase) []any {
			k := c.nv.JWK(t)
			k["use"], k["alg"] = "sig", "ES384"
			return []any{k}
		}, 0},
		{"no coordinates", func(t *testing.T, c *nvCase) []any {
			k := c.nv.JWK(t)
			delete(k, "x")
			delete(k, "y")
			return []any{k}
		}, 0},
		{"other x", one("x", other), 3}, {"other y", one("y", other), 3}, {"x not base64", one("x", "!"), 3},
		{"x not text", one("x", 1), 3}, {"use enc", one("use", "enc"), 3}, {"alg ES256", one("alg", "ES256"), 3},
		{"crv P-256", one("crv", "P-256"), 3}, {"kty RSA", one("kty", "RSA"), 3},
		{"no chain", one("x5c", nil), 3}, {"empty chain", one("x5c", []any{}), 3},
		{"not base64", one("x5c", []any{"!"}), 3}, {"not a certificate", one("x5c", []any{"AAAA"}), 3},
		{"the same kid twice", func(t *testing.T, c *nvCase) []any { return []any{c.nv.JWK(t), c.nv.JWK(t)} }, 3},
		{"the same kid three times", func(t *testing.T, c *nvCase) []any { return []any{c.nv.JWK(t), c.nv.JWK(t), c.nv.JWK(t)} }, 3},
		{"five certificates", func(t *testing.T, c *nvCase) []any {
			return one("x5c", []any{der(c.nv.Leaf), der(c.nv.Intermediate), der(c.nv.Intermediate), der(c.nv.Intermediate), der(c.nv.Intermediate)})(t, c)
		}, 3},
		{"a huge RSA key", func(t *testing.T, c *nvCase) []any {
			return one("x5c", []any{der(c.nv.Leaf), der(attesttest.HugeRSA(t, c.now, 16384, c.nv.Key))})(t, c)
		}, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newNVCase(t)
			c.in.NVIDIAKeys = write(t, "jwks.json", attesttest.JSON(t, map[string]any{"keys": tc.make(t, c)}))
			res := c.run(t, nil)
			if it := item(t, res, "signature"); res.ExitCode != tc.exit || (tc.exit == 3 && it.Reason != "unknown-key-id") {
				t.Errorf("exit %d %+v", res.ExitCode, it)
			}
		})
	}
	c := newNVCase(t)
	c.in.NVIDIAKeys = write(t, "jwks.json", []byte(`{"keys":[]}`))
	expect(t, c.run(t, nil), 3, "signature", attest.NotJudged, "no-keys")
}

func TestTokenSigningCertificate(t *testing.T) {
	for name, o := range map[string]attesttest.NVIDIAOptions{
		"no digital signature usage": {Leaf: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }},
		"another organization":       {Leaf: func(c *x509.Certificate) { c.Subject.Organization = []string{"NVIDIA Corp"} }},
		"two organizations":          {Leaf: func(c *x509.Certificate) { c.Subject.Organization = append(c.Subject.Organization, "x") }},
		"a CA":                       {Leaf: func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }},
	} {
		c := newNVCase(t)
		c.nv = attesttest.NewNVIDIAWith(t, c.now, signer, c.now.Add(time.Hour), o)
		res := c.run(t, nil)
		if it := item(t, res, "chain"); res.ExitCode != 1 || it.Reason != "not-an-attestation-service-certificate" {
			t.Errorf("%s: exit %d %+v", name, res.ExitCode, it)
		}
	}
	c := newNVCase(t)
	c.nv = attesttest.NewNVIDIAWith(t, c.now, signer, c.now.Add(time.Hour), attesttest.NVIDIAOptions{Curve: elliptic.P256()})
	res := c.run(t, nil)
	expect(t, res, 1, "signature", attest.Failed, "bad-signature")
}

func TestTokenAnchorFile(t *testing.T) {
	c := newNVCase(t)
	for name, data := range map[string][]byte{
		"two certificates": attesttest.PEM(c.nv.Root, c.nv.Intermediate),
		"not a CA":         attesttest.PEM(c.nv.Leaf),
		"text":             []byte("root"),
	} {
		c.in.NVIDIARoot = write(t, "anchor.pem", data)
		if it := item(t, c.run(t, nil), "chain"); it.Status != attest.NotJudged || it.Reason != "no-trust-anchor" {
			t.Errorf("%s: %+v", name, it)
		}
	}
}

func TestTokenDigest(t *testing.T) {
	for name, tc := range map[string]struct {
		digest []any
		exit   int
		reason string
	}{
		"SHA-384 name": {[]any{"DIGEST", []any{"SHA-384", "x"}}, 3, "unknown-digest-format"},
		"empty":        {[]any{"DIGEST", []any{"SHA-256", ""}}, 1, "digest-mismatch"},
		"not DIGEST":   {[]any{"HASH", []any{"SHA-256", "x"}}, 3, "unknown-digest-format"},
		"one element":  {[]any{"DIGEST"}, 3, "unknown-digest-format"},
	} {
		c := newNVCase(t)
		res := c.run(t, func(o map[string]any) { o["submods"].(map[string]any)["GPU-0"] = tc.digest })
		if it := item(t, res, "binding"); res.ExitCode != tc.exit || it.Reason != tc.reason {
			t.Errorf("%s: exit %d %+v", name, res.ExitCode, it)
		}
	}
}

func TestTokenIssuedInTheFuture(t *testing.T) {
	c := newNVCase(t)
	c.devices["GPU-0"]["iat"] = c.now.Add(time.Hour).Unix()
	expect(t, c.run(t, nil), 1, "validity", attest.Failed, "token-not-yet-valid")
}

// NVIDIA's SDK writes the ueid as a decimal number. Another spelling of the
// same one must not count as another GPU.
func TestTokenUEIDForm(t *testing.T) {
	for _, ueid := range []string{" 478", "478 ", "0478", "0x1de", "478\u200b", "4 78", "-478", "+478", "0", "abc"} {
		c := newNVCase(t)
		c.devices["GPU-0"]["ueid"] = ueid
		res := c.run(t, nil)
		if it := item(t, res, "gpu-identity"); res.ExitCode != 3 || it.Status != attest.NotJudged || it.Reason != "missing-or-unknown-claim" {
			t.Errorf("%q: exit %d %+v", ueid, res.ExitCode, it)
		}
	}
	c := newNVCase(t)
	c.devices["GPU-0"]["ueid"] = "478176379286082186618948445787393647364802107249"
	expect(t, c.run(t, nil), 0, "gpu-identity", attest.Verified, "ok")
}

// The words claim no more than the token and the operator's anchor give.
func TestTokenWording(t *testing.T) {
	c := newNVCase(t)
	c.in.Policy = policy(t, `{"version":1,"nvidia":{"gpus":1}}`)
	res := c.run(t, nil)
	for id, want := range map[string]string{
		"gpu-identity": "every GPU token has a different ueid", "gpu-count": "different ueid",
		"issuer": "as its issuer", "GPU-0 evidence": "the token says", "GPU-0 reference-values": "the token says",
		"GPU-0 certificates": "the token says",
	} {
		if it := item(t, res, id); !strings.Contains(it.Detail, want) {
			t.Errorf("%s: %s", id, it.Detail)
		}
	}
	for _, it := range res.Evidence[0].Items {
		if strings.Contains(it.Detail, "NVIDIA's service") || strings.Contains(it.Detail, "issued by") {
			t.Errorf("%s: %s", it.ID, it.Detail)
		}
	}
	c.devices["GPU-0"]["iss"] = "https://example.com"
	if it := item(t, c.run(t, nil), "issuer"); !strings.Contains(it.Detail, "as its issuer") {
		t.Errorf("%s", it.Detail)
	}
}

func TestTokenEmptyVersion(t *testing.T) {
	c := newNVCase(t)
	res := c.run(t, func(o map[string]any) { o["x-nvidia-ver"] = "" })
	expect(t, res, 3, "version", attest.NotJudged, "unknown-claims-version")
	expect(t, res, 3, "devices", attest.NotJudged, "unknown-claims-version")
}

// A token may be up to five minutes older than the nonce, for a clock behind
// ours.
func TestTokenSkew(t *testing.T) {
	for _, tc := range []struct {
		before time.Duration
		exit   int
		reason string
	}{{4 * time.Minute, 0, "ok"}, {6 * time.Minute, 1, "token-older-than-nonce"}, {50 * time.Minute, 1, "token-older-than-nonce"}} {
		c := newNVCase(t)
		c.devices["GPU-0"]["iat"] = c.nonce.Issued.Add(-tc.before).Unix()
		res := c.run(t, nil)
		if it := item(t, res, "validity"); res.ExitCode != tc.exit || it.Reason != tc.reason {
			t.Errorf("%v: exit %d %+v", tc.before, res.ExitCode, it)
		}
	}
}
