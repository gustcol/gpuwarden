// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The token format and the claims are from NVIDIA's claims guide
// (docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/,
// updated 2026-12-08) and from github.com/NVIDIA/attestation-sdk
// (nv-attestation-sdk-cpp/src/verify.cpp, claims.cpp and nv_jwt.cpp).
const (
	nrasIssuer   = "https://nras.attestation.nvidia.com"
	maxTokenFile = 1 << 20
	maxKeysFile  = 4 << 20
	maxKeys      = 2048
	maxChain     = 4
	maxDevices   = 64
	signatureLen = 96
	// tokenSkew allows for a token issued by a clock behind ours.
	tokenSkew = 5 * time.Minute
)

type jwt struct {
	raw       string
	header    map[string]any
	claims    map[string]any
	signature []byte
}

func parseJWT(raw string) (t jwt, err error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return t, errors.New("a token does not have three parts")
	}
	t.raw = raw
	b64 := base64.RawURLEncoding.Strict()
	var decoded [3][]byte
	for i, p := range parts {
		if strings.ContainsAny(p, "\r\n") {
			return t, errors.New("a token has a line break inside")
		}
		if decoded[i], err = b64.DecodeString(p); err != nil {
			return t, errors.New("a token is not base64url")
		}
	}
	if t.header, err = parseObject(decoded[0]); err != nil {
		return t, fmt.Errorf("a token header: %w", err)
	}
	if t.claims, err = parseObject(decoded[1]); err != nil {
		return t, fmt.Errorf("a token payload: %w", err)
	}
	t.signature = decoded[2]
	return t, nil
}

type bundle struct {
	overall jwt
	names   []string // device names, sorted
	devices map[string]jwt
	// nvattestResult is the result code around the tokens in nvattest output,
	// nil for a plain NRAS response.
	nvattestResult *string
}

// parseBundle reads an NRAS response, [["JWT", token], {name: token, ...}], or
// the JSON output of nvattest, which holds one under detached_eat.
func parseBundle(data []byte) (b bundle, err error) {
	doc, err := parseJSON(data)
	if err != nil {
		return b, err
	}
	if wrapper, ok := doc.(map[string]any); ok {
		code, ok := wrapper["result_code"].(json.Number)
		if !ok || wrapper["detached_eat"] == nil {
			return b, errors.New("not an NRAS response and not nvattest output with result_code and detached_eat")
		}
		s := code.String()
		b.nvattestResult, doc = &s, wrapper["detached_eat"]
	}
	list, ok := doc.([]any)
	if !ok || len(list) != 2 {
		return b, errors.New("not a detached token bundle: it is not a list of two elements")
	}
	first, ok := list[0].([]any)
	if !ok || len(first) != 2 || first[0] != "JWT" {
		return b, errors.New(`not a detached token bundle: the first element is not ["JWT", token]`)
	}
	overall, ok := first[1].(string)
	if !ok {
		return b, errors.New("the overall token is not a string")
	}
	if b.overall, err = parseJWT(overall); err != nil {
		return b, err
	}
	devices, ok := list[1].(map[string]any)
	if !ok || len(devices) == 0 || len(devices) > maxDevices {
		return b, fmt.Errorf("the second element must hold 1 to %d device tokens", maxDevices)
	}
	b.devices = map[string]jwt{}
	for name, v := range devices {
		raw, ok := v.(string)
		if !ok {
			return b, errors.New("a device token is not a string")
		}
		if b.devices[name], err = parseJWT(raw); err != nil {
			return b, err
		}
		b.names = append(b.names, name)
	}
	slices.Sort(b.names)
	return b, nil
}

// parseKeys reads a saved JWKS and returns the certificate chain of each key
// ID, leaf first. A key ID that appears twice has no chain.
func parseKeys(data []byte) (map[string][]*x509.Certificate, error) {
	doc, err := parseObject(data)
	if err != nil {
		return nil, err
	}
	keys, ok := doc["keys"].([]any)
	if !ok || len(keys) == 0 || len(keys) > maxKeys {
		return nil, fmt.Errorf("not a JWKS with 1 to %d keys", maxKeys)
	}
	out := map[string][]*x509.Certificate{}
	for _, k := range keys {
		key, _ := k.(map[string]any)
		kid, _ := key["kid"].(string)
		x5c, _ := key["x5c"].([]any)
		if _, twice := out[kid]; twice {
			out[kid] = nil
			continue
		}
		out[kid] = nil
		if kid == "" || len(x5c) == 0 || len(x5c) > maxChain {
			continue
		}
		var chain []*x509.Certificate
		for _, v := range x5c {
			text, _ := v.(string)
			der, err := base64.StdEncoding.DecodeString(text)
			if err != nil {
				break
			}
			cert, err := parseCert(der)
			if err != nil {
				break
			}
			chain = append(chain, cert)
		}
		if len(chain) == len(x5c) && keyFits(key, chain[0]) {
			out[kid] = chain
		}
	}
	return out, nil
}

// keyFits reports whether what a JWK says about its key agrees with the
// certificate, so two readers of the key set cannot see different keys.
func keyFits(jwk map[string]any, leaf *x509.Certificate) bool {
	says := func(name, want string) bool {
		v, ok := jwk[name]
		return !ok || v == want
	}
	if !says("kty", "EC") || !says("use", "sig") || !says("alg", "ES384") {
		return false
	}
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return true // checkSignature refuses it
	}
	public, err := key.ECDH()
	if err != nil {
		return false
	}
	point := public.Bytes() // 4, x, y
	size := (len(point) - 1) / 2
	coordinate := base64.RawURLEncoding.EncodeToString
	return says("crv", key.Curve.Params().Name) && says("x", coordinate(point[1:1+size])) && says("y", coordinate(point[1+size:]))
}

// finding is the outcome of a check that runs over several tokens.
type finding struct {
	status         Status
	reason, detail string
}

// worst keeps the finding that decides: failed before not judged.
func worst(a, b *finding) *finding {
	if a == nil || (b != nil && b.status == Failed && a.status != Failed) {
		return b
	}
	return a
}

func failed(reason, format string, args ...any) *finding {
	return &finding{Failed, reason, fmt.Sprintf(format, args...)}
}

func unjudged(reason, format string, args ...any) *finding {
	return &finding{NotJudged, reason, fmt.Sprintf(format, args...)}
}

// report records f, or the success text when nothing was found.
func (c *checks) report(id string, f *finding, format string, args ...any) {
	if f == nil {
		c.proven(id, format, args...)
		return
	}
	c.add(id, f.status, f.reason, "%s", f.detail)
}

type signing struct {
	keys    map[string][]*x509.Certificate
	keysErr error
	root    *x509.Certificate
	rootErr error
}

func verifyTokenFiles(run runContext, in Input) Section {
	data, err := run.read("nras-token", in.Token, maxTokenFile)
	if err != nil {
		c := &checks{Section{Kind: kindToken}}
		c.unjudged("token", "unreadable", "%s", printable(err.Error()))
		return c.Section
	}
	var s signing
	switch {
	case in.NVIDIAKeys == "":
		s.keysErr = errors.New("no saved JWKS was given with --nvidia-keys")
	default:
		var raw []byte
		if raw, s.keysErr = run.read("nvidia-keys", in.NVIDIAKeys, maxKeysFile); s.keysErr == nil {
			s.keys, s.keysErr = parseKeys(raw)
		}
	}
	switch {
	case in.NVIDIARoot == "":
		s.rootErr = errors.New("no trust anchor was given with --nvidia-root, and none is built in")
	default:
		s.root, s.rootErr = loadAnchor(run, in.NVIDIARoot)
	}
	return verifyToken(run, data, s, in.Policy.NVIDIA)
}

func loadAnchor(run runContext, path string) (*x509.Certificate, error) {
	data, err := run.read("nvidia-root", path, maxCertFile)
	if err != nil {
		return nil, err
	}
	certs, err := parseCerts(data)
	if err != nil {
		return nil, err
	}
	if len(certs) != 1 || !certs[0].IsCA {
		return nil, errors.New("the --nvidia-root file must hold exactly one CA certificate")
	}
	return certs[0], nil
}

var tokenGates = []string{"token", "signature", "chain", "issuer", "version", "binding", "validity", "nonce", "age"}

func verifyToken(run runContext, data []byte, s signing, policy *NVIDIAPolicy) Section {
	c := &checks{Section{Kind: kindToken}}
	b, err := parseBundle(data)
	if err != nil {
		c.unjudged("token", "unreadable", "%s", printable(err.Error()))
		return c.Section
	}
	c.proven("token", "an overall token and %d device token(s)", len(b.names))
	if policy == nil {
		policy = &NVIDIAPolicy{}
	}
	if code := b.nvattestResult; code != nil && *code != "0" {
		c.fail("nvattest-result", "nvattest-failed", "nvattest ended with result code %s", value(*code))
	}
	tokens := []jwt{b.overall}
	for _, name := range b.names {
		tokens = append(tokens, b.devices[name])
	}

	var signature, chain, issuer, validity, nonce *finding
	for _, t := range tokens {
		sig, ch := checkSignature(run, t, s)
		signature, chain = worst(signature, sig), worst(chain, ch)
		if iss, _ := t.claims["iss"].(string); iss != nrasIssuer {
			issuer = worst(issuer, failed("wrong-issuer", "a token names %s as its issuer, not %s", value(iss), nrasIssuer))
		}
		validity = worst(validity, checkTimes(run, t.claims))
		nonce = worst(nonce, checkNonce(run, t.claims))
	}
	c.report("signature", signature, "every token has an ES384 signature that matches its certificate")
	switch {
	case s.root == nil:
		c.report("chain", chain, "")
	default:
		c.report("chain", chain, "the signing certificates lead to the anchor you gave (%s, SHA-256 %s). This program cannot tell whether that certificate is NVIDIA's",
			value(s.root.Subject.CommonName), fingerprint(s.root))
		// The chain is what the level of the others rests on.
		c.Items[len(c.Items)-1].Level = ""
	}
	c.report("issuer", issuer, "every token names %s as its issuer", nrasIssuer)
	c.report("validity", validity, "every token is within its validity times")
	c.report("nonce", nonce, "eat_nonce is our nonce in every token")
	c.age(run)

	ver, _ := b.overall.claims["x-nvidia-ver"].(string)
	known := ver == "3.0" || ver == "4.0"
	var version *finding
	if !known {
		version = unjudged("unknown-claims-version", "claims version %s is not 3.0 or 4.0", value(ver))
	}
	for _, name := range b.names {
		claims := b.devices[name].claims
		v, ok := claims["x-nvidia-gpu-claims-version"]
		switch {
		case ok && v != ver:
			version = worst(version, unjudged("unknown-claims-version", "a device token has another claims version than the overall token"))
		case !ok && ver == "4.0" && isGPU(claims):
			version = worst(version, unjudged("unknown-claims-version", "a GPU token of claims 4.0 has no x-nvidia-gpu-claims-version"))
		}
	}
	c.report("version", version, "claims version %s", ver)
	c.report("binding", checkBinding(b), "the overall token holds the digest of every device token, and of no other")

	switch v := b.overall.claims["x-nvidia-overall-att-result"].(type) {
	case bool:
		if v {
			c.proven("overall-result", "x-nvidia-overall-att-result is true")
		} else {
			c.fail("overall-result", "attestation-failed", "x-nvidia-overall-att-result is false")
		}
	default:
		c.unjudged("overall-result", "missing-or-unknown-claim", "x-nvidia-overall-att-result is missing or not true or false")
	}

	if known {
		for _, name := range b.names {
			checkDevice(c, value(name), b.devices[name].claims, policy)
		}
	} else {
		c.unjudged("devices", "unknown-claims-version", "the claims of this version are not judged")
	}
	gpuCount(c, b, known, policy.GPUs)
	return c.finish(tokenGates...)
}

// checkSignature verifies one token with ES384, whatever its header asks for:
// the header can only make it fail.
func checkSignature(run runContext, t jwt, s signing) (signature, chain *finding) {
	if alg, _ := t.header["alg"].(string); alg != "ES384" {
		f := failed("alg-not-es384", "a token names the algorithm %s; only ES384 is accepted (the nvattest local verifier signs nothing)", value(alg))
		return f, unjudged("no-signature", "no certificate is looked up for an unsigned token")
	}
	for _, h := range []string{"crit", "jwk", "jku", "x5c", "x5u", "b64"} {
		if _, ok := t.header[h]; ok {
			f := unjudged("unknown-header", "a token header has %s, which is not handled", h)
			return f, f
		}
	}
	if len(t.signature) != signatureLen {
		return failed("bad-signature", "a signature is not %d bytes", signatureLen), unjudged("bad-signature", "no chain check for a malformed signature")
	}
	if s.keysErr != nil {
		f := unjudged("no-keys", "%s", printable(s.keysErr.Error()))
		return f, f
	}
	kid, _ := t.header["kid"].(string)
	certs := s.keys[kid]
	if len(certs) == 0 {
		f := unjudged("unknown-key-id", "the saved JWKS has no single usable certificate chain for key %s; save it again close to the time of the token", value(kid))
		return f, f
	}
	leaf := certs[0]
	key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	digest := sha512.Sum384([]byte(t.raw[:strings.LastIndexByte(t.raw, '.')]))
	switch {
	case !ok || key.Curve != elliptic.P384():
		signature = failed("bad-signature", "the certificate of a token has no P-384 key")
	case !ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(t.signature[:signatureLen/2]), new(big.Int).SetBytes(t.signature[signatureLen/2:])):
		signature = failed("bad-signature", "a token signature does not match its certificate")
	}
	return signature, checkChain(run, certs, s)
}

func checkChain(run runContext, certs []*x509.Certificate, s signing) *finding {
	if s.root == nil {
		return unjudged("no-trust-anchor", "%s", printable(s.rootErr.Error()))
	}
	leaf := certs[0]
	// The anchor may also issue other things, such as device certificates, so
	// the signer must be named as an attestation service.
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!slices.Equal(leaf.Subject.Organization, []string{"NVIDIA Corporation"}) ||
		!strings.HasPrefix(leaf.Subject.CommonName, "NVIDIA Attestation Service ") {
		return failed("not-an-attestation-service-certificate", "the signing certificate %s is not an NVIDIA Attestation Service signing certificate", value(leaf.Subject.CommonName))
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(s.root)
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: run.now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	var invalid x509.CertificateInvalidError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return failed("certificate-expired", "a certificate of the signing chain is not valid at this time")
	default:
		return failed("chain-not-to-anchor", "the signing certificate does not lead to the anchor: %s", printable(err.Error()))
	}
}

// unixTime reads a claim that holds seconds since 1970.
func unixTime(claims map[string]any, name string) (time.Time, bool) {
	n, ok := claims[name].(json.Number)
	if !ok {
		return time.Time{}, false
	}
	seconds, err := n.Int64()
	if err != nil || seconds <= 0 || seconds > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}

func checkTimes(run runContext, claims map[string]any) *finding {
	iat, ok1 := unixTime(claims, "iat")
	nbf, ok2 := unixTime(claims, "nbf")
	exp, ok3 := unixTime(claims, "exp")
	switch {
	case !ok1 || !ok2 || !ok3:
		return unjudged("missing-or-unknown-claim", "a token lacks a usable iat, nbf or exp")
	case run.now.After(exp.Add(clockSkew)):
		return failed("token-expired", "a token expired at %s", exp.UTC().Format(time.RFC3339))
	case run.now.Before(nbf.Add(-clockSkew)) || run.now.Before(iat.Add(-clockSkew)):
		return failed("token-not-yet-valid", "a token is from the future")
	case run.nonceErr == nil && iat.Before(run.nonce.Issued.Add(-tokenSkew)):
		return failed("token-older-than-nonce", "a token was issued before our nonce")
	}
	return nil
}

func checkNonce(run runContext, claims map[string]any) *finding {
	if run.nonceErr != nil {
		return unjudged("nonce-unreadable", "%s", printable(run.nonceErr.Error()))
	}
	text, ok := claims["eat_nonce"].(string)
	if !ok {
		return unjudged("missing-or-unknown-claim", "a token has no eat_nonce string")
	}
	raw, err := hex.DecodeString(text)
	if err != nil || len(raw) != NonceSize || [NonceSize]byte(raw) != run.nonce.Value {
		return failed("nonce-mismatch", "eat_nonce is not our nonce")
	}
	return nil
}

// checkBinding ties the device tokens to the overall token, which holds the
// SHA-256 of each: without it they could be swapped between responses.
func checkBinding(b bundle) *finding {
	submods, ok := b.overall.claims["submods"].(map[string]any)
	if !ok {
		return unjudged("missing-or-unknown-claim", "the overall token has no submods object")
	}
	var f *finding
	for _, name := range b.names {
		entry, _ := submods[name].([]any)
		var pair []any
		if len(entry) == 2 && entry[0] == "DIGEST" {
			pair, _ = entry[1].([]any)
		}
		switch {
		case submods[name] == nil:
			f = worst(f, failed("token-not-in-overall", "the overall token does not list the device %s", value(name)))
		case len(pair) != 2 || (pair[0] != "SHA-256" && pair[0] != "SHA256"):
			f = worst(f, unjudged("unknown-digest-format", "the digest of %s is not a SHA-256 digest", value(name)))
		default:
			sum := sha256.Sum256([]byte(b.devices[name].raw))
			if text, _ := pair[1].(string); !strings.EqualFold(text, hex.EncodeToString(sum[:])) {
				f = worst(f, failed("digest-mismatch", "the token of %s is not the one the overall token was made with", value(name)))
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(submods)) {
		if _, ok := b.devices[name]; !ok {
			f = worst(f, unjudged("device-token-missing", "the overall token lists %s, whose token is not in the file", value(name)))
		}
	}
	return f
}

// Claims of version 3.0 and 4.0 that must be true.
var (
	evidenceClaims = []string{
		"x-nvidia-gpu-attestation-report-parsed",
		"x-nvidia-gpu-attestation-report-signature-verified",
		"x-nvidia-gpu-attestation-report-nonce-match",
		"x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
		"x-nvidia-gpu-arch-check",
	}
	referenceClaims = []string{
		"x-nvidia-gpu-driver-rim-fetched",
		"x-nvidia-gpu-driver-rim-schema-validated",
		"x-nvidia-gpu-driver-rim-signature-verified",
		"x-nvidia-gpu-driver-rim-version-match",
		"x-nvidia-gpu-driver-rim-measurements-available",
		"x-nvidia-gpu-vbios-rim-fetched",
		"x-nvidia-gpu-vbios-rim-schema-validated",
		"x-nvidia-gpu-vbios-rim-signature-verified",
		"x-nvidia-gpu-vbios-rim-version-match",
		"x-nvidia-gpu-vbios-rim-measurements-available",
		"x-nvidia-gpu-vbios-index-no-conflict",
	}
	certChainClaims = []string{
		"x-nvidia-gpu-attestation-report-cert-chain",
		"x-nvidia-gpu-driver-rim-cert-chain",
		"x-nvidia-gpu-vbios-rim-cert-chain",
	}
	// Claims that are absent or null when nothing is wrong.
	problemClaims = []string{
		"x-nvidia-attestation-warning",
		"x-nvidia-error-details",
		"x-nvidia-mismatch-measurement-records",
		"x-nvidia-mismatch-opaque-data-records",
	}
)

// isGPU tells a GPU token from a switch token and other kinds.
func isGPU(claims map[string]any) bool {
	_, ok := claims["x-nvidia-gpu-attestation-report-cert-chain"]
	return ok
}

// A ueid as NVIDIA's SDK writes it.
var ueidForm = regexp.MustCompile(`^[1-9][0-9]*$`)

// gpuCount counts GPU tokens and wants a different ueid in each, so one token's
// GPU sent eight times is not eight. The SDK takes the ueid from a certificate
// of one firmware layer of the GPU, so two different ones do not fully prove two
// GPUs.
func gpuCount(c *checks, b bundle, known bool, want *int) {
	var identity *finding
	seen := map[string]bool{}
	gpus := 0
	for _, name := range b.names {
		claims := b.devices[name].claims
		if !isGPU(claims) {
			continue
		}
		gpus++
		switch ueid, _ := claims["ueid"].(string); {
		case !ueidForm.MatchString(ueid):
			identity = worst(identity, unjudged("missing-or-unknown-claim", "a GPU token has no ueid written as a decimal number"))
		case seen[ueid]:
			identity = worst(identity, failed("repeated-gpu", "two device tokens have the same ueid"))
		default:
			seen[ueid] = true
		}
	}
	if known && gpus > 0 {
		c.report("gpu-identity", identity, "every GPU token has a different ueid")
	}
	switch {
	case want == nil:
		c.skip("gpu-count", "no-policy", "%d GPU token(s); how many GPUs to expect was not given", gpus)
	case !known:
		c.unjudged("gpu-count", "unknown-claims-version", "the claims of this version are not judged")
	case identity != nil:
		c.unjudged("gpu-count", identity.reason, "the tokens cannot be counted as different GPUs")
	case *want != gpus:
		c.fail("gpu-count", "wrong-gpu-count", "%d GPU token(s), the policy wants %d", gpus, *want)
	default:
		c.proven("gpu-count", "%d GPU token(s) with a different ueid each, as the policy wants", gpus)
	}
}

func mustBeTrue(claims map[string]any, name string) *finding {
	switch v := claims[name].(type) {
	case bool:
		if v {
			return nil
		}
		return failed("claim-false", "%s is false", name)
	default:
		return unjudged("missing-or-unknown-claim", "%s is missing or not true or false", name)
	}
}

// mustBe judges a text claim with one good value and known bad ones.
func mustBe(claims map[string]any, name, good string, bad ...string) *finding {
	text, _ := claims[name].(string)
	switch {
	case text == good:
		return nil
	case slices.Contains(bad, text):
		return failed("bad-claim", "%s is %s", name, text)
	default:
		return unjudged("missing-or-unknown-claim", "%s is missing or has an unknown value", name)
	}
}

func checkDevice(c *checks, name string, claims map[string]any, policy *NVIDIAPolicy) {
	id := func(what string) string { return name + " " + what }
	if !isGPU(claims) {
		c.unjudged(id("device"), "not-a-gpu-token", "this device token has no GPU claims; switch tokens and other kinds are not judged")
		return
	}
	c.report(id("debug"), mustBe(claims, "dbgstat", "disabled", "enabled"), "dbgstat is disabled")
	c.report(id("secboot"), mustBeTrue(claims, "secboot"), "secboot is true")
	c.report(id("measurements"), mustBe(claims, "measres", "success", "fail"), "measres is success")

	var f *finding
	for _, claim := range evidenceClaims {
		f = worst(f, mustBeTrue(claims, claim))
	}
	c.report(id("evidence"), f, "the token says the GPU report was parsed and its signature, nonce and certificate checked")

	f = nil
	for _, claim := range referenceClaims {
		f = worst(f, mustBeTrue(claims, claim))
	}
	c.report(id("reference-values"), f, "the token says NVIDIA's reference values for the driver and VBIOS were found and verified")

	f = nil
	freshness := true
	for _, claim := range certChainClaims {
		chain, ok := claims[claim].(map[string]any)
		if !ok {
			f = worst(f, unjudged("missing-or-unknown-claim", "%s is missing", claim))
			continue
		}
		f = worst(f, mustBe(chain, "x-nvidia-cert-status", "valid", "expired", "invalid", "revoked"))
		f = worst(f, mustBe(chain, "x-nvidia-cert-ocsp-status", "good", "revoked", "unknown"))
		if chain["x-nvidia-cert-revocation-reason"] != nil {
			f = worst(f, failed("certificate-revoked", "%s gives a revocation reason", claim))
		}
		// NVIDIA's service leaves these two out today (the SDK says so in
		// claims.h), so only a value that is there can fail.
		for _, sub := range []string{"x-nvidia-cert-ocsp-nonce-matches", "x-nvidia-cert-ocsp-response-valid"} {
			if _, ok := chain[sub]; !ok {
				freshness = false
				continue
			}
			f = worst(f, mustBeTrue(chain, sub))
		}
	}
	c.report(id("certificates"), f, "the token says all three certificate chains are valid and their status good")
	if !freshness {
		c.skip(id("ocsp-freshness"), "not-in-token", "the token does not say whether the certificate status answers were fresh and signed")
	}

	f = nil
	for _, claim := range problemClaims {
		// NVIDIA's claims guide gives the warning as true or false.
		if v := claims[claim]; v != nil && (claim != "x-nvidia-attestation-warning" || v != false) {
			f = worst(f, failed("problem-reported", "the token has %s", claim))
		}
	}
	c.report(id("warnings"), f, "the token reports no warning, error or mismatch")

	model, _ := claims["hwmodel"].(string)
	switch {
	case len(policy.HWModels) == 0:
		c.skip(id("hwmodel"), "no-policy", "hwmodel is %s; no model was required", present(model))
	case model == "":
		c.unjudged(id("hwmodel"), "missing-or-unknown-claim", "hwmodel is missing")
	case !slices.Contains(policy.HWModels, model):
		c.fail(id("hwmodel"), "wrong-hwmodel", "hwmodel %s is not in the policy", value(model))
	default:
		c.proven(id("hwmodel"), "hwmodel is %s", value(model))
	}
	versionFloor(c, id("driver-floor"), claims, "x-nvidia-gpu-driver-version", policy.MinDriverVersion, 10, "old-driver")
	versionFloor(c, id("vbios-floor"), claims, "x-nvidia-gpu-vbios-version", policy.MinVBIOSVersion, 16, "old-vbios")
}

func versionFloor(c *checks, id string, claims map[string]any, claim, floor string, base int, reason string) {
	text, _ := claims[claim].(string)
	if floor == "" {
		c.skip(id, "no-policy", "%s is %s; no minimum was given", claim, present(text))
		return
	}
	if text == "" {
		c.unjudged(id, "missing-or-unknown-claim", "%s is missing", claim)
		return
	}
	have, ok := version(text, base)
	want, _ := version(floor, base)
	switch {
	case !ok || len(have) != len(want):
		c.unjudged(id, "unreadable-version", "%s %s cannot be compared with %s", claim, value(text), floor)
	case slices.Compare(have, want) < 0:
		c.fail(id, reason, "%s is %s, the policy wants at least %s", claim, value(text), floor)
	default:
		c.proven(id, "%s is %s, at least %s", claim, value(text), floor)
	}
}

// present quotes a claim, or says that there is none.
func present(text string) string {
	if text == "" {
		return "missing"
	}
	return value(text)
}
