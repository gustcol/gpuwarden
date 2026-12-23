// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package attesttest makes made-up evidence with test keys: an AMD-like and an
// NVIDIA-like certificate chain, SEV-SNP reports and token bundles. Only tests
// import it.
package attesttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
)

// Cert makes a certificate from tmpl, signed by parent (itself when nil).
func Cert(t testing.TB, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	if tmpl.SerialNumber == nil {
		n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
		if err != nil {
			t.Fatal(err)
		}
		tmpl.SerialNumber = n
	}
	if parent == nil {
		parent = tmpl
	}
	if _, ok := signer.(*rsa.PrivateKey); ok && tmpl.SignatureAlgorithm == 0 {
		tmpl.SignatureAlgorithm = x509.SHA384WithRSAPSS
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// PEM encodes certificates.
func PEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func ca(name string, org []string, now time.Time) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: name, Organization: org},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(24 * 365 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

var rsaKeys = sync.OnceValue(func() (out [4]*rsa.PrivateKey) {
	for i := range out {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		out[i] = key
	}
	return out
})

func ecKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// AMD is a test stand-in for one product's chain, with its signing key.
type AMD struct {
	Root     attest.AMDRoot
	Key      *ecdsa.PrivateKey
	ark, ask *rsa.PrivateKey
}

// NewAMD makes an ARK and an ASK (or ASVK) named like AMD's.
func NewAMD(t testing.TB, now time.Time, product string, vlek bool) AMD {
	t.Helper()
	keys := rsaKeys()
	return newAMD(t, now, product, vlek, keys[0], keys[1])
}

// OtherAMD is a chain with the same names and other keys.
func OtherAMD(t testing.TB, now time.Time, product string) AMD {
	t.Helper()
	keys := rsaKeys()
	return newAMD(t, now, product, false, keys[2], keys[3])
}

func newAMD(t testing.TB, now time.Time, product string, vlek bool, arkKey, askKey *rsa.PrivateKey) AMD {
	t.Helper()
	org := []string{"Advanced Micro Devices"}
	ark := Cert(t, ca("ARK-"+product, org, now), nil, arkKey.Public(), arkKey)
	name := "SEV-" + product
	if vlek {
		name = "SEV-VLEK-" + product
	}
	ask := Cert(t, ca(name, org, now), ark, askKey.Public(), arkKey)
	return AMD{Root: attest.AMDRoot{Product: product, VLEK: vlek, Intermediate: ask, Root: ark}, Key: ecKey(t), ark: arkKey, ask: askKey}
}

// AltASK is a second signing key certificate under the same root, with the
// same name: it stands for one that AMD revoked.
func (a AMD) AltASK(t testing.TB, now time.Time) AMD {
	t.Helper()
	a.ask = rsaKeys()[3]
	a.Root.Intermediate = Cert(t, ca(a.Root.Intermediate.Subject.CommonName, a.Root.Intermediate.Subject.Organization, now), a.Root.Root, a.ask.Public(), a.ark)
	return a
}

// Valid makes the root (ARK) or the signing key certificate again with other
// validity times.
func (a AMD) Valid(t testing.TB, now time.Time, root bool, notBefore, notAfter time.Time) AMD {
	t.Helper()
	old := a.Root.Intermediate
	if root {
		old = a.Root.Root
	}
	tmpl := ca(old.Subject.CommonName, old.Subject.Organization, now)
	tmpl.NotBefore, tmpl.NotAfter = notBefore, notAfter
	if root {
		a.Root.Root = Cert(t, tmpl, nil, a.ark.Public(), a.ark)
	} else {
		a.Root.Intermediate = Cert(t, tmpl, a.Root.Root, a.ask.Public(), a.ark)
	}
	return a
}

// HugeRSA is a certificate of parent's subject name with an RSA key of the
// given size, which nobody has the private half of.
func HugeRSA(t testing.TB, now time.Time, bits int, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(bits-1)))
	if err != nil {
		t.Fatal(err)
	}
	n.SetBit(n, bits-1, 1).SetBit(n, 0, 1)
	return Cert(t, ca("Huge", []string{"Test"}, now), nil, &rsa.PublicKey{N: n, E: 65537}, signer)
}

// TCB is the version set of a test report and certificate.
type TCB struct{ FMC, Bootloader, TEE, SNP, Microcode uint8 }

// Encode writes a TCB_VERSION.
func (v TCB) Encode(turin bool) uint64 {
	var b [8]byte
	if turin {
		b = [8]byte{v.FMC, v.Bootloader, v.TEE, v.SNP, 0, 0, 0, v.Microcode}
	} else {
		b = [8]byte{v.Bootloader, v.TEE, 0, 0, 0, 0, v.SNP, v.Microcode}
	}
	return binary.LittleEndian.Uint64(b[:])
}

func oid(last ...int) asn1.ObjectIdentifier {
	return append(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1}, last...)
}

func der(t testing.TB, v any, params string) []byte {
	t.Helper()
	out, err := asn1.MarshalWithParams(v, params)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Leaf describes a VCEK or VLEK certificate.
type Leaf struct {
	Product             string // productName, such as "Milan-B0"
	TCB                 TCB
	HWID                []byte
	CSPID               string
	NotBefore, NotAfter time.Time
	CA                  bool
	Name                string // subject common name, SEV-VCEK or SEV-VLEK if empty
	SigAlgorithm        x509.SignatureAlgorithm
	Extensions          func([]pkix.Extension) []pkix.Extension
}

// Leaf signs the certificate of a's key.
func (a AMD) Leaf(t testing.TB, now time.Time, l Leaf) *x509.Certificate {
	t.Helper()
	turin := a.Root.Product == "Turin"
	version := 0
	if turin {
		version = 1
	}
	name := "SEV-VCEK"
	if a.Root.VLEK {
		name = "SEV-VLEK"
	}
	if l.Name != "" {
		name = l.Name
	}
	if l.NotBefore.IsZero() {
		l.NotBefore = now.Add(-time.Hour)
	}
	if l.NotAfter.IsZero() {
		l.NotAfter = now.Add(24 * time.Hour)
	}
	ext := []pkix.Extension{
		{Id: oid(1), Value: der(t, version, "")},
		{Id: oid(2), Value: der(t, l.Product, "ia5")},
		{Id: oid(3, 1), Value: der(t, int(l.TCB.Bootloader), "")},
		{Id: oid(3, 2), Value: der(t, int(l.TCB.TEE), "")},
		{Id: oid(3, 3), Value: der(t, int(l.TCB.SNP), "")},
		{Id: oid(3, 8), Value: der(t, int(l.TCB.Microcode), "")},
	}
	if turin {
		ext = append(ext, pkix.Extension{Id: oid(3, 9), Value: der(t, int(l.TCB.FMC), "")})
	}
	if l.HWID != nil {
		ext = append(ext, pkix.Extension{Id: oid(4), Value: l.HWID})
	}
	if l.CSPID != "" {
		ext = append(ext, pkix.Extension{Id: oid(5), Value: der(t, l.CSPID, "ia5")})
	}
	tmpl := &x509.Certificate{
		Subject:            pkix.Name{CommonName: name, Organization: []string{"Advanced Micro Devices"}},
		NotBefore:          l.NotBefore,
		NotAfter:           l.NotAfter,
		ExtraExtensions:    ext,
		SignatureAlgorithm: l.SigAlgorithm,
	}
	if l.CA {
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
	}
	if l.Extensions != nil {
		tmpl.ExtraExtensions = l.Extensions(ext)
	}
	return Cert(t, tmpl, a.Root.Intermediate, a.Key.Public(), a.ask)
}

// Report describes a test SEV-SNP report.
type Report struct {
	Version, VMPL, SigAlgo, Info uint32
	Policy, Platform             uint64
	Reported, Current            TCB
	Committed, Launch            TCB
	ReportData, Measurement      []byte
	ChipID                       []byte
	CPUFamily, CPUModel          uint8
	Firmware, CommittedFirmware  [3]uint8 // major, minor, build
}

// Sign writes the 1184 bytes and signs them.
func (r Report) Sign(t testing.TB, key *ecdsa.PrivateKey, turin bool) []byte {
	t.Helper()
	out := make([]byte, 0x4A0)
	le := binary.LittleEndian
	le.PutUint32(out, r.Version)
	le.PutUint64(out[0x08:], r.Policy)
	le.PutUint32(out[0x30:], r.VMPL)
	le.PutUint32(out[0x34:], r.SigAlgo)
	le.PutUint64(out[0x38:], r.Current.Encode(turin))
	le.PutUint64(out[0x40:], r.Platform)
	le.PutUint32(out[0x48:], r.Info)
	copy(out[0x50:0x90], r.ReportData)
	copy(out[0x90:0xC0], r.Measurement)
	le.PutUint64(out[0x180:], r.Reported.Encode(turin))
	if r.Version >= 3 {
		out[0x188], out[0x189] = r.CPUFamily, r.CPUModel
	}
	copy(out[0x1A0:0x1E0], r.ChipID)
	le.PutUint64(out[0x1E0:], r.Committed.Encode(turin))
	out[0x1E8], out[0x1E9], out[0x1EA] = r.Firmware[2], r.Firmware[1], r.Firmware[0]
	out[0x1EC], out[0x1ED], out[0x1EE] = r.CommittedFirmware[2], r.CommittedFirmware[1], r.CommittedFirmware[0]
	le.PutUint64(out[0x1F0:], r.Launch.Encode(turin))
	Resign(t, out, key)
	return out
}

// Resign signs a report again after a test changed it.
func Resign(t testing.TB, report []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	digest := sha512.Sum384(report[:0x2A0])
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	clear(report[0x2A0:])
	for i, v := range []*big.Int{r, s} {
		b := v.FillBytes(make([]byte, 72))
		slices.Reverse(b)
		copy(report[0x2A0+72*i:], b)
	}
}

// NVIDIA is a test stand-in for the chain of an NRAS signing key.
type NVIDIA struct {
	Root, Intermediate, Leaf *x509.Certificate
	Key                      *ecdsa.PrivateKey
}

// NVIDIAOptions changes the signing certificate of a test chain.
type NVIDIAOptions struct {
	Leaf  func(*x509.Certificate)
	Curve elliptic.Curve // P-384 if nil
}

// NewNVIDIA makes a root, an intermediate and a signing certificate. leafName
// is the common name of the last, and notAfter its end.
func NewNVIDIA(t testing.TB, now time.Time, leafName string, notAfter time.Time) NVIDIA {
	t.Helper()
	return NewNVIDIAWith(t, now, leafName, notAfter, NVIDIAOptions{})
}

// NewNVIDIAWith is NewNVIDIA with changes.
func NewNVIDIAWith(t testing.TB, now time.Time, leafName string, notAfter time.Time, o NVIDIAOptions) NVIDIA {
	t.Helper()
	org := []string{"NVIDIA Corporation"}
	if o.Curve == nil {
		o.Curve = elliptic.P384()
	}
	rootKey := ecKey(t)
	key, err := ecdsa.GenerateKey(o.Curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	interKey := rsaKeys()[1]
	root := Cert(t, ca("Test Attestation Service CA", org, now), nil, rootKey.Public(), rootKey)
	inter := Cert(t, ca("Test Attestation Service Intermediate", org, now), root, interKey.Public(), rootKey)
	tmpl := &x509.Certificate{
		Subject:   pkix.Name{CommonName: leafName, Organization: org},
		NotBefore: now.Add(-time.Hour),
		NotAfter:  notAfter,
		KeyUsage:  x509.KeyUsageDigitalSignature,
	}
	if o.Leaf != nil {
		o.Leaf(tmpl)
	}
	leaf := Cert(t, tmpl, inter, key.Public(), interKey)
	return NVIDIA{Root: root, Intermediate: inter, Leaf: leaf, Key: key}
}

// KeyID is the kid of every token made here.
const KeyID = "test-key-1"

// JWKS is the saved key set.
func (n NVIDIA) JWKS(t testing.TB) []byte {
	t.Helper()
	return JSON(t, map[string]any{"keys": []any{n.JWK(t)}})
}

// JWK is one entry of the key set.
func (n NVIDIA) JWK(t testing.TB) map[string]any {
	t.Helper()
	enc := base64.StdEncoding.EncodeToString
	public, err := n.Key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	point := public.Bytes()
	size := (len(point) - 1) / 2
	url := base64.RawURLEncoding.EncodeToString
	return map[string]any{
		"kid": KeyID, "kty": "EC", "crv": n.Key.Curve.Params().Name,
		"x": url(point[1 : 1+size]), "y": url(point[1+size:]),
		"x5c": []string{enc(n.Leaf.Raw), enc(n.Intermediate.Raw)},
	}
}

// JSON marshals v.
func JSON(t testing.TB, v any) []byte {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Token signs raw header and payload bytes with ES384.
func (n NVIDIA) Token(t testing.TB, header, payload []byte) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	input := b64(header) + "." + b64(payload)
	digest := sha512.Sum384([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, n.Key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	// 96 bytes also for a P-256 key, so a test can reach the curve check.
	sig := append(r.FillBytes(make([]byte, 48)), s.FillBytes(make([]byte, 48))...)
	return input + "." + b64(sig)
}

// Sign makes a token with the usual header.
func (n NVIDIA) Sign(t testing.TB, claims map[string]any) string {
	t.Helper()
	return n.Token(t, JSON(t, map[string]any{"alg": "ES384", "kid": KeyID}), JSON(t, claims))
}

func common(now time.Time, nonce []byte) map[string]any {
	return map[string]any{
		"iss": "https://nras.attestation.nvidia.com", "eat_nonce": hex.EncodeToString(nonce),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	}
}

// DeviceClaims are the claims of a healthy GPU, claims version 3.0.
func DeviceClaims(now time.Time, nonce []byte) map[string]any {
	c := common(now, nonce)
	for _, name := range []string{
		"attestation-report-parsed", "attestation-report-signature-verified", "attestation-report-nonce-match",
		"attestation-report-cert-chain-fwid-match", "arch-check",
		"driver-rim-fetched", "driver-rim-schema-validated", "driver-rim-signature-verified", "driver-rim-version-match",
		"driver-rim-measurements-available", "vbios-rim-fetched", "vbios-rim-schema-validated",
		"vbios-rim-signature-verified", "vbios-rim-version-match", "vbios-rim-measurements-available", "vbios-index-no-conflict",
	} {
		c["x-nvidia-gpu-"+name] = true
	}
	for _, name := range []string{"attestation-report", "driver-rim", "vbios-rim"} {
		c["x-nvidia-gpu-"+name+"-cert-chain"] = map[string]any{
			"x-nvidia-cert-status": "valid", "x-nvidia-cert-ocsp-status": "good", "x-nvidia-cert-revocation-reason": nil,
			"x-nvidia-cert-ocsp-nonce-matches": true, "x-nvidia-cert-ocsp-response-valid": true,
		}
	}
	c["secboot"], c["dbgstat"], c["measres"] = true, "disabled", "success"
	c["x-nvidia-attestation-warning"] = nil
	c["ueid"] = newUEID()
	c["hwmodel"] = "GH100 A01 GSP BROM"
	c["x-nvidia-gpu-driver-version"] = "550.90.07"
	c["x-nvidia-gpu-vbios-version"] = "96.00.9F.00.01"
	return c
}

var ueids atomic.Int64

// newUEID gives each set of claims its own GPU.
func newUEID() string { return strconv.FormatInt(478_000_000_000+ueids.Add(1), 10) }

// Bundle signs the device tokens and an overall token that holds their
// digests. edit may change the overall claims before they are signed.
func (n NVIDIA) Bundle(t testing.TB, now time.Time, nonce []byte, devices map[string]map[string]any, edit func(map[string]any)) []byte {
	t.Helper()
	tokens, submods := map[string]string{}, map[string]any{}
	for name, claims := range devices {
		tokens[name] = n.Sign(t, claims)
		sum := sha256.Sum256([]byte(tokens[name]))
		submods[name] = []any{"DIGEST", []any{"SHA-256", hex.EncodeToString(sum[:])}}
	}
	overall := common(now, nonce)
	overall["x-nvidia-ver"], overall["x-nvidia-overall-att-result"], overall["submods"] = "3.0", true, submods
	if edit != nil {
		edit(overall)
	}
	return JSON(t, []any{[]any{"JWT", n.Sign(t, overall)}, tokens})
}
