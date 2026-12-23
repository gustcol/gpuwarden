// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest_test

import (
	"bytes"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

func write(t testing.TB, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func newNonce(t testing.TB, now time.Time) (string, attest.Nonce) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "nonce.json")
	n, err := attest.NewNonce(path, "", now)
	if err != nil {
		t.Fatal(err)
	}
	return path, n
}

func item(t testing.TB, res attest.Result, id string) attest.Item {
	t.Helper()
	for _, s := range res.Evidence {
		for _, it := range s.Items {
			if it.ID == id {
				return it
			}
		}
	}
	t.Fatalf("no item %q in %+v", id, res.Evidence)
	return attest.Item{}
}

func expect(t testing.TB, res attest.Result, exit int, id string, status attest.Status, reason string) {
	t.Helper()
	if res.ExitCode != exit {
		t.Errorf("exit %d, want %d: %+v", res.ExitCode, exit, res.Evidence)
	}
	if it := item(t, res, id); it.Status != status || it.Reason != reason {
		t.Errorf("%s is %q (%s: %s), want %q (%s)", id, it.Status, it.Reason, it.Detail, status, reason)
	}
}

// snpCase is good evidence that one test changes.
type snpCase struct {
	amd    attesttest.AMD
	leaf   attesttest.Leaf
	report attesttest.Report
	nonce  string
	certs  []*x509.Certificate
	in     attest.Input
}

var goodTCB = attesttest.TCB{Bootloader: 4, TEE: 0, SNP: 22, Microcode: 213}

func newSNPCase(t testing.TB, product string, vlek bool) *snpCase {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	nonceFile, n := newNonce(t, now.Add(-time.Minute))
	c := &snpCase{amd: attesttest.NewAMD(t, now, product, vlek), nonce: nonceFile}
	c.leaf = attesttest.Leaf{Product: product + "-B0", TCB: goodTCB, HWID: bytes.Repeat([]byte{7}, 64)}
	chip := bytes.Repeat([]byte{7}, 64)
	family, model := uint8(0x19), uint8(0x01)
	if product == "Turin" {
		c.leaf.TCB.FMC = 1
		c.leaf.HWID = bytes.Repeat([]byte{7}, 8)
		chip = append(bytes.Repeat([]byte{7}, 8), make([]byte, 56)...)
		family, model = 0x1A, 0x02
	}
	if product == "Genoa" {
		model = 0x11
	}
	info := uint32(0)
	if vlek {
		c.leaf.HWID, c.leaf.CSPID, info = nil, "test-cloud", 1<<2
	}
	c.report = attesttest.Report{
		Version: 3, SigAlgo: 1, VMPL: 1, Info: info, Policy: 0x30000, ChipID: chip, CPUFamily: family, CPUModel: model,
		Reported: c.leaf.TCB, Current: c.leaf.TCB, Committed: c.leaf.TCB, Launch: c.leaf.TCB,
		ReportData: n.Value[:], Measurement: bytes.Repeat([]byte{0xab}, 48),
		Firmware: [3]uint8{1, 55, 29}, CommittedFirmware: [3]uint8{1, 55, 29},
	}
	c.in = attest.Input{NonceFile: nonceFile, Now: now, AMDRoots: []attest.AMDRoot{c.amd.Root}}
	return c
}

func (c *snpCase) run(t testing.TB, change func([]byte)) attest.Result {
	t.Helper()
	data := c.report.Sign(t, c.amd.Key, c.amd.Root.Product == "Turin")
	if change != nil {
		change(data)
	}
	c.in.SNPReport = write(t, "report.bin", data)
	certs := c.certs
	if certs == nil {
		certs = []*x509.Certificate{c.amd.Leaf(t, c.in.Now, c.leaf)}
	}
	c.in.CertPaths = []string{write(t, "vcek.pem", attesttest.PEM(certs...))}
	return attest.Verify(c.in)
}

func policy(t testing.TB, body string) attest.Policy {
	t.Helper()
	p, err := attest.LoadPolicy(write(t, "policy.json", []byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSNPGoodEvidence(t *testing.T) {
	for _, tc := range []struct {
		product string
		version uint32
	}{{"Milan", 2}, {"Milan", 3}, {"Genoa", 5}, {"Turin", 5}, {"Genoa", 7}} {
		c := newSNPCase(t, tc.product, false)
		c.report.Version = tc.version
		res := c.run(t, nil)
		if res.ExitCode != 0 || res.Result != "verified" {
			t.Errorf("%s v%d: %s %d %+v", tc.product, tc.version, res.Result, res.ExitCode, res.Evidence)
		}
		for _, id := range []string{"tcb-floor", "firmware-floor", "measurement"} {
			if it := item(t, res, id); it.Status != attest.NotChecked || it.Reason != "no-policy" {
				t.Errorf("%s: %+v", id, it)
			}
		}
		if it := item(t, res, "debug"); it.Level != attest.Level {
			t.Errorf("debug has level %q", it.Level)
		}
		if len(res.NotShown) < 3 {
			t.Error("the result does not say what was not shown")
		}
	}
}

func TestSNPBadEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(t *testing.T, c *snpCase)
		change func([]byte)
		exit   int
		id     string
		status attest.Status
		reason string
	}{
		{name: "wrong nonce", edit: func(_ *testing.T, c *snpCase) { c.report.ReportData = bytes.Repeat([]byte{1}, 32) },
			exit: 1, id: "nonce", status: attest.Failed, reason: "nonce-mismatch"},
		{name: "bytes after the nonce", edit: func(_ *testing.T, c *snpCase) {
			c.report.ReportData = append(bytes.Clone(c.report.ReportData), 1)
		}, exit: 1, id: "nonce", status: attest.Failed, reason: "nonce-mismatch"},
		{name: "debug", edit: func(_ *testing.T, c *snpCase) { c.report.Policy |= 1 << 19 },
			exit: 1, id: "debug", status: attest.Failed, reason: "debug-allowed"},
		{name: "migration agent", edit: func(_ *testing.T, c *snpCase) { c.report.Policy |= 1 << 18 },
			exit: 1, id: "guest-policy", status: attest.Failed, reason: "migration-agent-allowed"},
		{name: "unknown policy bit", edit: func(_ *testing.T, c *snpCase) { c.report.Policy |= 1 << 40 },
			exit: 3, id: "guest-policy", status: attest.NotJudged, reason: "unknown-policy-bits"},
		{name: "reserved policy bit clear", edit: func(_ *testing.T, c *snpCase) { c.report.Policy = 0 },
			exit: 3, id: "guest-policy", status: attest.NotJudged, reason: "unknown-policy-bits"},
		{name: "host request", edit: func(_ *testing.T, c *snpCase) { c.report.VMPL = 0xffffffff },
			exit: 1, id: "requester", status: attest.Failed, reason: "requested-by-host"},
		{name: "unknown VMPL", edit: func(_ *testing.T, c *snpCase) { c.report.VMPL = 4 },
			exit: 3, id: "requester", status: attest.NotJudged, reason: "unknown-vmpl"},
		{name: "broken signature", change: func(b []byte) { b[0x90] ^= 1 },
			exit: 1, id: "signature", status: attest.Failed, reason: "bad-signature"},
		{name: "not signed", change: func(b []byte) { clear(b[0x2A0:]) },
			exit: 1, id: "signature", status: attest.Failed, reason: "report-not-signed"},
		{name: "masked chip key", edit: func(_ *testing.T, c *snpCase) { c.report.Info = 2 },
			exit: 1, id: "signature", status: attest.Failed, reason: "report-not-signed"},
		{name: "chip-secret VCEK", edit: func(_ *testing.T, c *snpCase) { c.report.Info = 2 << 2 },
			exit: 3, id: "signature", status: attest.NotJudged, reason: "unsupported-signing-key"},
		{name: "unknown algorithm", edit: func(_ *testing.T, c *snpCase) { c.report.SigAlgo = 2 },
			exit: 3, id: "signature", status: attest.NotJudged, reason: "unknown-signature-algorithm"},
		{name: "wrong chip", edit: func(_ *testing.T, c *snpCase) { c.leaf.HWID = bytes.Repeat([]byte{8}, 64) },
			exit: 1, id: "chip", status: attest.Failed, reason: "chip-mismatch"},
		{name: "masked chip ID", edit: func(_ *testing.T, c *snpCase) { c.report.ChipID = nil },
			exit: 3, id: "chip", status: attest.NotJudged, reason: "chip-id-masked"},
		{name: "wrong TCB", edit: func(_ *testing.T, c *snpCase) { c.leaf.TCB.SNP++ },
			exit: 1, id: "tcb", status: attest.Failed, reason: "tcb-mismatch"},
		{name: "certificate for another product", edit: func(_ *testing.T, c *snpCase) { c.leaf.Product = "Genoa-B0" },
			exit: 1, id: "chip", status: attest.Failed, reason: "product-mismatch"},
		{name: "report for another family", edit: func(_ *testing.T, c *snpCase) { c.report.CPUFamily = 0x1A },
			exit: 1, id: "chip", status: attest.Failed, reason: "product-mismatch"},
		{name: "expired certificate", edit: func(_ *testing.T, c *snpCase) { c.leaf.NotAfter = c.in.Now.Add(-time.Minute) },
			exit: 1, id: "chain", status: attest.Failed, reason: "certificate-expired"},
		{name: "wrong chain", edit: func(t *testing.T, c *snpCase) {
			c.in.AMDRoots = []attest.AMDRoot{attesttest.OtherAMD(t, c.in.Now, "Milan").Root}
		}, exit: 1, id: "chain", status: attest.Failed, reason: "not-signed-by-amd"},
		{name: "pinned roots", edit: func(_ *testing.T, c *snpCase) { c.in.AMDRoots = nil },
			exit: 1, id: "chain", status: attest.Failed, reason: "not-signed-by-amd"},
		{name: "no leaf", edit: func(_ *testing.T, c *snpCase) { c.certs = []*x509.Certificate{c.amd.Root.Intermediate} },
			exit: 3, id: "signature", status: attest.NotJudged, reason: "no-certificate"},
		{name: "old nonce", edit: func(_ *testing.T, c *snpCase) { c.in.Now = c.in.Now.Add(2 * time.Hour) },
			exit: 1, id: "age", status: attest.Failed, reason: "too-old"},
		{name: "nonce from the future", edit: func(_ *testing.T, c *snpCase) { c.in.Now = c.in.Now.Add(-10 * time.Minute) },
			exit: 1, id: "age", status: attest.Failed, reason: "nonce-from-the-future"},
		{name: "no nonce file", edit: func(_ *testing.T, c *snpCase) { c.in.NonceFile += ".gone" },
			exit: 3, id: "nonce", status: attest.NotJudged, reason: "nonce-unreadable"},
		{name: "unknown version 6", edit: func(_ *testing.T, c *snpCase) { c.report.Version = 6 },
			exit: 3, id: "report", status: attest.NotJudged, reason: "unknown-version"},
		{name: "unknown version 8", edit: func(_ *testing.T, c *snpCase) { c.report.Version = 8 },
			exit: 3, id: "report", status: attest.NotJudged, reason: "unknown-version"},
		{name: "reserved field", change: func(b []byte) { b[0x4C] = 1 },
			exit: 3, id: "report", status: attest.NotJudged, reason: "reserved-not-zero"},
		{name: "reserved key bit", edit: func(_ *testing.T, c *snpCase) { c.report.Info = 1 << 6 },
			exit: 3, id: "report", status: attest.NotJudged, reason: "reserved-not-zero"},
		{name: "unknown platform bit", edit: func(_ *testing.T, c *snpCase) { c.report.Platform = 1 << 20 },
			exit: 3, id: "platform", status: attest.NotJudged, reason: "unknown-platform-info"},
		{name: "VLEK report with a VCEK", edit: func(_ *testing.T, c *snpCase) { c.report.Info = 1 << 2 },
			exit: 1, id: "signature", status: attest.NotJudged, reason: "no-certificate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newSNPCase(t, "Milan", false)
			if tc.edit != nil {
				tc.edit(t, c)
			}
			res := c.run(t, tc.change)
			expect(t, res, tc.exit, tc.id, tc.status, tc.reason)
		})
	}
}

// Nothing may count as proven when the signature or the nonce did not pass.
func TestSNPUnprovenEvidenceProvesNothing(t *testing.T) {
	for _, change := range []func(c *snpCase){
		func(c *snpCase) { c.report.ReportData = nil },
		func(c *snpCase) { c.in.AMDRoots = nil },
		func(c *snpCase) { c.in.Now = c.in.Now.Add(2 * time.Hour) },
	} {
		c := newSNPCase(t, "Milan", false)
		change(c)
		res := c.run(t, nil)
		for _, it := range res.Evidence[0].Items {
			if it.Level != "" {
				t.Errorf("%s is %q with level %q", it.ID, it.Status, it.Level)
			}
		}
		if it := item(t, res, "debug"); it.Status != attest.NotJudged || it.Reason != "rests-on-unverified-evidence" {
			t.Errorf("debug: %+v", it)
		}
	}
}

func TestSNPSizes(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	good := c.report.Sign(t, c.amd.Key, false)
	for _, data := range [][]byte{{}, good[:1183]} {
		c.in.SNPReport = write(t, "report.bin", data)
		expect(t, attest.Verify(c.in), 3, "report", attest.NotJudged, "bad-size")
	}
	c.in.SNPReport = write(t, "report.bin", append(bytes.Clone(good), 0))
	expect(t, attest.Verify(c.in), 3, "report", attest.NotJudged, "unreadable")
	c.in.SNPReport = t.TempDir()
	expect(t, attest.Verify(c.in), 3, "report", attest.NotJudged, "unreadable")

	c.in.SNPReport = write(t, "report.bin", good)
	for name, certs := range map[string][]byte{
		"oversized": bytes.Repeat([]byte("x"), 70<<10),
		"too many":  bytes.Repeat(attesttest.PEM(c.amd.Root.Root), 9),
		"text":      append(attesttest.PEM(c.amd.Root.Root), "junk"...),
	} {
		c.in.CertPaths = []string{write(t, "certs.pem", certs)}
		res := attest.Verify(c.in)
		if it := item(t, res, "signature"); res.ExitCode != 3 || it.Reason != "certificate-unreadable" {
			t.Errorf("%s: exit %d %+v", name, res.ExitCode, it)
		}
	}
}

func TestSNPPolicy(t *testing.T) {
	measurement := strings.Repeat("ab", 48)
	full := `{"version":1,"snp":{"product":"Milan","minTcb":{"bootloader":4,"tee":0,"snp":22,"microcode":213},
	  "minFirmware":"1.55.29","measurements":["` + measurement + `"]}}`
	for _, tc := range []struct {
		name, policy string
		edit         func(c *snpCase)
		exit         int
		id           string
		status       attest.Status
		reason       string
	}{
		{name: "meets the floors", policy: full, exit: 0, id: "tcb-floor", status: attest.Verified, reason: "ok"},
		{name: "old microcode", policy: full, edit: func(c *snpCase) {
			c.leaf.TCB.Microcode = 212
			c.report.Reported, c.report.Current = c.leaf.TCB, c.leaf.TCB
		}, exit: 1, id: "tcb-floor", status: attest.Failed, reason: "old-tcb"},
		{name: "old committed TCB", policy: full, edit: func(c *snpCase) { c.report.Committed.SNP = 21 },
			exit: 1, id: "tcb-floor", status: attest.Failed, reason: "old-tcb"},
		{name: "old launch TCB", policy: full, edit: func(c *snpCase) { c.report.Launch.Bootloader = 3 },
			exit: 1, id: "tcb-floor", status: attest.Failed, reason: "old-tcb"},
		{name: "old firmware", policy: full, edit: func(c *snpCase) { c.report.CommittedFirmware = [3]uint8{1, 55, 22} },
			exit: 1, id: "firmware-floor", status: attest.Failed, reason: "old-firmware"},
		{name: "other measurement", policy: `{"version":1,"snp":{"measurements":["` + strings.Repeat("cd", 48) + `"]}}`,
			exit: 1, id: "measurement", status: attest.Failed, reason: "measurement-mismatch"},
		{name: "wrong product", policy: `{"version":1,"snp":{"product":"Genoa"}}`, exit: 1, id: "product", status: attest.Failed, reason: "wrong-product"},
		{name: "fmc on Milan", policy: `{"version":1,"snp":{"minTcb":{"fmc":1}}}`, exit: 3, id: "tcb-floor", status: attest.NotJudged, reason: "floor-for-another-product"},
		{name: "SMT", policy: `{"version":1,"snp":{"allowSmt":false}}`, exit: 1, id: "guest-policy", status: attest.Failed, reason: "smt-allowed"},
		{name: "one socket", policy: `{"version":1,"snp":{"requireSingleSocket":true}}`, exit: 1, id: "guest-policy", status: attest.Failed, reason: "not-single-socket"},
		{name: "vmpl", policy: `{"version":1,"snp":{"vmpl":0}}`, exit: 1, id: "requester", status: attest.Failed, reason: "wrong-vmpl"},
		{name: "platform", policy: `{"version":1,"snp":{"requirePlatform":["alias-check-complete"]}}`, exit: 1, id: "platform", status: attest.Failed, reason: "platform-feature-missing"},
		{name: "host data", policy: `{"version":1,"snp":{"hostData":["` + strings.Repeat("11", 32) + `"]}}`, exit: 1, id: "host-data", status: attest.Failed, reason: "host-data-mismatch"},
		{name: "max age", policy: `{"version":1,"maxAge":"30s","snp":{}}`, exit: 1, id: "age", status: attest.Failed, reason: "too-old"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newSNPCase(t, "Milan", false)
			c.in.Policy = policy(t, tc.policy)
			if tc.edit != nil {
				tc.edit(c)
			}
			expect(t, c.run(t, nil), tc.exit, tc.id, tc.status, tc.reason)
		})
	}
}

func TestSNPVLEK(t *testing.T) {
	c := newSNPCase(t, "Milan", true)
	expect(t, c.run(t, nil), 1, "signing-key", attest.Failed, "vlek-not-allowed")
	c.in.Policy = policy(t, `{"version":1,"snp":{"allowVlek":true,"cspIds":["test-cloud"]}}`)
	res := c.run(t, nil)
	expect(t, res, 0, "chip", attest.Verified, "ok")
	c.in.Policy = policy(t, `{"version":1,"snp":{"allowVlek":true,"cspIds":["other"]}}`)
	expect(t, c.run(t, nil), 1, "provider", attest.Failed, "wrong-provider")
}

func TestSNPPolicyWithoutReport(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.in.Policy = policy(t, `{"version":1,"snp":{}}`)
	expect(t, attest.Verify(c.in), 3, "evidence", attest.NotJudged, "missing")
}

func TestNothingAskedIsNotVerified(t *testing.T) {
	nonce, _ := newNonce(t, time.Now())
	if res := attest.Verify(attest.Input{NonceFile: nonce, Now: time.Now()}); res.ExitCode == 0 {
		t.Errorf("%+v", res)
	}
}
