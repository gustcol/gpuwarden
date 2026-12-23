// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/attest"
	"github.com/gustcol/gpuwarden/internal/attest/attesttest"
)

func has(res attest.Result, id string) bool {
	for _, s := range res.Evidence {
		for _, it := range s.Items {
			if it.ID == id {
				return true
			}
		}
	}
	return false
}

// signed is run with a change that is signed again, so only the field differs.
func (c *snpCase) signed(t testing.TB, change func([]byte)) attest.Result {
	t.Helper()
	return c.run(t, func(b []byte) {
		change(b)
		attesttest.Resign(t, b, c.amd.Key)
	})
}

// Only the pinned signing key certificate counts. One from --certs, with the
// same name and signed by the same root, may be a revoked one.
func TestOnlyThePinnedIntermediate(t *testing.T) {
	c := newSNPCase(t, "Genoa", false)
	old := c.amd.AltASK(t, c.in.Now)
	c.certs = []*x509.Certificate{old.Leaf(t, c.in.Now, c.leaf), old.Root.Intermediate, old.Root.Root}
	expect(t, c.run(t, nil), 1, "chain", attest.Failed, "not-signed-by-amd")
}

// The chain checks, one at a time.
func TestSNPChain(t *testing.T) {
	type edit func(t *testing.T, c *snpCase)
	valid := func(root, ahead bool) edit {
		return func(t *testing.T, c *snpCase) {
			from, to := c.in.Now.Add(-48*time.Hour), c.in.Now.Add(-time.Hour)
			if ahead {
				from, to = c.in.Now.Add(time.Hour), c.in.Now.Add(48*time.Hour)
			}
			c.in.AMDRoots = []attest.AMDRoot{c.amd.Valid(t, c.in.Now, root, from, to).Root}
		}
	}
	leaf := func(f func(l *attesttest.Leaf, now time.Time)) edit {
		return func(_ *testing.T, c *snpCase) { f(&c.leaf, c.in.Now) }
	}
	for _, tc := range []struct {
		name   string
		edit   edit
		exit   int
		id     string
		status attest.Status
		reason string
	}{
		{"intermediate not signed by the root", func(t *testing.T, c *snpCase) {
			other := attesttest.OtherAMD(t, c.in.Now, "Milan")
			c.in.AMDRoots[0].Intermediate = other.Root.Intermediate
			other.Key = c.amd.Key
			c.certs = []*x509.Certificate{other.Leaf(t, c.in.Now, c.leaf)}
		}, 1, "chain", attest.Failed, "not-signed-by-amd"},
		{"intermediate under another issuer name", func(t *testing.T, c *snpCase) {
			c.in.AMDRoots[0].Root = attesttest.NewAMD(t, c.in.Now, "Genoa", false).Root.Root
		}, 1, "chain", attest.Failed, "not-signed-by-amd"},
		{"leaf signed with PKCS1v15", leaf(func(l *attesttest.Leaf, _ time.Time) { l.SigAlgorithm = x509.SHA384WithRSA }),
			1, "chain", attest.Failed, "not-signed-by-amd"},
		{"leaf signed with SHA-256", leaf(func(l *attesttest.Leaf, _ time.Time) { l.SigAlgorithm = x509.SHA256WithRSAPSS }),
			1, "chain", attest.Failed, "not-signed-by-amd"},
		{"VCEK report, VLEK roots only", func(_ *testing.T, c *snpCase) { c.in.AMDRoots[0].VLEK = true },
			1, "chain", attest.Failed, "not-signed-by-amd"},
		{"leaf expired", leaf(func(l *attesttest.Leaf, now time.Time) { l.NotAfter = now.Add(-time.Second) }),
			1, "chain", attest.Failed, "certificate-expired"},
		{"leaf not yet valid", leaf(func(l *attesttest.Leaf, now time.Time) { l.NotBefore = now.Add(time.Hour) }),
			1, "chain", attest.Failed, "certificate-expired"},
		{"ARK expired", valid(true, false), 1, "chain", attest.Failed, "certificate-expired"},
		{"ARK not yet valid", valid(true, true), 1, "chain", attest.Failed, "certificate-expired"},
		{"ASK expired", valid(false, false), 1, "chain", attest.Failed, "certificate-expired"},
		{"ASK not yet valid", valid(false, true), 1, "chain", attest.Failed, "certificate-expired"},
		{"CA as leaf", leaf(func(l *attesttest.Leaf, _ time.Time) { l.CA = true }),
			3, "signature", attest.NotJudged, "no-certificate"},
		{"leaf with another name", leaf(func(l *attesttest.Leaf, _ time.Time) { l.Name = "SEV-VLEK" }),
			3, "signature", attest.NotJudged, "no-certificate"},
		{"two leaves", func(t *testing.T, c *snpCase) {
			c.certs = []*x509.Certificate{c.amd.Leaf(t, c.in.Now, c.leaf), c.amd.Leaf(t, c.in.Now, c.leaf)}
		}, 3, "signature", attest.NotJudged, "several-certificates"},
		{"P-256 leaf", func(t *testing.T, c *snpCase) {
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			c.amd.Key = key
		},
			1, "signature", attest.Failed, "bad-signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newSNPCase(t, "Milan", false)
			tc.edit(t, c)
			expect(t, c.run(t, nil), tc.exit, tc.id, tc.status, tc.reason)
		})
	}
}

// Certificate fields that are not what AMD writes.
func TestSNPCertificateFields(t *testing.T) {
	oid := func(last ...int) asn1.ObjectIdentifier {
		return append(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1}, last...)
	}
	set := func(id asn1.ObjectIdentifier, value []byte) func([]pkix.Extension) []pkix.Extension {
		return func(ext []pkix.Extension) []pkix.Extension {
			ext = slices.DeleteFunc(ext, func(e pkix.Extension) bool { return e.Id.Equal(id) })
			if value != nil {
				ext = append(ext, pkix.Extension{Id: id, Value: value})
			}
			return ext
		}
	}
	number := func(n int) []byte { b, _ := asn1.Marshal(n); return b }
	text := func(s string) []byte { b, _ := asn1.MarshalWithParams(s, "ia5"); return b }
	chip := bytes.Repeat([]byte{7}, 64)
	for name, change := range map[string]func([]pkix.Extension) []pkix.Extension{
		"no structVersion":          set(oid(1), nil),
		"structVersion 1 on Milan":  set(oid(1), number(1)),
		"no product name":           set(oid(2), nil),
		"product name is a number":  set(oid(2), number(1)),
		"bytes after product name":  set(oid(2), append(text("Milan-B0"), 0)),
		"no bootloader":             set(oid(3, 1), nil),
		"bytes after a number":      set(oid(3, 1), append(number(4), 0)),
		"number too large":          set(oid(3, 1), number(260)),
		"negative number":           set(oid(3, 1), number(-1)),
		"unused TCB field set":      set(oid(3, 4), number(1)),
		"no hardware ID":            set(oid(4), nil),
		"short hardware ID":         set(oid(4), chip[:63]),
		"long hardware ID":          set(oid(4), append(bytes.Clone(chip), 7)),
		"wrong octet string length": set(oid(4), append([]byte{4, 63}, chip...)),
		"VCEK naming a provider":    set(oid(5), text("cloud")),
	} {
		c := newSNPCase(t, "Milan", false)
		c.leaf.Extensions = change
		res := c.run(t, nil)
		if it := item(t, res, "chip"); res.ExitCode != 3 || it.Reason != "bad-certificate-fields" {
			t.Errorf("%s: exit %d %+v", name, res.ExitCode, it)
		}
	}
	c := newSNPCase(t, "Milan", false)
	c.leaf.Extensions = set(oid(4), append([]byte{4, 64}, chip...))
	expect(t, c.run(t, nil), 0, "chip", attest.Verified, "ok")

	for name, change := range map[string]func([]pkix.Extension) []pkix.Extension{
		"VLEK with a hardware ID":  set(oid(4), chip),
		"VLEK without a provider":  set(oid(5), nil),
		"provider is not a string": set(oid(5), number(1)),
		"bytes after the provider": set(oid(5), append(text("test-cloud"), 0)),
	} {
		c := newSNPCase(t, "Milan", true)
		c.leaf.Extensions = change
		if it := item(t, c.run(t, nil), "chip"); it.Reason != "bad-certificate-fields" {
			t.Errorf("%s: %+v", name, it)
		}
	}
}

func TestSNPProducts(t *testing.T) {
	for _, tc := range []struct {
		root, name    string
		version       uint32
		family, model uint8
		exit          int
		status        attest.Status
		reason        string
	}{
		{"Milan", "Milan-B0", 3, 0x19, 0x01, 0, attest.Verified, "ok"},
		{"Milan", "Milan-B0", 3, 0x19, 0x0f, 0, attest.Verified, "ok"},
		{"Milan", "Milan-B0", 2, 0, 0, 0, attest.Verified, "ok"},
		{"Genoa", "Genoa-B0", 3, 0x19, 0x11, 0, attest.Verified, "ok"},
		{"Genoa", "Bergamo-A2", 3, 0x19, 0xa0, 0, attest.Verified, "ok"},
		{"Genoa", "Siena-A2", 3, 0x19, 0xa0, 0, attest.Verified, "ok"},
		{"Turin", "Turin-B0", 3, 0x1a, 0x02, 0, attest.Verified, "ok"},
		{"Turin", "Turin-B0", 3, 0x1a, 0x11, 0, attest.Verified, "ok"},
		{"Milan", "Milan-B0", 3, 0x19, 0x11, 1, attest.Failed, "product-mismatch"},
		{"Genoa", "Genoa-B0", 3, 0x19, 0x01, 1, attest.Failed, "product-mismatch"},
		{"Milan", "Milan-B0", 3, 0x1a, 0x02, 1, attest.Failed, "product-mismatch"},
		{"Turin", "Turin-B0", 3, 0x19, 0x01, 1, attest.Failed, "product-mismatch"},
		{"Milan", "Genoa-B0", 3, 0x19, 0x01, 1, attest.Failed, "product-mismatch"},
		{"Milan", "Milan-B0", 3, 0, 0, 3, attest.NotJudged, "unknown-cpu"},
		{"Milan", "Milan-B0", 3, 0x19, 0x50, 3, attest.NotJudged, "unknown-cpu"},
		{"Turin", "Turin-B0", 3, 0x1a, 0x50, 3, attest.NotJudged, "unknown-cpu"},
		{"Milan", "Milan-B0", 3, 0x17, 0x01, 3, attest.NotJudged, "unknown-cpu"},
	} {
		c := newSNPCase(t, tc.root, false)
		c.leaf.Product = tc.name
		c.report.Version, c.report.CPUFamily, c.report.CPUModel = tc.version, tc.family, tc.model
		res := c.run(t, nil)
		if it := item(t, res, "chip"); res.ExitCode != tc.exit || it.Status != tc.status || it.Reason != tc.reason {
			t.Errorf("%+v: exit %d %+v", tc, res.ExitCode, it)
		}
	}
}

// Every reserved byte, at both ends of each range.
func TestSNPReserved(t *testing.T) {
	common := [][2]int{{0x4c, 0x50}, {0x1eb, 0x1ec}, {0x1ef, 0x1f0}, {0x330, 0x4a0}}
	for version, ranges := range map[uint32][][2]int{
		2: {{0x188, 0x1a0}, {0x1f8, 0x2a0}},
		3: {{0x18b, 0x1a0}, {0x1f8, 0x2a0}},
		5: {{0x18b, 0x1a0}, {0x208, 0x2a0}},
		7: {{0x18b, 0x1a0}, {0x208, 0x220}, {0x280, 0x2a0}},
	} {
		for _, r := range append(ranges, common...) {
			for _, at := range []int{r[0], r[1] - 1} {
				c := newSNPCase(t, "Milan", false)
				c.report.Version = version
				data := c.report.Sign(t, c.amd.Key, false)
				data[at] |= 1
				c.in.SNPReport = write(t, "report.bin", data)
				res := attest.Verify(c.in)
				if it := item(t, res, "report"); res.ExitCode != 3 || it.Reason != "reserved-not-zero" {
					t.Errorf("version %d, byte 0x%x: exit %d %+v", version, at, res.ExitCode, it)
				}
			}
		}
	}
	// The bytes next to them that have a meaning.
	for version, offsets := range map[uint32][]int{5: {0x1f8, 0x207}, 7: {0x220, 0x27f}} {
		for _, at := range offsets {
			c := newSNPCase(t, "Milan", false)
			c.report.Version = version
			res := c.signed(t, func(b []byte) { b[at] |= 1 })
			expect(t, res, 0, "report", attest.Verified, "ok")
		}
	}
}

func TestSNPUnknownBits(t *testing.T) {
	for _, bit := range []int{26, 63} {
		c := newSNPCase(t, "Milan", false)
		c.report.Policy |= 1 << bit
		expect(t, c.run(t, nil), 3, "guest-policy", attest.NotJudged, "unknown-policy-bits")
	}
	for _, bit := range []int{8, 63} {
		c := newSNPCase(t, "Milan", false)
		c.report.Platform = 1 << bit
		expect(t, c.run(t, nil), 3, "platform", attest.NotJudged, "unknown-platform-info")
	}
	c := newSNPCase(t, "Milan", false)
	c.report.Policy |= 1 << 25
	c.report.Platform = 1 << 7
	if res := c.run(t, nil); res.ExitCode != 0 {
		t.Errorf("known bits: %+v", res.Evidence)
	}
	c = newSNPCase(t, "Milan", false)
	c.report.Version, c.report.Info = 7, 1<<6
	expect(t, c.run(t, nil), 3, "platform", attest.NotJudged, "unknown-platform-info")
	c.report.Info = 1 << 5
	expect(t, c.run(t, nil), 3, "report", attest.NotJudged, "reserved-not-zero")
}

func TestSNPReservedTCB(t *testing.T) {
	floor := `{"version":1,"snp":{"minTcb":{"snp":1}}}`
	for _, product := range []string{"Milan", "Turin"} {
		bytesOf := []int{2, 3, 4, 5}
		if product == "Turin" {
			bytesOf = []int{4, 5, 6}
		}
		for _, n := range bytesOf {
			c := newSNPCase(t, product, false)
			expect(t, c.signed(t, func(b []byte) { b[0x180+n] = 1 }), 3, "tcb", attest.NotJudged, "unknown-tcb-format")
			for _, at := range []int{0x38, 0x1e0, 0x1f0} {
				c := newSNPCase(t, product, false)
				if product == "Turin" {
					c.in.Policy = policy(t, `{"version":1,"snp":{"minTcb":{"fmc":1,"snp":1}}}`)
				} else {
					c.in.Policy = policy(t, floor)
				}
				expect(t, c.signed(t, func(b []byte) { b[at+n] = 1 }), 3, "tcb-floor", attest.NotJudged, "unknown-tcb-format")
			}
		}
	}
}

// Every component of every TCB in the report is compared with the floor.
func TestSNPEveryFloor(t *testing.T) {
	for _, product := range []string{"Milan", "Turin"} {
		parts := map[string]int{"bootloader": 0, "tee": 1, "snp": 6, "microcode": 7}
		floor := map[string]any{"bootloader": 4, "tee": 1, "snp": 22, "microcode": 213}
		if product == "Turin" {
			parts = map[string]int{"fmc": 0, "bootloader": 1, "tee": 2, "snp": 3, "microcode": 7}
			floor["fmc"] = 1
		}
		for name, offset := range parts {
			// reported is also what the certificate is for, so it is
			// lowered in both.
			for _, at := range []int{0x180, 0x38, 0x1e0, 0x1f0} {
				c := newSNPCase(t, product, false)
				c.leaf.TCB.TEE = 1
				c.report.Reported, c.report.Current, c.report.Committed, c.report.Launch = c.leaf.TCB, c.leaf.TCB, c.leaf.TCB, c.leaf.TCB
				c.in.Policy = policy(t, string(attesttest.JSON(t, map[string]any{"version": 1, "snp": map[string]any{"minTcb": floor}})))
				if res := c.run(t, nil); res.ExitCode != 0 {
					t.Fatalf("%s at the floor: %+v", product, res.Evidence)
				}
				if at == 0x180 {
					v := reflect.ValueOf(&c.leaf.TCB).Elem().FieldByNameFunc(func(f string) bool { return strings.EqualFold(f, name) })
					v.SetUint(v.Uint() - 1)
				}
				res := c.signed(t, func(b []byte) { b[at+offset]-- })
				if it := item(t, res, "tcb-floor"); res.ExitCode != 1 || it.Reason != "old-tcb" {
					t.Errorf("%s %s at 0x%x: %+v", product, name, at, it)
				}
			}
		}
	}
}

func TestSNPBothFirmwareFloors(t *testing.T) {
	old := [3]uint8{1, 55, 28}
	for _, edit := range []func(r *attesttest.Report){
		func(r *attesttest.Report) { r.Firmware = old },
		func(r *attesttest.Report) { r.CommittedFirmware = old },
	} {
		c := newSNPCase(t, "Milan", false)
		c.in.Policy = policy(t, `{"version":1,"snp":{"minFirmware":"1.55.29"}}`)
		edit(&c.report)
		expect(t, c.run(t, nil), 1, "firmware-floor", attest.Failed, "old-firmware")
	}
}

// Each value the policy can list is read from its own place in the report.
func TestSNPEveryValue(t *testing.T) {
	values := []struct {
		field, id string
		at, size  int
	}{
		{"measurements", "measurement", 0x90, 48}, {"hostData", "host-data", 0xc0, 32},
		{"idKeyDigests", "id-key", 0xe0, 48}, {"authorKeyDigests", "author-key", 0x110, 48},
	}
	for i, v := range values {
		c := newSNPCase(t, "Milan", false)
		want := bytes.Repeat([]byte{byte(0x10 + i)}, v.size)
		c.in.Policy = policy(t, fmt.Sprintf(`{"version":1,"snp":{%q:[%q]}}`, v.field, hex.EncodeToString(want)))
		c.report.Measurement = nil
		put := func(b []byte) {
			for j, other := range values {
				copy(b[other.at:other.at+other.size], bytes.Repeat([]byte{byte(0x10 + j)}, other.size))
			}
		}
		expect(t, c.signed(t, put), 0, v.id, attest.Verified, "ok")
		expect(t, c.signed(t, func(b []byte) { put(b); b[v.at+v.size-1]++ }), 1, v.id, attest.Failed, v.id+"-mismatch")
	}
}

// What the guest was launched with and the policy does not name is shown.
func TestSNPValuesNotInPolicy(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	for _, id := range []string{"host-data", "id-key", "author-key", "guest-svn", "launch-mitigations", "current-mitigations"} {
		if has(c.run(t, nil), id) {
			t.Errorf("%s is listed although it is not set", id)
		}
	}
	for _, v := range []struct {
		id, want string
		at       int
	}{
		{"host-data", "a5000000", 0xc0}, {"id-key", "a5000000", 0xe0}, {"author-key", "a5000000", 0x110},
		{"guest-svn", "165", 0x04}, {"launch-mitigations", "0xa5", 0x1f8}, {"current-mitigations", "0xa5", 0x200},
	} {
		c := newSNPCase(t, "Milan", false)
		c.report.Version = 5
		res := c.signed(t, func(b []byte) { b[v.at] = 0xa5 })
		expect(t, res, 0, v.id, attest.NotChecked, "no-policy")
		if it := item(t, res, v.id); !strings.Contains(it.Detail, v.want) {
			t.Errorf("%s: %s", v.id, it.Detail)
		}
	}
}

// Every field of an snp or nvidia section ends as an item of the output. The
// evidence below covers what stops a check part way: each kind must still
// answer for each field. A new field fails this test until it is listed here.
// Evidence that cannot be read at all is in TestPolicyWithUnreadableEvidence.
func TestEveryPolicyFieldIsAnswered(t *testing.T) {
	hex48, hex32 := strings.Repeat("ab", 48), strings.Repeat("ab", 32)
	snp := map[string]struct{ json, id string }{
		"product": {`"product":"Milan"`, "product"}, "minTcb": {`"minTcb":{"snp":1}`, "tcb-floor"},
		"minFirmware": {`"minFirmware":"1.0.0"`, "firmware-floor"}, "measurements": {`"measurements":["` + hex48 + `"]`, "measurement"},
		"hostData": {`"hostData":["` + hex32 + `"]`, "host-data"}, "idKeyDigests": {`"idKeyDigests":["` + hex48 + `"]`, "id-key"},
		"authorKeyDigests": {`"authorKeyDigests":["` + hex48 + `"]`, "author-key"}, "vmpl": {`"vmpl":1`, "requester"},
		"allowSmt": {`"allowSmt":true`, "guest-policy"}, "requireSingleSocket": {`"requireSingleSocket":true`, "guest-policy"},
		"allowMigrationAgent": {`"allowMigrationAgent":true`, "guest-policy"}, "allowVlek": {`"allowVlek":true`, "signing-key"},
		"cspIds": {`"allowVlek":true,"cspIds":["test-cloud"]`, "provider"}, "requirePlatform": {`"requirePlatform":["ecc"]`, "platform"},
	}
	evidence := map[string]func(t *testing.T) *snpCase{
		"VCEK": func(t *testing.T) *snpCase { return newSNPCase(t, "Milan", false) },
		"VLEK": func(t *testing.T) *snpCase { return newSNPCase(t, "Milan", true) },
		"another root": func(t *testing.T) *snpCase {
			c := newSNPCase(t, "Milan", false)
			c.in.AMDRoots = nil
			return c
		},
		"no certificate": func(t *testing.T) *snpCase {
			c := newSNPCase(t, "Milan", false)
			c.certs = []*x509.Certificate{c.amd.Root.Root}
			return c
		},
		"bad certificate fields": func(t *testing.T) *snpCase {
			c := newSNPCase(t, "Milan", false)
			c.leaf.HWID = nil
			return c
		},
		"other product": func(t *testing.T) *snpCase {
			c := newSNPCase(t, "Milan", false)
			c.leaf.Product = "Genoa-B0"
			return c
		},
		"not signed": func(t *testing.T) *snpCase {
			c := newSNPCase(t, "Milan", false)
			c.report.Info = 7 << 2
			return c
		},
	}
	fields := reflect.TypeFor[attest.SNPPolicy]()
	for i := range fields.NumField() {
		field := fields.Field(i)
		if !field.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		set, ok := snp[name]
		if !ok {
			t.Errorf("snp.%s is not covered", name)
			continue
		}
		for kind, make := range evidence {
			c := make(t)
			c.in.Policy = policy(t, `{"version":1,"snp":{`+set.json+`}}`)
			if res := c.run(t, nil); !has(res, set.id) {
				t.Errorf("snp.%s with %s: no item %s, exit %d", name, kind, set.id, res.ExitCode)
			}
		}
	}

	nvidia := map[string]struct{ json, id string }{
		"gpus": {`"gpus":1`, "gpu-count"}, "hwModels": {`"hwModels":["x"]`, "GPU-0 hwmodel"},
		"minDriverVersion": {`"minDriverVersion":"1.0.0"`, "GPU-0 driver-floor"}, "minVbiosVersion": {`"minVbiosVersion":"1.0"`, "GPU-0 vbios-floor"},
	}
	fields = reflect.TypeFor[attest.NVIDIAPolicy]()
	for i := range fields.NumField() {
		name, _, _ := strings.Cut(fields.Field(i).Tag.Get("json"), ",")
		set, ok := nvidia[name]
		if !ok {
			t.Errorf("nvidia.%s is not covered", name)
			continue
		}
		for kind, edit := range map[string]func(c *nvCase){
			"good":        func(*nvCase) {},
			"no anchor":   func(c *nvCase) { c.in.NVIDIARoot = c.in.NVIDIAKeys },
			"old claims":  func(*nvCase) {},
			"no claims":   func(c *nvCase) { c.devices["GPU-0"] = map[string]any{} },
			"wrong nonce": func(c *nvCase) { c.devices["GPU-0"]["eat_nonce"] = "00" },
		} {
			c := newNVCase(t)
			c.in.Policy = policy(t, `{"version":1,"nvidia":{`+set.json+`}}`)
			if kind == "no anchor" {
				c.in.NVIDIAKeys = write(t, "jwks.json", c.nv.JWKS(t))
			}
			edit(c)
			res := c.run(t, func(o map[string]any) {
				if kind == "old claims" {
					o["x-nvidia-ver"] = "2.0"
				}
			})
			// A GPU whose claims are not judged has no items of its own:
			// the result says so for the whole device instead.
			unjudged := (kind == "old claims" && has(res, "devices")) || (kind == "no claims" && has(res, "GPU-0 device"))
			if !has(res, set.id) && !(unjudged && res.ExitCode != 0) {
				t.Errorf("nvidia.%s with %s: no item %s, exit %d", name, kind, set.id, res.ExitCode)
			}
		}
	}
}

// The fields outside the two sections. version is checked when the policy is
// read.
func TestTopLevelPolicyFields(t *testing.T) {
	want := []string{"version", "maxAge", "snp", "nvidia"}
	fields := reflect.TypeFor[attest.Policy]()
	for i := range fields.NumField() {
		if f := fields.Field(i); f.IsExported() {
			if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); !slices.Contains(want, name) {
				t.Errorf("%s is not covered", name)
			}
		}
	}
	if _, err := attest.LoadPolicy(write(t, "policy.json", []byte(`{"snp":{}}`))); err == nil {
		t.Error("a policy without version was read")
	}
	c := newSNPCase(t, "Milan", false)
	c.in.Policy = policy(t, `{"version":1,"maxAge":"30s"}`)
	expect(t, c.run(t, nil), 1, "age", attest.Failed, "too-old")
	for _, section := range []string{"snp", "nvidia"} {
		nonce, _ := newNonce(t, time.Now())
		res := attest.Verify(attest.Input{NonceFile: nonce, Now: time.Now(), Policy: policy(t, `{"version":1,"`+section+`":{}}`)})
		expect(t, res, 3, "evidence", attest.NotJudged, "missing")
	}
}

// Evidence that cannot be read ends the run as not passed, whatever the policy
// asks.
func TestPolicyWithUnreadableEvidence(t *testing.T) {
	full := `{"version":1,"maxAge":"1h","snp":{"product":"Milan","minTcb":{"snp":1}},"nvidia":{"gpus":1}}`
	nonce, _ := newNonce(t, time.Now())
	bad := write(t, "bad", []byte("x"))
	res := attest.Verify(attest.Input{NonceFile: nonce, Now: time.Now(), Policy: policy(t, full), SNPReport: bad, Token: bad})
	expect(t, res, 3, "report", attest.NotJudged, "bad-size")
	expect(t, res, 3, "token", attest.NotJudged, "unreadable")
}

func TestSNPSocketAndSMT(t *testing.T) {
	// Bit 16 is SMT, 20 single socket, 21 CXL.
	for _, tc := range []struct {
		policy string
		bits   uint64
		exit   int
		reason string
	}{
		{`"requireSingleSocket":true`, 1<<17 | 1<<20, 0, "ok"},
		{`"requireSingleSocket":true`, 1<<17 | 1<<21, 1, "not-single-socket"},
		{`"allowSmt":false`, 1 << 17, 0, "ok"},
		{`"allowSmt":false`, 1<<17 | 1<<16, 1, "smt-allowed"},
	} {
		c := newSNPCase(t, "Milan", false)
		c.in.Policy = policy(t, `{"version":1,"snp":{`+tc.policy+`}}`)
		c.report.Policy = tc.bits
		res := c.run(t, nil)
		if it := item(t, res, "guest-policy"); res.ExitCode != tc.exit || it.Reason != tc.reason {
			t.Errorf("%+v: exit %d %+v", tc, res.ExitCode, it)
		}
	}
}

func TestSNPAgeWithoutNonce(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.in.NonceFile += ".gone"
	expect(t, c.run(t, nil), 3, "age", attest.NotJudged, "nonce-unreadable")
}

func TestSNPIdentifiersAndExtendedTCB(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	for _, id := range []string{"family-id", "image-id", "migration-agent-report-id", "extended-tcb"} {
		if has(c.run(t, nil), id) {
			t.Errorf("%s is listed although it is not set", id)
		}
	}
	// What firmware writes when there is no migration agent.
	res := c.signed(t, func(b []byte) { copy(b[0x160:0x180], bytes.Repeat([]byte{0xff}, 32)) })
	if has(res, "migration-agent-report-id") {
		t.Error("a report ID of all ones is listed")
	}
	for _, v := range []struct {
		id      string
		version uint32
		at      int
	}{
		{"family-id", 3, 0x10}, {"family-id", 3, 0x1f}, {"image-id", 3, 0x20}, {"image-id", 3, 0x2f},
		{"migration-agent-report-id", 3, 0x160}, {"migration-agent-report-id", 3, 0x17f},
		{"extended-tcb", 7, 0x220}, {"extended-tcb", 7, 0x240}, {"extended-tcb", 7, 0x27f},
	} {
		c := newSNPCase(t, "Milan", false)
		c.report.Version = v.version
		res := c.signed(t, func(b []byte) { b[v.at] = 0xa5 })
		expect(t, res, 0, v.id, attest.NotChecked, "no-policy")
		if it := item(t, res, v.id); !strings.Contains(it.Detail, "a5") {
			t.Errorf("%s: %s", v.id, it.Detail)
		}
	}
}
func TestSNPProviderWithoutVLEK(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.in.Policy = policy(t, `{"version":1,"snp":{"allowVlek":true,"cspIds":["my-cloud"]}}`)
	expect(t, c.run(t, nil), 1, "provider", attest.Failed, "wrong-provider")
}

// When one gate does not pass, nothing else counts, and the gates that passed
// stay as they are. Dropping any entry from the list breaks this.
func TestSNPEachGate(t *testing.T) {
	gates := []string{"report", "signature", "chain", "chip", "tcb", "nonce", "age"}
	for broken, edit := range map[string]func(c *snpCase) func([]byte){
		"signature": func(*snpCase) func([]byte) { return func(b []byte) { b[0x90] ^= 1 } },
		"chain": func(c *snpCase) func([]byte) {
			c.leaf.NotAfter = c.in.Now.Add(-time.Minute)
			return nil
		},
		"chip": func(c *snpCase) func([]byte) { c.leaf.HWID = bytes.Repeat([]byte{8}, 64); return nil },
		"tcb":  func(c *snpCase) func([]byte) { c.leaf.TCB.SNP++; return nil },
		"nonce": func(c *snpCase) func([]byte) {
			c.report.ReportData = nil
			return nil
		},
		"age": func(c *snpCase) func([]byte) { c.in.MaxAge = 30 * time.Second; return nil },
	} {
		c := newSNPCase(t, "Milan", false)
		res := c.run(t, edit(c))
		if it := item(t, res, "debug"); it.Status != attest.NotJudged || it.Reason != "rests-on-unverified-evidence" || it.Level != "" {
			t.Errorf("%s broken: debug %+v", broken, it)
		}
		for _, gate := range gates {
			if it := item(t, res, gate); gate != broken && (it.Status != attest.Verified || it.Level != "") {
				t.Errorf("%s broken: %s %+v", broken, gate, it)
			}
		}
	}
}

func TestSNPTimes(t *testing.T) {
	// The nonce was issued one minute before c.in.Now.
	for _, tc := range []struct {
		shift, max time.Duration
		policy     string
		exit       int
		reason     string
	}{
		{shift: 58 * time.Minute, exit: 0, reason: "ok"},
		{shift: 59*time.Minute + time.Second, exit: 1, reason: "too-old"},
		{shift: -time.Minute - 59*time.Second, exit: 0, reason: "ok"},
		{shift: -2*time.Minute - time.Second, exit: 1, reason: "nonce-from-the-future"},
		{shift: 2 * time.Hour, max: 3 * time.Hour, exit: 0, reason: "ok"},
		{max: 30 * time.Second, exit: 1, reason: "too-old"},
		// --max-age may tighten what the policy says and never loosen it.
		{max: 2 * time.Hour, policy: "30s", exit: 1, reason: "too-old"},
		{max: 30 * time.Second, policy: "2h", exit: 1, reason: "too-old"},
		{shift: 90 * time.Minute, policy: "2h", exit: 0, reason: "ok"},
	} {
		c := newSNPCase(t, "Milan", false)
		c.leaf.NotAfter = c.in.Now.Add(48 * time.Hour)
		c.in.Now, c.in.MaxAge = c.in.Now.Add(tc.shift), tc.max
		if tc.policy != "" {
			c.in.Policy = policy(t, `{"version":1,"maxAge":"`+tc.policy+`"}`)
		}
		res := c.run(t, nil)
		if it := item(t, res, "age"); res.ExitCode != tc.exit || it.Reason != tc.reason {
			t.Errorf("%+v: exit %d %+v", tc, res.ExitCode, it)
		}
	}
}

// A saved result says when it was made and from which bytes.
func TestResultNamesItsInput(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	res := c.run(t, nil)
	if res.CheckedAt != c.in.Now.Format(time.RFC3339) {
		t.Errorf("checkedAt %q", res.CheckedAt)
	}
	want := map[string]string{"nonce": c.in.NonceFile, "snp-report": c.in.SNPReport, "certificate": c.in.CertPaths[0]}
	nv := newNVCase(t)
	resNV := nv.run(t, nil)
	for role, path := range map[string]string{"nras-token": nv.in.Token, "nvidia-keys": nv.in.NVIDIAKeys, "nvidia-root": nv.in.NVIDIARoot} {
		want[role] = path
	}
	files := append(res.Files, resNV.Files...)
	for role, path := range want {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		found := false
		for _, f := range files {
			found = found || f == attest.File{Role: role, Name: filepath.Base(path), SHA256: hex.EncodeToString(sum[:])}
		}
		if !found {
			t.Errorf("no %s in %+v", role, files)
		}
	}
}

func TestNotShownLines(t *testing.T) {
	has := func(res attest.Result, part string) bool {
		return slices.ContainsFunc(res.NotShown, func(s string) bool { return strings.Contains(s, part) })
	}
	snp := newSNPCase(t, "Milan", false).run(t, nil)
	token := newNVCase(t).run(t, nil)
	for _, part := range []string{"your workload runs inside the guest", "belongs to the guest in the report", "relayed", "physical attacks", "revoked"} {
		if !has(snp, part) || !has(token, part) {
			t.Errorf("not listed: %s", part)
		}
	}
	for _, part := range []string{"confidential computing mode", "no NVIDIA root is built in"} {
		if has(snp, part) || !has(token, part) {
			t.Errorf("only for a token: %s", part)
		}
	}
}

func TestPolicyOddNumbers(t *testing.T) {
	for _, body := range []string{
		`{"version":1,"nvidia":{"gpus":-0}}`, `{"version":1,"nvidia":{"gpus":1.0}}`, `{"version":1,"nvidia":{"gpus":1e0}}`,
		`{"version":1,"nvidia":{"gpus":65}}`, `{"version":1,"snp":{"vmpl":-0}}`, `{"version":1,"snp":{"minTcb":{"snp":-0}}}`,
		`{"version":-0}`, `{"version":1.0}`,
	} {
		if _, err := attest.LoadPolicy(write(t, "policy.json", []byte(body))); err == nil {
			t.Errorf("accepted %s", body)
		}
	}
	policy(t, `{"version":1,"snp":{"vmpl":0,"minTcb":{"tee":0}},"nvidia":{"gpus":64}}`)
}

func TestNonceFileContent(t *testing.T) {
	good := `{"version":1,"nonce":"` + strings.Repeat("ab", 32) + `","issued":"2026-12-23T00:00:00Z"}`
	if _, err := attest.LoadNonce(write(t, "n.json", []byte(good))); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"all zero":  strings.Replace(good, strings.Repeat("ab", 32), strings.Repeat("00", 32), 1),
		"short":     strings.Replace(good, "abab", "ab", 1),
		"long":      strings.Replace(good, "abab", "ababab", 1),
		"version 2": strings.Replace(good, `"version":1`, `"version":2`, 1),
		"one more":  strings.Replace(good, `"version":1`, `"version":1,"x":1`, 1),
		"no time":   strings.Replace(good, "2026-12-23T00:00:00Z", "today", 1),
		"too large": good + strings.Repeat(" ", 4096),
	} {
		if _, err := attest.LoadNonce(write(t, "n.json", []byte(body))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCertificateFiles(t *testing.T) {
	c := newSNPCase(t, "Milan", false)
	c.in.SNPReport = write(t, "report.bin", c.report.Sign(t, c.amd.Key, false))
	leaf := c.amd.Leaf(t, c.in.Now, c.leaf)
	good, root := attesttest.PEM(leaf), attesttest.PEM(c.amd.Root.Root)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	var many []byte
	for range 8 {
		many = append(many, attesttest.PEM(c.amd.Leaf(t, c.in.Now, c.leaf))...)
	}
	for name, data := range map[string][]byte{
		"junk between blocks": join(good, []byte("junk\n"), root),
		"junk before":         join([]byte("-----BEGIN nothing\n"), good),
		"broken block first":  join([]byte("-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n"), good),
		"headers":             bytes.Replace(good, []byte("CERTIFICATE-----\n"), []byte("CERTIFICATE-----\nA: b\n\n"), 1),
		"a key":               join(good, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")),
		"DER with a tail":     join(leaf.Raw, []byte{0}),
		"huge RSA key":        join(good, attesttest.PEM(attesttest.HugeRSA(t, c.in.Now, 16384, c.amd.Key))),
	} {
		c.in.CertPaths = []string{write(t, "certs.pem", data)}
		if it := item(t, attest.Verify(c.in), "signature"); it.Reason != "certificate-unreadable" {
			t.Errorf("%s: %+v", name, it)
		}
	}
	// Eight certificates a file and eight in all.
	c.in.CertPaths = []string{write(t, "certs.pem", many), write(t, "one.pem", root)}
	if it := item(t, attest.Verify(c.in), "signature"); it.Reason != "certificate-unreadable" {
		t.Errorf("nine in two files: %+v", it)
	}
	for name, data := range map[string][]byte{"DER": leaf.Raw, "space around": join([]byte("\n \n"), good, []byte("\n\n"))} {
		c.in.CertPaths = []string{write(t, "leaf.der", data)}
		if res := attest.Verify(c.in); res.ExitCode != 0 {
			t.Errorf("%s: %+v", name, res.Evidence)
		}
	}
	dir := filepath.Dir(write(t, "leaf.pem", good))
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.in.CertPaths = []string{dir}
	if res := attest.Verify(c.in); res.ExitCode != 0 {
		t.Errorf("folder: %+v", res.Evidence)
	}
}
