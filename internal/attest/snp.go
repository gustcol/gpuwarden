// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// The report layout is from AMD publication 56860 (SEV-SNP Firmware ABI),
// revision 1.60, table 27. The certificate fields are from publication 57230
// (VCEK certificate and KDS), revision 1.05, tables 10 and 11.
const (
	reportSize   = 0x4A0
	signedSize   = 0x2A0
	sigPartSize  = 72 // R and S, little endian
	algoP384     = 1
	signerVCEK   = 0
	signerVLEK   = 1
	signerNone   = 7
	vmplFromHost = 0xffffffff

	policySMT         = 16
	policyReservedOne = 17
	policyMigrateMA   = 18
	policyDebug       = 19
	policySingle      = 20
	policyCXL         = 21
	policyKnownBits   = 26
	platformBitsKnown = 8
)

// Report versions whose layout the two sources above or go-sev-guest
// describe. 6 is described by neither.
var reportVersions = []uint32{2, 3, 4, 5, 7}

type tcb struct{ fmc, bootloader, tee, snp, microcode uint8 }

func (t tcb) text(turin bool) string {
	s := fmt.Sprintf("bootloader %d, tee %d, snp %d, microcode %d", t.bootloader, t.tee, t.snp, t.microcode)
	if turin {
		s = fmt.Sprintf("fmc %d, %s", t.fmc, s)
	}
	return s
}

// decodeTCB reads a TCB_VERSION (tables 4 and 5). It reports false when a
// reserved byte is set.
func decodeTCB(v uint64, turin bool) (tcb, bool) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	if turin {
		return tcb{fmc: b[0], bootloader: b[1], tee: b[2], snp: b[3], microcode: b[7]}, b[4]|b[5]|b[6] == 0
	}
	return tcb{bootloader: b[0], tee: b[1], snp: b[6], microcode: b[7]}, b[2]|b[3]|b[4]|b[5] == 0
}

type firmware struct{ major, minor, build uint8 }

func (f firmware) String() string { return fmt.Sprintf("%d.%d.%d", f.major, f.minor, f.build) }

func (f firmware) less(o firmware) bool {
	return slices.Compare([]uint8{f.major, f.minor, f.build}, []uint8{o.major, o.minor, o.build}) < 0
}

type snpReport struct {
	version, vmpl, sigAlgo, signer    uint32
	policy, platform                  uint64
	currentTCB, reportedTCB           uint64
	committedTCB, launchTCB           uint64
	maskChipKey, extendedNeeded       bool
	reportData, measurement, hostData []byte
	idKeyDigest, authorKeyDigest      []byte
	chipID                            []byte
	cpuFamily                         uint8 // 0 before version 3
	current, committed                firmware
	signed, signature                 []byte
}

// parseReport reads an ATTESTATION_REPORT. reason is set when it cannot be
// judged.
func parseReport(data []byte) (r snpReport, reason, detail string) {
	if len(data) != reportSize {
		return r, "bad-size", fmt.Sprintf("an attestation report is %d bytes, this file has %d or more", reportSize, len(data))
	}
	le := binary.LittleEndian
	r.version = le.Uint32(data)
	if !slices.Contains(reportVersions, r.version) {
		return r, "unknown-version", fmt.Sprintf("report version %d is not one of %v", r.version, reportVersions)
	}
	r.policy = le.Uint64(data[0x08:])
	r.vmpl = le.Uint32(data[0x30:])
	r.sigAlgo = le.Uint32(data[0x34:])
	r.currentTCB = le.Uint64(data[0x38:])
	r.platform = le.Uint64(data[0x40:])
	info := le.Uint32(data[0x48:])
	r.maskChipKey = info&2 != 0
	r.signer = info >> 2 & 7
	reservedInfo := info >> 5
	if r.version >= 7 {
		r.extendedNeeded = info&(1<<6) != 0
		reservedInfo &^= 2
	}
	r.reportData = data[0x50:0x90]
	r.measurement = data[0x90:0xC0]
	r.hostData = data[0xC0:0xE0]
	r.idKeyDigest = data[0xE0:0x110]
	r.authorKeyDigest = data[0x110:0x140]
	r.reportedTCB = le.Uint64(data[0x180:])
	reserved := [][]byte{data[0x4C:0x50], data[0x1EB:0x1EC], data[0x1EF:0x1F0]}
	if r.version >= 3 {
		r.cpuFamily = data[0x188]
		reserved = append(reserved, data[0x18B:0x1A0])
	} else {
		reserved = append(reserved, data[0x188:0x1A0])
	}
	r.chipID = data[0x1A0:0x1E0]
	r.committedTCB = le.Uint64(data[0x1E0:])
	r.current = firmware{build: data[0x1E8], minor: data[0x1E9], major: data[0x1EA]}
	r.committed = firmware{build: data[0x1EC], minor: data[0x1ED], major: data[0x1EE]}
	r.launchTCB = le.Uint64(data[0x1F0:])
	switch {
	case r.version >= 7:
		// 0x220 to 0x27F holds the extended TCB versions.
		reserved = append(reserved, data[0x208:0x220], data[0x280:signedSize])
	case r.version >= 5:
		reserved = append(reserved, data[0x208:signedSize])
	default:
		reserved = append(reserved, data[0x1F8:signedSize])
	}
	r.signed = data[:signedSize]
	r.signature = data[signedSize : signedSize+2*sigPartSize]
	reserved = append(reserved, data[signedSize+2*sigPartSize:])
	for _, part := range reserved {
		if !allZero(part) {
			return r, "reserved-not-zero", "a reserved field of the report is not zero, so its layout is not the one this version knows"
		}
	}
	if reservedInfo != 0 {
		return r, "reserved-not-zero", "a reserved bit of the key information field is set"
	}
	return r, "", ""
}

func allZero(b []byte) bool { return !slices.ContainsFunc(b, func(c byte) bool { return c != 0 }) }

func littleEndianInt(b []byte) *big.Int {
	c := slices.Clone(b)
	slices.Reverse(c)
	return new(big.Int).SetBytes(c)
}

var (
	oidBase          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1}
	oidStructVersion = append(slices.Clone(oidBase), 1)
	oidProductName   = append(slices.Clone(oidBase), 2)
	oidHWID          = append(slices.Clone(oidBase), 4)
	oidCSPID         = append(slices.Clone(oidBase), 5)
)

func oidSPL(n int) asn1.ObjectIdentifier { return append(slices.Clone(oidBase), 3, n) }

// keyCert is what AMD wrote into a VCEK or VLEK certificate.
type keyCert struct {
	structVersion int
	productName   string
	tcb           tcb
	hwID          []byte
	cspID         string
}

func extension(c *x509.Certificate, id asn1.ObjectIdentifier) ([]byte, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(id) {
			return e.Value, true
		}
	}
	return nil, false
}

func parseKeyCert(c *x509.Certificate, turin, vlek bool) (out keyCert, err error) {
	number := func(id asn1.ObjectIdentifier) (int, error) {
		raw, ok := extension(c, id)
		if !ok {
			return 0, fmt.Errorf("extension %s is missing", id)
		}
		var n int
		if rest, err := asn1.Unmarshal(raw, &n); err != nil || len(rest) != 0 || n < 0 || n > 255 {
			return 0, fmt.Errorf("extension %s is not a small integer", id)
		}
		return n, nil
	}
	text := func(id asn1.ObjectIdentifier) (string, error) {
		raw, ok := extension(c, id)
		if !ok {
			return "", fmt.Errorf("extension %s is missing", id)
		}
		var s string
		if rest, err := asn1.Unmarshal(raw, &s); err != nil || len(rest) != 0 {
			return "", fmt.Errorf("extension %s is not a string", id)
		}
		return s, nil
	}
	if out.structVersion, err = number(oidStructVersion); err != nil {
		return out, err
	}
	want := 0
	if turin {
		want = 1
	}
	if out.structVersion != want {
		return out, fmt.Errorf("structVersion %d, this product uses %d", out.structVersion, want)
	}
	if out.productName, err = text(oidProductName); err != nil {
		return out, err
	}
	parts := []struct {
		spl  int
		into *uint8
	}{{1, &out.tcb.bootloader}, {2, &out.tcb.tee}, {3, &out.tcb.snp}, {8, &out.tcb.microcode}}
	if turin {
		parts = append(parts, struct {
			spl  int
			into *uint8
		}{9, &out.tcb.fmc})
	}
	for _, p := range parts {
		n, err := number(oidSPL(p.spl))
		if err != nil {
			return out, err
		}
		*p.into = uint8(min(max(n, 0), 255))
	}
	for _, spare := range []int{4, 5, 6, 7} {
		if _, ok := extension(c, oidSPL(spare)); ok {
			if n, err := number(oidSPL(spare)); err != nil || n != 0 {
				return out, fmt.Errorf("the unused TCB field %d is not zero", spare)
			}
		}
	}
	hw, hasHW := extension(c, oidHWID)
	_, hasCSP := extension(c, oidCSPID)
	if vlek {
		if hasHW {
			return out, fmt.Errorf("a VLEK certificate names no chip, this one does")
		}
		out.cspID, err = text(oidCSPID)
		return out, err
	}
	size := 64
	if turin {
		size = 8
	}
	// AMD writes the bytes as they are. An OCTET STRING around them is also
	// read.
	if len(hw) == size+2 && hw[0] == asn1.TagOctetString && int(hw[1]) == size {
		hw = hw[2:]
	}
	if !hasHW || hasCSP || len(hw) != size {
		return out, fmt.Errorf("the hardware ID is not %d bytes, or the certificate also names a provider", size)
	}
	out.hwID = hw
	return out, nil
}

// productFamily says which names and CPU families belong to a root.
func productFamily(product, name string, cpuFamily uint8) bool {
	prefix, _, _ := strings.Cut(name, "-")
	names := map[string][]string{"Milan": {"Milan"}, "Genoa": {"Genoa", "Siena", "Bergamo"}, "Turin": {"Turin"}}
	family := uint8(0x19)
	if product == "Turin" {
		family = 0x1A
	}
	return slices.Contains(names[product], prefix) && (cpuFamily == 0 || cpuFamily == family)
}

// amdChain finds the pinned root that the certificate leads to.
func amdChain(run runContext, c *checks, leaf *x509.Certificate, roots []AMDRoot, supplied []*x509.Certificate, vlek bool) (AMDRoot, bool) {
	for _, r := range roots {
		if r.VLEK != vlek {
			continue
		}
		wantName := "SEV-" + r.Product
		if vlek {
			wantName = "SEV-VLEK-" + r.Product
		}
		for _, ica := range append([]*x509.Certificate{r.Intermediate}, supplied...) {
			if ica.Subject.CommonName != wantName || !signedBy(leaf, ica) || !signedBy(ica, r.Root) {
				continue
			}
			for _, cert := range []*x509.Certificate{leaf, ica, r.Root} {
				if !validAt(cert, run.now) {
					c.fail("chain", "certificate-expired", "the certificate %s is valid from %s to %s", value(cert.Subject.CommonName),
						cert.NotBefore.UTC().Format("2006-01-02"), cert.NotAfter.UTC().Format("2006-01-02"))
					return r, true
				}
			}
			c.proven("chain", "the signing key certificate leads to AMD's %s root (SHA-256 %s)", r.Product, fingerprint(r.Root))
			return r, true
		}
	}
	c.fail("chain", "not-signed-by-amd", "the signing key certificate does not lead to any AMD root this program knows")
	return AMDRoot{}, false
}

func signedBy(cert, parent *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, parent.RawSubject) && len(cert.UnhandledCriticalExtensions) == 0 &&
		cert.CheckSignatureFrom(parent) == nil
}

func verifySNPFiles(run runContext, in Input) Section {
	data, err := readFile(in.SNPReport, reportSize)
	if err != nil {
		c := &checks{Section{Kind: "sev-snp"}}
		c.unjudged("report", "unreadable", "%s", printable(err.Error()))
		return c.Section
	}
	roots := in.AMDRoots
	if roots == nil {
		if roots, err = pinnedAMDRoots(); err != nil {
			c := &checks{Section{Kind: "sev-snp"}}
			c.unjudged("chain", "pinned-roots-unreadable", "%s", printable(err.Error()))
			return c.Section
		}
	}
	var certs []*x509.Certificate
	var certErr error
	if len(in.CertPaths) > 0 {
		certs, certErr = loadCerts(in.CertPaths)
	}
	return verifySNP(run, data, certs, certErr, roots, in.Policy.SNP)
}

var snpGates = []string{"report", "signature", "chain", "chip", "tcb", "nonce", "age"}

func verifySNP(run runContext, data []byte, certs []*x509.Certificate, certErr error, roots []AMDRoot, policy *SNPPolicy) Section {
	c := &checks{Section{Kind: "sev-snp"}}
	r, reason, detail := parseReport(data)
	if reason != "" {
		c.unjudged("report", reason, "%s", detail)
		return c.Section
	}
	c.proven("report", "report version %d", r.version)
	if policy == nil {
		policy = &SNPPolicy{}
	}

	switch {
	case run.nonceErr != nil:
		c.unjudged("nonce", "nonce-unreadable", "%s", printable(run.nonceErr.Error()))
	default:
		want := run.nonce.reportData()
		if bytes.Equal(r.reportData, want[:]) {
			c.proven("nonce", "the report data is our nonce followed by zeros")
		} else {
			c.fail("nonce", "nonce-mismatch", "the report data is not our nonce followed by 32 zero bytes")
		}
	}
	c.age(run)

	vlek := r.signer == signerVLEK
	turin := false
	var kc keyCert
	var leaf *x509.Certificate
	blocked := func(reason, detail string) {
		c.unjudged("signature", reason, "%s", detail)
		c.unjudged("chain", reason, "%s", detail)
		c.unjudged("chip", reason, "%s", detail)
		c.unjudged("tcb", reason, "%s", detail)
	}
	switch {
	case r.signer == signerNone || r.maskChipKey || allZero(r.signature):
		c.fail("signature", "report-not-signed", "the firmware did not sign this report")
	case r.signer != signerVCEK && r.signer != signerVLEK:
		blocked("unsupported-signing-key", fmt.Sprintf("signing key type %d is not supported (only VCEK and VLEK)", r.signer))
	case r.sigAlgo != algoP384:
		blocked("unknown-signature-algorithm", fmt.Sprintf("signature algorithm %d is not ECDSA P-384 with SHA-384", r.sigAlgo))
	case certErr != nil:
		blocked("certificate-unreadable", printable(certErr.Error()))
	default:
		name := "SEV-VCEK"
		if vlek {
			name = "SEV-VLEK"
		}
		var leaves []*x509.Certificate
		for _, cert := range certs {
			if cert.Subject.CommonName == name && !cert.IsCA {
				leaves = append(leaves, cert)
			}
		}
		switch len(leaves) {
		case 0:
			blocked("no-certificate", fmt.Sprintf("no %s certificate was given with --certs", name))
		case 1:
			leaf = leaves[0]
		default:
			blocked("several-certificates", fmt.Sprintf("%d different %s certificates were given: give the one for this report", len(leaves), name))
		}
	}

	if leaf != nil {
		key, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		digest := sha512.Sum384(r.signed)
		switch {
		case !ok || key.Curve != elliptic.P384():
			c.fail("signature", "bad-signature", "the certificate has no P-384 key")
		case !ecdsa.Verify(key, digest[:], littleEndianInt(r.signature[:sigPartSize]), littleEndianInt(r.signature[sigPartSize:])):
			c.fail("signature", "bad-signature", "the report signature does not match the certificate")
		default:
			c.proven("signature", "the report is signed by the key in the certificate")
		}
		root, found := amdChain(run, c, leaf, roots, certs, vlek)
		if !found {
			c.unjudged("chip", "no-chain", "the certificate is not AMD's, so its fields mean nothing")
			c.unjudged("tcb", "no-chain", "the certificate is not AMD's, so its fields mean nothing")
		} else {
			turin = root.Product == "Turin"
			var err error
			if kc, err = parseKeyCert(leaf, turin, vlek); err != nil {
				c.unjudged("chip", "bad-certificate-fields", "%s", printable(err.Error()))
				c.unjudged("tcb", "bad-certificate-fields", "%s", printable(err.Error()))
			} else if !productFamily(root.Product, kc.productName, r.cpuFamily) {
				c.fail("chip", "product-mismatch", "the certificate names %s and the report CPU family 0x%x, under the %s root", value(kc.productName), r.cpuFamily, root.Product)
				c.unjudged("tcb", "product-mismatch", "the product is not certain")
			} else {
				snpChip(c, r, kc, vlek, policy)
				reported, clean := decodeTCB(r.reportedTCB, turin)
				switch {
				case !clean:
					c.unjudged("tcb", "unknown-tcb-format", "reserved bytes of the reported TCB are set")
				case reported != kc.tcb:
					c.fail("tcb", "tcb-mismatch", "the certificate is for %s, the report says %s", kc.tcb.text(turin), reported.text(turin))
				default:
					c.proven("tcb", "the certificate and the report agree on %s", reported.text(turin))
				}
			}
			if policy.Product != "" && policy.Product != root.Product {
				c.fail("product", "wrong-product", "the policy wants %s, this is %s", value(policy.Product), root.Product)
			} else if policy.Product != "" {
				c.proven("product", "%s, as the policy wants", root.Product)
			}
		}
	} else if policy.Product != "" {
		c.unjudged("product", "no-certificate", "the product is known from the certificate chain")
	}

	snpGuest(c, r, policy, vlek)
	snpFloors(c, r, policy, turin, leaf != nil && kc.productName != "")
	snpValues(c, r, policy)
	return c.finish(snpGates...)
}

func snpChip(c *checks, r snpReport, kc keyCert, vlek bool, policy *SNPPolicy) {
	if vlek {
		switch {
		case len(policy.CSPIDs) > 0 && !slices.Contains(policy.CSPIDs, kc.cspID):
			c.fail("chip", "wrong-provider", "the VLEK belongs to provider %s, which the policy does not list", value(kc.cspID))
		default:
			c.proven("chip", "VLEK of provider %s. A VLEK names no chip, so which machine signed is not shown", value(kc.cspID))
		}
		return
	}
	switch {
	case allZero(r.chipID):
		c.unjudged("chip", "chip-id-masked", "the host hides the chip ID in reports, so it cannot be compared with the certificate")
	case !bytes.Equal(r.chipID[:len(kc.hwID)], kc.hwID) || !allZero(r.chipID[len(kc.hwID):]):
		c.fail("chip", "chip-mismatch", "the certificate is for another chip than the one in the report")
	default:
		c.proven("chip", "the certificate is for the chip in the report")
	}
}

// snpGuest checks what the guest was launched with and who asked.
func snpGuest(c *checks, r snpReport, p *SNPPolicy, vlek bool) {
	bit := func(n int) bool { return r.policy>>n&1 == 1 }
	switch {
	case r.vmpl == vmplFromHost:
		c.fail("requester", "requested-by-host", "the host asked for this report, not the guest")
	case r.vmpl > 3:
		c.unjudged("requester", "unknown-vmpl", "VMPL %d does not exist", r.vmpl)
	case p.VMPL != nil && int64(r.vmpl) != int64(*p.VMPL):
		c.fail("requester", "wrong-vmpl", "asked for at VMPL %d, the policy wants %d", r.vmpl, *p.VMPL)
	default:
		c.proven("requester", "asked for by the guest at VMPL %d", r.vmpl)
	}
	if bit(policyDebug) {
		c.fail("debug", "debug-allowed", "the guest policy allows debugging, so the host can read and change the guest's memory")
	} else {
		c.proven("debug", "the guest policy does not allow debugging")
	}
	facts := fmt.Sprintf("policy 0x%x: SMT allowed %v, migration agent allowed %v, single socket only %v, CXL allowed %v",
		r.policy, bit(policySMT), bit(policyMigrateMA), bit(policySingle), bit(policyCXL))
	switch {
	case r.policy>>policyKnownBits != 0 || !bit(policyReservedOne):
		c.unjudged("guest-policy", "unknown-policy-bits", "policy 0x%x has bits this version does not know", r.policy)
	case bit(policyMigrateMA) && !p.AllowMigrationAgent:
		c.fail("guest-policy", "migration-agent-allowed", "%s. A migration agent can move the guest; set allowMigrationAgent to accept it", facts)
	case bit(policySMT) && p.AllowSMT != nil && !*p.AllowSMT:
		c.fail("guest-policy", "smt-allowed", "%s. The policy does not accept SMT", facts)
	case !bit(policySingle) && p.RequireSingleSocket:
		c.fail("guest-policy", "not-single-socket", "%s. The policy wants one socket", facts)
	default:
		c.proven("guest-policy", "%s", facts)
	}
	if vlek && !p.AllowVLEK {
		c.fail("signing-key", "vlek-not-allowed", "signed with a VLEK, whose secret the cloud provider handles; set allowVlek to accept it")
	}

	var absent []string
	for _, name := range p.RequirePlatform {
		if r.platform>>platformBits[name]&1 == 0 {
			absent = append(absent, name)
		}
	}
	switch {
	case r.platform>>platformBitsKnown != 0 || r.extendedNeeded:
		c.unjudged("platform", "unknown-platform-info", "platform information 0x%x, or a request for an extended report, that this version does not know", r.platform)
	case len(p.RequirePlatform) == 0:
		c.skip("platform", "no-policy", "platform information is 0x%x; no platform feature was required", r.platform)
	case len(absent) > 0:
		c.fail("platform", "platform-feature-missing", "the platform does not report %s", strings.Join(absent, ", "))
	default:
		c.proven("platform", "the platform reports %s", strings.Join(p.RequirePlatform, ", "))
	}
}

// Bits of PLATFORM_INFO (table 28).
var platformBits = map[string]int{"tsme": 1, "ecc": 2, "rapl-disabled": 3, "ciphertext-hiding": 4, "alias-check-complete": 5}

// snpFloors compares firmware versions with the policy. Every TCB in the
// report must reach the floor: the host may run any version down to the
// committed one.
func snpFloors(c *checks, r snpReport, p *SNPPolicy, turin, productKnown bool) {
	switch m := p.MinTCB; {
	case m == nil:
		c.skip("tcb-floor", "no-policy", "no minimum TCB was given: old firmware passes this check")
	case !productKnown:
		c.unjudged("tcb-floor", "no-certificate", "the TCB layout depends on the product, which the certificate gives")
	case turin != (m.FMC != nil):
		c.unjudged("tcb-floor", "floor-for-another-product", "fmc must be in minTcb for Turin and only for Turin")
	default:
		var low, unchecked []string
		clean := true
		for _, v := range []struct {
			name string
			raw  uint64
		}{{"reported", r.reportedTCB}, {"current", r.currentTCB}, {"committed", r.committedTCB}, {"launch", r.launchTCB}} {
			t, ok := decodeTCB(v.raw, turin)
			clean = clean && ok
			unchecked = nil
			for _, part := range []struct {
				name  string
				floor *uint8
				have  uint8
			}{{"fmc", m.FMC, t.fmc}, {"bootloader", m.Bootloader, t.bootloader}, {"tee", m.TEE, t.tee}, {"snp", m.SNP, t.snp}, {"microcode", m.Microcode, t.microcode}} {
				switch {
				case part.floor != nil && part.have < *part.floor:
					low = append(low, fmt.Sprintf("%s %s %d is below %d", v.name, part.name, part.have, *part.floor))
				case part.floor == nil && (turin || part.name != "fmc"):
					unchecked = append(unchecked, part.name)
				}
			}
		}
		switch {
		case len(low) > 0:
			c.fail("tcb-floor", "old-tcb", "%s", strings.Join(low, "; "))
		case !clean:
			c.unjudged("tcb-floor", "unknown-tcb-format", "reserved bytes of a TCB field are set")
		default:
			c.proven("tcb-floor", "the reported, current, committed and launch TCB reach the floor%s", notGiven(unchecked))
		}
	}
	switch {
	case p.minFirmware == nil:
		c.skip("firmware-floor", "no-policy", "SEV firmware is %s (committed %s); no minimum was given", r.current, r.committed)
	case r.current.less(*p.minFirmware) || r.committed.less(*p.minFirmware):
		c.fail("firmware-floor", "old-firmware", "SEV firmware is %s (committed %s), the policy wants at least %s", r.current, r.committed, *p.minFirmware)
	default:
		c.proven("firmware-floor", "SEV firmware is %s (committed %s), at least %s", r.current, r.committed, *p.minFirmware)
	}
}

func notGiven(parts []string) string {
	if len(parts) == 0 {
		return ""
	}
	return "; no floor was given for " + strings.Join(parts, ", ")
}

// snpValues compares the launch values the policy expects.
func snpValues(c *checks, r snpReport, p *SNPPolicy) {
	for _, v := range []struct {
		id, what string
		have     []byte
		want     []string
	}{
		{"measurement", "launch measurement", r.measurement, p.Measurements},
		{"host-data", "host data", r.hostData, p.HostData},
		{"id-key", "ID key digest", r.idKeyDigest, p.IDKeyDigests},
		{"author-key", "author key digest", r.authorKeyDigest, p.AuthorKeyDigests},
	} {
		have := hex.EncodeToString(v.have)
		switch {
		case len(v.want) == 0 && v.id == "measurement":
			c.skip(v.id, "no-policy", "no expected launch measurement was given, so what booted is not checked (it is %s)", have)
		case len(v.want) == 0:
		case slices.ContainsFunc(v.want, func(w string) bool { return strings.EqualFold(w, have) }):
			c.proven(v.id, "the %s is one the policy lists", v.what)
		default:
			c.fail(v.id, v.id+"-mismatch", "the %s is %s, which the policy does not list", v.what, have)
		}
	}
}
