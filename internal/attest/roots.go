// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"crypto/x509"
	"embed"
	"fmt"
)

// The files in roots/ are AMD's certificate chains, each the signing key
// certificate (ASK, or ASVK for VLEK) followed by the root (ARK), as served on
// 2026-12-23 by
//
//	https://kdsintf.amd.com/{vcek,vlek}/v1/{Milan,Genoa,Turin}/cert_chain
//
// (AMD publication 57230, chapter 2). All nine certificates had the same
// SHA-256 fingerprints as the copies in github.com/google/go-sev-guest
// (verify/trust, commit 5461d8a) and in
// github.com/confidential-containers/trustee (deps/verifier/src/snp).
// roots_test.go holds the fingerprints.
//
// No NVIDIA root is pinned. NVIDIA does not publish the root above its
// attestation service keys, so the operator names the certificate to trust.
//
//go:embed roots/*.pem
var rootFiles embed.FS

// AMDRoot is one chain that a report signing key may come from.
type AMDRoot struct {
	Product      string // "Milan", "Genoa" or "Turin"
	VLEK         bool
	Intermediate *x509.Certificate // ASK or ASVK
	Root         *x509.Certificate // ARK
}

func pinnedAMDRoots() ([]AMDRoot, error) {
	var out []AMDRoot
	for _, product := range []string{"Milan", "Genoa", "Turin"} {
		for _, kind := range []string{"vcek", "vlek"} {
			name := fmt.Sprintf("roots/amd-%s-%s.pem", lower(product), kind)
			data, err := rootFiles.ReadFile(name)
			if err != nil {
				return nil, err
			}
			certs, err := parseCerts(data)
			if err != nil || len(certs) != 2 {
				return nil, fmt.Errorf("%s: want two certificates, got %d (%v)", name, len(certs), err)
			}
			out = append(out, AMDRoot{Product: product, VLEK: kind == "vlek", Intermediate: certs[0], Root: certs[1]})
		}
	}
	return out, nil
}
