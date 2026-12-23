// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"os"
	"testing"
	"time"
)

// Whatever the bytes are, neither parser may panic, and without our own keys
// nothing may come out verified.
func FuzzSNPReport(f *testing.F) {
	data, err := os.ReadFile("testdata/go-sev-guest/attestation.bin")
	if err != nil {
		f.Fatal(err)
	}
	certs, err := loadCerts([]string{"testdata/go-sev-guest/vcek.testcer"}, nil)
	if err != nil {
		f.Fatal(err)
	}
	roots, err := pinnedAMDRoots()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, in []byte) {
		// The nonce is not the sample's, so nothing may count.
		run := runContext{now: now, maxAge: time.Hour, nonce: Nonce{Value: [NonceSize]byte{0: 0xfe, 31: 0xef}, Issued: now}}
		res := Result{Evidence: []Section{verifySNP(run, in, certs, nil, roots, nil)}}
		res.conclude()
		if res.ExitCode == 0 {
			t.Error("verified")
		}
		for _, it := range res.Evidence[0].Items {
			if it.Level != "" && it.ID != "nonce" {
				t.Errorf("%s counts without our nonce", it.ID)
			}
		}
	})
}

func FuzzToken(f *testing.F) {
	data, err := os.ReadFile("testdata/nvidia-attestation-sdk/hopperClaimsv3_detached_eat.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(`{"result_code":0,"detached_eat":[["JWT","e30.e30."],{"GPU-0":"e30.e30."}]}`))
	f.Add([]byte(`{"keys":[{"kid":"a","x5c":["AAAA"]}]}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		keys, _ := parseKeys(in)
		run := runContext{now: time.Now(), maxAge: time.Hour}
		res := Result{Evidence: []Section{verifyToken(run, in, signing{keys: keys}, nil)}}
		res.conclude()
		if res.ExitCode == 0 {
			t.Error("verified without a trust anchor")
		}
	})
}
