// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"os"
	"testing"
	"time"
)

// A real Milan report and its VCEK, published by go-sev-guest (see
// THIRD_PARTY_NOTICES). Its guest policy allows debugging, so it must fail,
// while AMD's signature and chain verify with the pinned roots.
func TestRealMilanReport(t *testing.T) {
	data, err := os.ReadFile("testdata/go-sev-guest/attestation.bin")
	if err != nil {
		t.Fatal(err)
	}
	certs, err := loadCerts([]string{"testdata/go-sev-guest/vcek.testcer"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots, err := pinnedAMDRoots()
	if err != nil {
		t.Fatal(err)
	}
	r, reason, detail := parseReport(data)
	if reason != "" {
		t.Fatal(reason, detail)
	}
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	run := runContext{now: now, maxAge: time.Hour, nonce: Nonce{Issued: now}}
	copy(run.nonce.Value[:], r.reportData) // the bytes it was made with
	section := verifySNP(run, data, certs, nil, roots, nil)
	want := map[string]Status{"report": Verified, "signature": Verified, "chain": Verified, "chip": Verified, "tcb": Verified,
		"nonce": Verified, "debug": Failed}
	for _, it := range section.Items {
		if status, ok := want[it.ID]; ok && status != it.Status {
			t.Errorf("%s: %s (%s: %s)", it.ID, it.Status, it.Reason, it.Detail)
		}
		delete(want, it.ID)
	}
	if len(want) != 0 {
		t.Errorf("no items %v", want)
	}
}

// A token bundle from NVIDIA's attestation-sdk test data. Its signing key is
// gone, so only the format, the digests and the claims can be tried.
func TestRealNRASBundle(t *testing.T) {
	data, err := os.ReadFile("testdata/nvidia-attestation-sdk/hopperClaimsv3_detached_eat.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if f := checkBinding(b); f != nil {
		t.Errorf("binding: %+v", f)
	}
	c := &checks{}
	checkDevice(c, "GPU-0", b.devices["GPU-0"].claims, &NVIDIAPolicy{})
	for _, it := range c.Items {
		if it.Status != Verified && it.Status != NotChecked {
			t.Errorf("%s: %s (%s: %s)", it.ID, it.Status, it.Reason, it.Detail)
		}
	}
	s := verifyToken(runContext{now: time.Now(), maxAge: time.Hour}, data, signing{}, nil)
	for _, it := range s.Items {
		if it.Level != "" {
			t.Errorf("%s counts as proven without a key", it.ID)
		}
	}
}
