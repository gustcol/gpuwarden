// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import "testing"

// Not every cluster serves resource.k8s.io: a missing API is silent, so the
// rules that read claims are complete there. A refused list is not.
func TestMissingDRAAPIIsSilent(t *testing.T) {
	kinds := map[string]string{
		"deviceclasses": "DeviceClass", "resourceslices": "ResourceSlice",
		"resourceclaims": "ResourceClaim", "resourceclaimtemplates": "ResourceClaimTemplate",
	}
	missing, refused := map[string]string{}, map[string]string{}
	for r := range kinds {
		missing[r+".resource.k8s.io"] = `ERR:error: the server doesn't have a resource type "` + r + `"`
		refused[r+".resource.k8s.io"] = `ERR:Error from server (Forbidden): ` + r + ` is forbidden`
	}
	res, warn, err := live(t, &fakeCluster{answers: missing}, "")
	if err != nil || warn != "" {
		t.Fatalf("absent API: err=%v warn=%q", err, warn)
	}
	for _, kind := range kinds {
		if res.NotCollected[kind] {
			t.Errorf("%s must not be not-collected when its API is absent", kind)
		}
	}
	res, _, err = live(t, &fakeCluster{answers: refused}, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range kinds {
		if !res.NotCollected[kind] {
			t.Errorf("%s refused must be not-collected", kind)
		}
	}
}
