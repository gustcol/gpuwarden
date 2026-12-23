// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

// A quoted boolean would read as "not set" and switch the confidential rules off.
func TestMalformedSandboxSettings(t *testing.T) {
	for _, spec := range []map[string]any{
		{"sandboxWorkloads": "kata"},
		{"sandboxWorkloads": map[string]any{"enabled": "true"}},
		{"ccManager": map[string]any{"enabled": "true"}},
	} {
		r := Resource{"apiVersion": "nvidia.com/v1", "kind": "ClusterPolicy", "spec": spec}
		if Malformed(r) == "" {
			t.Errorf("%v is accepted", spec)
		}
	}
}
