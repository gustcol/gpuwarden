// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"testing"

	"github.com/gustcol/gpuwarden/pkg/rules"
)

// Where a GPU request raises a finding (GPW-045 quota), a quantity that is
// there but cannot be read counts as a request. Zero and an empty value do not.
func TestUnreadableGPUQuantityRaisesGPW045(t *testing.T) {
	pod := func(q string) string {
		return "apiVersion: v1\nkind: Namespace\nmetadata: {name: tenant-a}\n---\n" +
			"apiVersion: v1\nkind: Pod\nmetadata: {name: a, namespace: tenant-a}\nspec: {containers: [{name: c, resources: {limits: {nvidia.com/gpu: " + q + "}}}]}\n---\n"
	}
	for _, tt := range []struct {
		name, q string
		want    int
	}{
		{"one", `"1"`, 1},
		{"unreadable", `"lots"`, 1},
		{"negative", `"-1"`, 1},
		{"zero", `"0"`, 0},
		{"empty", `""`, 0},
		{"null", `null`, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := run(t, "GPW-045", pod(tt.q), rules.Options{}); len(got) != tt.want {
				t.Fatalf("want %d findings, got %+v", tt.want, got)
			}
		})
	}
}
