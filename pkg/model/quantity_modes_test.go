// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import (
	"math"
	"testing"
)

func TestParseQuantitySuffixes(t *testing.T) {
	cases := []struct {
		in   string
		want float64
	}{
		{"100n", 1e-7}, {"250u", 2.5e-4}, {"500m", 0.5}, {"2k", 2e3}, {"3M", 3e6}, {"4G", 4e9},
		{"5T", 5e12}, {"6P", 6e15}, {"7E", 7e18},
		{"1Ki", 1 << 10}, {"1Mi", 1 << 20}, {"1Gi", 1 << 30}, {"1Ti", 1 << 40}, {"1Pi", 1 << 50}, {"1Ei", 1 << 60},
		{"1e3", 1000}, {"2E2", 200}, {"1.5e1", 15}, {"12e-1", 1.2},
	}
	for _, c := range cases {
		got, ok := ParseQuantity(c.in)
		if !ok || math.Abs(got-c.want) > math.Abs(c.want)*1e-12 {
			t.Errorf("ParseQuantity(%q) = %v, %v; want %v", c.in, got, ok, c.want)
		}
	}
	for _, bad := range []string{"1nn", "n", "u", "1ki", "e3", "1e", "1ee3"} {
		if _, ok := ParseQuantity(bad); ok {
			t.Errorf("ParseQuantity(%q) should not parse", bad)
		}
	}
}

// Two readings of an unreadable GPU quantity: where a request suppresses a
// finding it is not a request; where a request raises one it is.
func TestUnreadableGPUQuantityBothDirections(t *testing.T) {
	c := func(v any) map[string]any {
		return map[string]any{"resources": map[string]any{"limits": map[string]any{"nvidia.com/gpu": v}}}
	}
	for _, tc := range []struct {
		v                    any
		strict, orUnreadable bool
	}{
		{"1", true, true},
		{2, true, true},
		{"0", false, false},
		{0, false, false},
		{"", false, false},
		{nil, false, false},
		{"lots", false, true},
		{"-1", false, true},
		{"1x", false, true},
		{map[string]any{"a": "b"}, false, true},
	} {
		if got := RequestsGPU(c(tc.v), nil); got != tc.strict {
			t.Errorf("RequestsGPU(%#v) = %v, want %v", tc.v, got, tc.strict)
		}
		if got := RequestsGPUOrUnreadable(c(tc.v), nil); got != tc.orUnreadable {
			t.Errorf("RequestsGPUOrUnreadable(%#v) = %v, want %v", tc.v, got, tc.orUnreadable)
		}
		if got := len(ContainerGPUResourcesOrUnreadable(c(tc.v), nil)) > 0; got != tc.orUnreadable {
			t.Errorf("ContainerGPUResourcesOrUnreadable(%#v) = %v, want %v", tc.v, got, tc.orUnreadable)
		}
	}
	if RequestsNvidiaGPU(c("lots"), nil) {
		t.Error("RequestsNvidiaGPU is the suppressing reading: unreadable is not a request")
	}
}
