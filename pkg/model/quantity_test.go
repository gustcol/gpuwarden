// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "testing"

func TestParseQuantity(t *testing.T) {
	cases := []struct {
		in   any
		want float64
		ok   bool
	}{
		{"1", 1, true}, {"0", 0, true}, {" 2 ", 2, true}, {"500m", 0.5, true}, {"1k", 1000, true},
		{"2Gi", 2 << 30, true}, {"1e3", 1000, true}, {"1.5", 1.5, true},
		{1, 1, true}, {int64(3), 3, true}, {uint64(4), 4, true}, {2.0, 2, true}, {0, 0, true},
		{"-1", 0, false}, {-1, 0, false}, {"", 0, false}, {"lots", 0, false}, {"1x", 0, false},
		{"NaN", 0, false}, {"Inf", 0, false}, {"m", 0, false}, {nil, 0, false}, {true, 0, false},
	}
	for _, c := range cases {
		got, ok := ParseQuantity(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("ParseQuantity(%#v) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	if QuantityPositive("0") || !QuantityPositive("500m") || QuantityPositive("x") {
		t.Error("QuantityPositive")
	}
	if n, ok := QuantityInt("500m"); !ok || n != 1 {
		t.Errorf("a fraction rounds up: %d %v", n, ok)
	}
	if n, ok := QuantityInt("4"); !ok || n != 4 {
		t.Errorf("QuantityInt: %d %v", n, ok)
	}
}

func TestIsGPUResource(t *testing.T) {
	extra := map[string]bool{"example.com/renamed-gpu": true}
	for _, k := range []string{"nvidia.com/gpu", "nvidia.com/gpu.shared", "nvidia.com/gpu.whatever", "nvidia.com/mig-1g.5gb",
		"amd.com/gpu", "gpu.intel.com/i915", "example.com/renamed-gpu"} {
		if !IsGPUResource(k, extra) {
			t.Errorf("%s should be a GPU resource", k)
		}
	}
	for _, k := range []string{"nvidia.com/hostdev", "nvidia.com/rdma_shared_device_a", "nvidia.com/sriov_netdevice",
		"nvidia.com/gpus", "nvidia.com/", "cpu", "example.com/other"} {
		if IsGPUResource(k, extra) {
			t.Errorf("%s is not a GPU resource", k)
		}
	}
}

func TestRequestsGPUNeedsAPositiveQuantity(t *testing.T) {
	c := func(section, key string, v any) map[string]any {
		return map[string]any{"resources": map[string]any{section: map[string]any{key: v}}}
	}
	for _, tc := range []struct {
		c    map[string]any
		want bool
	}{
		{c("limits", "nvidia.com/gpu", "1"), true},
		{c("requests", "nvidia.com/gpu", 2), true},
		{c("limits", "nvidia.com/gpu", "0"), false},
		{c("limits", "nvidia.com/gpu", "-2"), false},
		{c("limits", "nvidia.com/gpu", "x"), false},
		{c("limits", "nvidia.com/gpu", ""), false},
		{c("limits", "nvidia.com/hostdev", "1"), false},
		{map[string]any{}, false},
	} {
		if got := RequestsGPU(tc.c, nil); got != tc.want {
			t.Errorf("RequestsGPU(%v) = %v", tc.c, got)
		}
	}
	if RequestsNvidiaGPU(c("limits", "amd.com/gpu", "1"), nil) {
		t.Error("AMD is not an NVIDIA GPU")
	}
}

func TestConfiguredDRADrivers(t *testing.T) {
	if IsGPUDRADriver("gpu.example.com") || !IsGPUDRADriver("gpu.example.com", "gpu.example.com") || !IsGPUDRADriver("gpu.nvidia.com", "x") {
		t.Error("IsGPUDRADriver")
	}
	slice := Resource{"kind": "ResourceSlice", "spec": map[string]any{
		"driver": "gpu.example.com", "nodeName": "n1", "devices": []any{map[string]any{}, map[string]any{}}}}
	if x := NewDRAIndex([]Resource{slice}); x.GPUNode("n1") {
		t.Error("unknown driver is not a GPU driver")
	}
	x := NewDRAIndexDrivers([]Resource{slice}, []string{"gpu.example.com"})
	if !x.GPUNode("n1") || x.GPUDevices("n1") != 2 {
		t.Errorf("configured driver: node=%v devices=%d", x.GPUNode("n1"), x.GPUDevices("n1"))
	}
}
