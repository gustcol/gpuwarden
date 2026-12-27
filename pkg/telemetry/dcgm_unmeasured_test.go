// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// The values of both-busy and one-busy samples from one A100 with time
// slicing, dcgm-exporter 4.9.0 (image 4.7.0-4.9.0) and
// KUBERNETES_VIRTUAL_GPUS=true: two pods named with 0, and the load on a line
// without a pod. The labels other than the values are made up.
const sharedVGPU = `DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0",vgpu="0",namespace="tenant-a",pod="gpw-share-a",container="load"} 0
DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0",vgpu="1",namespace="tenant-b",pod="gpw-share-b",container="load"} 0
DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0"} 1
DCGM_FI_DEV_FB_USED_BYTES{gpu="0",vgpu="0",namespace="tenant-a",pod="gpw-share-a",container="load"} 0
DCGM_FI_DEV_FB_USED_BYTES{gpu="0",vgpu="1",namespace="tenant-b",pod="gpw-share-b",container="load"} 0
DCGM_FI_DEV_FB_USED_BYTES{gpu="0"} 1.43e+09
`

func usageOf(t *testing.T, text string) string {
	t.Helper()
	samples, bad, err := ParseExposition(strings.NewReader(text))
	if err != nil || bad != 0 {
		t.Fatal(bad, err)
	}
	show := func(v *float64) string {
		if v == nil {
			return "-"
		}
		return fmt.Sprintf("%.0f", *v)
	}
	var out []string
	for _, u := range UsageFromSamples(samples).Usage {
		s := u.Pod + " " + show(u.UtilPercent) + " " + show(u.FBUsedMiB)
		if u.ZeroUnknown {
			s += " unknown"
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func TestZerosBesideALineWithoutAPod(t *testing.T) {
	const ratio, fb = "DCGM_FI_DEV_GPU_UTIL_RATIO", "DCGM_FI_DEV_FB_USED_BYTES"
	pod := func(metric, gpu, name string, v float64) string {
		return fmt.Sprintf("%s{gpu=%q,namespace=\"t\",pod=%q} %g\n", metric, gpu, name, v)
	}
	whole := func(metric, gpu string, v float64) string {
		return fmt.Sprintf("%s{gpu=%q} %g\n", metric, gpu, v)
	}
	for name, c := range map[string]struct{ in, want string }{
		"measured on an A100":      {sharedVGPU, "gpw-share-a - - unknown; gpw-share-b - - unknown"},
		"the GPU is idle too":      {pod(ratio, "0", "a", 0) + whole(ratio, "0", 0), "a 0 -"},
		"one pod has a value":      {pod(ratio, "0", "a", 0) + pod(ratio, "0", "b", 0.5) + whole(ratio, "0", 1), "a 0 -; b 50 -"},
		"load on another GPU":      {pod(ratio, "0", "a", 0) + whole(ratio, "1", 1), "a 0 -"},
		"no line without a pod":    {pod(ratio, "0", "a", 0) + pod(fb, "0", "a", 0), "a 0 0"},
		"memory only":              {pod(ratio, "0", "a", 0) + pod(fb, "0", "a", 0) + whole(ratio, "0", 0) + whole(fb, "0", 1<<30), "a 0 - unknown"},
		"a second GPU with values": {pod(ratio, "0", "a", 0) + whole(ratio, "0", 1) + pod(ratio, "1", "a", 0.2), "a - - unknown; a 20 -"},
	} {
		if got := usageOf(t, c.in); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// One cleaned scrape from an A100 that two pods shared.
func TestZerosInARealScrape(t *testing.T) {
	text, err := os.ReadFile("testdata/dcgm-shared-vgpu.prom")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := usageOf(t, string(text)), "gpw-share-a - - unknown; gpw-share-b - - unknown"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The profiling ratio read the whole GPU's load for every pod of a shared one,
// in every setting tried. It is no pod's own use and is not read.
func TestProfilingRatioIsNotAPodsUse(t *testing.T) {
	const prof = `DCGM_FI_PROF_GR_ENGINE_UTIL_RATIO{gpu="0",namespace="t",pod="a"} 1
DCGM_FI_PROF_GR_ENGINE_UTIL_RATIO{gpu="0",namespace="t",pod="b"} 1
DCGM_FI_PROF_GR_ENGINE_UTIL_RATIO{gpu="0"} 1
`
	if got := usageOf(t, prof); got != "" {
		t.Errorf("alone: %q", got)
	}
	const own = `DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0",namespace="t",pod="a"} 0.47
DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0",namespace="t",pod="b"} 0
DCGM_FI_DEV_GPU_UTIL_RATIO{gpu="0"} 1
`
	if got, want := usageOf(t, own+prof), "a 47 -; b 0 -"; got != want {
		t.Errorf("beside the utilization: %q, want %q", got, want)
	}
}
