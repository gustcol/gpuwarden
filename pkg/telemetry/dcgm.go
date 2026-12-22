// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
)

const (
	metricFBUsed  = "DCGM_FI_DEV_FB_USED"
	metricGPUUtil = "DCGM_FI_DEV_GPU_UTIL"
)

// DCGMUsage is GPU usage attributed to one pod container on one GPU.
type DCGMUsage struct {
	GPU, UUID                 string
	Namespace, Pod, Container string
	FBUsedMiB, UtilPercent    *float64
}

// FetchDCGM scrapes the DCGM exporter and returns usage by pod. Samples with
// no pod label (idle GPUs, or GPUs the exporter cannot attribute) are counted
// in unattributed and left out. Prometheus relabeling often renames the labels
// to exported_pod, exported_namespace and exported_container; both spellings
// are read.
func FetchDCGM(ctx context.Context, c *http.Client, url string) (out []DCGMUsage, unattributed int, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("dcgm exporter returned %s", resp.Status)
	}
	samples, _, err := ParseExposition(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, 0, err
	}
	out, unattributed = UsageFromSamples(samples)
	return out, unattributed, nil
}

// UsageFromSamples joins the FB_USED and GPU_UTIL samples by pod, container and GPU.
func UsageFromSamples(samples []Sample) ([]DCGMUsage, int) {
	type key struct{ gpu, ns, pod, ctr string }
	m := map[key]*DCGMUsage{}
	unattributed := 0
	for _, s := range samples {
		if s.Name != metricFBUsed && s.Name != metricGPUUtil {
			continue
		}
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		ns := firstLabel(s.Labels, "namespace", "exported_namespace")
		pod := firstLabel(s.Labels, "pod", "exported_pod")
		ctr := firstLabel(s.Labels, "container", "exported_container")
		if pod == "" || ns == "" {
			unattributed++
			continue
		}
		k := key{s.Labels["gpu"], ns, pod, ctr}
		u := m[k]
		if u == nil {
			u = &DCGMUsage{GPU: k.gpu, UUID: s.Labels["UUID"], Namespace: ns, Pod: pod, Container: ctr}
			m[k] = u
		}
		v := s.Value
		if s.Name == metricFBUsed {
			u.FBUsedMiB = &v
		} else {
			u.UtilPercent = &v
		}
	}
	out := make([]DCGMUsage, 0, len(m))
	for _, u := range m {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.Pod != b.Pod {
			return a.Pod < b.Pod
		}
		if a.Container != b.Container {
			return a.Container < b.Container
		}
		return a.GPU < b.GPU
	})
	return out, unattributed
}

func firstLabel(l map[string]string, names ...string) string {
	for _, n := range names {
		if v := l[n]; v != "" {
			return v
		}
	}
	return ""
}
