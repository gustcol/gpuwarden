// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
)

// DCGM metric names. dcgm-exporter 4.9.0 renamed the two default metrics the
// agent reads and changed their units. The name alone decides the unit.
const (
	metricFBUsed       = "DCGM_FI_DEV_FB_USED"        // MiB, up to 4.8.4
	metricGPUUtil      = "DCGM_FI_DEV_GPU_UTIL"       // percent, up to 4.8.4
	metricFBUsedBytes  = "DCGM_FI_DEV_FB_USED_BYTES"  // bytes, from 4.9.0
	metricGPUUtilRatio = "DCGM_FI_DEV_GPU_UTIL_RATIO" // 0 to 1, from 4.9.0
)

// ErrNoGPUMetrics means the exporter answered but served no usable value
// under any metric name the agent reads. It is missing coverage, not an idle
// GPU.
var ErrNoGPUMetrics = errors.New("missing GPU coverage: the exporter answered but served no usable value for " +
	metricFBUsedBytes + ", " + metricGPUUtilRatio + ", " + metricFBUsed + " or " + metricGPUUtil +
	", so GPU use on this node is unknown, not zero")

// DCGMUsage is GPU usage attributed to one pod container on one GPU.
type DCGMUsage struct {
	GPU, UUID                 string
	Namespace, Pod, Container string
	FBUsedMiB, UtilPercent    *float64
}

// DCGMScrape is what one scrape of the exporter held.
type DCGMScrape struct {
	Usage []DCGMUsage
	// Unattributed counts usable samples without a pod label.
	Unattributed int
	// Invalid counts samples under a known name whose value cannot be used.
	Invalid int
	// HasFB and HasUtil say whether any GPU had a usable value for memory and
	// for utilization, attributed to a pod or not.
	HasFB, HasUtil bool
}

// FetchDCGM scrapes the DCGM exporter and returns usage by pod. Samples with
// no pod label (idle GPUs, or GPUs the exporter cannot attribute) are counted
// and left out. Prometheus relabeling often renames the labels to
// exported_pod, exported_namespace and exported_container; both spellings are
// read. A scrape with no usable GPU value returns ErrNoGPUMetrics.
func FetchDCGM(ctx context.Context, c *http.Client, url string) (DCGMScrape, error) {
	var none DCGMScrape
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return none, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return none, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return none, fmt.Errorf("dcgm exporter returned %s", resp.Status)
	}
	samples, _, err := ParseExposition(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return none, err
	}
	sc := UsageFromSamples(samples)
	if !sc.HasFB && !sc.HasUtil {
		return sc, ErrNoGPUMetrics
	}
	return sc, nil
}

// dcgmValue converts a sample to MiB (memory) or percent (utilization).
// known is false for a metric the agent does not read. ok is false when the
// value cannot be used.
//
// The old names are passed through as they always were. Under the new names a
// negative value is unusable. A ratio above 1 is real: from 4.9.0 the exporter
// adds up the processes of a pod under DCGM_FI_DEV_GPU_UTIL_RATIO. One GPU
// cannot be more than fully busy, so it becomes 100.
func dcgmValue(name string, v float64) (out float64, isFB, known, ok bool) {
	switch name {
	case metricFBUsed, metricFBUsedBytes:
		isFB = true
	case metricGPUUtil, metricGPUUtilRatio:
	default:
		return 0, false, false, false
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, isFB, true, false
	}
	if name == metricFBUsed || name == metricGPUUtil {
		return v, isFB, true, true
	}
	if v < 0 {
		return 0, isFB, true, false
	}
	if isFB {
		return v / (1 << 20), true, true, true
	}
	// Rounded so that 0.07 reads as 7 and not 7.000000000000001.
	return math.Round(math.Min(v, 1)*1e8) / 1e6, false, true, true
}

// UsageFromSamples joins the memory and utilization samples by pod, container
// and GPU. When a GPU has a metric under both its old and its new name, the
// new one wins. The old one counts only if the new one is unusable.
func UsageFromSamples(samples []Sample) DCGMScrape {
	type key struct{ gpu, ns, pod, ctr string }
	type entry struct {
		u                 DCGMUsage
		newFB, newUtilPct bool // the value came from a new name
	}
	m := map[key]*entry{}
	var sc DCGMScrape
	for _, s := range samples {
		v, isFB, known, ok := dcgmValue(s.Name, s.Value)
		if !known {
			continue
		}
		if !ok {
			sc.Invalid++
			continue
		}
		if isFB {
			sc.HasFB = true
		} else {
			sc.HasUtil = true
		}
		ns := firstLabel(s.Labels, "namespace", "exported_namespace")
		pod := firstLabel(s.Labels, "pod", "exported_pod")
		ctr := firstLabel(s.Labels, "container", "exported_container")
		if pod == "" || ns == "" {
			sc.Unattributed++
			continue
		}
		k := key{s.Labels["gpu"], ns, pod, ctr}
		e := m[k]
		if e == nil {
			e = &entry{u: DCGMUsage{GPU: k.gpu, UUID: s.Labels["UUID"], Namespace: ns, Pod: pod, Container: ctr}}
			m[k] = e
		}
		isNew := s.Name == metricFBUsedBytes || s.Name == metricGPUUtilRatio
		dst, fromNew := &e.u.UtilPercent, &e.newUtilPct
		if isFB {
			dst, fromNew = &e.u.FBUsedMiB, &e.newFB
		}
		if *fromNew && !isNew {
			continue
		}
		*dst, *fromNew = &v, isNew
	}
	out := make([]DCGMUsage, 0, len(m))
	for _, e := range m {
		out = append(out, e.u)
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
	sc.Usage = out
	return sc
}

func firstLabel(l map[string]string, names ...string) string {
	for _, n := range names {
		if v := l[n]; v != "" {
			return v
		}
	}
	return ""
}
