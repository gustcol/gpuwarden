// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"sort"
)

// DCGM metric names. dcgm-exporter 4.9.0 renamed the two default metrics the
// agent reads and changed their units. The name alone decides the unit.
const (
	metricFBUsed       = "DCGM_FI_DEV_FB_USED"        // MiB, up to 4.8.4
	metricGPUUtil      = "DCGM_FI_DEV_GPU_UTIL"       // percent, up to 4.8.4
	metricFBUsedBytes  = "DCGM_FI_DEV_FB_USED_BYTES"  // bytes, from 4.9.0
	metricGPUUtilRatio = "DCGM_FI_DEV_GPU_UTIL_RATIO" // 0 to 1, from 4.9.0
	// The last Xid code, 4.9.0 renamed it too.
	metricXid    = "DCGM_FI_DEV_XID_ERRORS" // up to 4.8.4
	metricXidNew = "DCGM_FI_DEV_XID_ERROR"  // from 4.9.0
)

// maxXid bounds a code. Real ones have three digits, and DCGM's markers for a
// missing value are far above.
const maxXid = 1 << 20

// DCGMXid is the last Xid code of a GPU or MIG instance. Namespace and Pod are
// empty when the exporter labels it with no pod.
type DCGMXid struct {
	GPU, Instance, UUID string
	ComputeInstance     string
	Namespace, Pod      string
	Code                int
}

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
	// MIG is set when a sample of the GPU was one of a MIG instance.
	MIG bool
	// ZeroUnknown says that the exporter gave 0 where it did not measure the
	// pod, and that the value was left out. See dropUnmeasured.
	ZeroUnknown bool
}

// DCGMScrape is what one scrape of the exporter held.
type DCGMScrape struct {
	Usage []DCGMUsage
	// Unattributed counts usable samples without a pod label.
	Unattributed int
	// Malformed counts lines of the scrape that could not be parsed.
	Malformed int
	// Unowned is the usage of the GPUs that no sample labels with a pod, one
	// entry for each GPU. The agent writes it only on a Slurm node. Job
	// labels of the exporter, such as hpc_job, are not read.
	Unowned []DCGMUsage
	// Invalid counts samples under a known name whose value cannot be used.
	Invalid int
	// HasFB and HasUtil say whether any GPU had a usable value for memory and
	// for utilization, attributed to a pod or not.
	HasFB, HasUtil bool
	// Xids are the fault codes, one per GPU, instance and pod. They are there
	// also when the scrape holds no usage.
	Xids []DCGMXid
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
	samples, malformed, err := ParseExposition(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return none, err
	}
	sc := UsageFromSamples(samples)
	sc.Malformed = malformed
	if !sc.HasFB && !sc.HasUtil {
		return sc, ErrNoGPUMetrics
	}
	return sc, nil
}

// dcgmValue converts a sample to MiB (memory) or percent (utilization).
// known is false for a metric the agent does not read. ok is false when the
// value cannot be used.
//
// The exporter adds up the processes of a pod under both utilization names, so
// a value above fully busy is real. One GPU cannot be more than that, so it
// becomes 100. Apart from this, the old names are passed through as served,
// but a negative utilization is unusable under either name, and so is negative
// memory under the new one.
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
	switch name {
	case metricFBUsed:
		return v, true, true, true
	case metricGPUUtil:
		if v < 0 {
			return 0, false, true, false
		}
		return math.Min(v, 100), false, true, true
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

// dcgmSlot is the usage of one GPU, or one MIG instance of it, by one pod
// container.
type dcgmSlot struct {
	u                 DCGMUsage
	instance          string // GPU_I_ID, "" for a whole GPU
	newFB, newUtilPct bool   // the value came from a new name
	fbDropped         bool   // see dropUnmeasured
}

// gpuLoad is what the samples without a pod label say about one GPU or MIG
// instance.
type gpuLoad struct{ util, fb bool }

// dropUnmeasured removes zeros that are no measurement: the exporter wrote
// load for the GPU on a line without a pod, and 0 for every pod it named on
// that GPU. dcgm-exporter does that on a shared GPU with
// KUBERNETES_VIRTUAL_GPUS=true, with and without hostPID, seen with 4.9.0
// (image 4.7.0-4.9.0), time slicing and MPS on one A100: it named both pods
// with utilization 0 and memory 0, and the busy GPU's values stood on a third
// line without a pod. With time slicing each pod got its own values only with
// DCGM_EXPORTER_KUBERNETES_ENABLE_POD_UID=true, hostPID and the right to list
// pods as well. An idle pod's 0 then stays, as another pod shows the load.
// Each metric is judged by itself.
func dropUnmeasured(slots []*dcgmSlot, load map[[2]string]gpuLoad) {
	type gpu = [2]string // GPU and GPU_I_ID
	utilSeen, fbSeen := map[gpu]bool{}, map[gpu]bool{}
	for _, s := range slots {
		k := gpu{s.u.GPU, s.instance}
		utilSeen[k] = utilSeen[k] || s.u.UtilPercent != nil && *s.u.UtilPercent > 0
		fbSeen[k] = fbSeen[k] || s.u.FBUsedMiB != nil && *s.u.FBUsedMiB > 0
	}
	for _, s := range slots {
		k := gpu{s.u.GPU, s.instance}
		if load[k].util && !utilSeen[k] && s.u.UtilPercent != nil {
			s.u.UtilPercent, s.u.ZeroUnknown = nil, true
		}
		if load[k].fb && !fbSeen[k] && s.u.FBUsedMiB != nil {
			s.u.FBUsedMiB, s.u.ZeroUnknown, s.fbDropped = nil, true, true
		}
	}
}

// mergeInstances makes one usage per pod, container and GPU. Memory is the sum
// over the MIG instances. A row without GPU_I_ID counts for memory only when
// no instance has a value, so the whole GPU is not added to its parts.
// Utilization is that of the busiest row: instances differ in size, so their
// percentages cannot be added or averaged.
func mergeInstances(slots []*dcgmSlot) []DCGMUsage {
	type key struct{ gpu, ns, pod, ctr string }
	type total struct {
		u            DCGMUsage
		whole, parts *float64 // memory without and with GPU_I_ID
		fbDropped    bool     // a part is missing, so there is no sum
	}
	m := map[key]*total{}
	for _, s := range slots {
		k := key{s.u.GPU, s.u.Namespace, s.u.Pod, s.u.Container}
		t := m[k]
		if t == nil {
			t = &total{u: s.u}
			t.u.FBUsedMiB, t.u.UtilPercent = nil, nil
			m[k] = t
		}
		t.u.ZeroUnknown = t.u.ZeroUnknown || s.u.ZeroUnknown
		t.fbDropped = t.fbDropped || s.fbDropped
		if v := s.u.UtilPercent; v != nil && (t.u.UtilPercent == nil || *v > *t.u.UtilPercent) {
			t.u.UtilPercent = v
		}
		switch v := s.u.FBUsedMiB; {
		case v == nil:
		case s.instance == "":
			t.whole = v
		case t.parts == nil:
			sum := *v
			t.parts = &sum
		default:
			*t.parts += *v
		}
	}
	out := make([]DCGMUsage, 0, len(m))
	for _, t := range m {
		t.u.FBUsedMiB = t.whole
		if t.parts != nil {
			t.u.FBUsedMiB = t.parts
		}
		if t.fbDropped {
			t.u.FBUsedMiB = nil
		}
		out = append(out, t.u)
	}
	return out
}

// UsageFromSamples joins the memory and utilization samples by pod, container
// and GPU. When a GPU or MIG instance has a metric under both its old and its
// new name, the new one wins. The old one counts only if the new one is
// unusable. See mergeInstances for MIG.
func UsageFromSamples(samples []Sample) DCGMScrape {
	// Rows that differ only in other labels, such as vgpu, share a slot and
	// are not added up.
	type key struct{ gpu, instance, ns, pod, ctr string }
	m := map[key]*dcgmSlot{}
	var slots []*dcgmSlot // in the order first seen
	var bare []*dcgmSlot  // those without a pod
	named, mig := map[string]bool{}, map[string]bool{}
	var sc DCGMScrape
	xids := xidSamples{}
	load := map[[2]string]gpuLoad{}
	for _, s := range samples {
		if s.Name == metricXid || s.Name == metricXidNew {
			if !xids.add(s) {
				sc.Invalid++
			}
			continue
		}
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
		gpu := s.Labels["gpu"]
		mig[gpu] = mig[gpu] || s.Labels["GPU_I_ID"] != ""
		noPod := pod == "" || ns == ""
		if noPod {
			sc.Unattributed++
			g := [2]string{s.Labels["gpu"], s.Labels["GPU_I_ID"]}
			l := load[g]
			if isFB {
				l.fb = l.fb || v > 0
			} else {
				l.util = l.util || v > 0
			}
			load[g] = l
			if gpu == "" {
				continue
			}
			ns, pod, ctr = "", "", ""
		} else {
			named[gpu] = true
		}
		k := key{gpu, s.Labels["GPU_I_ID"], ns, pod, ctr}
		e := m[k]
		if e == nil {
			e = &dcgmSlot{instance: k.instance, u: DCGMUsage{GPU: k.gpu, UUID: s.Labels["UUID"], Namespace: ns, Pod: pod, Container: ctr}}
			m[k] = e
			if noPod {
				bare = append(bare, e)
			} else {
				slots = append(slots, e)
			}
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
	dropUnmeasured(slots, load)
	out := mergeInstances(slots)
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
	for _, u := range mergeInstances(bare) {
		if !named[u.GPU] {
			u.MIG = mig[u.GPU]
			sc.Unowned = append(sc.Unowned, u)
		}
	}
	slices.SortFunc(sc.Unowned, func(a, b DCGMUsage) int { return cmp.Compare(a.GPU, b.GPU) })
	sc.Xids = xids.list()
	return sc
}

type xidKey struct{ gpu, instance, compute, ns, pod string }

type xidValue struct {
	x     DCGMXid
	isNew bool // from the new name
}

// xidSamples holds one value per GPU, instance, compute instance and pod. Rows that differ only
// in the container or the vGPU are the same fault.
type xidSamples map[xidKey]xidValue

// add reports whether the value can be used.
func (m xidSamples) add(s Sample) bool {
	// NaN fails the first test.
	if !(s.Value >= 0 && s.Value <= maxXid) || s.Value != math.Trunc(s.Value) {
		return false
	}
	ns := firstLabel(s.Labels, "namespace", "exported_namespace")
	pod := firstLabel(s.Labels, "pod", "exported_pod")
	if pod == "" || ns == "" {
		ns, pod = "", ""
	}
	k := xidKey{s.Labels["gpu"], s.Labels["GPU_I_ID"], s.Labels["GPU_CI_ID"], ns, pod}
	isNew := s.Name == metricXidNew
	if old, ok := m[k]; ok && old.isNew && !isNew {
		return true
	}
	m[k] = xidValue{DCGMXid{GPU: k.gpu, Instance: k.instance, ComputeInstance: k.compute, UUID: s.Labels["UUID"], Namespace: ns, Pod: pod, Code: int(s.Value)}, isNew}
	return true
}

func (m xidSamples) list() []DCGMXid {
	var out []DCGMXid
	for _, v := range m {
		out = append(out, v.x)
	}
	slices.SortFunc(out, func(a, b DCGMXid) int {
		return cmp.Or(cmp.Compare(a.GPU, b.GPU), cmp.Compare(a.Instance, b.Instance), cmp.Compare(a.ComputeInstance, b.ComputeInstance), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Pod, b.Pod))
	})
	return out
}

func firstLabel(l map[string]string, names ...string) string {
	for _, n := range names {
		if v := l[n]; v != "" {
			return v
		}
	}
	return ""
}
