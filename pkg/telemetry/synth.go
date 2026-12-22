// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"fmt"
	"math/rand"
	"time"
)

// Injection kinds for SynthOptions.Inject.
const (
	// InjectUsageNoRequest: the tenant's pod that requests no GPU shows GPU memory and utilization.
	InjectUsageNoRequest = "usage-no-request"
	// InjectProcessNoRequest: a process in the tenant's no-GPU pod holds /dev/nvidia0 open.
	InjectProcessNoRequest = "process-no-request"
	// InjectSpike: the tenant's GPU memory and utilization jump well above its baseline.
	InjectSpike = "spike"
	// InjectOtherNode: the tenant shows GPU usage on a node where it has no pod.
	InjectOtherNode = "other-node"
)

// Injection places one anomaly into synthetic telemetry.
type Injection struct {
	Kind      string
	Tenant    int    // index into the tenants, 0-based
	Tick      int    // first tick of the anomaly
	Duration  int    // ticks, default 3
	Namespace string // filled in by Synthetic, for tests
}

// SynthOptions describes a synthetic cluster. Zero values give a small
// default: 3 tenants on 3 nodes, one day at one sample a minute.
type SynthOptions struct {
	Seed     int64
	Start    time.Time
	Interval time.Duration
	Ticks    int
	Tenants  int
	Nodes    int
	Inject   []Injection
}

// Synthetic returns deterministic telemetry for a cluster where every tenant
// runs one GPU pod (on its own node, round robin) with steady usage plus noise
// and one CPU-only pod that never touches the GPU. Injections add anomalies.
// It is meant for tests and for trying the anomaly model; real GPU workloads
// are burstier than this, so a clean synthetic day says little about the false
// positive rate on a real cluster.
func Synthetic(o SynthOptions) []Record {
	if o.Interval == 0 {
		o.Interval = time.Minute
	}
	if o.Ticks == 0 {
		o.Ticks = 1440
	}
	if o.Tenants == 0 {
		o.Tenants = 3
	}
	if o.Nodes == 0 {
		o.Nodes = 3
	}
	if o.Start.IsZero() {
		o.Start = time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	}
	rng := rand.New(rand.NewSource(o.Seed))
	var out []Record
	for t := 0; t < o.Ticks; t++ {
		ts := o.Start.Add(time.Duration(t) * o.Interval)
		for n := 0; n < o.Nodes; n++ {
			node := fmt.Sprintf("gpu-node-%d", n)
			base := Record{SchemaVersion: SchemaVersion, Time: ts, Node: node}
			for ti := 0; ti < o.Tenants; ti++ {
				ns := fmt.Sprintf("tenant-%d", ti)
				if ti%o.Nodes != n {
					continue
				}
				gpuPod, cpuPod := fmt.Sprintf("train-%d", ti), fmt.Sprintf("web-%d", ti)
				out = append(out, podRec(base, ns, gpuPod, 1), podRec(base, ns, cpuPod, 0))

				fb := 20000 + 300*rng.NormFloat64()
				util := 40 + 3*rng.NormFloat64()
				for _, in := range o.Inject {
					if in.Kind == InjectSpike && in.Tenant == ti && active(in, t) {
						fb *= 4
						util = 100
					}
				}
				out = append(out, usageRec(base, ns, gpuPod, "0", fb, util))

				for _, in := range o.Inject {
					if in.Tenant != ti || !active(in, t) {
						continue
					}
					switch in.Kind {
					case InjectUsageNoRequest:
						out = append(out, usageRec(base, ns, cpuPod, "1", 4096, 30))
					case InjectProcessNoRequest:
						r := base
						r.Type, r.Source = TypeGPUProcess, SourceProc
						r.Namespace, r.Pod = ns, cpuPod
						r.PID, r.Devices = ip(4242), []string{"/dev/nvidia0", "/dev/nvidiactl"}
						out = append(out, r)
					}
				}
			}
			// A tenant shows up on a node that is not its own.
			for _, in := range o.Inject {
				if in.Kind != InjectOtherNode || !active(in, t) {
					continue
				}
				if (in.Tenant+1)%o.Nodes == n {
					ns := fmt.Sprintf("tenant-%d", in.Tenant)
					out = append(out, usageRec(base, ns, "stowaway", "1", 8192, 50))
				}
			}
		}
	}
	return out
}

func active(in Injection, tick int) bool {
	d := in.Duration
	if d == 0 {
		d = 3
	}
	return tick >= in.Tick && tick < in.Tick+d
}

func podRec(base Record, ns, pod string, gpus int) Record {
	r := base
	r.Type, r.Source = TypePod, SourceKube
	r.Namespace, r.Pod, r.PodUID = ns, pod, "uid-"+ns+"-"+pod
	r.GPURequest = ip(gpus)
	return r
}

func usageRec(base Record, ns, pod, gpu string, fb, util float64) Record {
	r := base
	r.Type, r.Source = TypeGPUUsage, SourceDCGM
	r.Namespace, r.Pod, r.Container = ns, pod, "main"
	r.GPU = gpu
	if fb < 0 {
		fb = 0
	}
	if util < 0 {
		util = 0
	}
	if util > 100 {
		util = 100
	}
	r.FBUsedMiB, r.GPUUtilPercent = fp(fb), fp(util)
	return r
}
