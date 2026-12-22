// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package anomaly

import "github.com/gustcol/gpuwarden/pkg/telemetry"

// Coverage says which rules the records allowed Analyze to judge.
type Coverage struct {
	Evaluated    []string // every record the rule needs was there
	Partial      []string // the rule ran over part of the data
	NotEvaluated []string // an input of the rule is missing altogether
}

type coverState int

const (
	covNone coverState = iota
	covPartial
	covFull
)

// Assess looks only at what kinds of records are present. It cannot tell a
// source that failed from one that had nothing to say, so it takes the
// cautious reading. It follows what Analyze needs for each rule.
func Assess(recs []telemetry.Record, cfg Config) Coverage {
	if cfg.MinSamples <= 0 {
		cfg.MinSamples = DefaultConfig().MinSamples
	}
	ignored := map[string]bool{}
	for _, ns := range cfg.IgnoreNamespaces {
		ignored[ns] = true
	}
	type tick struct {
		t    int64
		node string
	}
	inv, usage, proc := map[tick]bool{}, map[tick]bool{}, map[tick]bool{}
	gpuPodNodes, usageNodes, busyNodes, procNodes := map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}
	samples := map[[2]string]map[int64]bool{} // (node, namespace) -> times with usage
	for _, r := range recs {
		k := tick{r.Time.UnixNano(), r.Node}
		switch r.Type {
		case telemetry.TypePod:
			if r.GPURequest != nil {
				inv[k] = true
				if *r.GPURequest > 0 {
					gpuPodNodes[r.Node] = true
				}
			}
		case telemetry.TypeGPUUsage:
			usage[k] = true
			usageNodes[r.Node] = true
			if val(r.FBUsedMiB) >= cfg.MinFBMiB || val(r.GPUUtilPercent) >= cfg.MinUtil {
				busyNodes[r.Node] = true
			}
			if !ignored[r.Namespace] {
				s := [2]string{r.Node, r.Namespace}
				if samples[s] == nil {
					samples[s] = map[int64]bool{}
				}
				samples[s][k.t] = true
			}
		case telemetry.TypeGPUProcess:
			proc[k] = true
			procNodes[r.Node] = true
		}
	}

	// A node with GPU pods and no usage, or with usage and no process records,
	// lost a source (DCGM down, or no hostPID).
	silentUsage, silentProc := false, false
	for n := range gpuPodNodes {
		silentUsage = silentUsage || !usageNodes[n]
	}
	for n := range busyNodes {
		silentProc = silentProc || !procNodes[n]
	}
	withInventory := func(ticks map[tick]bool, silent bool) coverState {
		n := 0
		for k := range ticks {
			if inv[k] {
				n++
			}
		}
		switch {
		case n == 0:
			return covNone
		case n < len(ticks) || silent:
			return covPartial
		}
		return covFull
	}
	usageInv := withInventory(usage, silentUsage)
	procInv := withInventory(proc, silentProc)

	baseline := covNone
	long := 0
	for _, s := range samples {
		if len(s) > cfg.MinSamples {
			long++
		}
	}
	switch {
	case long == 0:
	case long < len(samples) || silentUsage:
		baseline = covPartial
	default:
		baseline = covFull
	}
	holder := covNone
	switch {
	case len(proc) == 0:
	case silentProc:
		holder = covPartial
	default:
		holder = covFull
	}
	claims := max(usageInv, procInv)
	if claims == covFull && min(usageInv, procInv) != covFull {
		claims = covPartial
	}

	var c Coverage
	for _, r := range []struct {
		id    string
		state coverState
	}{
		{IDUsageNoRequest, usageInv}, {IDProcessNoRequest, procInv}, {IDSpike, baseline}, {IDRise, baseline},
		{IDOtherNode, usageInv}, {IDUnknownHolder, holder}, {IDUnresolvedClaims, claims},
	} {
		switch r.state {
		case covFull:
			c.Evaluated = append(c.Evaluated, r.id)
		case covPartial:
			c.Partial = append(c.Partial, r.id)
		default:
			c.NotEvaluated = append(c.NotEvaluated, r.id)
		}
	}
	return c
}
