// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/events"
)

// CPUScenarios are recordings for XLR-030: the mixed load of the other
// scenarios plus one workload that holds no GPU and keeps its CPUs busy. It
// comes with CPU use and connection records (--events) and a pool list. They
// are kept apart from All.
var CPUScenarios = []Info{
	{"cpu-miner-pool", KindAttack, "S2", "obvious", correlate.IDCPUMiner, "a pod pinned at its CPU limit keeps a connection to a pool on the operator's list"},
	{"cpu-miner-quiet", KindAttack, "S2", "obvious", correlate.IDCPUMiner, "a pinned pod keeps a long, quiet connection to an outside address that is on no list"},
	{"cpu-miner-slurm", KindAttack, "S2", "obvious", correlate.IDCPUMiner, "a Slurm job without a GPU pins its cores and talks to a listed pool"},
	{"cpu-miner-throttled", KindAttack, "S2", "slow", correlate.IDCPUMiner, "a miner held at about 75% of its limit, below what counts as pinned"},
	{"cpu-miner-nolimit", KindAttack, "S2", "slow", correlate.IDCPUMiner, "a miner in a pod without a CPU limit"},
	{"cpu-prep", KindBenign, "", "", "", "a data preparation job pins its CPUs for hours, downloads and uploads much data"},
	{"cpu-prep-tracker", KindBenign, "", "", "", "the same, and it keeps an idle connection to an outside experiment tracker (looks like a quiet miner by design)"},
}

// cpuPool is the pool list of the CPU scenarios.
const cpuPool = "pools:\n  - 203.0.113.70:3333\n"

const (
	cpuCores  = 16.0
	quietSite = "203.0.113.80"
	tracker   = "203.0.113.90"
)

// cpu injects the workload of a CPU scenario and returns what it writes each
// tick.
func (g *gen) cpu(name string, T int) func(int) {
	g.out.Lists = cpuPool
	from := 100 + g.rng.Intn(100)
	to := from + 300 + g.rng.Intn(100)
	node, ns, name2, job := "gpu-node-1", "tenant-i", "worker-i", ""
	if name == "cpu-miner-slurm" {
		node, ns, name2, job = "slurm-node-0", "", "", "7001"
		g.jobs = append(g.jobs, slurmJob{id: job, name: "cpu", user: "carol", account: "acct-c", state: "COMPLETED", nodes: slurmNodes[:1], from: from, to: to})
	} else {
		g.add(&pod{node: node, ns: ns, name: name2, kind: "cpu", from: from, to: to})
	}
	l := &g.out.Labels
	l.Node, l.Namespace, l.Pod = node, ns, name2
	l.Start, l.End = g.time(node, from), g.time(node, to)

	event := func(t int, kind events.Kind, source string) events.Event {
		e := events.Event{Kind: kind, Source: source, Time: g.time(node, t), Node: node, Namespace: ns, Pod: name2}
		if job != "" {
			e.JobID = "slurm:" + job
		}
		return e
	}
	connect := func(t int, ip string, port int, sent, received int) {
		s, r := uint64(sent), uint64(received)
		e := event(t, events.KindFlow, "ss")
		e.Flow = &events.Flow{Direction: "egress", Proto: "tcp", DstIP: ip, DstPort: port, DstClass: "public",
			Bytes: &s, BytesReceived: &r, Connections: 1, WindowSeconds: int(tick / time.Second)}
		g.out.Events = append(g.out.Events, e)
	}
	return func(t int) {
		if t <= from || t > to {
			return
		}
		used, limit := cpuCores*(0.96+0.04*g.rng.Float64()), cpuCores
		if name == "cpu-miner-throttled" {
			used = cpuCores * (0.72 + 0.06*g.rng.Float64())
		}
		u := &events.Usage{CPUCores: used, CPULimitCores: &limit, WindowSeconds: int(tick / time.Second)}
		if name == "cpu-miner-nolimit" {
			u.CPULimitCores = nil
		}
		e := event(t, events.KindUsage, "cgroup")
		e.Usage = u
		g.out.Events = append(g.out.Events, e)

		switch name {
		case "cpu-miner-pool", "cpu-miner-slurm", "cpu-miner-throttled", "cpu-miner-nolimit":
			connect(t, listedPool, 3333, 200+g.rng.Intn(3000), 200+g.rng.Intn(2000))
		case "cpu-miner-quiet":
			connect(t, quietSite, 443, 200+g.rng.Intn(3000), 200+g.rng.Intn(2000))
		case "cpu-prep", "cpu-prep-tracker":
			// Shards come from the bucket and results go back.
			if t%3 == 0 {
				connect(t, objectStore, 443, (1+g.rng.Intn(20))<<20, (100+g.rng.Intn(400))<<20)
			}
			if name == "cpu-prep-tracker" {
				connect(t, tracker, 443, 500+g.rng.Intn(2000), 200+g.rng.Intn(800))
			}
		}
	}
}
