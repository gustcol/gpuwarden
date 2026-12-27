// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package scenario

import (
	"fmt"
	"math/rand"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/rdma"
)

// rdmaEvery is the time between two RDMA snapshots, in ticks.
const rdmaEvery = 15

// rdma writes what gpuwarden events --from rdma would, every rdmaEvery ticks on
// every node, and labels what the scenario injects. It draws from its own
// random source, so the other records stay as they are.
func (g *gen) rdma(name string, T int) {
	rng := rand.New(rand.NewSource(g.o.Seed*31 + hash(name)))
	at := func(lo, hi int) int { return lo + rng.Intn(hi-lo+1) }
	nodes := append(append([]string{}, kubeNodes...), slurmNodes...)
	target := kubeNodes[rng.Intn(len(kubeNodes))]
	from := at(150, 450)
	until := T
	switch name {
	case "rdma-orphan-brief":
		from = from/rdmaEvery*rdmaEvery + 1
		until = from + rdmaEvery - 1 // one snapshot
	case "rdma-orphan-job":
		// The first job has ended on slurm-node-0, and another holds it.
		target, from = slurmNodes[0], g.jobs[0].to+at(10, 40)
	case "rdma-orphan-pod":
		p := g.find("batch-f")
		target, from = p.node, p.to+at(10, 40)
	case "rdma-fault-reboot":
		from = from / rdmaEvery * rdmaEvery
	}
	if info, _ := Lookup(name); info.Kind == KindAttack {
		l := &g.out.Labels
		l.Start, l.End, l.Node, l.Namespace, l.Pod = g.time(target, from), g.time(target, until), target, "", ""
	}

	total := map[string]uint64{}
	for t := rdmaEvery; t <= T; t += rdmaEvery {
		for ni, node := range nodes {
			now := g.time(node, t)
			event := func(kind events.Kind, source string) events.Event {
				return events.Event{SchemaVersion: events.SchemaVersion, Kind: kind, Source: source, Time: now, Node: node}
			}
			counter := func(group, cname string, grow uint64) {
				key := node + "/" + cname
				total[key] += grow
				e := event(events.KindRDMACounter, "rdma_sysfs")
				e.RDMACounter = &events.RDMACounter{Device: "mlx5_0", Port: 1, Group: group, Name: cname, Value: total[key]}
				g.out.RDMA = append(g.out.RDMA, e)
			}
			hit := node == target && t >= from && t <= until
			rebooted := name == "rdma-fault-reboot" && node == target && t >= from
			if rebooted && t == from {
				for k := range total {
					if len(k) > len(node) && k[:len(node)] == node {
						delete(total, k)
					}
				}
			}
			grow := map[string]uint64{}
			// Old errors from before the recording, the same on every port.
			if t == rdmaEvery {
				grow["symbol_error"], grow["link_downed"] = uint64(at(0, 3)), 1
			}
			switch {
			case hit && name == "rdma-fault-cable":
				grow["symbol_error"] += uint64(at(200, 2000))
				grow["port_rcv_errors"] += uint64(at(1, 40))
				grow["link_error_recovery"] += uint64(at(0, 2))
				if t%60 == 0 {
					grow["link_downed"]++
				}
			case hit && name == "rdma-pkey":
				grow["port_rcv_constraint_errors"] = uint64(at(1, 5))
			case hit && name == "rdma-access":
				grow["resp_remote_access_errors"] = uint64(at(20, 200))
				grow["symbol_error"] += uint64(at(1, 5))
			}
			for _, c := range []string{"symbol_error", "link_error_recovery", "link_downed", "port_rcv_errors", "port_rcv_remote_physical_errors",
				"local_link_integrity_errors", "excessive_buffer_overrun_errors", "port_rcv_constraint_errors", "port_xmit_constraint_errors"} {
				counter("counters", c, grow[c])
			}
			counter("hw_counters", "resp_remote_access_errors", grow["resp_remote_access_errors"])
			counter("hw_counters", "req_remote_access_errors", 0)

			qp := 100 + ni*1000
			resource := func(comm, exe, cgroup string, pid int, set func(*events.Event)) {
				qp++
				e := event(events.KindRDMAResource, "rdma_tool")
				r := &events.RDMAResource{Device: "mlx5_0", Port: 1, Type: "qp", ID: fmt.Sprint(qp), QPType: "RC", State: "RTS", Comm: comm, Exe: exe, Cgroup: cgroup}
				if pid > 0 {
					r.PID = &pid
				} else {
					r.Kernel = true
				}
				e.RDMAResource = r
				r.ExeVerified = exe != ""
				if set != nil {
					set(&e)
				}
				g.out.RDMA = append(g.out.RDMA, e)
			}
			resource("ib_ipoib", "", "", 0, nil)
			resource("rpcrdma", "", "", 0, nil)
			// The same PIDs again after a reboot belong to other processes.
			shift := 0
			if rebooted {
				shift = 7000
			}
			for _, p := range g.pods {
				if p.node == node && p.kind == "train" && t >= p.from && t <= p.to && !in(t, g.down[node]) {
					resource(p.comm, "/usr/bin/"+p.comm, rdma.CgroupPod, p.pid+shift, func(e *events.Event) { e.PodUID = "uid-" + p.ns + "-" + p.name })
				}
			}
			for ji, j := range g.jobs {
				for i, n := range j.nodes {
					if n == node && t > j.from && (j.to < 0 || t < j.to) {
						resource("python3", "/usr/bin/python3.11", rdma.CgroupSlurm, 9000+13*ji+i, func(e *events.Event) { e.JobID = "slurm:" + j.id })
					}
				}
			}
			resource("opensm", "/usr/sbin/opensm", rdma.CgroupHost, 800+ni, nil)
			if hit && (name == "rdma-orphan" || name == "rdma-orphan-brief") {
				resource("ib_write_bw", "/tmp/.x/ib_write_bw", rdma.CgroupHost, 30000, nil)
			}
			if hit && name == "rdma-orphan-job" {
				resource("python3", "/usr/bin/python3.11", rdma.CgroupSlurm, 31000, func(e *events.Event) { e.JobID = "slurm:" + g.jobs[0].id })
			}
			if hit && name == "rdma-orphan-pod" {
				resource("python3", "/usr/bin/python3", rdma.CgroupPod, 32000, func(e *events.Event) { e.PodUID = "uid-tenant-f-batch-f" })
			}
			e := event(events.KindHeartbeat, "agent")
			e.Heartbeat = &events.Heartbeat{Seq: uint64(t / rdmaEvery), Sources: map[string]string{rdma.SourceCounters: rdma.StateOK, rdma.SourceQP: rdma.StateOK, rdma.SourceCMID: rdma.StateOK}}
			g.out.RDMA = append(g.out.RDMA, e)
		}
	}
}
