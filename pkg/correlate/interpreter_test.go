// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"math/rand"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func worst(rep Report) int {
	rank := 0
	for _, f := range findings(rep, IDHiddenMiner) {
		rank = max(rank, f.Severity.Rank())
	}
	return rank
}

// What the executable or a listed path supports must survive whatever the
// tenant does with comm and whatever else it starts.
func TestNoRecordAndNoCommLowersAPathMatch(t *testing.T) {
	const body = "processes: [python3, bash, /opt/example/miner, customminer, listedminer]\npools: [203.0.113.9]\n"
	comms := []string{"python3", "bash", "x", "", "listedminer", "a-very-long-min"}
	exes := []string{"/usr/bin/python3", "/bin/bash", "", "/tmp/other"}
	for seed := range int64(300) {
		r := rand.New(rand.NewSource(seed))
		pick := func(s []string) string { return s[r.Intn(len(s))] }
		exe := pick([]string{"/opt/example/miner", "/tmp/customminer"})
		w := &world{}
		w.pod(0, 120, "n1", "a", "p", 1)
		if r.Intn(2) == 0 {
			w.usage(0, 120, "n1", "a", "p", flat(97))
		} else {
			w.flow(20, "n1", "a", "p", 100, nil)
		}
		start := len(w.recs)
		w.proc(10, 20+r.Intn(30), "n1", "a", "p", "worker")
		for i := start; i < len(w.recs); i++ {
			w.recs[i].Exe = exe
		}
		before := worst(withLists(t, w.ds(t), body))
		for range 1 + r.Intn(5) {
			switch r.Intn(3) {
			case 0: // another comm on one record of the miner
				w.recs[start+r.Intn(len(w.recs)-start)].Comm = pick(comms)
				continue
			case 1: // and on all of them
				c := pick(comms)
				for i := start; i < len(w.recs); i++ {
					if w.recs[i].Exe == exe && w.recs[i].PID != nil {
						w.recs[i].Comm = c
					}
				}
				continue
			}
			tick := r.Intn(121)
			w.proc(tick, tick, "n1", "a", "p", pick(comms))
			w.recs[len(w.recs)-1].Exe = pick(exes)
		}
		if after := worst(withLists(t, w.ds(t), body)); after < before {
			var procs []telemetry.Record
			for _, rec := range w.recs {
				if rec.Type == telemetry.TypeGPUProcess {
					procs = append(procs, rec)
				}
			}
			t.Fatalf("seed %d: rank %d before, %d after (%d process records)", seed, before, after, len(procs))
		}
		if before < 2 {
			t.Fatalf("seed %d: the base finding is only rank %d", seed, before)
		}
	}
}
