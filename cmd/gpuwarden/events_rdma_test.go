// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
)

// What events --from rdma writes is what correlate --rdma reads.
func TestEventsRDMA(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("root/sys/class/infiniband/mlx5_0/ports/1/counters/symbol_error", "0\n")
	write("root/proc/stat", "btime 1\n")
	qp := write("qp.json", `[{"ifname":"mlx5_0","port":1,"lqpn":1,"type":"GSI","state":"RTS","comm":"ib_core"}]`)
	out := filepath.Join(dir, "rdma.jsonl")
	collect := func(qpFile string) int {
		return run([]string{"events", "--from", "rdma", "--node", "node-1", "--root", filepath.Join(dir, "root"), "--qp", qpFile, "--out", out})
	}
	if code := collect(qp); code != 0 {
		t.Fatalf("collect: exit %d", code)
	}
	// Alone the counters have one sample, so the run is incomplete.
	if code := run([]string{"correlate", "--rdma", out}); code != 3 {
		t.Errorf("correlate: exit %d, want 3", code)
	}
	// Only the counters the rules read are written, and the two lists of one
	// run get one time.
	write("root/sys/class/infiniband/mlx5_0/ports/1/counters/port_xmit_data", "5\n")
	cm := write("cm.json", `[{"ifname":"mlx5_0","cm-idn":1,"state":"LISTEN","ps":"TCP","comm":"rpcrdma"}]`)
	old := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(qp, old, old); err != nil {
		t.Fatal(err)
	}
	out2 := filepath.Join(dir, "two.jsonl")
	if code := run([]string{"events", "--from", "rdma", "--node", "node-1", "--root", filepath.Join(dir, "root"), "--qp", qp, "--cm-id", cm, "--out", out2}); code != 0 {
		t.Fatalf("collect both: exit %d", code)
	}
	f, err := os.Open(out2)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	evs, err := events.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	var times []time.Time
	for _, e := range evs {
		if e.RDMAResource != nil {
			times = append(times, e.Time)
		}
		if c := e.RDMACounter; c != nil && c.Name != "symbol_error" {
			t.Errorf("counter %s was written", c.Name)
		}
	}
	if len(times) != 2 || !times[0].Equal(times[1]) {
		t.Errorf("resource times: %v", times)
	}
	// A list saved long ago is not a look at the node now, and it does not
	// take the fresh one back with it.
	if err := os.Chtimes(qp, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	month := time.Now().Add(-30 * 24 * time.Hour)
	// Neither is one saved in the future.
	ahead := filepath.Join(dir, "ahead.jsonl")
	if err := os.Chtimes(qp, time.Now().Add(time.Hour), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"events", "--from", "rdma", "--node", "node-1", "--root", filepath.Join(dir, "root"), "--qp", qp, "--out", ahead}); code != 3 {
		t.Errorf("list saved in the future: exit %d", code)
	}
	if err := os.Chtimes(qp, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	for i, stale := range []struct{ old, source string }{{qp, "rdma_qp"}, {cm, "rdma_cm_id"}} {
		if err := os.Chtimes(stale.old, month, month); err != nil {
			t.Fatal(err)
		}
		out3 := filepath.Join(dir, fmt.Sprintf("stale%d.jsonl", i))
		if code := run([]string{"events", "--from", "rdma", "--node", "node-1", "--root", filepath.Join(dir, "root"), "--qp", qp, "--cm-id", cm, "--out", out3}); code != 3 {
			t.Errorf("stale %s: exit %d", stale.source, code)
		}
		f, err := os.Open(out3)
		if err != nil {
			t.Fatal(err)
		}
		evs, err := events.ReadAll(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if r := e.RDMAResource; r != nil && (time.Since(e.Time) > time.Hour || (r.Type == "qp") == (stale.source == "rdma_qp")) {
				t.Errorf("stale %s: record %s at %v", stale.source, r.Type, e.Time)
			}
			if h := e.Heartbeat; h != nil && h.Sources[stale.source] != "error" {
				t.Errorf("stale %s: %v", stale.source, h.Sources)
			}
		}
		if err := os.Chtimes(stale.old, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if code := collect(write("cut.json", `[{"ifname":`)); code != 3 {
		t.Errorf("cut resource list: exit %d, want 3", code)
	}
}
