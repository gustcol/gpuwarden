// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package netobserv

// NetObserv export to converter to correlate. The synthetic-*.jsonl fixtures in
// test/fixtures/netobserv are synthetic: written by hand from the documented
// field names, not captured from a cluster.

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func inventory() []telemetry.Record {
	var out []telemetry.Record
	one := 1
	for min := 0; min <= 60; min++ {
		for i, p := range []struct{ ns, pod, node string }{
			{"tenant-a", "train-0", "gpu-node-0"}, {"tenant-a", "train-1", "gpu-node-1"}, {"tenant-b", "infer-0", "gpu-node-2"}} {
			out = append(out, telemetry.Record{
				SchemaVersion: telemetry.SchemaVersion, Type: telemetry.TypePod, Source: telemetry.SourceKube,
				Time: time.UnixMilli(base).UTC().Add(time.Duration(min) * time.Minute), Node: p.node,
				Namespace: p.ns, Pod: p.pod, PodUID: []string{"u0", "u1", "u2"}[i], GPURequest: &one,
			})
		}
	}
	return out
}

func analyze(t *testing.T, name string, o Options) (correlate.Report, Stats) {
	t.Helper()
	in, err := os.Open("../../test/fixtures/netobserv/synthetic-" + name + ".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	c := New(o)
	if err := c.Read(in); err != nil {
		t.Fatal(err)
	}
	flows, st := c.Finish()
	checkTotals(t, st)
	var b bytes.Buffer
	if err := Write(&b, flows); err != nil {
		t.Fatal(err)
	}
	read, err := correlate.ReadFlows(&b, 0)
	if err != nil {
		t.Fatal(err)
	}
	ds := correlate.NewDataset()
	ds.AddTelemetry("telemetry.jsonl", inventory())
	ds.AddFlows("flows.jsonl", read)
	return correlate.Analyze(ds, correlate.DefaultConfig()), st
}

func TestEndToEnd(t *testing.T) {
	o := defaults()
	o.NodeTraffic = NodeIgnore

	rep, st := analyze(t, "training", o)
	if len(rep.Findings) != 0 {
		t.Fatalf("normal training gave findings: %+v", rep.Findings)
	}
	if st.Incomplete() || st.Merged == 0 {
		t.Fatalf("%+v", st)
	}

	rep, st = analyze(t, "attack", o)
	if st.Incomplete() || st.Ignored[ReasonNode] != 8 {
		t.Fatalf("%+v", st)
	}
	var outflow, cross int
	for _, f := range rep.Findings {
		e := f.Entities
		switch f.ID {
		case correlate.IDOutflow:
			outflow++
			if e.Pod != "train-0" || e.Tenant != "tenant-a" || e.Peer != "203.0.113.9" {
				t.Errorf("XLR-003: %+v", e)
			}
		case correlate.IDCrossTenant:
			cross++
			if e.Tenant+" "+e.PeerTenant != "tenant-b tenant-a" && e.Tenant+" "+e.PeerTenant != "tenant-a tenant-b" {
				t.Errorf("XLR-004: %+v", e)
			}
		default:
			t.Errorf("unexpected finding %s: %+v", f.ID, e)
		}
	}
	// Five source ports make five records of one conversation between two
	// pods; correlate folds them into one finding.
	if outflow != 1 || cross != 1 {
		t.Fatalf("XLR-003 %d, XLR-004 %d: %+v", outflow, cross, rep.Findings)
	}

	// The default does not claim that node traffic was judged.
	_, st = analyze(t, "attack", defaults())
	if !st.Incomplete() || st.NotJudged[ReasonNode] != 8 {
		t.Fatalf("%+v", st)
	}
}
