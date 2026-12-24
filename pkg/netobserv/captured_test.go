// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package netobserv

// The captured-*.jsonl fixtures are records of a lab run (NetObserv 2.0.3,
// sampling 1, two nodes), cut down to a few connections. Addresses, MAC
// addresses, interface names and pod name suffixes were replaced. The test
// pods are tenant-a/train-gpu-a-0 and -1 and tenant-b/infer-gpu-b-0,
// client-b-0 and train-gpu-b-0. 198.51.100.0/24 stands for the outside.

import (
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

func captured(t *testing.T, name, nodeTraffic string) ([]correlate.Flow, Stats) {
	t.Helper()
	in, err := os.Open("../../test/fixtures/netobserv/captured-" + name + ".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	o := defaults()
	o.ClusterCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	o.ExternalCIDRs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
	o.NodeTraffic = nodeTraffic
	c := New(o)
	if err := c.Read(in); err != nil {
		t.Fatal(err)
	}
	flows, st := c.Finish()
	checkTotals(t, st)
	return flows, st
}

func TestCapturedExports(t *testing.T) {
	// Bytes per sender and receiver, added up from the fixture without the
	// converter: for each connection the node that counted more, the copy of
	// the other node left out.
	sent := map[string]map[[2]string]int64{
		"kafka": {
			{"train-gpu-b-0", "198.51.100.10"}: 1803193361,
			{"train-gpu-a-0", "train-gpu-a-1"}: 8409926,
			{"train-gpu-a-1", "train-gpu-a-0"}: 6394,
			{"train-gpu-a-0", "infer-gpu-b-0"}: 3615,
			{"infer-gpu-b-0", "train-gpu-a-0"}: 618054,
			{"train-gpu-a-0", "198.51.100.20"}: 3054,
		},
		"logcli": {
			{"train-gpu-b-0", "198.51.100.10"}: 1092031577,
			{"train-gpu-a-0", "train-gpu-a-1"}: 8438216,
			{"train-gpu-a-1", "train-gpu-a-0"}: 17626,
			{"train-gpu-a-0", "infer-gpu-b-0"}: 4143,
			{"infer-gpu-b-0", "train-gpu-a-0"}: 619308,
			{"train-gpu-a-0", "198.51.100.20"}: 2196,
		},
	}
	for name, want := range sent {
		t.Run(name, func(t *testing.T) {
			flows, st := captured(t, name, NodeIgnore)
			if st.Written == 0 || st.Partial() || st.Sampled > 0 || st.UnknownSampling > 0 {
				t.Fatalf("%+v", st)
			}
			got := map[[2]string]int64{}
			for _, f := range flows {
				peer := f.PeerPod
				if peer == "" {
					peer = f.Peer
				}
				if f.Pod == "" {
					t.Errorf("record without a pod: %+v", f)
				}
				got[[2]string{f.Pod, peer}] += f.BytesOut
			}
			for k, n := range want {
				if got[k] != n {
					t.Errorf("%v: %d bytes, want %d", k, got[k], n)
				}
			}

			// After source NAT the upload is recorded a second time, under
			// the node address. The default leaves that copy out and says so.
			if _, st := captured(t, name, NodeReport); st.NotJudged[ReasonNode] == 0 {
				t.Errorf("%+v", st)
			}

			one := 1
			var inventory []telemetry.Record
			for at := flows[0].Time.Add(-time.Minute); at.Before(flows[len(flows)-1].Time.Add(time.Minute)); at = at.Add(15 * time.Second) {
				for _, p := range [][3]string{
					{"tenant-a", "train-gpu-a-0", "gpu-node-b"}, {"tenant-a", "train-gpu-a-1", "gpu-node-a"},
					{"tenant-b", "infer-gpu-b-0", "gpu-node-a"}, {"tenant-b", "client-b-0", "gpu-node-b"},
					{"tenant-b", "train-gpu-b-0", "gpu-node-b"}, {"kube-system", "coredns-0", "gpu-node-a"}} {
					inventory = append(inventory, telemetry.Record{SchemaVersion: telemetry.SchemaVersion, Type: telemetry.TypePod,
						Source: telemetry.SourceKube, Time: at, Namespace: p[0], Pod: p[1], PodUID: p[1], Node: p[2], GPURequest: &one})
				}
			}
			ds := correlate.NewDataset()
			ds.AddTelemetry("telemetry.jsonl", inventory)
			ds.AddFlows("flows.jsonl", flows)
			cfg := correlate.DefaultConfig()
			cfg.OutflowBytes = 1 << 29 // the sample holds a part of the 6 GiB upload
			count := func() (outflow, contact, dns int) {
				for _, f := range correlate.Analyze(ds, cfg).Findings {
					e := f.Entities
					switch {
					case f.ID == correlate.IDOutflow && e.Pod == "train-gpu-b-0" && e.Peer == "198.51.100.10":
						outflow++
					case f.ID == correlate.IDCrossTenant && (e.Tenant == "kube-system" || e.PeerTenant == "kube-system"):
						dns++
					case f.ID == correlate.IDCrossTenant:
						contact++
					default:
						t.Errorf("unexpected finding %s: %+v", f.ID, e)
					}
				}
				return
			}
			// DNS is traffic with another namespace until it is declared.
			if o, c, d := count(); o != 1 || c != 1 || d != 1 {
				t.Errorf("without platform tenants: outflow %d, contact %d, dns %d", o, c, d)
			}
			cfg.PlatformTenants = []string{"kube-system"}
			if o, c, d := count(); o != 1 || c != 1 || d != 0 {
				t.Errorf("with platform tenants: outflow %d, contact %d, dns %d", o, c, d)
			}
		})
	}
}
