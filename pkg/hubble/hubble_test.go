// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package hubble

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/netobserv"
)

type m = map[string]any

const (
	host1  = "reserved:host"
	wld    = "reserved:world"
	remot  = "reserved:remote-node"
	health = "reserved:health"
)

func podEnd(ns, name string, labels ...string) m {
	return m{"namespace": ns, "pod_name": name, "cluster_name": "default", "labels": labels}
}

func reserved(l ...string) m { return m{"labels": l} }

// ev is one line of the exporter: a TCP packet that left a pod on node n1.
func ev(src, dst m, over ...m) string {
	f := m{"time": "2026-03-01T10:00:00Z", "verdict": "FORWARDED", "Type": "L3_L4", "node_name": "n1",
		"IP":     m{"source": "192.0.2.1", "destination": "198.51.100.9"},
		"l4":     m{"TCP": m{"source_port": 40000, "destination_port": 443}},
		"source": src, "destination": dst, "trace_observation_point": "TO_STACK", "is_reply": false}
	for _, o := range over {
		for k, v := range o {
			if v == nil {
				delete(f, k)
			} else {
				f[k] = v
			}
		}
	}
	b, _ := json.Marshal(m{"flow": f, "node_name": f["node_name"]})
	return string(b) + "\n"
}

func convert(t *testing.T, o Options, in ...string) ([]correlate.Flow, Stats) {
	t.Helper()
	c := New(o)
	for _, s := range in {
		if err := c.Read(strings.NewReader(s)); err != nil {
			t.Fatal(err)
		}
	}
	return c.Finish()
}

func TestRealExport(t *testing.T) {
	c := New(Options{})
	for _, p := range []string{"hubble-0.jsonl", "hubble-1.jsonl"} {
		b, err := os.ReadFile("../../test/fixtures/hubble/" + p)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Read(bytes.NewReader(b)); err != nil {
			t.Fatal(err)
		}
	}
	flows, st := c.Finish()
	if st.Incomplete() {
		t.Fatalf("an ordinary export is incomplete: %v", st.NotJudged)
	}
	var out bytes.Buffer
	if err := netobserv.Write(&out, flows); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "bytes") {
		t.Error("a contact must carry no byte count")
	}
	back, err := correlate.ReadFlows(&out, 0)
	if err != nil || len(back) != len(flows) || !back[0].NoOut || !back[0].NoIn {
		t.Fatalf("read back %d of %d: %v", len(back), len(flows), err)
	}
}

func TestOneContact(t *testing.T) {
	a, w := podEnd("tenant-a", "job-0"), reserved(wld)
	reply := ev(w, a, m{"is_reply": true, "trace_observation_point": "TO_ENDPOINT", "time": "2026-03-01T10:00:02Z",
		"IP": m{"source": "198.51.100.9", "destination": "192.0.2.1"}, "l4": m{"TCP": m{"source_port": 443, "destination_port": 40000}}})
	flows, st := convert(t, Options{}, ev(a, w)+reply)
	if st.Incomplete() || len(flows) != 1 {
		t.Fatalf("%+v %v", flows, st.NotJudged)
	}
	f := flows[0]
	if f.Type != "contact" || !f.NoOut || !f.NoIn || f.Namespace != "tenant-a" || f.Pod != "job-0" || f.Node != "n1" ||
		f.Peer != "198.51.100.9" || f.PeerPort != 443 || f.PeerScope != "external" || f.DurationSeconds != 2 || f.Partial {
		t.Errorf("%+v", f)
	}
}

// What the input does not say, or what a tool lost, makes it incomplete.
func TestIncomplete(t *testing.T) {
	a, w := podEnd("tenant-a", "job-0"), reserved(wld)
	good := ev(a, w)
	for name, line := range map[string]string{
		"lost":            `{"lost_events":{"source":"PERF_EVENT_RING_BUFFER","num_events_lost":"5"},"node_name":"n1"}`,
		"node gone":       `{"node_status":{"state_change":"NODE_UNAVAILABLE"}}`,
		"cut":             good[:len(good)/2],
		"other file":      `{"SrcAddr":"192.0.2.1","Bytes":3}`,
		"not JSON":        "hello",
		"no time":         ev(a, w, m{"time": nil}),
		"no verdict":      ev(a, w, m{"verdict": nil}),
		"new verdict":     ev(a, w, m{"verdict": "SOMETHING"}),
		"bad address":     ev(a, w, m{"IP": m{"source": "x", "destination": "y"}}),
		"no protocol":     ev(a, w, m{"l4": nil}),
		"bad pod name":    ev(podEnd("tenant-a", "a b\x1b[31m"), w),
		"no pod name":     ev(a, m{"namespace": "tenant-b"}),
		"no range":        ev(a, m{"identity": 5}),
		"other cluster":   ev(a, m{"namespace": "tenant-b", "pod_name": "web", "cluster_name": "west"}),
		"pod of no node":  ev(a, w, m{"trace_observation_point": "UNKNOWN_POINT", "IP": m{"source": "192.0.2.7", "destination": "198.51.100.9"}}),
		"unknown node ip": ev(reserved(remot), reserved(remot), m{"trace_observation_point": "FROM_HOST"}),
	} {
		flows, st := convert(t, Options{}, good+line+"\n")
		if !st.Incomplete() {
			t.Errorf("%s: complete", name)
		}
		for _, f := range flows {
			if !f.Partial {
				t.Errorf("%s: not marked partial", name)
			}
		}
	}
}

// What holds no delivered traffic is left out and costs nothing.
func TestIgnored(t *testing.T) {
	a, w := podEnd("tenant-a", "job-0"), reserved(wld)
	in := ev(a, w) + ev(a, w, m{"verdict": "DROPPED", "l4": m{"TCP": m{"source_port": 40001, "destination_port": 22}}}) +
		ev(a, w, m{"verdict": "ERROR", "l4": m{"TCP": m{"source_port": 40002, "destination_port": 23}}}) + ev(a, w, m{"Type": "SOCK"}) + ev(reserved(host1), reserved(health)) +
		ev(a, w, m{"IP": m{"source": "2001:db8::1", "destination": "ff02::2"}}) + ev(a, w, m{"IP": nil, "l4": nil}) +
		`{"agent_event":{"type":"AGENT_STARTED"}}` + "\n" + `{"node_status":{"state_change":"NODE_CONNECTED"}}` + "\n\n"
	flows, st := convert(t, Options{}, in)
	if st.Incomplete() || len(flows) != 1 {
		t.Fatalf("%d flows, %v", len(flows), st.NotJudged)
	}
}

// Labels a tenant sets do not turn a pod into the node, the health check or
// an outside peer, and do not hide it.
func TestTenantLabels(t *testing.T) {
	evil := podEnd("tenant-a", "job-0", "k8s:reserved:health", "k8s:reserved:host", "k8s:reserved:world")
	peer := podEnd("tenant-b", "web", "k8s:cidr:0.0.0.0/0")
	flows, st := convert(t, Options{NodeTraffic: netobserv.NodeIgnore}, ev(evil, peer, m{"is_reply": nil}))
	if len(flows) != 1 || flows[0].Namespace != "tenant-a" && flows[0].PeerNamespace != "tenant-a" || st.Ignored[ignoredHealth] > 0 {
		t.Fatalf("%+v %v", flows, st)
	}
}

func TestRanges(t *testing.T) {
	a := podEnd("tenant-a", "job-0")
	p := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	// Inside the cluster and without a name: not judged.
	for _, peer := range []m{reserved(wld), reserved()} {
		if in, st := convert(t, Options{ClusterCIDRs: p}, ev(a, peer)); len(in) != 0 || st.NotJudged[reasonInRange] != 1 {
			t.Error(in, st.NotJudged)
		}
	}
	out, st := convert(t, Options{ExternalCIDRs: p}, ev(a, reserved()))
	if len(out) != 1 || out[0].PeerScope != "external" || st.Incomplete() {
		t.Fatal(out, st.NotJudged)
	}
}

func TestTwoClusters(t *testing.T) {
	west := podEnd("tenant-a", "job-1")
	west["cluster_name"] = "west"
	err := New(Options{}).Read(strings.NewReader(ev(podEnd("tenant-a", "job-0"), reserved(wld)) + ev(west, reserved(wld))))
	if err == nil {
		t.Fatal("no error")
	}
}

func TestPodOrNodeSeenTwice(t *testing.T) {
	a, w := podEnd("tenant-a", "job-0"), reserved(wld)
	// One pod name and address on two nodes: its node cannot be told.
	flows, st := convert(t, Options{}, ev(a, w)+ev(a, w, m{"node_name": "n2"}))
	if len(flows) != 0 || st.NotJudged[reasonPodNode] == 0 {
		t.Error("pod on two nodes", flows, st.NotJudged)
	}
	// One node address on two nodes: the same for a remote node with it.
	h := func(node string) string {
		return ev(reserved(host1), w, m{"node_name": node, "IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"}})
	}
	in := ev(a, reserved(remot), m{"IP": m{"source": "192.0.2.1", "destination": "192.0.2.8"}})
	if flows, _ := convert(t, Options{}, in+h("n2")); flows[0].PeerNode != "n2" {
		t.Error("node address", flows)
	}
	flows, _ = convert(t, Options{}, in+h("n2")+h("n3"))
	for _, f := range flows {
		if f.Pod == "job-0" && f.PeerNode != "" {
			t.Error("node address on two nodes", f.PeerNode)
		}
	}
}

func TestDirection(t *testing.T) {
	a, b := podEnd("tenant-a", "job-0"), podEnd("tenant-b", "web")
	ab := m{"source": "192.0.2.1", "destination": "192.0.2.2"}
	ba := m{"source": "192.0.2.2", "destination": "192.0.2.1"}
	ports := func(s, d int) m { return m{"TCP": m{"source_port": s, "destination_port": d}} }
	// b has the low port and opens the connection; is_reply says so.
	bOnNode := ev(b, a, m{"IP": ba, "l4": ports(80, 40000), "trace_observation_point": "FROM_ENDPOINT"})
	reply := ev(a, b, m{"IP": ab, "l4": ports(40000, 80), "is_reply": true})
	flows, st := convert(t, Options{}, bOnNode+reply)
	if len(flows) != 1 || flows[0].Pod != "web" {
		t.Error("is_reply", flows, st.NotJudged)
	}
	// Without is_reply the higher port opens.
	flows, st = convert(t, Options{}, ev(b, a, m{"IP": ba, "l4": ports(80, 40000), "is_reply": nil, "trace_observation_point": "TO_ENDPOINT"}))
	if len(flows) != 1 || flows[0].Pod != "job-0" || flows[0].PeerPort != 80 {
		t.Error("port", flows, st.NotJudged)
	}
}

// What a run with kube-proxy replacement and iptables masquerading wrote.
func TestKubeProxyReplacementExport(t *testing.T) {
	// The copies after NAT appear with iptables masquerading only.
	for name, copies := range map[string]int{"kpr-iptables.jsonl": 4, "kpr-bpf.jsonl": 0} {
		b, err := os.ReadFile("../../test/fixtures/hubble/" + name)
		if err != nil {
			t.Fatal(err)
		}
		flows, st := convert(t, Options{}, string(b))
		if st.Incomplete() || st.Ignored[ignoredRewritten] < copies || copies == 0 && st.Ignored[ignoredRewritten] != 0 {
			t.Fatal(name, st.NotJudged, st.Ignored)
		}
		outside := 0
		for _, f := range flows {
			if f.PeerScope == "external" {
				outside++
				if f.Pod == "" {
					t.Error(name, "the node stands in for a pod", f)
				}
			}
		}
		if outside == 0 {
			t.Error(name, "no contact with the outside")
		}
	}
}

func TestRewrittenSource(t *testing.T) {
	a, w := podEnd("tenant-a", "job-0"), reserved(wld)
	node := ev(reserved(host1), w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.50"}})
	labels := reserved("k8s:run=job-0", "k8s:io.kubernetes.pod.namespace=tenant-a")
	a["identity"], labels["identity"] = 1001, 1001
	nat := ev(labels, w, m{"trace_observation_point": "TO_NETWORK", "IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"},
		"l4": m{"TCP": m{"source_port": 40000, "destination_port": 443}}})
	flows, st := convert(t, Options{}, node+ev(a, w)+nat)
	if st.Incomplete() || len(flows) != 2 || st.Ignored[ignoredRewritten] != 1 {
		t.Error("after NAT", flows, st)
	}
	// To a node the copy is told the same way, and another identity is no partner.
	apiserver := m{"IP": m{"source": "192.0.2.8", "destination": "192.0.2.9"}, "trace_observation_point": "TO_NETWORK"}
	first := ev(a, reserved(remot), m{"IP": m{"source": "192.0.2.1", "destination": "192.0.2.9"}})
	if _, st := convert(t, Options{}, node+first+ev(labels, reserved(remot), apiserver)); st.Ignored[ignoredRewritten] != 1 || st.NotJudged[reasonUnnamed] != 0 {
		t.Error("to a node", st)
	}
	other := reserved("k8s:run=job-0")
	other["identity"] = 9
	if _, st := convert(t, Options{}, node+ev(a, w)+ev(other, w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"}})); st.NotJudged[reasonUnnamed] != 1 {
		t.Error("another identity", st)
	}
	// Another tenant's pod to the same peer, and another source port, are no
	// partner.
	tc := reserved("k8s:app=evil")
	tc["identity"] = 1003
	mine := a
	mine["identity"] = 1001
	at := func(port int) m {
		return m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"}, "l4": m{"TCP": m{"source_port": port, "destination_port": 443}}}
	}
	for name, line := range map[string]string{"identity": ev(tc, w, at(40000)), "port": ev(labelsAs(1001), w, at(50999))} {
		if _, st := convert(t, Options{}, node+ev(mine, w)+line); st.NotJudged[reasonUnnamed] != 1 || st.Ignored[ignoredRewritten] != 0 {
			t.Error(name, st.NotJudged, st.Ignored)
		}
	}
	// Without the named contact nothing may be dropped, with or without ranges.
	all := Options{ClusterCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	for _, in := range []string{node + nat, ev(labels, w), ev(a, labels)} {
		for _, o := range []Options{{}, all} {
			if _, st := convert(t, o, ev(a, w, m{"l4": m{"UDP": m{"destination_port": 53}}})+in); st.NotJudged[reasonUnnamed] != 1 {
				t.Error("unnamed", st.NotJudged, st.Ignored)
			}
		}
	}
}

func labelsAs(identity int) m {
	l := reserved("k8s:run=job-0")
	l["identity"] = identity
	return l
}

func TestNodeToNodeOnce(t *testing.T) {
	ip := m{"source": "192.0.2.8", "destination": "192.0.2.9"}
	sent := ev(reserved(host1), reserved(remot), m{"IP": ip})
	got := ev(reserved(remot), reserved(host1), m{"IP": ip, "node_name": "n2", "trace_observation_point": "TO_STACK"})
	// Each node's address is learned from what it sends itself.
	other := ev(reserved(host1), reserved(wld), m{"node_name": "n2", "IP": m{"source": "192.0.2.9", "destination": "198.51.100.9"}})
	flows, _ := convert(t, Options{}, sent+got+other)
	n := 0
	for _, f := range flows {
		if f.PeerNode == "n2" && f.Node == "n1" {
			n++
		}
	}
	if n != 1 {
		t.Error(n, flows)
	}
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(ev(podEnd("tenant-a", "job-0"), reserved(wld)) + ev(reserved(host1), reserved(remot))))
	f.Add([]byte(`{"flow":{"l4":{"TCP":1},"IP":{}}}` + "\n{\"lost_events\":null}\n\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := New(Options{MaxRecords: 100})
		if c.Read(bytes.NewReader(data)) != nil {
			return
		}
		flows, _ := c.Finish()
		var out bytes.Buffer
		if err := netobserv.Write(&out, flows); err != nil {
			t.Fatal(err)
		}
		if _, err := correlate.ReadFlows(&out, 0); err != nil {
			t.Fatalf("output is refused: %v", err)
		}
	})
}

func TestIdentity(t *testing.T) {
	a, w := podEnd("tenant-a", "job-0"), reserved(wld)
	node := ev(reserved(host1), w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.50"}})
	// An export without identities: nothing shows that the two are one pod.
	nat := ev(reserved("k8s:app=evil"), w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"}})
	if _, st := convert(t, Options{}, node+ev(a, w)+nat); st.NotJudged[reasonUnnamed] != 1 || st.Ignored[ignoredRewritten] != 0 {
		t.Error("no identity", st.NotJudged, st.Ignored)
	}
	// One connection whose pod changed identity is one contact, and a copy
	// with either identity has its partner.
	one, two := podEnd("tenant-a", "job-0"), podEnd("tenant-a", "job-0")
	one["identity"], two["identity"] = 1001, 1002
	for _, id := range []int{1001, 1002} {
		flows, st := convert(t, Options{}, node+ev(one, w)+ev(two, w)+
			ev(labelsAs(id), w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"}}))
		if len(flows) != 2 || st.Ignored[ignoredRewritten] != 1 || st.Incomplete() {
			t.Error(id, flows, st.NotJudged, st.Ignored)
		}
	}
}

// A pod keeps a bounded number of identities. A copy with one over it has no
// partner and is not judged.
func TestIdentitiesAreBounded(t *testing.T) {
	w := reserved(wld)
	in := ev(reserved(host1), w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.50"}})
	for i := 1; i <= maxIdentities+1; i++ {
		a := podEnd("tenant-a", "job-0")
		a["identity"] = i
		in += ev(a, w)
	}
	nat := ev(labelsAs(maxIdentities+1), w, m{"IP": m{"source": "192.0.2.8", "destination": "198.51.100.9"}})
	if _, st := convert(t, Options{}, in+nat); st.NotJudged[reasonUnnamed] != 1 || st.Ignored[ignoredRewritten] != 0 {
		t.Error(st.NotJudged, st.Ignored)
	}
}

func TestNamespaceWithoutPod(t *testing.T) {
	a := podEnd("tenant-a", "job-0")
	flows, st := convert(t, Options{}, ev(a, m{"namespace": "tenant-b", "labels": []string{wld}}))
	if len(flows) != 0 || st.NotJudged[reasonNoPod] != 1 {
		t.Error(flows, st.NotJudged)
	}
}
