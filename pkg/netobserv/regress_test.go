// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package netobserv

// Regressions from review. All records are synthetic.

import (
	"encoding/json"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/correlate"
)

func total(out []correlate.Flow) (n int64) {
	for _, f := range out {
		n += f.BytesOut + f.BytesIn
	}
	return n
}

// The agent's clock conversion moves the edges of its periods by a
// millisecond or so. One agent's records are all different packets.
func TestOneAgentOverlapIsAdded(t *testing.T) {
	var rs []any
	at, sent := base, int64(0)
	for k := range 240 {
		start := at
		if k == 120 {
			start--
		}
		rs = append(rs, flow(0, podA, ext, 100<<20, srcA, m{"TimeFlowStartMs": start, "TimeFlowEndMs": at + 5000}))
		at, sent = at+5000, sent+100<<20
	}
	out, st := convert(t, defaults(), rs...)
	if total(out) != sent || len(out) != 240 || st.Incomplete() {
		t.Fatalf("sent %d, wrote %d: %+v", sent, total(out), st)
	}
}

func TestObserverHandover(t *testing.T) {
	var rs []any
	var sent int64
	for k := range 240 {
		e, b := m{}, int64(1000)
		if k >= 120 {
			e, b = m{"AgentIP": nodeB, "FlowDirection": 0}, 999
		}
		rs = append(rs, flow(k*5, podA, podB, b, srcA, dstB, e))
		sent += b
	}
	out, st := convert(t, defaults(), rs...)
	got := total(out)
	// What can be told apart from a copy is added; the rest is flagged.
	if got > sent || got < sent*9/10 || (got < sent && (!st.Incomplete() || !out[0].Partial)) {
		t.Fatalf("sent %d, wrote %d: %+v", sent, got, st)
	}
}

func TestICMPTypesAreSeparate(t *testing.T) {
	icmp := func(src, dst string, b int64, typ int, e m) m {
		return flow(0, src, dst, b, e, m{"Proto": 1, "SrcPort": nil, "DstPort": nil, "IcmpType": typ, "IcmpCode": 0})
	}
	out, st := convert(t, defaults(), icmp(podA, ext, 5<<30, 8, srcA), icmp(podA, ext, 4<<30, 0, srcA))
	if total(out) != 9<<30 || st.Incomplete() {
		t.Fatalf("%d %+v", total(out), st)
	}
	// A request and its reply are still one record.
	out, _ = convert(t, defaults(), icmp(podA, ext, 100, 8, srcA), icmp(ext, podA, 90, 0, m{"DstK8S_Type": "Pod",
		"DstK8S_Namespace": "tenant-a", "DstK8S_Name": "train-0", "DstK8S_HostName": "gpu-node-0"}))
	if f := one(t, out); f.BytesOut != 100 || f.BytesIn != 90 {
		t.Fatalf("%+v", f)
	}
}

func TestServiceBackend(t *testing.T) {
	leak := service("Dst", "tenant-a", "leak")
	nat := func(addr string, e m) m {
		r := m{"XlatDstAddr": addr, "XlatDstPort": 8443, "XlatSrcAddr": podA, "XlatSrcPort": 40000}
		for k, v := range e {
			r[k] = v
		}
		return r
	}
	// Unknown backend, much data: the output says it is not the whole story.
	o := defaults()
	o.NodeTraffic = NodeIgnore
	copyOnNode := flow(0, nodeA, ext, 50<<30, node("Src", "gpu-node-0"), m{"SrcPort": 5555})
	out, st := convert(t, o, flow(0, podA, svc, 50<<30, srcA, leak), copyOnNode)
	if f := one(t, out); !f.Partial || !st.Incomplete() || st.UnknownBytes != 50<<30 {
		t.Fatalf("%+v %+v", f, st)
	}
	// Ordinary service traffic does not make a run incomplete.
	out, st = convert(t, defaults(), flow(0, podA, svc, 20<<20, srcA, leak))
	if f := one(t, out); f.Partial || st.Incomplete() || st.UnknownRecords != 1 {
		t.Fatalf("%+v %+v", f, st)
	}
	// Packet translation names an outside backend: that is where it went.
	out, st = convert(t, defaults(), flow(0, podA, svc, 50<<30, srcA, leak, nat(ext, nil)))
	if f := one(t, out); f.PeerScope != "external" || f.Peer != ext || f.PeerPort != 8443 || f.BytesOut != 50<<30 || st.Incomplete() {
		t.Fatalf("%+v %+v", f, st)
	}
	// The same packets seen again after translation are not added twice.
	out, _ = convert(t, defaults(), flow(0, podA, svc, 5<<30, srcA, leak, nat(ext, nil)),
		flow(0, podA, ext, 5<<30, srcA, m{"DstPort": 8443}))
	if total(out) != 5<<30 {
		t.Fatalf("%+v", out)
	}
	// A backend inside the cluster is nothing to worry about.
	_, st = convert(t, defaults(), flow(0, podA, svc, 50<<30, srcA, leak, nat(podB, m{"XlatDstK8S_Type": "Pod"})))
	if st.Incomplete() || st.UnknownRecords != 0 {
		t.Fatalf("%+v", st)
	}
	// The translation may arrive on a record without a byte count.
	out, st = convert(t, defaults(), flow(0, podA, svc, 50<<30, srcA, leak),
		flow(1, podA, svc, 0, srcA, leak, nat(ext, m{"Bytes": nil, "Packets": nil})))
	if f := one(t, out); f.PeerScope != "external" || st.Incomplete() {
		t.Fatalf("%+v %+v", f, st)
	}
}

func TestConversationWithoutType(t *testing.T) {
	for _, extra := range []m{{"_HashId": "a1b2"}, {"numFlowLogs": 3}} {
		out, st := convert(t, defaults(), flow(0, podA, ext, 1000, srcA, extra))
		if len(out) != 0 || st.NotJudged[reasonNoRecordType] != 1 {
			t.Fatalf("%+v %+v", out, st)
		}
	}
	out, _ := convert(t, defaults(), flow(0, podA, ext, 1000, srcA, m{"_HashId": "a1b2", "_RecordType": "flowLog"}))
	one(t, out)
	// A default export has neither, in an envelope too.
	j, _ := json.Marshal(flow(0, podA, ext, 1000, srcA))
	out, st := convert(t, defaults(), m{"line": string(j), "labels": m{"app": "netobserv-flowcollector"}})
	if len(out) != 1 || st.Incomplete() {
		t.Fatalf("%+v", st)
	}
}

func TestNothingCounted(t *testing.T) {
	out, st := convert(t, defaults(), flow(0, podA, ext, 10, srcA),
		flow(0, podA, ext, 0, srcA, m{"Bytes": nil, "Packets": nil, "PktDropBytes": 100, "SrcPort": 1}))
	if len(out) != 1 || st.Ignored[reasonNoCount] != 1 || st.Incomplete() {
		t.Fatalf("%+v", st)
	}
	_, st = convert(t, defaults(), flow(0, podA, ext, 0, srcA, m{"Bytes": nil}))
	if st.NotJudged[reasonBytes] != 1 {
		t.Fatalf("%+v", st)
	}
}

// Properties over random traffic. One connection sends chunks; nodes observe
// them, cut them into records at their own times, with clocks apart.
type chunk struct{ at, bytes int64 }

func traffic(r *rand.Rand) (cs []chunk, sent int64) {
	at := int64(0)
	for range 50 + r.IntN(400) {
		at += 1 + r.Int64N(3000)
		c := chunk{at, 1 + r.Int64N(100_000)}
		cs, sent = append(cs, c), sent+c.bytes
	}
	return cs, sent
}

// observe writes the records one agent makes of the chunks keep accepts.
func observe(r *rand.Rand, cs []chunk, agent string, direction int, offset int64, keep func(chunk) bool) []any {
	var out []any
	period := 1000 + r.Int64N(20_000)
	var from, to, n, edge int64
	flush := func() {
		if n > 0 {
			out = append(out, flow(0, podA, podB, n, srcA, dstB, m{"AgentIP": agent, "FlowDirection": direction,
				"TimeFlowStartMs": base + from + offset, "TimeFlowEndMs": base + to + offset}))
		}
		n = 0
	}
	for _, c := range cs {
		if !keep(c) {
			continue
		}
		if c.at >= edge {
			flush()
			from, edge = c.at, c.at+period/2+r.Int64N(period)
		}
		to, n = c.at, n+c.bytes
	}
	flush()
	return out
}

func TestSplitProperties(t *testing.T) {
	all := func(chunk) bool { return true }
	seeds := 400
	if testing.Short() {
		seeds = 50
	}
	for seed := range seeds {
		r := rand.New(rand.NewPCG(uint64(seed), 7))
		cs, sent := traffic(r)
		slack := defaults().Slack.Milliseconds()
		check := func(name string, rs []any, exact, clean bool) {
			t.Helper()
			// Some messages are delivered twice, in any order.
			for range r.IntN(4) {
				rs = append(rs, rs[r.IntN(len(rs))])
			}
			r.Shuffle(len(rs), func(i, j int) { rs[i], rs[j] = rs[j], rs[i] })
			out, st := convert(t, defaults(), rs...)
			got := total(out)
			switch {
			case got > sent:
				t.Fatalf("seed %d %s: counted twice: sent %d, wrote %d", seed, name, sent, got)
			case got < sent-sent/100 && !st.Incomplete():
				t.Fatalf("seed %d %s: silently low: sent %d, wrote %d", seed, name, sent, got)
			case exact && got != sent:
				t.Fatalf("seed %d %s: sent %d, wrote %d", seed, name, sent, got)
			case clean && st.Incomplete():
				t.Fatalf("seed %d %s: marked incomplete: %+v", seed, name, st)
			}
		}
		near := func() int64 { return r.Int64N(pairSlack) - pairSlack/2 }
		far := func() int64 { return r.Int64N(slack) - slack/2 }
		check("one node", observe(r, cs, nodeA, 1, far(), all), true, true)
		check("two nodes, clocks close", append(observe(r, cs, nodeA, 1, near(), all), observe(r, cs, nodeB, 0, near(), all)...), true, true)
		check("two nodes, clocks apart", append(observe(r, cs, nodeA, 1, far(), all), observe(r, cs, nodeB, 0, far(), all)...), true, false)
		lossy := func(chunk) bool { return r.IntN(10) > 0 }
		check("one node lossy", append(observe(r, cs, nodeA, 1, far(), all), observe(r, cs, nodeB, 0, far(), lossy)...), true, false)

		// Each node has a stretch of its own, longer than the skew: an agent
		// that stopped, or a pod that moved. They may overlap in the middle.
		var long []chunk
		var longSent, at int64
		for range 600 {
			at += 200 + r.Int64N(800)
			c := chunk{at, 1 + r.Int64N(100_000)}
			long, longSent = append(long, c), longSent+c.bytes
		}
		sent = longSent
		stop := at/3 + r.Int64N(at/3)
		resume := stop - r.Int64N(at/6)
		check("handover", append(observe(r, long, nodeA, 1, near(), func(c chunk) bool { return c.at <= stop }),
			observe(r, long, nodeB, 0, near(), func(c chunk) bool { return c.at >= resume })...), false, false)
	}
}

// Both directions of a conversation, in an order that makes the joined list
// run ahead of what was read.
func TestReplyBeforeRequest(t *testing.T) {
	var rs []any
	var sent int64
	for k := range 20 {
		out, in := int64(1000+k), int64(5000+k)
		rs = append(rs, flow(100+k*20, podA, ext, out, srcA),
			flow(k*20, ext, podA, in, dstA, m{"FlowDirection": 0, "SrcPort": 443, "DstPort": 40000}))
		sent += out + in
	}
	got, _ := convert(t, defaults(), rs...)
	if total(got) != sent || len(got) != 25 {
		t.Fatalf("sent %d, wrote %d in %d", sent, total(got), len(got))
	}
}

// A source port used again may be translated elsewhere; which bytes went
// where is then not known.
func TestTwoBackendsForOneConnection(t *testing.T) {
	leak := service("Dst", "tenant-a", "leak")
	out, st := convert(t, defaults(),
		flow(0, podA, svc, 5<<30, srcA, leak, m{"XlatDstAddr": ext, "XlatDstPort": 8443}),
		flow(600, podA, svc, 1, srcA, leak, m{"XlatDstAddr": podB, "XlatDstPort": 8443, "XlatDstK8S_Type": "Pod"}))
	if !st.Incomplete() || st.UnknownRecords != 2 || !out[0].Partial {
		t.Fatalf("%+v %+v", out, st)
	}
}

func TestBackendBehindOtherAddresses(t *testing.T) {
	lb := "192.0.2.200"
	nat := m{"XlatSrcAddr": podA, "XlatSrcPort": 40000, "XlatDstAddr": ext, "XlatDstPort": 8443}
	// A load balancer address has no Kubernetes object, a node address has one.
	for _, obj := range []m{{}, {"DstK8S_Type": "Node", "DstK8S_Name": "gpu-node-1", "DstK8S_HostName": "gpu-node-1"}} {
		out, st := convert(t, defaults(), flow(0, podA, lb, 50<<30, srcA, obj, nat))
		if f := one(t, out); f.Peer != ext || f.PeerScope != "external" || st.Incomplete() {
			t.Fatalf("%+v %+v", f, st)
		}
	}
	// Without a translation, a large upload to an address with no object says
	// nothing about where it went.
	out, st := convert(t, defaults(), flow(0, podA, lb, 50<<30, srcA))
	if f := one(t, out); !f.Partial || !st.Incomplete() || st.UnknownBytes != 50<<30 || st.UnknownAbove != 1 {
		t.Fatalf("%+v %+v", f, st)
	}
	_, st = convert(t, defaults(), flow(0, podA, lb, 1<<20, srcA))
	if st.Incomplete() || st.UnknownRecords != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestNodeUploadToUnknownBackend(t *testing.T) {
	o := defaults()
	o.NodeTraffic = NodeInclude
	_, st := convert(t, o, flow(0, nodeA, svc, 50<<30, node("Src", "gpu-node-0"), service("Dst", "tenant-a", "leak")))
	if !st.Incomplete() || st.UnknownAbove != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestConversationWithoutFlowLog(t *testing.T) {
	conv := func(sec int, port int, b int64) m {
		return flow(sec, podA, ext, b, srcA, m{"_RecordType": "endConnection", "_HashId": "ab", "SrcPort": port})
	}
	logs := flow(0, podA, ext, 1000, srcA, m{"_RecordType": "flowLog"})
	// Covered by its flow log, in either direction of the key.
	_, st := convert(t, defaults(), logs, conv(0, 40000, 1000),
		flow(0, ext, podA, 1000, dstA, m{"_RecordType": "heartbeat", "SrcPort": 443, "DstPort": 40000}))
	if st.Incomplete() || st.Ignored[reasonConversation] != 2 {
		t.Fatalf("%+v", st)
	}
	// Another connection, and the same one long after its last flow log.
	for _, c := range []m{conv(1200, 41000, 50<<30), conv(1200, 40000, 50<<30)} {
		out, st := convert(t, defaults(), logs, c)
		if !st.Incomplete() || st.NotJudged[reasonNoFlowLog] != 1 || !out[0].Partial {
			t.Fatalf("%+v", st)
		}
	}
}

func TestRedeliveredByThePipeline(t *testing.T) {
	out, st := convert(t, defaults(), flow(0, podA, ext, 3<<30, srcA, m{"TimeReceived": 1772431206}),
		flow(0, podA, ext, 3<<30, srcA, m{"TimeReceived": 1772431240}))
	if total(out) != 3<<30 || st.Merged != 1 {
		t.Fatalf("%+v %+v", out, st)
	}
}

func TestLinkLocalDNS(t *testing.T) {
	out, st := convert(t, defaults(), flow(0, podA, "169.254.20.10", 80, srcA, m{"DstPort": 53, "Proto": 17}))
	if f := one(t, out); f.PeerScope != "cluster" || st.Incomplete() {
		t.Fatalf("%+v %+v", f, st)
	}
	// Much data to it is as unexplained as to any other address with no object.
	_, st = convert(t, defaults(), flow(0, podA, "169.254.20.10", 5<<30, srcA, m{"DstPort": 53, "Proto": 17}))
	if !st.Incomplete() {
		t.Fatalf("%+v", st)
	}
}

func TestSmallDifferenceBetweenNodes(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 1))
	var rs []any
	var higher int64
	var a, b int64
	for k := range 200 {
		n := 1<<20 + r.Int64N(1<<26)
		o := n * (990 + r.Int64N(21)) / 1000
		rs = append(rs, flow(k*5, podA, podB, n, srcA, dstB), flow(k*5, podA, podB, o, srcA, dstB, m{"AgentIP": nodeB, "FlowDirection": 0}))
		a, b = a+n, b+o
	}
	higher = max(a, b)
	out, st := convert(t, defaults(), rs...)
	if total(out) != higher || st.Incomplete() {
		t.Fatalf("higher %d, wrote %d: %+v", higher, total(out), st)
	}
}

func TestLogcliDefaultLimit(t *testing.T) {
	for n, want := range map[int]int{29: 0, 30: 1, 31: 0} {
		var rs []any
		for k := range n {
			rs = append(rs, flow(k*5, podA, ext, 1, srcA))
		}
		_, st := convert(t, defaults(), rs...)
		if st.AtLogcliLimit != want {
			t.Errorf("%d lines: %d", n, st.AtLogcliLimit)
		}
	}
}

func TestConversationFlowLogCount(t *testing.T) {
	logAt := func(sec int) m { return flow(sec, podA, ext, 1000, srcA, m{"_RecordType": "flowLog", "Packets": sec}) }
	end := func(n, from, to int) m {
		return flow(0, podA, ext, 50<<30, srcA, m{"_RecordType": "endConnection", "_HashId": "a", "numFlowLogs": n,
			"TimeFlowStartMs": base + int64(from)*1000, "TimeFlowEndMs": base + int64(to)*1000})
	}
	for name, rs := range map[string][]any{
		"hole in the middle":   {logAt(0), logAt(3000), end(600, 0, 3005)},
		"missing near the end": {logAt(0), end(5, 0, 30)},
		"delivered twice":      {logAt(0), logAt(0), end(2, 0, 5)},
	} {
		_, st := convert(t, defaults(), rs...)
		if !st.Incomplete() || st.NotJudged[reasonNoFlowLog] != 1 {
			t.Errorf("%s: %+v", name, st)
		}
	}
	_, st := convert(t, defaults(), logAt(0), logAt(5), end(2, 0, 10))
	if st.Incomplete() {
		t.Fatalf("%+v", st)
	}
}

func TestKnownBackend(t *testing.T) {
	store, lb := "192.0.2.150", "192.0.2.200"
	o := defaults()
	o.KnownBackends = []netip.Prefix{netip.MustParsePrefix("192.0.2.144/28"), netip.MustParsePrefix("169.254.0.0/16")}
	up := flow(0, podA, store, 2<<40, srcA, m{"DstPort": 2049})
	out, st := convert(t, o, up)
	if f := one(t, out); f.Partial || st.Incomplete() || st.KnownRecords != 1 || st.KnownBytes != 2<<40 || st.UnknownRecords != 0 {
		t.Fatalf("%+v %+v", f, st)
	}
	_, st = convert(t, o, up, flow(0, podA, lb, 50<<30, srcA))
	if !st.Incomplete() || st.KnownRecords != 1 || st.UnknownAbove != 1 {
		t.Fatalf("%+v", st)
	}
	for name, r := range map[string]any{
		// An address with an object, a translation that does not settle it,
		// and a DNS cache cannot be declared away.
		"service":               flow(0, podA, store, 2<<40, srcA, service("Dst", "tenant-a", "leak")),
		"translated to nowhere": flow(0, podA, store, 2<<40, srcA, m{"XlatDstAddr": "224.0.0.9", "XlatDstPort": 1}),
		"dns":                   flow(0, podA, "169.254.20.10", 5<<30, srcA, m{"DstPort": 53}),
	} {
		if _, st := convert(t, o, r); !st.Incomplete() || st.KnownRecords != 0 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestDNSCacheLimit(t *testing.T) {
	dns := func(src, dst string, b int64) m { return flow(0, src, dst, b, srcA, m{"DstPort": 53, "Proto": 17}) }
	o := defaults()
	o.ServiceLimit = 1 << 40 // raising it for storage does not raise this one
	_, st := convert(t, o, dns(podA, "169.254.20.10", DNSLimit-1))
	if st.Incomplete() || st.DNSAbove != 0 {
		t.Fatalf("%+v", st)
	}
	out, st := convert(t, o, dns(podA, "169.254.20.10", DNSLimit))
	if f := one(t, out); !f.Partial || !st.Incomplete() || st.DNSAbove != 1 {
		t.Fatalf("%+v %+v", f, st)
	}
	for _, r := range []m{dns(podA, "169.254.169.254", 100), dns("fe80::5", "fe80::7", 100)} {
		if out, st := convert(t, defaults(), r); len(out) != 0 || st.NotJudged[reasonSpecial] != 1 {
			t.Errorf("%+v", st)
		}
	}
}

func TestLargeUploadToNodeAddress(t *testing.T) {
	up := func(b int64) m {
		return flow(0, podA, nodeB, b, srcA, m{"DstPort": 30443, "DstK8S_Type": "Node", "DstK8S_Name": "gpu-node-1", "DstK8S_HostName": "gpu-node-1"})
	}
	_, st := convert(t, defaults(), up(50<<30))
	if st.Incomplete() || st.NodePortAbove != 1 || st.NodePortBytes != 50<<30 {
		t.Fatalf("%+v", st)
	}
	_, st = convert(t, defaults(), up(1<<20))
	if st.NodePortAbove != 0 || st.NodePortBytes != 0 {
		t.Fatalf("%+v", st)
	}
}
