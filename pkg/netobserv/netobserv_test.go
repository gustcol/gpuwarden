// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package netobserv

// Every record in these tests is synthetic. Addresses are from the
// documentation ranges: 192.0.2.0/24 stands for the cluster, 198.51.100.0/24
// and 203.0.113.0/24 for the outside.

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/internal/costtest"
	"github.com/gustcol/gpuwarden/pkg/correlate"
)

var base = time.Date(2026, 3, 2, 6, 0, 0, 0, time.UTC).UnixMilli()

type m = map[string]any

const (
	podA  = "192.0.2.10"
	podB  = "192.0.2.20"
	nodeA = "192.0.2.201"
	nodeB = "192.0.2.202"
	svc   = "192.0.2.250"
	ext   = "198.51.100.7"
)

// flow is a record from src to dst, starting at second sec and lasting 5 s.
func flow(sec int, src, dst string, bytes int64, extra ...m) m {
	r := m{
		"SrcAddr": src, "DstAddr": dst, "SrcPort": 40000, "DstPort": 443, "Proto": 6, "Etype": 2048,
		"Bytes": bytes, "Packets": 10, "Sampling": 1,
		"TimeFlowStartMs": base + int64(sec)*1000, "TimeFlowEndMs": base + int64(sec)*1000 + 5000,
		"AgentIP": nodeA, "FlowDirection": 1,
	}
	for _, e := range extra {
		for k, v := range e {
			if v == nil {
				delete(r, k)
			} else {
				r[k] = v
			}
		}
	}
	return r
}

func pod(side, ns, name, node string) m {
	return m{side + "K8S_Type": "Pod", side + "K8S_Namespace": ns, side + "K8S_Name": name, side + "K8S_HostName": node}
}
func node(side, name string) m {
	return m{side + "K8S_Type": "Node", side + "K8S_Name": name, side + "K8S_HostName": name}
}
func service(side, ns, name string) m {
	return m{side + "K8S_Type": "Service", side + "K8S_Namespace": ns, side + "K8S_Name": name}
}

var (
	srcA = pod("Src", "tenant-a", "train-0", "gpu-node-0")
	dstA = pod("Dst", "tenant-a", "train-0", "gpu-node-0")
	srcB = pod("Src", "tenant-b", "infer-0", "gpu-node-1")
	dstB = pod("Dst", "tenant-b", "infer-0", "gpu-node-1")
)

// reply swaps the ports, for the other direction of a flow.
var reply = m{"SrcPort": 443, "DstPort": 40000, "FlowDirection": 0}

func lines(rs ...any) string {
	var b strings.Builder
	for _, r := range rs {
		if s, ok := r.(string); ok {
			b.WriteString(s + "\n")
			continue
		}
		j, err := json.Marshal(r)
		if err != nil {
			panic(err)
		}
		b.Write(append(j, '\n'))
	}
	return b.String()
}

func defaults() Options {
	return Options{
		ClusterCIDRs:  []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		ExternalCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		Slack:         30 * time.Second,
		ServiceLimit:  DefaultServiceLimit,
	}
}

func convert(t *testing.T, opts Options, rs ...any) ([]correlate.Flow, Stats) {
	t.Helper()
	c := New(opts)
	if err := c.Read(strings.NewReader(lines(rs...))); err != nil {
		t.Fatal(err)
	}
	out, st := c.Finish()
	checkTotals(t, st)
	if st.Written != len(out) {
		t.Fatalf("written %d, got %d records", st.Written, len(out))
	}
	// Everything the converter writes must be accepted by correlate.
	var b bytes.Buffer
	if err := Write(&b, out); err != nil {
		t.Fatal(err)
	}
	if _, err := correlate.ReadFlows(&b, 0); err != nil {
		t.Fatalf("correlate rejects the output: %v", err)
	}
	return out, st
}

func checkTotals(t *testing.T, st Stats) {
	t.Helper()
	sum := st.Written + st.Merged
	for _, n := range st.NotJudged {
		sum += n
	}
	for _, n := range st.Ignored {
		sum += n
	}
	if sum != st.Read {
		t.Fatalf("read %d, accounted for %d: %+v", st.Read, sum, st)
	}
}

func one(t *testing.T, out []correlate.Flow) correlate.Flow {
	t.Helper()
	if len(out) != 1 {
		t.Fatalf("want 1 record, got %d: %+v", len(out), out)
	}
	return out[0]
}

func TestMapping(t *testing.T) {
	out, st := convert(t, defaults(), flow(0, podA, ext, 1000, srcA))
	f := one(t, out)
	if f.SchemaVersion != "1" || f.Type != "flow" || f.Node != "gpu-node-0" || f.Namespace != "tenant-a" || f.Pod != "train-0" ||
		f.Peer != ext || f.PeerPort != 443 || f.PeerScope != "external" || f.Protocol != "tcp" || f.BytesOut != 1000 || f.BytesIn != 0 ||
		f.Time.UnixMilli() != base || f.DurationSeconds != 5 || f.Sampling == nil || *f.Sampling != 1 || f.Partial {
		t.Fatalf("%+v", f)
	}
	if st.Incomplete() {
		t.Fatalf("complete input reported incomplete: %+v", st)
	}
}

func TestDirection(t *testing.T) {
	// From outside to a pod: the pod is the source, the bytes came in.
	out, _ := convert(t, defaults(), flow(0, ext, podA, 700, dstA, reply))
	f := one(t, out)
	if f.Pod != "train-0" || f.Peer != ext || f.BytesIn != 700 || f.BytesOut != 0 || f.PeerPort != 443 {
		t.Fatalf("%+v", f)
	}
	// Both directions of one conversation become one record.
	out, st := convert(t, defaults(), flow(0, podA, ext, 100, srcA), flow(1, ext, podA, 900, dstA, reply))
	f = one(t, out)
	if f.BytesOut != 100 || f.BytesIn != 900 || f.PeerPort != 443 || f.DurationSeconds != 6 || st.Merged != 1 {
		t.Fatalf("%+v %+v", f, st)
	}
	// Directions far apart in time stay apart.
	out, _ = convert(t, defaults(), flow(0, podA, ext, 100, srcA), flow(600, ext, podA, 900, dstA, reply))
	if len(out) != 2 {
		t.Fatalf("%+v", out)
	}
	// Pod to pod: each direction keeps its sender as the source.
	out, _ = convert(t, defaults(), flow(0, podA, podB, 100, srcA, dstB), flow(0, podB, podA, 900, srcB, dstA, reply))
	if len(out) != 2 {
		t.Fatalf("%+v", out)
	}
	for _, f := range out {
		if f.PeerScope != "cluster" || f.BytesIn != 0 || f.PeerPod == "" || f.PeerNode == "" {
			t.Fatalf("%+v", f)
		}
	}
}

func TestNoDoubleCount(t *testing.T) {
	two := m{"AgentIP": nodeB, "FlowDirection": 0}
	cases := []struct {
		name string
		in   []any
		out  int64
		recs int
	}{
		{"two nodes", []any{flow(0, podA, podB, 500, srcA, dstB), flow(0, podA, podB, 500, srcA, dstB, two)}, 500, 1},
		{"two nodes, clocks apart", []any{flow(0, podA, podB, 500, srcA, dstB), flow(12, podA, podB, 480, srcA, dstB, two)}, 500, 1},
		{"two nodes, periods split differently", []any{
			flow(0, podA, podB, 300, srcA, dstB), flow(15, podA, podB, 300, srcA, dstB),
			flow(2, podA, podB, 590, srcA, dstB, two)}, 600, 2},
		{"delivered twice", []any{flow(0, podA, ext, 500, srcA), flow(0, podA, ext, 500, srcA)}, 500, 1},
		{"one packet delivered twice", []any{
			flow(0, podA, ext, 500, srcA, m{"TimeFlowEndMs": base}), flow(0, podA, ext, 500, srcA, m{"TimeFlowEndMs": base})}, 500, 1},
		{"no agent address", []any{
			flow(0, podA, podB, 500, srcA, dstB, m{"AgentIP": nil}),
			flow(1, podA, podB, 500, srcA, dstB, m{"AgentIP": nil, "FlowDirection": 0})}, 500, 1},
		{"no agent address, same direction, overlapping", []any{
			flow(0, podA, podB, 500, srcA, dstB, m{"AgentIP": nil, "Interfaces": []string{"a"}}),
			flow(1, podA, podB, 500, srcA, dstB, m{"AgentIP": nil, "Interfaces": []string{"a"}})}, 500, 1},
		{"successive periods are added", []any{flow(0, podA, ext, 500, srcA), flow(15, podA, ext, 500, srcA)}, 1000, 2},
		{"only one side enriched", []any{
			flow(0, podA, podB, 500, srcA, dstB), flow(0, podA, podB, 400, two)}, 500, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, _ := convert(t, defaults(), c.in...)
			var sum int64
			for _, f := range out {
				sum += f.BytesOut + f.BytesIn
			}
			if sum != c.out || len(out) != c.recs {
				t.Fatalf("bytes %d in %d records, want %d in %d: %+v", sum, len(out), c.out, c.recs, out)
			}
		})
	}
	// The copy with the most bytes may lack a name that another copy has.
	out, _ := convert(t, defaults(), flow(0, podA, podB, 500), flow(0, podA, podB, 400, srcA, dstB, two))
	if f := one(t, out); f.Pod != "train-0" || f.PeerPod != "infer-0" || f.BytesOut != 500 {
		t.Fatalf("%+v", f)
	}
	// Two pods for one address pair at one time: nothing can be attributed.
	out, st := convert(t, defaults(), flow(0, podA, ext, 500, srcA), flow(0, podA, ext, 500, srcB, two))
	if len(out) != 0 || st.NotJudged[reasonConflict] != 2 {
		t.Fatalf("%+v %+v", out, st)
	}
}

func TestPeerScope(t *testing.T) {
	ranges := func(cluster, external string) Options {
		o := defaults()
		o.ClusterCIDRs, o.ExternalCIDRs = nil, nil
		for _, p := range strings.Fields(cluster) {
			o.ClusterCIDRs = append(o.ClusterCIDRs, netip.MustParsePrefix(p))
		}
		for _, p := range strings.Fields(external) {
			o.ExternalCIDRs = append(o.ExternalCIDRs, netip.MustParsePrefix(p))
		}
		return o
	}
	cases := []struct {
		name   string
		opts   Options
		peer   string
		extra  m
		scope  string
		reason string
	}{
		{"pod, no ranges", ranges("", ""), podB, dstB, "cluster", ""},
		{"node, no ranges", ranges("", ""), nodeB, node("Dst", "gpu-node-1"), "cluster", ""},
		{"service, no ranges", ranges("", ""), svc, service("Dst", "default", "api"), "cluster", ""},
		{"kubernetes wins over ranges", ranges("", "0.0.0.0/0"), podB, dstB, "cluster", ""},
		{"cluster range", defaults(), "192.0.2.99", nil, "cluster", ""},
		{"external range", defaults(), ext, nil, "external", ""},
		{"no ranges", ranges("", ""), ext, nil, "", reasonNoRange},
		{"only cluster range", ranges("192.0.2.0/24", ""), ext, nil, "", reasonNoRange},
		{"the narrower range wins", ranges("198.51.100.0/28", "198.51.100.0/24"), ext, nil, "cluster", ""},
		{"same range twice", ranges("198.51.100.0/24", "198.51.100.0/24"), ext, nil, "", reasonNoRange},
		{"ipv6", defaults(), "2001:db8::7", m{"Etype": 34525}, "external", ""},
		{"mapped ipv4", defaults(), "::ffff:192.0.2.99", nil, "cluster", ""},
		{"multicast", defaults(), "224.0.0.251", nil, "", reasonSpecial},
		{"link local", defaults(), "169.254.169.254", nil, "", reasonSpecial},
		{"link local IPv6", defaults(), "fe80::1", nil, "", reasonSpecial},
		{"loopback", defaults(), "127.0.0.1", nil, "", reasonSpecial},
		{"a name without a kind", defaults(), ext, m{"DstK8S_Name": "infer-0"}, "", reasonNoKind},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, st := convert(t, c.opts, flow(0, podA, c.peer, 10, srcA, c.extra))
			if c.reason != "" {
				if len(out) != 0 || st.NotJudged[c.reason] != 1 || !st.Incomplete() {
					t.Fatalf("%+v %+v", out, st)
				}
				return
			}
			if f := one(t, out); f.PeerScope != c.scope {
				t.Fatalf("scope %q, want %q", f.PeerScope, c.scope)
			}
		})
	}
	out, _ := convert(t, defaults(), flow(0, podA, svc, 10, srcA, service("Dst", "default", "api")))
	if f := one(t, out); f.PeerPod != "" || f.PeerNamespace != "" || f.PeerNode != "" {
		t.Fatalf("a service is not a pod: %+v", f)
	}
}

func TestNodeTraffic(t *testing.T) {
	// The copy a node's outside interface sees after source NAT.
	natted := flow(0, nodeA, ext, 500, node("Src", "gpu-node-0"), m{"SrcPort": 1234})
	inbound := flow(0, ext, nodeA, 500, node("Dst", "gpu-node-0"), reply)
	o := defaults()
	out, st := convert(t, o, natted, inbound)
	if len(out) != 0 || st.NotJudged[ReasonNode] != 2 {
		t.Fatalf("%+v %+v", out, st)
	}
	o.NodeTraffic = NodeIgnore
	_, st = convert(t, o, natted, inbound)
	if len(st.NotJudged) != 0 || st.Ignored[ReasonNode] != 2 {
		t.Fatalf("%+v", st)
	}
	o.NodeTraffic = NodeInclude
	out, _ = convert(t, o, natted)
	if f := one(t, out); f.Node != "gpu-node-0" || f.Pod != "" || f.Namespace != "" || f.BytesOut != 500 {
		t.Fatalf("%+v", f)
	}
	// Between a node and a pod, the pod is the source.
	out, _ = convert(t, defaults(), flow(0, nodeB, podA, 50, node("Src", "gpu-node-1"), dstA, reply))
	if f := one(t, out); f.Pod != "train-0" || f.PeerNode != "gpu-node-1" || f.BytesIn != 50 {
		t.Fatalf("%+v", f)
	}
	// Neither end known.
	_, st = convert(t, defaults(), flow(0, ext, "203.0.113.5", 10))
	if st.NotJudged[reasonNoSource] != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestSampling(t *testing.T) {
	absent := m{"Sampling": nil}
	cases := []struct {
		name       string
		declared   int64
		extra      m
		want       int64
		sampled    int
		unknown    int
		incomplete bool
	}{
		{"every packet", 0, nil, 1, 0, 0, false},
		{"zero means every packet", 0, m{"Sampling": 0}, 1, 0, 0, false},
		{"sampled", 0, m{"Sampling": 50}, 50, 1, 0, true},
		{"absent", 0, absent, 0, 0, 1, true},
		{"absent, declared", 1, absent, 1, 0, 0, false},
		{"absent, declared sampled", 50, absent, 50, 1, 0, true},
		{"the record wins", 1, m{"Sampling": 50}, 50, 1, 0, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := defaults()
			o.Sampling = c.declared
			out, st := convert(t, o, flow(0, podA, ext, 1000, srcA, c.extra))
			f := one(t, out)
			if f.Sampling == nil || *f.Sampling != c.want || st.Sampled != c.sampled || st.UnknownSampling != c.unknown || st.Incomplete() != c.incomplete {
				t.Fatalf("%+v %+v", f.Sampling, st)
			}
			if f.BytesOut != 1000 {
				t.Fatalf("bytes must not be scaled: %d", f.BytesOut)
			}
		})
	}
	// One sampled copy marks the merged record.
	out, _ := convert(t, defaults(), flow(0, podA, ext, 100, srcA), flow(0, ext, podA, 100, dstA, reply, m{"Sampling": 50}))
	if f := one(t, out); f.Sampling == nil || *f.Sampling != 50 {
		t.Fatalf("%+v", f)
	}
}

func TestBadValues(t *testing.T) {
	long := strings.Repeat("a", 300)
	cases := []struct {
		name   string
		line   any
		reason string
	}{
		{"not json", "{nope", reasonJSON},
		{"an array", "[1,2]", reasonJSON},
		{"long line", `{"x":"` + strings.Repeat("a", maxLineBytes) + `"}`, reasonLongLine},
		{"no bytes", flow(0, podA, ext, 1, srcA, m{"Bytes": nil}), reasonBytes},
		{"negative bytes", flow(0, podA, ext, -1, srcA), reasonBytes},
		{"huge bytes", flow(0, podA, ext, 1<<50+1, srcA), reasonBytes},
		{"float bytes", flow(0, podA, ext, 1, srcA, m{"Bytes": 1.5}), reasonBytes},
		{"string bytes", flow(0, podA, ext, 1, srcA, m{"Bytes": "12"}), reasonBytes},
		{"bytes out of int64", `{"SrcAddr":"192.0.2.10","DstAddr":"198.51.100.7","Proto":6,"Bytes":1e300,"TimeFlowStartMs":1772431200000,"TimeFlowEndMs":1772431200000}`, reasonBytes},
		{"no start", flow(0, podA, ext, 1, srcA, m{"TimeFlowStartMs": nil}), reasonTime},
		{"seconds instead of ms", flow(0, podA, ext, 1, srcA, m{"TimeFlowStartMs": base / 1000, "TimeFlowEndMs": base / 1000}), reasonTime},
		{"ends before it starts", flow(0, podA, ext, 1, srcA, m{"TimeFlowEndMs": base - 1}), reasonTime},
		{"longer than a day", flow(0, podA, ext, 1, srcA, m{"TimeFlowEndMs": base + 86401000}), reasonTime},
		{"bad address", flow(0, "192.0.2.300", ext, 1, srcA), reasonAddr},
		{"no destination", flow(0, podA, ext, 1, srcA, m{"DstAddr": nil}), reasonAddr},
		{"address with zone", flow(0, podA, "fe80::1%eth0", 1, srcA), reasonAddr},
		{"no protocol", flow(0, podA, ext, 1, srcA, m{"Proto": nil}), reasonProto},
		{"bad port", flow(0, podA, ext, 1, srcA, m{"DstPort": 70000}), reasonProto},
		{"bad sampling", flow(0, podA, ext, 1, srcA, m{"Sampling": -1}), reasonSampling},
		{"escape in a name", flow(0, podA, ext, 1, srcA, m{"SrcK8S_Name": "\x1b[31mred"}), reasonName},
		{"newline in a node", flow(0, podA, ext, 1, srcA, m{"SrcK8S_HostName": "a\nb"}), reasonName},
		{"long name", flow(0, podA, ext, 1, srcA, m{"SrcK8S_Namespace": long}), reasonName},
		{"name of the wrong type", flow(0, podA, ext, 1, srcA, m{"SrcK8S_Name": 7}), reasonName},
		{"pod without a node", flow(0, podA, ext, 1, srcA, m{"SrcK8S_HostName": nil}), reasonNoNode},
		{"otel keys", m{"source.address": podA, "bytes": 1, "timeflowstart": base}, reasonOTel},
		{"otlp envelope", m{"resourceLogs": []any{}}, reasonOTel},
		{"keys in the wrong case", m{"srcaddr": podA, "dstaddr": ext, "bytes": 1}, reasonAddr},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, st := convert(t, defaults(), c.line, flow(100, podA, ext, 5, srcA))
			if st.NotJudged[c.reason] != 1 || len(out) != 1 || !out[0].Partial || !st.Incomplete() {
				t.Fatalf("%+v %+v", out, st)
			}
		})
	}
}

func TestIgnored(t *testing.T) {
	arp := m{"Etype": 2054, "Bytes": 42, "TimeFlowStartMs": base, "TimeFlowEndMs": base}
	out, st := convert(t, defaults(),
		flow(0, podA, ext, 5, srcA), flow(0, podA, ext, 500, srcA, m{"_RecordType": "heartbeat"}),
		flow(0, podA, ext, 500, srcA, m{"_RecordType": "endConnection"}), flow(0, podA, ext, 500, srcA, m{"Duplicate": true}),
		flow(20, podA, ext, 5, srcA, m{"_RecordType": "flowLog"}), arp, "", "  ")
	if len(out) != 2 || st.Read != 6 || st.Ignored[reasonConversation] != 2 || st.Ignored[reasonMarked] != 1 || st.Ignored[reasonNotIP] != 1 || st.Incomplete() {
		t.Fatalf("%+v %+v", out, st)
	}
	// Only conversation records: nothing was converted.
	_, st = convert(t, defaults(), flow(0, podA, ext, 500, srcA, m{"_RecordType": "newConnection"}))
	if !st.Incomplete() {
		t.Fatal("an export without flow records must be incomplete")
	}
}

func TestLokiEnvelope(t *testing.T) {
	line := flow(0, podA, ext, 1000, m{"SrcK8S_Name": "train-0", "SrcK8S_HostName": "gpu-node-0", "FlowDirection": nil,
		"DnsName": "secret.example.com"})
	j, _ := json.Marshal(line)
	env := m{"timestamp": "2026-03-02T06:00:05Z", "line": string(j), "labels": m{
		"SrcK8S_Namespace": "tenant-a", "SrcK8S_Type": "Pod", "FlowDirection": "1", "app": "netobserv-flowcollector"}}
	out, _ := convert(t, defaults(), env)
	if f := one(t, out); f.Namespace != "tenant-a" || f.Pod != "train-0" || f.BytesOut != 1000 {
		t.Fatalf("%+v", f)
	}
	// Without the labels the kind is missing, and nothing is guessed.
	delete(env, "labels")
	_, st := convert(t, defaults(), env)
	if st.NotJudged[reasonNoKind] != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestOutputHasNoExtraFields(t *testing.T) {
	out, _ := convert(t, defaults(), flow(0, podA, ext, 1000, srcA, m{"DnsName": "secret.example.com", "SrcMac": "00:00:5e:00:53:01"}))
	var b bytes.Buffer
	if err := Write(&b, out); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.Contains(s, "secret") || strings.Contains(s, "00:00:5e") || strings.Contains(s, "Dns") {
		t.Fatal(s)
	}
}

func TestLimits(t *testing.T) {
	o := defaults()
	o.MaxRecords = 2
	c := New(o)
	err := c.Read(strings.NewReader(lines(flow(0, podA, ext, 1, srcA), flow(9, podA, ext, 1, srcA), flow(99, podA, ext, 1, srcA))))
	if err == nil {
		t.Fatal("more records than the limit were accepted")
	}
	c = New(defaults())
	err = c.Read(strings.NewReader(lines(flow(0, podA, ext, 1, srcA, m{"K8S_ClusterName": "one"}), flow(9, podA, ext, 1, srcA, m{"K8S_ClusterName": "two"}))))
	if err == nil || strings.Contains(err.Error(), "two") {
		t.Fatalf("two clusters in one input: %v", err)
	}
}

// Many records that all overlap must not make the work grow with the square
// of their number.
func TestOverlappingRecordsStayCheap(t *testing.T) {
	var mixed, noAgent []any
	for i := 0; i < 50_000; i++ {
		mixed = append(mixed, flow(0, podA, ext, 1, srcA, m{"Packets": i}),
			flow(0, podA, ext, 1, srcA, m{"Packets": i, "AgentIP": nodeB}),
			flow(0, podA, ext, 1, srcA, m{"Packets": i, "AgentIP": nil}))
	}
	// Without an agent address each of these starts a lane of its own.
	for i := 0; i < 150_000; i++ {
		noAgent = append(noAgent, flow(0, podA, ext, 1, srcA, m{"Packets": i, "AgentIP": nil}))
	}
	// The records of one agent add up; the other observers saw the same.
	if out := cheaply(t, "three observers", 15*time.Second, mixed); len(out) != 50_000 {
		t.Fatalf("%d records", len(out))
	}
	if out := cheaply(t, "no agent address", 15*time.Second, noAgent); len(out) == 0 {
		t.Fatal("no records")
	}
}

// cheaply converts the records within the limit. Only the converter is
// measured, not the writing of its input.
func cheaply(t *testing.T, what string, limit time.Duration, rs []any) (out []correlate.Flow) {
	t.Helper()
	in := strings.NewReader(lines(rs...))
	var st Stats
	var err error
	costtest.Within(t, what, limit, func() {
		c := New(defaults())
		if err = c.Read(in); err == nil {
			out, st = c.Finish()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	checkTotals(t, st)
	return out
}

func FuzzRead(f *testing.F) {
	f.Add([]byte(lines(flow(0, podA, ext, 1000, srcA), flow(0, ext, podA, 10, dstA, reply))))
	f.Add([]byte(`{"line":"{\"Bytes\":1}","labels":{"SrcK8S_Type":"Pod"}}`))
	f.Add([]byte("{\"SrcAddr\":1,\"Bytes\":{},\"IfDirections\":\"x\"}\n\x00\xff"))
	f.Add([]byte(lines(flow(0, podA, svc, 5<<30, srcA, service("Dst", "tenant-a", "leak"), m{"XlatDstAddr": ext, "XlatDstPort": 8443}),
		flow(0, podA, ext, 5<<30, srcA, m{"DstPort": 8443, "AgentIP": nodeB}),
		flow(40, podA, ext, 9, srcA, m{"Proto": 1, "IcmpType": 8, "AgentIP": nil}), flow(41, ext, podA, 9, dstA, reply))))
	f.Add([]byte(lines(flow(0, podA, ext, 1, srcA, m{"_RecordType": "flowLog"}), flow(0, podA, "169.254.20.10", 1<<30, srcA, m{"DstPort": 53}),
		flow(0, podA, ext, 9, srcA, m{"_RecordType": "endConnection", "numFlowLogs": 3}))))
	f.Fuzz(func(t *testing.T, data []byte) {
		c := New(defaults())
		if err := c.Read(bytes.NewReader(data)); err != nil {
			return
		}
		out, st := c.Finish()
		checkTotals(t, st)
		var b bytes.Buffer
		if err := Write(&b, out); err != nil {
			t.Fatal(err)
		}
		for _, r := range b.String() {
			if r != '\n' && (r < 0x20 || r == 0x7f) {
				t.Fatalf("control character %U in the output", r)
			}
		}
		if _, err := correlate.ReadFlows(&b, 0); err != nil {
			t.Fatalf("correlate rejects the output: %v", err)
		}
	})
}
