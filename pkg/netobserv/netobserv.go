// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package netobserv converts flow logs exported by the Network Observability
// operator into the flow records of gpuwarden correlate
// (docs/flows-schema.md). It reads what it is given and contacts nothing.
//
// The input is untrusted. A record that cannot be judged is counted by reason
// and never guessed at, and byte counters are copied, never scaled.
package netobserv

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
)

// Reasons a record is left out although it may hold traffic that matters.
const (
	reasonJSON     = "not a JSON flow record"
	reasonLongLine = "line longer than 1 MiB"
	reasonOTel     = "OpenTelemetry shape (not supported)"
	reasonAddr     = "missing or bad address"
	reasonProto    = "missing or bad protocol or port"
	reasonBytes    = "missing or bad byte count"
	reasonTime     = "missing or bad start or end time"
	reasonSampling = "bad sampling value"
	reasonName     = "bad Kubernetes name"
	reasonNoKind   = "Kubernetes name without kind or namespace (Loki lines without their labels?)"
	reasonNoNode   = "pod without a node name"
	reasonConflict = "records of one address pair and time name different pods or nodes"
	reasonNoSource = "no pod or node at either end"
	reasonNode     = "between a node address and something that is not a pod (see --node-traffic)"
	reasonSpecial  = "peer is a multicast, link local, loopback or unspecified address"
	reasonNoRange  = "cannot tell whether the peer is in the cluster (--cluster-cidr, --external-cidr)"
)

// Reasons a record is left out because nothing in it is lost.
const (
	reasonConversation = "conversation record (the flow logs carry the bytes)"
	reasonMarked       = "marked as a duplicate by NetObserv"
	reasonNotIP        = "not IP traffic"
)

// What to do with traffic of node addresses. NetObserv shows host network
// pods as their node, and after source NAT the outside interface of a node
// shows the traffic of its pods under the node address.
const (
	NodeReport  = "report"  // leave it out and count it as not judged (default)
	NodeIgnore  = "ignore"  // leave it out; the operator says it is out of scope
	NodeInclude = "include" // write it as traffic of the node
)

const (
	maxLineBytes = 1 << 20
	// MaxInputBytes is the largest single input read.
	MaxInputBytes = 1 << 30
	// DefaultMaxRecords bounds the memory one conversion uses.
	DefaultMaxRecords = 2_000_000
	// pairSlack is how far apart the two directions of a conversation may
	// start and end and still be one record.
	pairSlack = 1000 // milliseconds
)

// Options tune a conversion.
type Options struct {
	ClusterCIDRs  []netip.Prefix // addresses inside the cluster
	ExternalCIDRs []netip.Prefix // addresses outside; the narrower range wins
	// Sampling is what to assume for a record without a Sampling field: 1
	// every packet, N one in N, 0 not known.
	Sampling    int64
	NodeTraffic string        // NodeReport, NodeIgnore or NodeInclude
	Slack       time.Duration // clock difference allowed between two observers
	MaxRecords  int
}

// Stats says what happened to the records that were read. Read is always
// Written + Merged + the sum of NotJudged and Ignored.
type Stats struct {
	Read, Written, Merged int
	NotJudged, Ignored    map[string]int
	// Written records that are sampled, or that do not say.
	Sampled, UnknownSampling int
}

// Incomplete reports whether the output is less than the whole of the
// traffic the input stands for.
func (s Stats) Incomplete() bool {
	return s.Written == 0 || len(s.NotJudged) > 0 || s.Sampled > 0 || s.UnknownSampling > 0
}

// Converter collects records and turns them into flow records.
type Converter struct {
	opts    Options
	recs    []record
	cluster string
	stats   Stats
}

// New returns an empty converter.
func New(o Options) *Converter {
	if o.MaxRecords <= 0 {
		o.MaxRecords = DefaultMaxRecords
	}
	if o.NodeTraffic == "" {
		o.NodeTraffic = NodeReport
	}
	return &Converter{opts: o, stats: Stats{NotJudged: map[string]int{}, Ignored: map[string]int{}}}
}

// Read reads one input of JSON lines. An error means the input cannot be
// used at all and the conversion has to stop.
func (c *Converter) Read(r io.Reader) error {
	lr := &io.LimitedReader{R: r, N: MaxInputBytes + 1}
	br := bufio.NewReaderSize(lr, 64<<10)
	var buf []byte
	for n := 1; ; n++ {
		buf = buf[:0]
		long := false
		var err error
		for {
			var part []byte
			part, err = br.ReadSlice('\n')
			if len(buf)+len(part) > maxLineBytes+1 {
				long = true
			} else {
				buf = append(buf, part...)
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				break
			}
		}
		if err != nil && err != io.EOF {
			return err
		}
		if lr.N <= 0 {
			return fmt.Errorf("input is larger than %d MiB; split it", MaxInputBytes>>20)
		}
		if line := bytes.TrimSpace(buf); long || len(line) > 0 {
			if aerr := c.add(line, long); aerr != nil {
				return fmt.Errorf("line %d: %w", n, aerr)
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func (c *Converter) add(line []byte, long bool) error {
	c.stats.Read++
	if long {
		c.stats.NotJudged[reasonLongLine]++
		return nil
	}
	r, cluster, ignored, bad := parse(line, c.opts.Sampling)
	if cluster != "" {
		if c.cluster != "" && c.cluster != cluster {
			// Two clusters may use the same node and pod names.
			return errors.New("the input holds records of more than one cluster; convert them one at a time")
		}
		c.cluster = cluster
	}
	switch {
	case bad != "":
		c.stats.NotJudged[bad]++
	case ignored != "":
		c.stats.Ignored[ignored]++
	default:
		if len(c.recs) >= c.opts.MaxRecords {
			return fmt.Errorf("more than %d flow records; split the input by time or raise --max-records", c.opts.MaxRecords)
		}
		c.recs = append(c.recs, r)
	}
	return nil
}

type tuple struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	proto            uint8
}

// Finish removes duplicates, gives every record a direction and a peer scope
// and returns the flow records in time order.
func (c *Converter) Finish() ([]correlate.Flow, Stats) {
	groups := map[tuple][]record{}
	for _, r := range c.recs {
		k := tuple{r.srcAddr, r.dstAddr, r.srcPort, r.dstPort, r.proto}
		groups[k] = append(groups[k], r)
	}
	c.recs = nil
	keys := make([]tuple, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return tupleLess(keys[i], keys[j]) })

	var all []directed
	for _, k := range keys {
		for _, r := range c.dedupe(groups[k]) {
			if d, ok := c.orient(r); ok {
				all = append(all, d)
			}
		}
	}
	all = c.pair(all)

	partial := len(c.stats.NotJudged) > 0
	out := make([]correlate.Flow, 0, len(all))
	for _, d := range all {
		f := d.flow()
		f.Partial = partial
		switch {
		case d.sampling == 0:
			c.stats.UnknownSampling++
		case d.sampling > 1:
			c.stats.Sampled++
		}
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	c.stats.Written = len(out)
	return out, c.stats
}

func tupleLess(a, b tuple) bool {
	if x := a.src.Compare(b.src); x != 0 {
		return x < 0
	}
	if x := a.dst.Compare(b.dst); x != 0 {
		return x < 0
	}
	if a.srcPort != b.srcPort {
		return a.srcPort < b.srcPort
	}
	if a.dstPort != b.dstPort {
		return a.dstPort < b.dstPort
	}
	return a.proto < b.proto
}

// dedupe takes the records of one direction of one address and port pair.
// The same packets are counted by every agent that saw them, so within a
// stretch of overlapping time only the records of one observer are kept: the
// one with the most bytes. That can never add up to more than was sent.
func (c *Converter) dedupe(rs []record) []record {
	sort.Slice(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		switch {
		case a.startMs != b.startMs:
			return a.startMs < b.startMs
		case a.endMs != b.endMs:
			return a.endMs < b.endMs
		case a.observer != b.observer:
			return a.observer < b.observer
		}
		return a.bytes > b.bytes
	})
	slack := c.opts.Slack.Milliseconds()
	var out []record
	for from := 0; from < len(rs); {
		to, last := from+1, rs[from].endMs
		for to < len(rs) && rs[to].startMs <= last+slack {
			last = max(last, rs[to].endMs)
			to++
		}
		out = append(out, c.oneObserver(rs[from:to])...)
		from = to
	}
	return out
}

func (c *Converter) oneObserver(rs []record) []record {
	if len(rs) == 1 {
		return rs
	}
	// What the copies know about the two ends, taken together.
	var src, dst end
	sampling := int64(1)
	unknown := false
	for _, r := range rs {
		if !src.add(r.src) || !dst.add(r.dst) {
			c.stats.NotJudged[reasonConflict] += len(rs)
			return nil
		}
		unknown = unknown || r.sampling == 0
		sampling = max(sampling, r.sampling)
	}
	if unknown && sampling == 1 {
		sampling = 0
	}

	// A lane holds records that one observer can have written one after the
	// other: the same observer, no overlap. A record delivered twice, or two
	// observers that look alike, end up in different lanes.
	type lane struct {
		observer string
		bytes    int64
		last     record
		recs     []int
	}
	var lanes []*lane
	open := map[string][]*lane{}
	seen := map[record]bool{}
	for i, r := range rs {
		key := record{startMs: r.startMs, endMs: r.endMs, bytes: r.bytes, packets: r.packets, observer: r.observer}
		if seen[key] {
			continue
		}
		seen[key] = true
		var l *lane
		// Only the newest lanes are tried, so that a file of overlapping
		// records costs no more than any other.
		mine := open[r.observer]
		for n := len(mine) - 1; n >= 0 && n >= len(mine)-8; n-- {
			if mine[n].last.endMs <= r.startMs {
				l = mine[n]
				break
			}
		}
		if l == nil {
			l = &lane{observer: r.observer}
			lanes = append(lanes, l)
			open[r.observer] = append(mine, l)
		}
		l.last = r
		l.bytes = min(l.bytes+r.bytes, maxBytes)
		l.recs = append(l.recs, i)
	}
	best := lanes[0]
	for _, l := range lanes[1:] {
		if l.bytes > best.bytes {
			best = l
		}
	}
	out := make([]record, 0, len(best.recs))
	for _, i := range best.recs {
		r := rs[i]
		r.src, r.dst, r.sampling = src, dst, sampling
		out = append(out, r)
	}
	c.stats.Merged += len(rs) - len(out)
	return out
}

// add merges what another copy knows into e. It is false when they disagree.
func (e *end) add(o end) bool {
	for _, p := range []struct{ a, b *string }{{&e.kind, &o.kind}, {&e.ns, &o.ns}, {&e.name, &o.name}, {&e.node, &o.node}} {
		switch {
		case *p.a == "":
			*p.a = *p.b
		case *p.b != "" && *p.a != *p.b:
			return false
		}
	}
	return true
}

// directed is a record seen from its source: a pod, or a node.
type directed struct {
	node, ns, pod     string
	local, peer       netip.Addr
	localPort         uint16
	peerPort          uint16
	proto             uint8
	scope             string
	peerEnd           end
	startMs, endMs    int64
	out, in, sampling int64
}

func (c *Converter) orient(r record) (directed, bool) {
	// The source is the pod; bytes that come in keep it as the source.
	outbound := true
	switch {
	case r.src.kind == kindPod:
	case r.dst.kind == kindPod:
		outbound = false
	case r.src.kind == kindNode || r.dst.kind == kindNode:
		switch c.opts.NodeTraffic {
		case NodeIgnore:
			c.stats.Ignored[reasonNode]++
			return directed{}, false
		case NodeInclude:
			outbound = r.src.kind == kindNode
		default:
			c.stats.NotJudged[reasonNode]++
			return directed{}, false
		}
	default:
		c.stats.NotJudged[reasonNoSource]++
		return directed{}, false
	}
	local, peer := r.src, r.dst
	d := directed{local: r.srcAddr, peer: r.dstAddr, localPort: r.srcPort, peerPort: r.dstPort, proto: r.proto,
		startMs: r.startMs, endMs: r.endMs, out: r.bytes, sampling: r.sampling}
	if !outbound {
		local, peer = r.dst, r.src
		d.local, d.peer, d.localPort, d.peerPort = r.dstAddr, r.srcAddr, r.dstPort, r.srcPort
		d.out, d.in = 0, r.bytes
	}
	if local.node == "" {
		c.stats.NotJudged[reasonNoNode]++
		return directed{}, false
	}
	d.node, d.ns, d.pod, d.peerEnd = local.node, local.ns, local.name, peer
	var why string
	if d.scope, why = c.scope(peer, d.peer); why != "" {
		c.stats.NotJudged[why]++
		return directed{}, false
	}
	return d, true
}

// scope says whether the peer is in the cluster: by its Kubernetes object
// first, then by the ranges the operator gave. It does not guess.
func (c *Converter) scope(peer end, a netip.Addr) (scope, why string) {
	switch peer.kind {
	case kindPod, kindNode, kindService:
		return correlate.ScopeCluster, ""
	}
	if a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLoopback() || a.IsUnspecified() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return "", reasonSpecial
	}
	longest := func(ps []netip.Prefix) int {
		n := -1
		for _, p := range ps {
			if p.Contains(a) {
				n = max(n, p.Bits())
			}
		}
		return n
	}
	switch in, ex := longest(c.opts.ClusterCIDRs), longest(c.opts.ExternalCIDRs); {
	case in > ex:
		return correlate.ScopeCluster, ""
	case ex > in:
		return correlate.ScopeExternal, ""
	}
	return "", reasonNoRange
}

// pair joins the two directions of a conversation between a source and a peer
// that is not a pod. Between two pods each direction keeps its sender as the
// source.
func (c *Converter) pair(all []directed) []directed {
	type conv struct {
		node, ns, pod       string
		local, peer         netip.Addr
		localPort, peerPort uint16
		proto               uint8
	}
	out := all[:0:0]
	sides := map[conv]*[2][]directed{}
	var order []conv
	for _, d := range all {
		if d.peerEnd.kind == kindPod && d.pod != "" {
			out = append(out, d)
			continue
		}
		k := conv{d.node, d.ns, d.pod, d.local, d.peer, d.localPort, d.peerPort, d.proto}
		s := sides[k]
		if s == nil {
			s = &[2][]directed{}
			sides[k] = s
			order = append(order, k)
		}
		way := 0
		if d.in > 0 {
			way = 1
		}
		s[way] = append(s[way], d)
	}
	for _, k := range order {
		s := sides[k]
		for way := range s {
			sort.SliceStable(s[way], func(i, j int) bool { return s[way][i].startMs < s[way][j].startMs })
		}
		i, j := 0, 0
		for i < len(s[0]) && j < len(s[1]) {
			a, b := s[0][i], s[1][j]
			switch {
			case a.startMs <= b.endMs+pairSlack && b.startMs <= a.endMs+pairSlack &&
				max(a.endMs, b.endMs)-min(a.startMs, b.startMs) <= maxDuration:
				a.startMs, a.endMs = min(a.startMs, b.startMs), max(a.endMs, b.endMs)
				a.in = b.in
				if a.sampling != b.sampling {
					if m := max(a.sampling, b.sampling); m > 1 {
						a.sampling = m
					} else {
						a.sampling = 0
					}
				}
				out = append(out, a)
				c.stats.Merged++
				i, j = i+1, j+1
			case a.startMs < b.startMs:
				out = append(out, a)
				i++
			default:
				out = append(out, b)
				j++
			}
		}
		out = append(append(out, s[0][i:]...), s[1][j:]...)
	}
	return out
}

func (d directed) flow() correlate.Flow {
	sampling := d.sampling
	f := correlate.Flow{
		SchemaVersion: correlate.FlowSchemaVersion, Type: "flow",
		Time: time.UnixMilli(d.startMs).UTC(), DurationSeconds: float64(d.endMs-d.startMs) / 1000,
		Node: d.node, Namespace: d.ns, Pod: d.pod,
		Peer: d.peer.String(), PeerPort: int(d.peerPort), PeerScope: d.scope,
		Protocol: protocol(d.proto), BytesOut: d.out, BytesIn: d.in, Sampling: &sampling,
	}
	if d.scope == correlate.ScopeCluster && (d.peerEnd.kind == kindPod || d.peerEnd.kind == kindNode) {
		f.PeerNode = d.peerEnd.node
		if d.peerEnd.kind == kindPod {
			f.PeerNamespace, f.PeerPod = d.peerEnd.ns, d.peerEnd.name
		}
	}
	return f
}

func protocol(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	case 132:
		return "sctp"
	}
	return strconv.Itoa(int(p))
}

// Write writes flow records as JSON lines.
func Write(w io.Writer, flows []correlate.Flow) error {
	bw := bufio.NewWriter(w)
	enc := json.NewEncoder(bw)
	for _, f := range flows {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	return bw.Flush()
}
