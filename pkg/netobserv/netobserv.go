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
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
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
	ReasonNode     = "between a node address and something that is not a pod (see --node-traffic)"
	reasonSpecial  = "peer is a multicast, link local, loopback or unspecified address"
	reasonNoRange  = "cannot tell whether the peer is in the cluster (--cluster-cidr, --external-cidr)"
	// Reported by a record that has conversation tracking fields but no type.
	reasonNoFlowLog    = "conversation record of a connection without flow logs covering it"
	reasonNoRecordType = "conversation tracking fields without _RecordType (logcli without --include-common-labels?)"
)

// Reasons a record is left out because nothing in it is lost.
const (
	reasonConversation = "conversation record (the flow logs carry the bytes)"
	reasonMarked       = "marked as a duplicate by NetObserv"
	reasonNotIP        = "not IP traffic"
	reasonNoCount      = "no bytes and no packets counted"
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
	// sameTime is how far apart two nodes may record the same packets before
	// it is no longer taken for granted that they are the same.
	sameTime = 1000 // milliseconds
	// DefaultServiceLimit is how much one pod may send to Services with an
	// unknown backend before the output counts as partial.
	DefaultServiceLimit = 1 << 30
	logcliLimit         = 30 // what logcli query returns unless told otherwise
	// DNSLimit is how much one pod or node may send to a DNS cache on its
	// node before the output counts as partial. Data can leave in DNS names.
	// A query is around 100 bytes, so this is over two million of them.
	DNSLimit     = 256 << 20
	maxObservers = 16   // observers reconciled for one stretch of time
	maxLookBack  = 1000 // records searched for the copy of one record
)

// metadataAddr is the metadata service of the large clouds.
var metadataAddr = netip.AddrFrom4([4]byte{169, 254, 169, 254})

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
	// ServiceLimit is in bytes; 0 makes any byte to an unknown backend count.
	ServiceLimit int64
	// KnownBackends are hosts in the cluster ranges, such as storage
	// servers, that the operator says the data does not travel on from.
	KnownBackends []netip.Prefix
}

// Stats says what happened to the records that were read. Read is always
// Written + Merged + the sum of NotJudged and Ignored.
type Stats struct {
	Read, Written, Merged int
	NotJudged, Ignored    map[string]int
	// Written records that are sampled, or that do not say.
	Sampled, UnknownSampling int
	// Stretches of time where the records of two nodes could not be
	// reconciled, so some traffic may be missing.
	Unreconciled int
	// Written records sent to a Service or a cluster address with no object
	// whose backend is not known, their bytes, and the pods and nodes that
	// sent more than the limit that way.
	UnknownRecords int
	UnknownBytes   int64
	UnknownAbove   int
	// Written records sent to KnownBackends, which have no limit.
	KnownRecords int
	KnownBytes   int64
	// Pods and nodes that sent more than DNSLimit to a node-local DNS cache.
	DNSAbove int
	// Pods and nodes that sent more than ServiceLimit to node addresses, and
	// those bytes. What is behind a port of a node is not looked into.
	NodePortAbove int
	NodePortBytes int64
	// Inputs of exactly as many lines as logcli returns by default.
	AtLogcliLimit int
}

// Incomplete reports whether the output is less than the whole of the
// traffic the input stands for.
func (s Stats) Incomplete() bool {
	return s.Written == 0 || s.Partial() || s.Sampled > 0 || s.UnknownSampling > 0
}

// Partial reports whether traffic may be missing from the output.
func (s Stats) Partial() bool {
	return len(s.NotJudged) > 0 || s.Unreconciled > 0 || s.UnknownAbove > 0 || s.DNSAbove > 0
}

// Converter collects records and turns them into flow records.
type Converter struct {
	opts    Options
	recs    []record
	cluster string
	stats   Stats
	names   map[string]string
	ends    map[end]*end
	// backends is by connection: any record of it may carry the translation.
	backends map[tuple]backend
	// talks is what conversation records say about each connection.
	talks map[connection]talk
}

// connection is a flow without its direction.
type connection struct {
	a, b  netip.AddrPort
	proto uint8
}

func connectionOf(src netip.Addr, srcPort uint16, dst netip.Addr, dstPort uint16, proto uint8) connection {
	a, b := netip.AddrPortFrom(src, srcPort), netip.AddrPortFrom(dst, dstPort)
	if b.Compare(a) < 0 {
		a, b = b, a
	}
	return connection{a, b, proto}
}

// talk is the time some records of one connection span.
type talk struct {
	startMs, endMs int64
	records        int
	said           int64 // most flow logs one conversation record says it adds up
}

func (t talk) add(start, end int64) talk {
	if t.records == 0 {
		t.startMs, t.endMs = start, end
	}
	return talk{min(t.startMs, start), max(t.endMs, end), t.records + 1, t.said}
}

// New returns an empty converter.
func New(o Options) *Converter {
	if o.MaxRecords <= 0 {
		o.MaxRecords = DefaultMaxRecords
	}
	if o.NodeTraffic == "" {
		o.NodeTraffic = NodeReport
	}
	return &Converter{opts: o, stats: Stats{NotJudged: map[string]int{}, Ignored: map[string]int{}},
		names: map[string]string{}, ends: map[end]*end{}, backends: map[tuple]backend{}, talks: map[connection]talk{}}
}

// ReadLines calls f for every line that is not blank, without the space around
// it. long says that the line is over 1 MiB and was not kept.
func ReadLines(r io.Reader, f func(n int, line []byte, long bool) error) error {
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
			if ferr := f(n, line, long); ferr != nil {
				return ferr
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

// Read reads one input of JSON lines. An error means the input cannot be
// used at all and the conversion has to stop.
func (c *Converter) Read(r io.Reader) error {
	before := c.stats.Read
	err := ReadLines(r, func(n int, line []byte, long bool) error {
		if aerr := c.add(line, long); aerr != nil {
			return fmt.Errorf("line %d: %w", n, aerr)
		}
		return nil
	})
	if err == nil && c.stats.Read-before == logcliLimit {
		c.stats.AtLogcliLimit++
	}
	return err
}

func (c *Converter) add(line []byte, long bool) error {
	c.stats.Read++
	if long {
		c.stats.NotJudged[reasonLongLine]++
		return nil
	}
	p := parse(line, c.opts.Sampling)
	if p.cluster != "" {
		if c.cluster != "" && c.cluster != p.cluster {
			// Two clusters may use the same node and pod names.
			return errors.New("the input holds records of more than one cluster; convert them one at a time")
		}
		c.cluster = strings.Clone(p.cluster)
	}
	if p.bad == "" && p.backend != nil && len(c.backends) < c.opts.MaxRecords {
		b := *p.backend
		b.kind = c.name(b.kind)
		if old, ok := c.backends[p.tuple()]; ok && (old.addr != b.addr || old.port != b.port) {
			b.addr = netip.Addr{} // two answers: not known
		}
		c.backends[p.tuple()] = b
	}
	if p.ignored == reasonConversation && p.srcAddr.IsValid() {
		k := connectionOf(p.srcAddr, p.srcPort, p.dstAddr, p.dstPort, p.proto)
		if _, ok := c.talks[k]; !ok && len(c.talks) >= c.opts.MaxRecords {
			return fmt.Errorf("more than %d conversations; split the input by time or raise --max-records", c.opts.MaxRecords)
		}
		t := c.talks[k].add(p.startMs, p.endMs)
		t.said = max(t.said, p.flowLogs)
		c.talks[k] = t
	}
	switch {
	case p.bad != "":
		c.stats.NotJudged[p.bad]++
	case p.ignored != "":
		c.stats.Ignored[p.ignored]++
	default:
		if len(c.recs) >= c.opts.MaxRecords {
			return fmt.Errorf("more than %d flow records; split the input by time or raise --max-records", c.opts.MaxRecords)
		}
		r := p.record
		r.observer = c.name(r.observer)
		r.src, r.dst = c.end(p.srcEnd), c.end(p.dstEnd)
		c.recs = append(c.recs, r)
	}
	return nil
}

// name and end keep one copy of each value.
func (c *Converter) name(s string) string {
	if v, ok := c.names[s]; ok {
		return v
	}
	s = strings.Clone(s)
	c.names[s] = s
	return s
}

func (c *Converter) end(e end) *end {
	if v, ok := c.ends[e]; ok {
		return v
	}
	v := &end{c.name(e.kind), c.name(e.ns), c.name(e.name), c.name(e.node)}
	c.ends[*v] = v
	return v
}

// tuple is what the agent's flow key holds.
type tuple struct {
	src, dst         netip.Addr
	srcPort, dstPort uint16
	proto            uint8
	icmpType         uint8
	icmpCode         uint8
}

func (r *record) tuple() tuple {
	return tuple{r.srcAddr, r.dstAddr, r.srcPort, r.dstPort, r.proto, r.icmpType, r.icmpCode}
}

// Finish removes duplicates, gives every record a direction and a peer scope
// and returns the flow records in time order.
func (c *Converter) Finish() ([]correlate.Flow, Stats) {
	c.conversations()
	unknown := c.translate()
	slices.SortFunc(c.recs, order)

	all := make([]directed, 0, len(c.recs))
	// Bytes by source: to unknown backends, to DNS caches, to node addresses.
	service, dns, nodes := map[[3]string]int64{}, map[[3]string]int64{}, map[[3]string]int64{}
	for from := 0; from < len(c.recs); {
		to := from + 1
		for to < len(c.recs) && c.recs[to].tuple() == c.recs[from].tuple() {
			to++
		}
		k := c.recs[from].tuple()
		for _, r := range c.dedupe(c.recs[from:to]) {
			d, ok := c.orient(r)
			if !ok {
				continue
			}
			if d.out > 0 && d.scope == correlate.ScopeCluster {
				who := [3]string{d.source.node, d.source.ns, d.source.name}
				declarable, open := unknown[k]
				switch {
				case d.peerEnd.kind == "" && d.peer.IsLinkLocalUnicast():
					dns[who] = addBytes(dns[who], d.out)
				case open && declarable && d.peerEnd.kind == "" && slices.ContainsFunc(c.opts.KnownBackends,
					func(p netip.Prefix) bool { return p.Contains(d.peer) }):
					c.stats.KnownRecords++
					c.stats.KnownBytes = addBytes(c.stats.KnownBytes, d.out)
				case open:
					c.stats.UnknownRecords++
					c.stats.UnknownBytes = addBytes(c.stats.UnknownBytes, d.out)
					service[who] = addBytes(service[who], d.out)
				case d.peerEnd.kind == kindNode:
					nodes[who] = addBytes(nodes[who], d.out)
				}
			}
			all = append(all, d)
		}
		from = to
	}
	c.recs, c.names, c.ends, c.backends = nil, nil, nil, nil
	limit := max(c.opts.ServiceLimit, 1)
	for _, n := range service {
		if n >= limit {
			c.stats.UnknownAbove++
		}
	}
	for _, n := range dns {
		if n >= min(limit, DNSLimit) {
			c.stats.DNSAbove++
		}
	}
	for _, n := range nodes {
		if n >= limit {
			c.stats.NodePortAbove++
			c.stats.NodePortBytes = addBytes(c.stats.NodePortBytes, n)
		}
	}
	all = c.pair(all)

	partial := c.stats.Partial()
	out := make([]correlate.Flow, 0, len(all))
	peers := map[netip.Addr]string{}
	intervals := map[int64]*int64{}
	for i := range all {
		d := &all[i]
		peer, ok := peers[d.peer]
		if !ok {
			peer = d.peer.String()
			peers[d.peer] = peer
		}
		sampling := intervals[d.sampling]
		if sampling == nil {
			v := d.sampling
			sampling, intervals[d.sampling] = &v, &v
		}
		f := d.flow(peer, sampling)
		f.Partial = partial
		switch {
		case d.sampling == 0:
			c.stats.UnknownSampling++
		case d.sampling > 1:
			c.stats.Sampled++
		}
		out = append(out, f)
	}
	slices.SortStableFunc(out, func(a, b correlate.Flow) int { return a.Time.Compare(b.Time) })
	c.stats.Written = len(out)
	return out, c.stats
}

// conversations counts the conversation records whose bytes are in no flow
// log: those of a connection that has none, fewer than the record names, or
// none for part of its time.
func (c *Converter) conversations() {
	if len(c.talks) == 0 {
		return
	}
	logged := map[connection]talk{}
	seen := map[[16]byte]bool{} // a flow log delivered twice counts once
	for _, r := range c.recs {
		k := connectionOf(r.srcAddr, r.srcPort, r.dstAddr, r.dstPort, r.proto)
		if _, ok := c.talks[k]; ok && !seen[r.hash] {
			seen[r.hash] = true
			logged[k] = logged[k].add(r.startMs, r.endMs)
		}
	}
	slack := c.opts.Slack.Milliseconds()
	for k, t := range c.talks {
		l := logged[k]
		if l.records == 0 || int64(l.records) < t.said || (t.startMs > 0 && (l.startMs > t.startMs+slack || l.endMs < t.endMs-slack)) {
			c.stats.NotJudged[reasonNoFlowLog] += t.records
			if c.stats.Ignored[reasonConversation] -= t.records; c.stats.Ignored[reasonConversation] == 0 {
				delete(c.stats.Ignored, reasonConversation)
			}
		}
	}
}

// translate deals with connections to an address that may not be where the
// packets went: a Service, a load balancer or a node address. When packet
// translation names a backend outside the cluster, the record is rewritten to
// it. It returns the connections, as they are then, whose backend is not
// known: to a Service or to a cluster address with no object. The value is
// true where no translation says anything about the destination.
func (c *Converter) translate() map[tuple]bool {
	unknown := map[tuple]bool{}
	for i := range c.recs {
		r := &c.recs[i]
		if r.dst.kind == kindPod {
			continue
		}
		if r.dst.kind != kindService {
			if scope, _ := c.scope(r.dst, r.dstAddr, r.dstPort); scope != correlate.ScopeCluster {
				continue
			}
		}
		// A node has an object, so its address alone is not a gap.
		open := r.dst.kind != kindNode
		b, ok := c.backends[r.tuple()]
		if !ok || !b.addr.IsValid() || b.addr == r.dstAddr {
			if open {
				// An invalid address means two different answers.
				unknown[r.tuple()] = !ok || b.addr == r.dstAddr
			}
			continue
		}
		if b.kind == kindPod || b.kind == kindNode {
			continue
		}
		switch scope, _ := c.scope(&end{}, b.addr, b.port); scope {
		case correlate.ScopeCluster:
		case correlate.ScopeExternal:
			r.dstAddr, r.dstPort, r.dst = b.addr, b.port, c.end(end{})
			// The same packets may also be recorded after translation: a
			// second point of observation, reconciled like a second node.
			r.observer = c.name(r.observer + "|translated")
		default:
			if open {
				unknown[r.tuple()] = false
			}
		}
	}
	return unknown
}

// order puts the records of one connection together, in time order.
func order(a, b record) int {
	return cmp.Or(
		a.srcAddr.Compare(b.srcAddr), a.dstAddr.Compare(b.dstAddr),
		cmp.Compare(a.srcPort, b.srcPort), cmp.Compare(a.dstPort, b.dstPort),
		cmp.Compare(a.proto, b.proto), cmp.Compare(a.icmpType, b.icmpType), cmp.Compare(a.icmpCode, b.icmpCode),
		cmp.Compare(a.startMs, b.startMs), cmp.Compare(a.endMs, b.endMs),
		cmp.Compare(a.observer, b.observer), slices.Compare(a.hash[:], b.hash[:]))
}

func addBytes(a, b int64) int64 { return min(a+b, maxBytes) }

// dedupe takes the records of one direction of one connection, in time
// order. It works in place and returns what to keep.
func (c *Converter) dedupe(rs []record) []record {
	// A message delivered twice is the same line.
	n := len(rs)
	rs = slices.CompactFunc(rs, func(a, b record) bool { return a.hash == b.hash && a.observer == b.observer })
	c.stats.Merged += n - len(rs)

	slack := c.opts.Slack.Milliseconds()
	kept := rs[:0]
	for from := 0; from < len(rs); {
		to, last := from+1, rs[from].endMs
		for to < len(rs) && rs[to].startMs <= last+slack {
			last = max(last, rs[to].endMs)
			to++
		}
		kept = append(kept, c.reconcile(rs[from:to], slack)...)
		from = to
	}
	return kept
}

// reconcile takes a stretch of records that are close in time.
//
// One agent holds one entry per connection in its flow map and empties it
// when it reports, so its records are different packets and add up. Two
// agents count the same packets. The observer with the most bytes is kept.
// Of another one, a record further than the clock difference from everything
// kept holds packets nobody else saw, and is added. The bytes of the rest
// have to be found among the kept records of about the same time; when they
// are not, or anything had to be added, some traffic may be missing.
func (c *Converter) reconcile(rs []record, slack int64) []record {
	if len(rs) == 1 {
		return rs
	}
	// What the copies know about the two ends, taken together.
	var src, dst end
	sampling := int64(1)
	unknown := false
	for _, r := range rs {
		if !src.add(*r.src) || !dst.add(*r.dst) {
			c.stats.NotJudged[reasonConflict] += len(rs)
			return nil
		}
		unknown = unknown || r.sampling == 0
		sampling = max(sampling, r.sampling)
	}
	if unknown && sampling == 1 {
		sampling = 0
	}
	s, d := c.end(src), c.end(dst)

	observers, sure := split(rs)
	slices.SortStableFunc(observers, func(a, b observer) int { return cmp.Compare(b.bytes, a.bytes) })
	if len(observers) > maxObservers {
		observers, sure = observers[:maxObservers], false
	}
	chosen := observers[0].recs
	for _, o := range observers[1:] {
		covered := union(chosen)
		var near, far []record
		for _, r := range o.recs {
			if covered.within(r, slack) {
				near = append(near, r)
			} else {
				far = append(far, r)
			}
		}
		if !found(chosen, near) {
			sure = false
		}
		if len(far) > 0 {
			chosen = append(slices.Clip(chosen), far...)
			slices.SortStableFunc(chosen, func(a, b record) int { return cmp.Compare(a.endMs, b.endMs) })
			sure = false
		}
	}
	if !sure {
		c.stats.Unreconciled++
	}
	for i := range chosen {
		chosen[i].src, chosen[i].dst, chosen[i].sampling = s, d, sampling
	}
	c.stats.Merged += len(rs) - len(chosen)
	return chosen
}

// observer is the records of one point of observation, ordered by end.
type observer struct {
	recs  []record
	bytes int64
}

// split groups records by observer, in copies. Without an agent address, two
// nodes can look alike: records that overlap then count as two observers,
// and the result is not sure.
func split(rs []record) (out []observer, sure bool) {
	sure = true
	at := map[string][]int{}
	for _, r := range rs {
		i, mine := -1, at[r.observer]
		switch {
		case r.agent && len(mine) > 0:
			i = mine[0]
		case !r.agent:
			// Only the newest lanes are tried, so that a file of overlapping
			// records costs no more than any other.
			for n := len(mine) - 1; n >= 0 && n >= len(mine)-8; n-- {
				if l := out[mine[n]].recs; l[len(l)-1].endMs <= r.startMs {
					i = mine[n]
					break
				}
			}
			if i < 0 && len(mine) > 0 {
				sure = false
			}
		}
		if i < 0 {
			i = len(out)
			out = append(out, observer{})
			at[r.observer] = append(mine, i)
		}
		out[i].recs = append(out[i].recs, r)
		out[i].bytes = addBytes(out[i].bytes, r.bytes)
	}
	for i := range out {
		slices.SortStableFunc(out[i].recs, func(a, b record) int { return cmp.Compare(a.endMs, b.endMs) })
	}
	return out, sure
}

// spans are disjoint stretches of time, in order.
type spans [][2]int64

func union(rs []record) spans {
	s := make(spans, len(rs))
	for i, r := range rs {
		s[i] = [2]int64{r.startMs, r.endMs}
	}
	slices.SortFunc(s, func(a, b [2]int64) int { return cmp.Compare(a[0], b[0]) })
	out := s[:0]
	for _, x := range s {
		if n := len(out); n > 0 && x[0] <= out[n-1][1] {
			out[n-1][1] = max(out[n-1][1], x[1])
		} else {
			out = append(out, x)
		}
	}
	return out
}

// within reports whether r comes within slack of one of the spans.
func (s spans) within(r record, slack int64) bool {
	i, _ := slices.BinarySearchFunc(s, r.startMs-slack, func(x [2]int64, t int64) int { return cmp.Compare(x[1], t) })
	return i < len(s) && s[i][0] <= r.endMs+slack
}

// found reports whether the bytes of every record of want are among those of
// have at about the same time, each byte of have used once. Both are ordered
// by end, and the earliest bytes that fit are used first.
func found(have, want []record) bool {
	left := make([]int64, len(have))
	longest := int64(0)
	for i, r := range have {
		left[i] = r.bytes
		longest = max(longest, r.endMs-r.startMs)
	}
	used := 0 // have[:used] has nothing left
	for _, w := range want {
		// Two nodes do not merge segments alike: one percent is let go.
		need := w.bytes - w.bytes/100
		i, _ := slices.BinarySearchFunc(have, w.startMs-sameTime, func(r record, t int64) int { return cmp.Compare(r.endMs, t) })
		i = max(i, used)
		for n := 0; need > 0 && i < len(have) && n < maxLookBack; i, n = i+1, n+1 {
			if have[i].endMs-longest > w.endMs+sameTime {
				break
			}
			if have[i].startMs <= w.endMs+sameTime {
				take := min(need, left[i])
				need, left[i] = need-take, left[i]-take
			}
		}
		if need > 0 {
			return false
		}
		for used < len(have) && left[used] == 0 {
			used++
		}
	}
	return true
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
	source, peerEnd     *end
	local, peer         netip.Addr
	scope               string
	startMs, endMs      int64
	out, in             int64
	sampling            int64
	localPort, peerPort uint16
	proto               uint8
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
			c.stats.Ignored[ReasonNode]++
			return directed{}, false
		case NodeInclude:
			outbound = r.src.kind == kindNode
		default:
			c.stats.NotJudged[ReasonNode]++
			return directed{}, false
		}
	default:
		c.stats.NotJudged[reasonNoSource]++
		return directed{}, false
	}
	d := directed{source: r.src, peerEnd: r.dst, local: r.srcAddr, peer: r.dstAddr, localPort: r.srcPort, peerPort: r.dstPort,
		proto: r.proto, startMs: r.startMs, endMs: r.endMs, out: r.bytes, sampling: r.sampling}
	if !outbound {
		d.source, d.peerEnd = r.dst, r.src
		d.local, d.peer, d.localPort, d.peerPort = r.dstAddr, r.srcAddr, r.dstPort, r.srcPort
		d.out, d.in = 0, r.bytes
	}
	if d.source.node == "" {
		c.stats.NotJudged[reasonNoNode]++
		return directed{}, false
	}
	var why string
	if d.scope, why = c.scope(d.peerEnd, d.peer, d.peerPort); why != "" {
		c.stats.NotJudged[why]++
		return directed{}, false
	}
	return d, true
}

// scope says whether the peer is in the cluster: by its Kubernetes object
// first, then by the ranges the operator gave. It does not guess.
func (c *Converter) scope(peer *end, a netip.Addr, port uint16) (scope, why string) {
	switch peer.kind {
	case kindPod, kindNode, kindService:
		return correlate.ScopeCluster, ""
	}
	// A DNS cache on the node, part of the cluster like the DNS Service.
	if a.Is4() && a.IsLinkLocalUnicast() && a != metadataAddr && port == 53 {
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
// source. It reorders and shortens the slice it is given.
func (c *Converter) pair(all []directed) []directed {
	alone := func(d *directed) bool { return d.peerEnd.kind == kindPod && d.source.kind == kindPod }
	way := func(d *directed) int {
		if d.in > 0 {
			return 1
		}
		return 0
	}
	conv := func(a, b *directed) int {
		return cmp.Or(
			cmp.Compare(a.source.node, b.source.node), cmp.Compare(a.source.ns, b.source.ns), cmp.Compare(a.source.name, b.source.name),
			a.local.Compare(b.local), a.peer.Compare(b.peer),
			cmp.Compare(a.localPort, b.localPort), cmp.Compare(a.peerPort, b.peerPort), cmp.Compare(a.proto, b.proto))
	}
	slices.SortStableFunc(all, func(a, b directed) int {
		return cmp.Or(conv(&a, &b), cmp.Compare(way(&a), way(&b)), cmp.Compare(a.startMs, b.startMs))
	})
	out := all[:0] // never ahead of what has been read
	var group []directed
	for from := 0; from < len(all); {
		to := from + 1
		for to < len(all) && conv(&all[from], &all[to]) == 0 {
			to++
		}
		mid := from
		for mid < to && way(&all[mid]) == 0 {
			mid++
		}
		// The group is copied: the output may run into records not yet read.
		group = append(group[:0], all[from:to]...)
		sent, in := group[:mid-from], group[mid-from:]
		i, j := 0, 0
		for i < len(sent) && j < len(in) {
			a, b := sent[i], in[j]
			switch {
			case !alone(&a) && !alone(&b) && a.startMs <= b.endMs+pairSlack && b.startMs <= a.endMs+pairSlack &&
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
			case a.startMs <= b.startMs:
				out = append(out, a)
				i++
			default:
				out = append(out, b)
				j++
			}
		}
		out = append(out, sent[i:]...)
		out = append(out, in[j:]...)
		from = to
	}
	return out
}

// flow writes d as a flow record. peer is its address as text, and sampling
// a value the records share.
func (d *directed) flow(peer string, sampling *int64) correlate.Flow {
	f := correlate.Flow{
		SchemaVersion: correlate.FlowSchemaVersion, Type: "flow",
		Time: time.UnixMilli(d.startMs).UTC(), DurationSeconds: float64(d.endMs-d.startMs) / 1000,
		Node: d.source.node, Namespace: d.source.ns, Pod: d.source.name,
		Peer: peer, PeerPort: int(d.peerPort), PeerScope: d.scope,
		Protocol: protocol(d.proto), BytesOut: d.out, BytesIn: d.in, Sampling: sampling,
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
