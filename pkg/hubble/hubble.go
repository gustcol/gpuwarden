// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package hubble turns a saved flow export of Cilium Hubble into the contact
// records of gpuwarden correlate (docs/flows-schema.md). It reads what it is
// given and contacts nothing. Hubble counts no bytes, so a contact says only
// who talked to whom, and when.
//
// The input is the JSON lines of the Hubble exporter or of
// "hubble observe -o jsonpb". Each line is an ExportEvent or a
// GetFlowsResponse, with the field names of the protobuf definitions:
// https://github.com/cilium/cilium/blob/v1.20.6/api/v1/observer/observer.proto
// https://github.com/cilium/cilium/blob/v1.20.6/api/v1/flow/flow.proto
// https://docs.cilium.io/en/stable/observability/hubble/configuration/export/
//
// The input is untrusted. A line that cannot be judged is counted by reason
// and never guessed at.
package hubble

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/correlate"
	"github.com/gustcol/gpuwarden/pkg/netobserv"
)

// Reasons something is left out or unknown although it may matter.
const (
	reasonJSON     = "not a Hubble event in JSON (cut line, or another file?)"
	reasonLongLine = "line longer than 1 MiB"
	reasonLost     = "Hubble reports that it lost events"
	reasonNodeGone = "Hubble reports a node it could not read"
	reasonTime     = "flow without a usable time"
	reasonVerdict  = "flow without a known verdict"
	reasonAddr     = "flow with a missing or bad address"
	reasonProto    = "flow with a missing or unknown protocol"
	reasonName     = "flow with a bad node, namespace or pod name"
	reasonNoPod    = "endpoint of a namespace without a pod name"
	reasonPodNode  = "pod whose node cannot be told (export of every node needed)"
	reasonNodeAddr = "between node addresses of nodes that are not in the input"
	reasonRemote   = "pod of another cluster (ClusterMesh)"
	reasonUnnamed  = "pod that Hubble did not name (starting or deleted)"
	reasonNoRange  = "address that Cilium does not know as in or out of the cluster (--external-cidr for those outside)"
	reasonInRange  = "address in --cluster-cidr that Cilium names no pod or node for"
)

// Reasons something is left out because no contact is lost.
const (
	ignoredEvent     = "agent and debug events"
	ignoredRewritten = "second sight of a pod's connection, after the node put its own address on it"
	ignoredDropped   = "dropped or failed, so nothing was delivered"
	ignoredSocket    = "socket events (the packets are recorded too)"
	ignoredHealth    = "Cilium health checks"
	ignoredMulticast = "multicast"
	ignoredNode      = "without a pod at either end (--node-traffic ignore)"
)

// Stats says what happened to the lines that were read.
type Stats struct {
	Lines, Flows, Written int
	NotJudged, Ignored    map[string]int
}

// Incomplete reports whether the output may be less than the contacts the
// input stands for.
func (s Stats) Incomplete() bool { return s.Written == 0 || len(s.NotJudged) > 0 }

// Options tune a conversion.
type Options struct {
	ClusterCIDRs, ExternalCIDRs []netip.Prefix
	// NodeTraffic is netobserv.NodeInclude (default), NodeIgnore or NodeReport,
	// for traffic without a pod at either end.
	NodeTraffic string
	MaxRecords  int
}

type kind uint8

const (
	unknown kind = iota // by address and ranges
	pod
	host   // the node that saw the flow
	remote // another node
	world
	ingress
	unnamed // a pod Hubble did not name
)

// end is one side of a flow.
type end struct {
	kind          kind
	ns, name      string
	node, cluster string // node only for host
	addr          netip.Addr
	port          uint16
	// identity is kept only on a pod without a name: two of those must stay
	// apart. A named pod is one end whatever its identity.
	identity uint32
}

type key struct {
	src, dst end
	proto    string
	minute   int64
}

type span struct {
	first, last time.Time
	// ids are the identities a named source pod was seen with. 0, an export
	// without them, is never listed.
	ids []uint32
}

// maxIdentities bounds ids. A pod changes identity with its labels.
const maxIdentities = 8

type podKey struct {
	ns, name string
	addr     netip.Addr
}

// Converter collects flows and turns them into contacts.
type Converter struct {
	opts     Options
	contacts map[key]span
	// Where a pod and a node address were seen to be. "" means two nodes.
	podNode  map[podKey]string
	nodeAddr map[netip.Addr]string
	cluster  string // of the local pods
	stats    Stats
}

// New returns an empty converter.
func New(o Options) *Converter {
	if o.MaxRecords <= 0 {
		o.MaxRecords = netobserv.DefaultMaxRecords
	}
	if o.NodeTraffic == "" {
		o.NodeTraffic = netobserv.NodeInclude
	}
	return &Converter{opts: o, contacts: map[key]span{}, podNode: map[podKey]string{}, nodeAddr: map[netip.Addr]string{},
		stats: Stats{NotJudged: map[string]int{}, Ignored: map[string]int{}}}
}

// line is what is read of one line. Nothing of the layer 7 part is read: it
// holds paths, headers and DNS names.
type line struct {
	Flow       *flow            `json:"flow"`
	Lost       *json.RawMessage `json:"lost_events"`
	NodeStatus *struct {
		State string `json:"state_change"`
	} `json:"node_status"`
	Agent    *json.RawMessage `json:"agent_event"`
	Debug    *json.RawMessage `json:"debug_event"`
	NodeName string           `json:"node_name"`
}

type flow struct {
	Time    string `json:"time"`
	Verdict string `json:"verdict"`
	Type    string `json:"Type"`
	IP      *struct {
		Source      string `json:"source"`
		Destination string `json:"destination"`
	} `json:"IP"`
	L4       map[string]json.RawMessage `json:"l4"`
	Source   endpoint                   `json:"source"`
	Dest     endpoint                   `json:"destination"`
	NodeName string                     `json:"node_name"`
	Point    string                     `json:"trace_observation_point"`
	IsReply  *bool                      `json:"is_reply"`
}

type endpoint struct {
	Identity uint32   `json:"identity"`
	Cluster  string   `json:"cluster_name"`
	NS       string   `json:"namespace"`
	Labels   []string `json:"labels"`
	Pod      string   `json:"pod_name"`
}

// Read reads one input of JSON lines. An error means the input cannot be used
// at all.
func (c *Converter) Read(r io.Reader) error {
	return netobserv.ReadLines(r, func(n int, data []byte, long bool) error {
		c.stats.Lines++
		if long {
			c.stats.NotJudged[reasonLongLine]++
			return nil
		}
		var l line
		if data[0] != '{' || json.Unmarshal(data, &l) != nil {
			c.stats.NotJudged[reasonJSON]++
			return nil
		}
		switch {
		case l.Flow != nil:
			c.stats.Flows++
			if l.Flow.NodeName == "" {
				l.Flow.NodeName = l.NodeName
			}
			if err := c.add(l.Flow); err != nil {
				return fmt.Errorf("line %d: %w", n, err)
			}
		case l.Lost != nil:
			c.stats.NotJudged[reasonLost]++
		case l.NodeStatus != nil:
			if l.NodeStatus.State != "NODE_CONNECTED" {
				c.stats.NotJudged[reasonNodeGone]++
			} else {
				c.stats.Ignored[ignoredEvent]++
			}
		case l.Agent != nil || l.Debug != nil:
			c.stats.Ignored[ignoredEvent]++
		default:
			c.stats.NotJudged[reasonJSON]++
		}
		return nil
	})
}

// classify reads one endpoint. why is set when it cannot be used.
func classify(e endpoint, node string) (out end, health bool, why string) {
	out.cluster, out.identity = e.Cluster, e.Identity
	if e.Pod != "" {
		if e.NS == "" || !netobserv.KubeName(e.NS) || !netobserv.KubeName(e.Pod) {
			return out, false, reasonName
		}
		out.kind, out.ns, out.name = pod, strings.Clone(e.NS), strings.Clone(e.Pod)
		return out, false, ""
	}
	if e.NS != "" {
		return out, false, reasonNoPod
	}
	// The labels of the reserved identities are set by Cilium; those of a pod
	// start with "k8s:".
	// https://docs.cilium.io/en/stable/gettingstarted/terminology/#reserved-labels
	has := func(l string) bool { return slices.Contains(e.Labels, l) }
	switch {
	case has("reserved:health"):
		return out, true, ""
	case has("reserved:host"):
		out.kind, out.node = host, node
	case has("reserved:remote-node"):
		out.kind = remote
	case has("reserved:ingress"):
		out.kind = ingress
	case has("reserved:world"), has("reserved:world-ipv4"), has("reserved:world-ipv6"),
		slices.ContainsFunc(e.Labels, func(l string) bool { return strings.HasPrefix(l, "cidr:") }):
		out.kind = world
	case slices.ContainsFunc(e.Labels, func(l string) bool { return strings.HasPrefix(l, "k8s:") }):
		out.kind = unnamed
	}
	return out, false, ""
}

// kubeNode cuts the cluster name off "cluster/node".
func kubeNode(s string) string { return s[strings.LastIndexByte(s, '/')+1:] }

var verdicts = map[string]bool{"FORWARDED": true, "REDIRECTED": true, "AUDIT": true, "TRACED": true, "TRANSLATED": true,
	"DROPPED": false, "ERROR": false}

func (c *Converter) add(f *flow) error {
	delivered, known := verdicts[f.Verdict]
	switch {
	case !known:
		c.stats.NotJudged[reasonVerdict]++
		return nil
	case !delivered:
		c.stats.Ignored[ignoredDropped]++
		return nil
	case f.Type == "SOCK":
		c.stats.Ignored[ignoredSocket]++
		return nil
	}
	at, err := time.Parse(time.RFC3339Nano, f.Time)
	if err != nil || at.Year() < 2000 || at.Year() > 2100 {
		c.stats.NotJudged[reasonTime]++
		return nil
	}
	if f.IP == nil {
		// Layer 2 only, such as ARP.
		c.stats.Ignored["not IP traffic"]++
		return nil
	}
	srcIP, err1 := netip.ParseAddr(f.IP.Source)
	dstIP, err2 := netip.ParseAddr(f.IP.Destination)
	if err1 != nil || err2 != nil || srcIP.Zone() != "" || dstIP.Zone() != "" {
		c.stats.NotJudged[reasonAddr]++
		return nil
	}
	srcIP, dstIP = srcIP.Unmap(), dstIP.Unmap()
	if dstIP.IsMulticast() || srcIP.IsUnspecified() || dstIP.IsUnspecified() || srcIP.IsMulticast() {
		c.stats.Ignored[ignoredMulticast]++
		return nil
	}
	node := kubeNode(f.NodeName)
	if node == "" || !netobserv.KubeName(node) {
		c.stats.NotJudged[reasonName]++
		return nil
	}
	node = strings.Clone(node)
	src, h1, why1 := classify(f.Source, node)
	dst, h2, why2 := classify(f.Dest, node)
	switch {
	case h1 || h2:
		c.stats.Ignored[ignoredHealth]++
		return nil
	case cmp.Or(why1, why2) != "":
		c.stats.NotJudged[cmp.Or(why1, why2)]++
		return nil
	}
	src.addr, dst.addr = srcIP, dstIP

	k := key{minute: at.Unix() / 60}
	if len(f.L4) != 1 {
		c.stats.NotJudged[reasonProto]++
		return nil
	}
	for name, raw := range f.L4 {
		var ports struct {
			Source      uint16 `json:"source_port"`
			Destination uint16 `json:"destination_port"`
		}
		switch name {
		case "TCP":
			k.proto = "tcp"
		case "UDP":
			k.proto = "udp"
		case "SCTP":
			k.proto = "sctp"
		case "ICMPv4":
			k.proto = "icmp"
		case "ICMPv6":
			k.proto = "icmpv6"
		default:
			c.stats.NotJudged[reasonProto]++
			return nil
		}
		if json.Unmarshal(raw, &ports) != nil {
			c.stats.NotJudged[reasonProto]++
			return nil
		}
		src.port, dst.port = ports.Source, ports.Destination
	}

	// Where the pods and nodes are: the end that is on the node that saw the
	// flow is told by the point of observation.
	var local *end
	switch f.Point {
	case "FROM_ENDPOINT", "TO_STACK", "TO_OVERLAY", "TO_NETWORK":
		local = &src
	case "TO_ENDPOINT":
		local = &dst
	}
	if local != nil && local.kind == pod {
		if err := c.sameCluster(local.cluster); err != nil {
			return err
		}
		pk := podKey{local.ns, local.name, local.addr}
		if old, ok := c.podNode[pk]; !ok {
			if len(c.podNode) >= c.opts.MaxRecords {
				return fmt.Errorf("more than %d pods", c.opts.MaxRecords)
			}
			c.podNode[pk] = node
		} else if old != node {
			c.podNode[pk] = ""
		}
	}
	for _, e := range []*end{&src, &dst} {
		if e.kind != host {
			continue
		}
		if old, ok := c.nodeAddr[e.addr]; !ok {
			if len(c.nodeAddr) >= c.opts.MaxRecords {
				return fmt.Errorf("more than %d node addresses", c.opts.MaxRecords)
			}
			c.nodeAddr[e.addr] = node
		} else if old != node {
			c.nodeAddr[e.addr] = ""
		}
	}

	// The source of a contact is who opened the connection, the pod where only
	// one end is a pod, and a node where neither is.
	if f.IsReply != nil && *f.IsReply {
		src, dst = dst, src
	}
	isNode := func(e end) bool { return e.kind == host || e.kind == remote }
	isPod := func(e end) bool { return e.kind == pod || e.kind == unnamed }
	switch {
	case !isPod(src) && isPod(dst),
		!isPod(src) && !isPod(dst) && !isNode(src) && isNode(dst),
		f.IsReply == nil && src.kind == pod && dst.kind == pod && src.port < dst.port:
		src, dst = dst, src
	}
	var id uint32
	if src.kind == pod {
		id = src.identity
	}
	for _, e := range []*end{&src, &dst} {
		if e.kind != unnamed {
			e.identity = 0
		}
	}
	k.src, k.dst = src, dst

	s, ok := c.contacts[k]
	if !ok {
		if len(c.contacts) >= c.opts.MaxRecords {
			return fmt.Errorf("more than %d contacts; split the input by time or raise --max-records", c.opts.MaxRecords)
		}
		s = span{first: at, last: at}
	}
	if id != 0 && len(s.ids) < maxIdentities && !slices.Contains(s.ids, id) {
		s.ids = append(s.ids, id)
	}
	if at.Before(s.first) {
		s.first = at
	}
	if at.After(s.last) {
		s.last = at
	}
	c.contacts[k] = s
	return nil
}

func (c *Converter) sameCluster(name string) error {
	if c.cluster != "" && name != c.cluster {
		// Two clusters may use the same node and pod names.
		return fmt.Errorf("the input holds flows of more than one cluster; convert them one at a time")
	}
	c.cluster = strings.Clone(name)
	return nil
}

// Finish returns the contacts in time order.
func (c *Converter) Finish() ([]correlate.Flow, Stats) {
	c.joinNodes()
	keys := make([]key, 0, len(c.contacts))
	for k := range c.contacts {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int {
		x, y := c.contacts[a], c.contacts[b]
		return cmp.Or(x.first.Compare(y.first), compare(a.src, b.src), compare(a.dst, b.dst), cmp.Compare(a.proto, b.proto), cmp.Compare(a.minute, b.minute))
	})
	named := map[sight]bool{}
	for _, k := range keys {
		for _, id := range c.contacts[k].ids {
			named[sight{c.nodeOf(k.src), id, k.src.port, k.dst.addr, k.dst.port, k.proto, k.minute}] = true
		}
	}
	out := make([]correlate.Flow, 0, len(keys))
	for _, k := range keys {
		if k.src.kind == unnamed || k.dst.kind == unnamed {
			c.unnamedEnd(k, named)
			continue
		}
		if f, ok := c.contact(k, c.contacts[k]); ok {
			out = append(out, f)
		}
	}
	for i := range out {
		out[i].Partial = len(c.stats.NotJudged) > 0
	}
	c.stats.Written = len(out)
	return out, c.stats
}

// joinNodes makes one of the two sights of traffic between nodes: the node
// that sends sees itself as the host, the other one sees a remote node.
func (c *Converter) joinNodes() {
	isNode := func(e end) bool { return (e.kind == host || e.kind == remote) && c.nodeAddr[e.addr] != "" }
	for k, s := range c.contacts {
		if !isNode(k.src) || !isNode(k.dst) {
			continue
		}
		j := k
		j.src = end{kind: remote, addr: k.src.addr, port: k.src.port}
		j.dst = end{kind: remote, addr: k.dst.addr, port: k.dst.port}
		if j == k {
			continue
		}
		if o, ok := c.contacts[j]; ok {
			if o.first.Before(s.first) {
				s.first = o.first
			}
			if o.last.After(s.last) {
				s.last = o.last
			}
		}
		delete(c.contacts, k)
		c.contacts[j] = s
	}
}

// sight is a connection as far as a rewritten source address leaves it
// recognizable.
type sight struct {
	node     string
	identity uint32
	from     uint16 // source port
	peer     netip.Addr
	port     uint16
	proto    string
	minute   int64
}

// unnamedEnd counts a contact with a pod that has no name. With kube-proxy
// replacement and iptables masquerading Cilium reports a packet a second time
// after the NAT, with the pod's identity and labels and the node's address
// (seen with Cilium 1.20.6; BPF masquerading keeps the pod's address). That
// one is left out, but only when a named pod of the same identity on that node
// has the contact from the same port to the same peer. Without that, a line of
// one pod could stand in for the connection of another. Every copy seen kept
// the port; where the NAT changes it, the copy stays not judged.
func (c *Converter) unnamedEnd(k key, named map[sight]bool) {
	// Without an identity nothing says that the two are one pod. No named pod
	// is listed with identity 0, so such a line finds no partner.
	if node := c.nodeAddr[k.src.addr]; k.src.kind == unnamed && node != "" {
		for m := k.minute - 1; m <= k.minute+1; m++ {
			if named[sight{node, k.src.identity, k.src.port, k.dst.addr, k.dst.port, k.proto, m}] {
				c.stats.Ignored[ignoredRewritten]++
				return
			}
		}
	}
	c.stats.NotJudged[reasonUnnamed]++
}

func compare(a, b end) int {
	return cmp.Or(a.addr.Compare(b.addr), cmp.Compare(a.port, b.port), cmp.Compare(a.kind, b.kind),
		cmp.Compare(a.ns, b.ns), cmp.Compare(a.name, b.name), cmp.Compare(a.identity, b.identity), cmp.Compare(a.node, b.node), cmp.Compare(a.cluster, b.cluster))
}

// nodeOf is the node of a pod or node address, "" when it cannot be told.
func (c *Converter) nodeOf(e end) string {
	switch e.kind {
	case pod:
		return c.podNode[podKey{e.ns, e.name, e.addr}]
	case host:
		return e.node
	case remote:
		return c.nodeAddr[e.addr]
	}
	return ""
}

func (c *Converter) contact(k key, s span) (correlate.Flow, bool) {
	skip := func(why string) (correlate.Flow, bool) {
		c.stats.NotJudged[why]++
		return correlate.Flow{}, false
	}
	src, dst := k.src, k.dst
	isNode := func(e end) bool { return e.kind == host || e.kind == remote }
	if src.kind != pod {
		switch {
		case !isNode(src):
			return skip(reasonNoRange)
		case c.opts.NodeTraffic == netobserv.NodeIgnore:
			c.stats.Ignored[ignoredNode]++
			return correlate.Flow{}, false
		case c.opts.NodeTraffic == netobserv.NodeReport:
			return skip(netobserv.ReasonNode)
		}
		// A node whose export is not here can still be the peer.
		if c.nodeOf(src) == "" && isNode(dst) && c.nodeOf(dst) != "" {
			src, dst = dst, src
		}
	}
	for _, e := range []end{src, dst} {
		if e.kind == pod && c.cluster != "" && e.cluster != c.cluster {
			return skip(reasonRemote)
		}
	}
	node := c.nodeOf(src)
	if node == "" {
		if src.kind == pod {
			return skip(reasonPodNode)
		}
		return skip(reasonNodeAddr)
	}
	f := correlate.Flow{
		SchemaVersion: correlate.FlowSchemaVersion, Type: correlate.TypeContact, NoOut: true, NoIn: true,
		Time: s.first.UTC(), DurationSeconds: s.last.Sub(s.first).Seconds(),
		Node: node, Peer: dst.addr.String(), PeerPort: int(dst.port), Protocol: k.proto,
	}
	if src.kind == pod {
		f.Namespace, f.Pod = src.ns, src.name
	}
	switch dst.kind {
	case pod:
		f.PeerScope, f.PeerNamespace, f.PeerPod, f.PeerNode = correlate.ScopeCluster, dst.ns, dst.name, c.nodeOf(dst)
	case host, remote:
		f.PeerScope, f.PeerNode = correlate.ScopeCluster, c.nodeOf(dst)
	case ingress:
		f.PeerScope = correlate.ScopeCluster
	default:
		longest := func(ps []netip.Prefix) int {
			n := -1
			for _, p := range ps {
				if p.Contains(dst.addr) {
					n = max(n, p.Bits())
				}
			}
			return n
		}
		switch in, ex := longest(c.opts.ClusterCIDRs), longest(c.opts.ExternalCIDRs); {
		case in > ex:
			// A peer of the cluster without a name is one that no rule can
			// put to a tenant.
			return skip(reasonInRange)
		case ex > in || dst.kind == world:
			f.PeerScope = correlate.ScopeExternal
		default:
			return skip(reasonNoRange)
		}
	}
	return f, true
}
