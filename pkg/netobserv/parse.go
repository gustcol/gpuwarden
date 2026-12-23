// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package netobserv

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// The field names are those of the flows format reference of the Network
// Observability operator (docs/flows-format.adoc). Keys are matched exactly.

// Kinds of Kubernetes object the enrichment writes.
const (
	kindPod     = "Pod"
	kindNode    = "Node"
	kindService = "Service"
)

// end is what a record says about one of its two ends.
type end struct {
	kind, ns, name, node string
}

// record is one flow log: packets from src to dst, seen by one agent. Up to
// MaxRecords of them are held, so names are kept once and shared.
type record struct {
	srcAddr, dstAddr netip.Addr
	src, dst         *end
	startMs, endMs   int64
	bytes            int64
	observer         string
	hash             [16]byte // of the line, to find one delivered twice
	sampling         int32    // 1 every packet, N one in N, 0 not known
	srcPort, dstPort uint16
	proto            uint8
	icmpType         uint8
	icmpCode         uint8
	agent            bool // observer is the address of an agent
}

// backend is where the node's packet translation sent the packets of a
// connection (XlatDstAddr, XlatDstPort, XlatDstK8S_Type).
type backend struct {
	addr netip.Addr
	port uint16
	kind string
}

// Times outside this range are not milliseconds of a flow: a value in
// seconds, say, lands in 1970.
var (
	minTimeMs = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	maxTimeMs = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
)

const (
	maxBytes    = 1 << 50      // largest counter a flow record of correlate takes
	maxDuration = 86400 * 1000 // milliseconds
	maxInterval = 1 << 30      // largest sampling interval
	maxName     = 253          // longest Kubernetes object name
	maxObserver = 512          // longest text kept to tell two observers apart
)

type fields map[string]json.RawMessage

// object decodes one JSON object.
func object(line []byte) (fields, bool) {
	var f fields
	if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &f) != nil {
		return nil, false
	}
	return f, true
}

// unwrap turns a line of `logcli query --output=jsonl` into the flow it
// holds: the fields of "line" plus the Loki labels, which the operator takes
// out of the line. Any other object is returned as it is.
func unwrap(f fields) (fields, bool) {
	raw, ok := f["line"]
	if !ok {
		return f, true
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return nil, false
	}
	inner, ok := object([]byte(text))
	if !ok {
		return nil, false
	}
	if raw, ok := f["labels"]; ok {
		var labels map[string]string
		if json.Unmarshal(raw, &labels) != nil {
			return nil, false
		}
		for k, v := range labels {
			if _, there := inner[k]; !there {
				inner[k], _ = json.Marshal(v)
			}
		}
	}
	return inner, true
}

// openTelemetry recognises the renamed keys of the OpenTelemetry exporter and
// the OTLP envelope. That shape drops Sampling and _RecordType, so it cannot
// be converted without risking a wrong result.
func openTelemetry(f fields) bool {
	for _, k := range []string{"resourceLogs", "source.address", "destination.address", "host.direction", "timeflowstart"} {
		if _, ok := f[k]; ok {
			return true
		}
	}
	return false
}

// number reads an integer. present is false when the field is missing or
// null; ok is false for anything that is not a plain integer.
func (f fields) number(key string) (v int64, present, ok bool) {
	raw, found := f[key]
	if !found || string(raw) == "null" {
		return 0, false, true
	}
	v, err := strconv.ParseInt(string(raw), 10, 64)
	return v, true, err == nil
}

// text reads a string; a missing field is "".
func (f fields) text(key string) (string, bool) {
	raw, found := f[key]
	if !found {
		return "", true
	}
	var s string
	err := json.Unmarshal(raw, &s)
	return s, err == nil
}

// kubeName accepts what Kubernetes accepts as an object name, so that nothing
// taken from input can carry a control character or an escape sequence.
func kubeName(s string) bool {
	if len(s) > maxName {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// end reads the Kubernetes fields of one side ("Src" or "Dst"). A reason
// other than "" means the record cannot be used.
func (f fields) end(side string) (end, string) {
	var e end
	var ok [4]bool
	e.kind, ok[0] = f.text(side + "K8S_Type")
	e.ns, ok[1] = f.text(side + "K8S_Namespace")
	e.name, ok[2] = f.text(side + "K8S_Name")
	e.node, ok[3] = f.text(side + "K8S_HostName")
	if ok != [4]bool{true, true, true, true} || !kubeName(e.ns) || !kubeName(e.name) || !kubeName(e.node) {
		return end{}, reasonName
	}
	if e.kind == "" && (e.name != "" || e.ns != "") {
		return end{}, reasonNoKind
	}
	switch e.kind {
	case kindPod:
		if e.ns == "" || e.name == "" {
			return end{}, reasonNoKind
		}
	case kindNode:
		if e.node == "" {
			e.node = e.name
		}
		e.ns, e.name = "", ""
	case kindService:
		e.node = ""
	default:
		e = end{} // a kind the enrichment does not write: judged by address
	}
	return e, ""
}

func address(f fields, key string) (netip.Addr, bool) {
	s, ok := f.text(key)
	if !ok {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

// parse reads one line. It returns the record, or why it was left out:
// ignored when there is nothing in it to judge, bad when there may be.
// parsed is one line: the record and its two ends, or why it was left out.
type parsed struct {
	record
	srcEnd, dstEnd end
	cluster        string
	backend        *backend
	flowLogs       int64 // numFlowLogs of a conversation record
	// ignored: there is nothing in the line to judge. bad: there may be.
	ignored, bad string
}

func parse(line []byte, declared int64) (r parsed) {
	f, ok := object(line)
	if ok {
		f, ok = unwrap(f)
	}
	if !ok {
		r.bad = reasonJSON
		return r
	}
	if openTelemetry(f) {
		r.bad = reasonOTel
		return r
	}
	r.cluster, _ = f.text("K8S_ClusterName")
	r.bad, r.ignored = f.read(&r, declared)
	if r.ignored == reasonConversation {
		f.conversation(&r)
	}
	if r.bad != "" || (r.ignored != "" && r.ignored != reasonNoCount) {
		return r
	}
	// Who saw the packets. Records of different observers may count the same
	// packets; without the agent address, direction and interfaces stand in.
	agent, _ := f.text("AgentIP")
	r.agent = agent != ""
	if !r.agent {
		var b strings.Builder
		for _, k := range []string{"FlowDirection", "IfDirections", "Interfaces"} {
			b.Write(bytes.Trim(f[k], `"`))
			b.WriteByte('|')
		}
		agent = b.String()
	}
	if len(agent) > maxObserver {
		agent = agent[:maxObserver]
	}
	r.observer = agent
	// The pipeline sets TimeReceived when it decodes a message, so it differs
	// between two deliveries of one.
	delete(f, "TimeReceived")
	content, err := json.Marshal(f)
	if err != nil {
		content = line
	}
	sum := sha256.Sum256(content)
	copy(r.hash[:], sum[:])
	return r
}

// conversation reads which connection a conversation record is about, and
// when. One that does not say keeps an invalid address and counts by itself.
func (f fields) conversation(r *parsed) {
	src, ok1 := address(f, "SrcAddr")
	dst, ok2 := address(f, "DstAddr")
	proto, _, ok3 := f.number("Proto")
	srcPort, _, ok4 := f.number("SrcPort")
	dstPort, _, ok5 := f.number("DstPort")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || proto < 0 || proto > 255 ||
		srcPort < 0 || srcPort > 65535 || dstPort < 0 || dstPort > 65535 {
		r.bad, r.ignored = reasonNoFlowLog, ""
		return
	}
	r.srcAddr, r.dstAddr, r.proto = src, dst, uint8(proto)
	r.srcPort, r.dstPort = uint16(srcPort), uint16(dstPort)
	r.flowLogs, _, _ = f.number("numFlowLogs")
	start, _, ok6 := f.number("TimeFlowStartMs")
	stop, _, ok7 := f.number("TimeFlowEndMs")
	if ok6 && ok7 && start >= minTimeMs && stop <= maxTimeMs && start <= stop {
		r.startMs, r.endMs = start, stop
	}
}

// backend reads where packet translation sent the packets, when it says so.
func (f fields) backend() *backend {
	a, ok := address(f, "XlatDstAddr")
	port, _, ok2 := f.number("XlatDstPort")
	kind, ok3 := f.text("XlatDstK8S_Type")
	if !ok || !ok2 || !ok3 || a.IsUnspecified() || port < 0 || port > 65535 {
		return nil
	}
	return &backend{a, uint16(port), kind}
}

// read fills r and says why the record cannot be judged, or holds nothing.
func (f fields) read(r *parsed, declared int64) (bad, ignored string) {
	switch kind, ok := f.text("_RecordType"); {
	case !ok:
		return reasonJSON, ""
	case kind != "" && kind != "flowLog":
		// Conversation records repeat the bytes of the flow logs.
		return "", reasonConversation
	case kind == "":
		// Conversation tracking adds both fields. Without the type, a total
		// of both directions cannot be told from a flow log. A default export
		// has no conversation tracking and none of the three.
		_, hash := f["_HashId"]
		_, count := f["numFlowLogs"]
		if hash || count {
			return reasonNoRecordType, ""
		}
	}
	if string(f["Duplicate"]) == "true" {
		return "", reasonMarked
	}
	_, hasSrc := f["SrcAddr"]
	_, hasDst := f["DstAddr"]
	if etype, present, ok := f.number("Etype"); !hasSrc && !hasDst && present && ok && etype != 0x0800 && etype != 0x86dd {
		return "", reasonNotIP
	}
	var ok1, ok2 bool
	r.srcAddr, ok1 = address(f, "SrcAddr")
	r.dstAddr, ok2 = address(f, "DstAddr")
	if !ok1 || !ok2 {
		return reasonAddr, ""
	}

	proto, present, ok := f.number("Proto")
	if !present || !ok || proto < 0 || proto > 255 {
		return reasonProto, ""
	}
	r.proto = uint8(proto)
	var ports [2]uint16
	for i, key := range []string{"SrcPort", "DstPort"} {
		v, _, ok := f.number(key)
		if !ok || v < 0 || v > 65535 {
			return reasonProto, ""
		}
		ports[i] = uint16(v)
	}
	r.srcPort, r.dstPort = ports[0], ports[1]
	// The agent's flow key holds the ICMP type and code next to the ports.
	var icmp [2]uint8
	for i, key := range []string{"IcmpType", "IcmpCode"} {
		v, _, ok := f.number(key)
		if !ok || v < 0 || v > 255 {
			return reasonProto, ""
		}
		icmp[i] = uint8(v)
	}
	r.icmpType, r.icmpCode = icmp[0], icmp[1]
	r.backend = f.backend()

	bytesSent, hasBytes, ok := f.number("Bytes")
	_, hasPackets, ok3 := f.number("Packets")
	switch {
	case !ok || !ok3 || bytesSent < 0 || bytesSent > maxBytes:
		return reasonBytes, ""
	case !hasBytes && !hasPackets:
		// An entry of one of the agent's side tables, such as packet drops:
		// no packet of the flow was counted.
		ignored = reasonNoCount
	case !hasBytes:
		return reasonBytes, ""
	}
	r.bytes = bytesSent

	start, present, ok := f.number("TimeFlowStartMs")
	stop, present2, ok3 := f.number("TimeFlowEndMs")
	if ignored == "" && (!present || !present2 || !ok || !ok3 || start < minTimeMs || stop > maxTimeMs ||
		stop < start || stop-start > maxDuration) {
		return reasonTime, ""
	}
	r.startMs, r.endMs = start, stop

	switch v, present, ok := f.number("Sampling"); {
	case !ok || v < 0 || v > maxInterval:
		return reasonSampling, ""
	case !present:
		r.sampling = int32(declared)
	default:
		r.sampling = int32(max(v, 1)) // 0 and 1 both mean every packet
	}

	var why string
	if r.srcEnd, why = f.end("Src"); why != "" {
		return why, ""
	}
	if r.dstEnd, why = f.end("Dst"); why != "" {
		return why, ""
	}
	return "", ignored
}
