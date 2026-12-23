// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package netobserv

import (
	"bytes"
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

// record is one flow log: packets from src to dst, seen by one agent.
type record struct {
	srcAddr, dstAddr netip.Addr
	srcPort, dstPort uint16
	proto            uint8
	src, dst         end
	startMs, endMs   int64
	bytes, packets   int64
	sampling         int64 // 1 every packet, N one in N, 0 not known
	observer         string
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
func parse(line []byte, declared int64) (r record, cluster, ignored, bad string) {
	f, ok := object(line)
	if ok {
		f, ok = unwrap(f)
	}
	if !ok {
		return r, "", "", reasonJSON
	}
	if openTelemetry(f) {
		return r, "", "", reasonOTel
	}
	cluster, _ = f.text("K8S_ClusterName")
	switch kind, ok := f.text("_RecordType"); {
	case !ok:
		return r, cluster, "", reasonJSON
	case kind != "" && kind != "flowLog":
		// Conversation records repeat the bytes of the flow logs.
		return r, cluster, reasonConversation, ""
	}
	if string(f["Duplicate"]) == "true" {
		return r, cluster, reasonMarked, ""
	}
	_, hasSrc := f["SrcAddr"]
	_, hasDst := f["DstAddr"]
	if etype, present, ok := f.number("Etype"); !hasSrc && !hasDst && present && ok && etype != 0x0800 && etype != 0x86dd {
		return r, cluster, reasonNotIP, ""
	}
	var ok1, ok2 bool
	r.srcAddr, ok1 = address(f, "SrcAddr")
	r.dstAddr, ok2 = address(f, "DstAddr")
	if !ok1 || !ok2 {
		return r, cluster, "", reasonAddr
	}

	proto, present, ok := f.number("Proto")
	if !present || !ok || proto < 0 || proto > 255 {
		return r, cluster, "", reasonProto
	}
	r.proto = uint8(proto)
	for key, dst := range map[string]*uint16{"SrcPort": &r.srcPort, "DstPort": &r.dstPort} {
		v, _, ok := f.number(key)
		if !ok || v < 0 || v > 65535 {
			return r, cluster, "", reasonProto
		}
		*dst = uint16(v)
	}

	var present2 bool
	r.bytes, present, ok = f.number("Bytes")
	if !present || !ok || r.bytes < 0 || r.bytes > maxBytes {
		return r, cluster, "", reasonBytes
	}
	r.packets, _, ok = f.number("Packets")
	if !ok {
		return r, cluster, "", reasonBytes
	}

	r.startMs, present, ok = f.number("TimeFlowStartMs")
	var ok3 bool
	r.endMs, present2, ok3 = f.number("TimeFlowEndMs")
	if !present || !present2 || !ok || !ok3 || r.startMs < minTimeMs || r.endMs > maxTimeMs ||
		r.endMs < r.startMs || r.endMs-r.startMs > maxDuration {
		return r, cluster, "", reasonTime
	}

	switch v, present, ok := f.number("Sampling"); {
	case !ok || v < 0 || v > maxInterval:
		return r, cluster, "", reasonSampling
	case !present:
		r.sampling = declared
	default:
		r.sampling = max(v, 1) // 0 and 1 both mean every packet
	}

	var why string
	if r.src, why = f.end("Src"); why != "" {
		return r, cluster, "", why
	}
	if r.dst, why = f.end("Dst"); why != "" {
		return r, cluster, "", why
	}

	// Who saw the packets. Records of different observers may count the same
	// packets; without the agent address, direction and interfaces stand in.
	agent, _ := f.text("AgentIP")
	if agent == "" {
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
	r.observer = strings.Clone(agent)
	return r, cluster, "", ""
}
