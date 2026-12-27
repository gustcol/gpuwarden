// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package correlate

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/lists"
)

// UsageRec is a CPU use record (events kind "usage") with where it came from.
type UsageRec struct {
	events.Event
	Ref Ref
}

var errLine = regexp.MustCompile(`^line [0-9]+`)

// LoadEvents reads a file of pkg/events records. CPU use records feed XLR-030,
// flow records join the network layer, and login and job records feed XLR-007.
// Other kinds are counted and not used.
func (d *Dataset) LoadEvents(path string) error {
	// Whoever names a file asks for the rules that read events.
	d.askAccounts, d.askCPU = true, true
	return d.LoadCollectedEvents(path)
}

// LoadCollectedEvents reads an event file of a collection. A collection holds
// what somebody collects anyway, so the file alone asks for no rule: see
// ExpectLogins and ExpectUsage.
func (d *Dataset) LoadCollectedEvents(path string) error {
	d.given["events"] = true
	name := SafeText(filepath.Base(path))
	fail := func(err error) error {
		d.fail(name, []Layer{Network, Host}, err)
		d.badEvents = fmt.Sprintf("the events file %s could not be read", name)
		return fmt.Errorf("%s: %w", SafeText(path), err)
	}
	f, err := openLimited(path)
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	evs, err := events.ReadAll(f)
	if err != nil {
		// The reader's message can quote the input, which may hold a DNS
		// name. Only the line is taken from it.
		return fail(errors.New(strings.TrimSpace(errLine.FindString(err.Error()) + " is not a valid event")))
	}
	if err := d.addEvents(d.source(path), evs); err != nil {
		return fail(err)
	}
	return nil
}

// AddEvents adds records that are already in memory (tests and the synthetic
// scenarios). Line numbers count from 1 in the order given.
func (d *Dataset) AddEvents(label string, evs []events.Event) error {
	d.given["events"], d.askAccounts, d.askCPU = true, true, true
	return d.addEvents(d.source(label), evs)
}

func (d *Dataset) addEvents(src int, evs []events.Event) error {
	var flows []Flow
	var usage []UsageRec
	var accounts []AccountRecord
	totals, other := 0, 0
	for i, e := range evs {
		ref := Ref{src, i + 1}
		bad := func(what string) error { return fmt.Errorf("line %d: %s", i+1, what) }
		// A record of the node names a pod with its namespace or neither. A
		// job has a namespace and, for a batch Job, no pod.
		paired := e.Kind != events.KindLogin && e.Kind != events.KindJob
		if tooLong(e.Node, e.JobID, e.Namespace, e.Pod, e.PodUID) || paired && (e.Pod == "") != (e.Namespace == "") {
			return bad("a name is too long, or namespace and pod are not given together")
		}
		switch e.Kind {
		case events.KindUsage:
			u := e.Usage
			if e.Node == "" || u.WindowSeconds < 1 || u.WindowSeconds > maxFlowSecond ||
				!(u.CPUCores >= 0 && u.CPUCores <= 1<<20) || u.CPULimitCores != nil && !(*u.CPULimitCores > 0 && *u.CPULimitCores <= 1<<20) {
				return bad("a CPU use record without a node, or with a value out of range")
			}
			usage = append(usage, UsageRec{e, ref})
		case events.KindFlow:
			x := e.Flow
			if x.DstIP == "" && x.DstName == "" {
				totals++
				continue
			}
			f := Flow{
				SchemaVersion: FlowSchemaVersion, Type: "flow", Node: e.Node, Namespace: e.Namespace, Pod: e.Pod,
				Time:            e.Time.Add(-time.Duration(x.WindowSeconds) * time.Second),
				DurationSeconds: float64(x.WindowSeconds),
				Peer:            x.DstIP, PeerName: x.DstName, PeerPort: x.DstPort, Protocol: x.Proto,
				PeerNamespace: x.PeerNamespace, PeerPod: x.PeerPod,
				PodUID: e.PodUID, Polled: e.Source == "ss", Ref: ref,
			}
			// ss records only the sockets of pods and jobs. One that names
			// neither is a static pod's: not the node's and not a tenant's.
			f.unknownPod = e.Source == "ss" && e.Pod == "" && e.PodUID == "" && e.JobID == ""
			if job, ok := strings.CutPrefix(e.JobID, "slurm:"); ok {
				f.JobID = job
			}
			if f.Peer == "" {
				f.Peer, f.PeerName = x.DstName, ""
			}
			switch {
			case x.Direction == "ingress":
				// The bytes of an ingress record arrived at the source.
				f.NoOut, f.NoIn = true, x.Bytes == nil
				if x.Bytes != nil {
					f.BytesIn = int64(min(*x.Bytes, maxFlowBytes))
				}
			default:
				f.NoOut, f.NoIn = x.Bytes == nil, x.BytesReceived == nil
				if x.Bytes != nil {
					f.BytesOut = int64(min(*x.Bytes, maxFlowBytes))
				}
				if x.BytesReceived != nil {
					f.BytesIn = int64(min(*x.BytesReceived, maxFlowBytes))
				}
			}
			switch x.DstClass {
			case "public":
				f.PeerScope = ScopeExternal
			case "cluster", "pod":
				f.PeerScope = ScopeCluster
			default:
				// A private address may be inside or outside. It is not
				// guessed: joinedFlows keeps the flow only when the peer is
				// on the pool list.
				f.PeerScope, f.unplaced = ScopeExternal, true
			}
			if err := checkFlow(f); err != nil {
				return bad(err.Error())
			}
			flows = append(flows, f)
		case events.KindLogin, events.KindJob:
			accounts = append(accounts, AccountRecord{e, ref})
		default:
			other++
		}
		if x := e.Time; x.Year() < 2000 || x.Year() > 2200 {
			return bad("time is out of range")
		}
	}
	d.Flows = append(d.Flows, flows...)
	d.Usage = append(d.Usage, usage...)
	d.Events = append(d.Events, accounts...)
	d.eventNode += len(flows) + len(usage) + totals
	d.eventTotals += totals
	d.eventOther += other
	return nil
}

// eventNotes are the network layer notes about records of --events.
func (d *Dataset) eventNotes() []string {
	var out []string
	if d.eventTotals > 0 {
		out = append(out, fmt.Sprintf("%d per pod byte total(s) have no destination, so no rule uses them", d.eventTotals))
	}
	if d.eventOther > 0 {
		out = append(out, fmt.Sprintf("%d event(s) of a kind correlate does not read", d.eventOther))
	}
	return out
}

// unlistedPeer stands for a DNS name on no list in everything a report
// shows. Inside the rules a number follows unlistedSep, so that they can tell
// the names apart; hideNames takes it off.
const (
	unlistedPeer = "unlisted-name"
	unlistedSep  = "\x1f"
)

var unlistedRe = regexp.MustCompile(unlistedPeer + unlistedSep + `[0-9]+`)

// canonAddr returns an address in its usual form, without the zone: a zone is
// free text.
func canonAddr(s string) (string, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s, false
	}
	return a.WithZone("").String(), true
}

// listedName says whether the operator named the DNS name, in any letter case.
func listedName(cfg Config, name string, port int) bool {
	if cfg.Lists != nil {
		if _, ok := cfg.Lists.Peer(name, port); ok {
			return true
		}
	}
	return knownName(cfg.KnownPeers, name, port)
}

// sameAddr compares two addresses, however they are written.
func sameAddr(a, b string) bool {
	x, xerr := netip.ParseAddr(a)
	y, yerr := netip.ParseAddr(b)
	return xerr == nil && yerr == nil && x.Unmap().WithZone("") == y.Unmap().WithZone("")
}

func knownName(known []string, peer string, port int) bool {
	withPort := fmt.Sprintf("%s:%d", peer, port)
	return slices.ContainsFunc(known, func(k string) bool {
		k = strings.ToLower(strings.TrimSuffix(k, "."))
		if k == peer || k == withPort {
			return true
		}
		// An address is compared in the form the flows have. An IPv6 address
		// with a port and no brackets reads both ways, so both are tried.
		if sameAddr(k, peer) {
			return true
		}
		i := strings.LastIndexByte(k, ':')
		if i < 0 {
			return false
		}
		return k[i+1:] == fmt.Sprint(port) && sameAddr(strings.Trim(k[:i], "[]"), peer)
	})
}

// joinedFlows returns the flows as the rules may see them. Addresses lose
// their zone and listed names are spelled one way. A DNS name that is on none
// of the operator's lists is not kept. A pod known by its UID only gets its
// name from the pod inventory or the CPU use records, and a flow that gets
// none is left out and counted.
func (ix *index) joinedFlows() []Flow {
	uids := map[[2]string][2]string{} // node and UID to namespace and pod
	for _, u := range ix.ds.Usage {
		if u.PodUID != "" && u.Pod != "" {
			uids[[2]string{u.Node, u.PodUID}] = [2]string{u.Namespace, u.Pod}
		}
	}
	var unlisted []string
	for _, f := range ix.ds.Flows {
		if _, ok := canonAddr(f.Peer); !ok && f.Peer != "" && !listedName(ix.cfg, hostKey(f.Peer), f.PeerPort) {
			unlisted = append(unlisted, hostKey(f.Peer))
		}
	}
	slices.Sort(unlisted)
	unlisted = slices.Compact(unlisted)

	out := make([]Flow, 0, len(ix.ds.Flows))
	for _, f := range ix.ds.Flows {
		peer, addr := canonAddr(f.Peer)
		f.Peer = peer
		if !addr && f.Peer != "" {
			ix.namedPeers = true
			key := hostKey(f.Peer)
			if i, found := slices.BinarySearch(unlisted, key); found {
				f.Peer = fmt.Sprintf("%s%s%d", unlistedPeer, unlistedSep, i+1)
			} else {
				f.Peer = key
			}
		}
		if f.PeerName != "" {
			ix.namedPeers = true
			name, isAddr := canonAddr(f.PeerName)
			if !isAddr {
				name = hostKey(name)
			}
			if !listedName(ix.cfg, name, f.PeerPort) {
				name = ""
			}
			f.PeerName = name
		}
		if f.unknownPod {
			if ix.onPoolList(f) {
				ix.staticPool = append(ix.staticPool, f)
			}
			if f.PeerScope != ScopeCluster {
				ix.staticOutside++
				if f.NoOut {
					ix.staticUnsized++
				} else {
					ix.staticBytes = addBytes(ix.staticBytes, f.BytesOut)
				}
			}
			continue
		}
		// A pool the operator listed counts wherever its address is.
		if f.unplaced && !ix.onPoolList(f) {
			ix.unplaced++
			continue
		}
		if f.PodUID != "" && f.Pod == "" && f.JobID == "" {
			if n := ix.nodes[f.Node]; n != nil && n.byUID[f.PodUID] != nil {
				f.Namespace, f.Pod = n.byUID[f.PodUID].Namespace, n.byUID[f.PodUID].Pod
			} else if p, ok := uids[[2]string{f.Node, f.PodUID}]; ok {
				f.Namespace, f.Pod = p[0], p[1]
			} else {
				ix.unresolved++
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

func (ix *index) onPoolList(f Flow) bool {
	l := ix.cfg.Lists
	if l == nil {
		return false
	}
	if _, ok := l.Peer(f.Peer, f.PeerPort); ok {
		return true
	}
	_, ok := l.Peer(f.PeerName, f.PeerPort)
	return ok
}

func hostKey(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// unlistedNames counts the distinct DNS names of the input that are on no
// list, for the network layer note.
func (d *Dataset) unlistedNames(cfg Config) int {
	seen := map[string]bool{}
	for _, f := range d.Flows {
		for _, name := range []string{f.Peer, f.PeerName} {
			if name == "" {
				continue
			}
			if _, err := netip.ParseAddr(name); err == nil {
				continue
			}
			if !listedName(cfg, hostKey(name), f.PeerPort) {
				seen[hostKey(name)] = true
			}
		}
	}
	return len(seen)
}

// hideNames takes the numbers off the unlisted names, after giving every
// finding that shows one the count of such names its workload contacted: one
// more name makes it another finding.
func (ix *index) hideNames(rep *Report) {
	hide := func(s string) string { return unlistedRe.ReplaceAllLiteralString(s, unlistedPeer) }
	all := func(list []string) {
		for i := range list {
			list[i] = hide(list[i])
		}
	}
	for i := range rep.Findings {
		f := &rep.Findings[i]
		x := &f.Entities
		if unlistedRe.MatchString(x.Peer) {
			names := map[string]bool{}
			for _, fl := range ix.flows {
				if fl.Node == x.Node && fl.Namespace == x.Namespace && fl.Pod == x.Pod && (fl.JobID == "" || fl.JobID == x.Job) && unlistedRe.MatchString(fl.Peer) {
					names[fl.Peer] = true
				}
			}
			x.UnlistedNames, x.Peer = len(names), hide(x.Peer)
		}
		for j := range f.Evidence {
			f.Evidence[j].Reason = hide(f.Evidence[j].Reason)
		}
		all(f.Notes)
	}
	for i := range rep.Rules {
		rep.Rules[i].Reason = hide(rep.Rules[i].Reason)
		all(rep.Rules[i].Notes)
	}
}

// staticNote says what of static pods no rule judged.
func (ix *index) staticNote() string {
	var parts []string
	if ix.staticBusy > 0 {
		parts = append(parts, fmt.Sprintf("%d CPU use record(s) at or above the limit, or of a core or more without one", ix.staticBusy))
	}
	if ix.staticOutside > 0 {
		sent := fmt.Sprintf("%d bytes sent", ix.staticBytes)
		switch {
		case ix.staticUnsized == ix.staticOutside:
			sent = "an unknown number of bytes sent"
		case ix.staticUnsized > 0:
			sent += fmt.Sprintf(" and %d more record(s) with an unknown count", ix.staticUnsized)
		}
		parts = append(parts, fmt.Sprintf("%d flow record(s) that do not go to a known cluster address, with %s", ix.staticOutside, sent))
	}
	if len(parts) == 0 {
		return ""
	}
	return "static pods, which have no UID, have " + strings.Join(parts, " and ") + "; no rule can tell which pod they are of"
}

// staticPoolFindings reports the static pods that contacted a pool on the
// operator's list, one finding for each node and list entry, so that another
// pool is a new finding. Nothing else names these pods. The entry is named as
// the peer, so that the finding stays the same when the pool moves to another
// address. The entries after the first shownPeers of a node share one.
func (ix *index) staticPoolFindings() []Finding {
	flows := slices.Clone(ix.staticPool)
	slices.SortStableFunc(flows, func(a, b Flow) int { return a.Time.Compare(b.Time) })
	entry := func(f Flow) lists.Entry {
		e, ok := ix.cfg.Lists.Peer(f.Peer, f.PeerPort)
		if !ok {
			e, _ = ix.cfg.Lists.Peer(f.PeerName, f.PeerPort)
		}
		return e
	}
	type key struct{ node, peer string } // an empty peer: the further ones
	by := map[key][]Flow{}
	var order []key
	shown := map[string]int{}
	for _, f := range flows {
		k := key{f.Node, entry(f).Text}
		if by[k] == nil {
			if shown[f.Node] >= shownPeers {
				k.peer = ""
			} else {
				shown[f.Node]++
			}
		}
		if by[k] == nil {
			order = append(order, k)
		}
		by[k] = append(by[k], f)
	}
	slices.SortStableFunc(order, func(a, b key) int { return strings.Compare(a.node, b.node) })
	var out []Finding
	for _, k := range order {
		group := by[k]
		s := signal{layer: Network, peer: k.peer, start: group[0].Time, detect: group[0].Time}
		var refs []Ref
		var entries, others uniq
		for _, f := range group {
			e := entry(f)
			entries.add(e.Text + ", " + e.Where)
			others.add(e.Text)
			refs = append(refs, f.Ref)
			s.end = maxTime(s.end, flowEnd(f))
		}
		to := "the operator's pool list"
		if k.peer == "" {
			to = fmt.Sprintf("%d further entries of %s", others.n, to)
		}
		s.ev = ix.evidence(Network, fmt.Sprintf("%d flow record(s) of a static pod, which has no UID, to %s (entry %s)", len(group), to, strings.Join(entries.first, "; ")), refs)
		f := Finding{Entities: Entities{Node: k.node}, Window: Window{Start: s.start, End: s.end}}
		f.add(s)
		out = append(out, f)
	}
	return out
}

// noByteCounts reports whether flows are there and none says what was sent.
func noByteCounts(flows []Flow) bool {
	return len(flows) > 0 && !slices.ContainsFunc(flows, func(f Flow) bool { return !f.NoOut })
}

// addCount adds "n <what>" when n is above 0.
func addCount(out []string, n int, what string) []string {
	if n > 0 {
		return append(out, fmt.Sprintf("%d %s", min(n, math.MaxInt), what))
	}
	return out
}
