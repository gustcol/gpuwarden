// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package noderecords

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/events"
	"github.com/gustcol/gpuwarden/pkg/telemetry"
)

// The format is that of iproute2's ss, from `ss -tniO --cgroup`: one line per
// socket with the state, two queue sizes, the local and the peer address,
// then cgroup:<path> and the TCP information, where bytes_sent and
// bytes_received are left out when they are zero:
// https://github.com/iproute2/iproute2/blob/main/misc/ss.c
// The test files are cut from the output of ss in a kind cluster.

// States of a socket that has, or is trying to make, a connection.
var connected = map[string]bool{
	"ESTAB": true, "SYN-SENT": true, "SYN-RECV": true, "FIN-WAIT-1": true,
	"FIN-WAIT-2": true, "CLOSE-WAIT": true, "LAST-ACK": true, "CLOSING": true,
}

type socketKey struct {
	cgroup      string
	local, peer netip.AddrPort
}

type socket struct {
	sent, recv *uint64 // cumulative, nil when not shown
}

// Poll is one saved answer of ss.
type Poll struct {
	Time    time.Time
	sockets map[socketKey]socket
	// gaps is set when a socket may be missing from the answer, and unowned
	// holds the address pairs of the sockets whose line names no cgroup.
	gaps    bool
	unowned map[[2]netip.AddrPort]uint64 // the bytes each has sent, in all
}

// ReadPoll reads one saved answer. ss prints no time, so the caller says
// when it ran.
func ReadPoll(r io.Reader, at time.Time, st *Stats) (Poll, error) {
	p := Poll{Time: at.UTC(), sockets: map[socketKey]socket{}, unowned: map[[2]netip.AddrPort]uint64{}}
	before, header := st.total(), false
	known := 0 // lines that are not judged and whose addresses could be read
	err := lines(r, st, func(line string) error {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "tcp" {
			f = f[1:]
		}
		if len(f) > 0 && (f[0] == "State" || f[0] == "Netid" || f[0] == "Recv-Q") {
			header = true
			return nil
		}
		if len(f) == 0 {
			return nil
		}
		if f[0] == "LISTEN" || f[0] == "TIME-WAIT" || f[0] == "UNCONN" || f[0] == "CLOSED" {
			return nil
		}
		if !connected[f[0]] || len(f) < 5 {
			st.skip("a line that is not a socket line of ss -tniO --cgroup")
			return nil
		}
		local, lok := addrPort(f[3])
		peer, pok := addrPort(f[4])
		if !lok || !pok {
			st.skip("an address that is not numeric (ss needs -n)")
			return nil
		}
		// A line without an owner hides only its own socket: the pair of
		// addresses says which one that is.
		loop := peer.Addr().IsLoopback() || peer.Addr().IsUnspecified() || peer.Addr().IsMulticast() || peer.Addr().IsLinkLocalUnicast()
		unowned := func(why, info string) error {
			if loop {
				return nil
			}
			if len(p.unowned) >= maxSeries {
				return errTooBig
			}
			pair := [2]netip.AddrPort{local, peer}
			p.unowned[pair] = 0
			if n := lastValue(info, " bytes_sent:"); n != nil {
				p.unowned[pair] = *n
			}
			if why != "" {
				st.skip(why)
				known++
			}
			return nil
		}
		before, after, found := strings.Cut(line, " cgroup:")
		// The process names of -p are chosen by the tenant and could pass for
		// a cgroup, so such a line is not read.
		if strings.Contains(before, "users:(") {
			return unowned("a line with process names (leave -p out)", "")
		}
		if !found {
			// ss gives a half open connection none. It has sent no data.
			if f[0] == "SYN-RECV" {
				st.note("half open connections, which have no cgroup yet")
				return unowned("", "")
			}
			return unowned("a socket without a cgroup (ss needs --cgroup)", line)
		}
		path, info, _ := strings.Cut(after, " ")
		if !strings.HasPrefix(path, "/") {
			return unowned("a socket whose cgroup ss could not name", info)
		}
		if loop {
			return nil
		}
		s := socket{sent: lastValue(info, " bytes_sent:"), recv: lastValue(info, " bytes_received:")}
		if s.sent == nil {
			s.sent = lastValue(info, " bytes_acked:")
		}
		// ss leaves out a counter that is zero. With the TCP information
		// there, a missing one is 0.
		if tcp := " " + info; strings.Contains(tcp, " segs_out:") || strings.Contains(tcp, " segs_in:") {
			if s.sent == nil {
				s.sent = new(uint64)
			}
			if s.recv == nil {
				s.recv = new(uint64)
			}
		}
		if len(p.sockets) >= maxSeries {
			return errTooBig
		}
		p.sockets[socketKey{path, local, peer}] = s
		return nil
	})
	if !header {
		// ss always prints one, so this is an error text, an empty file or a
		// part of an answer.
		st.skip("a poll without the header line of ss, so none of it was used")
		clear(p.sockets)
	}
	p.gaps = st.total()-before > known
	return p, err
}

// hidden says whether the socket was there under no owner.
func hidden(p Poll, k socketKey) bool {
	_, ok := p.unowned[[2]netip.AddrPort{k.local, k.peer}]
	return ok
}

// lastValue takes the last match: the information ss adds comes after the
// cgroup path, which a tenant with a delegated cgroup can put words into.
func lastValue(info, key string) *uint64 {
	info = " " + info
	i := strings.LastIndex(info, key)
	if i < 0 {
		return nil
	}
	v, _, _ := strings.Cut(info[i+len(key):], " ")
	n, err := strconv.ParseUint(v, 10, 50)
	if err != nil {
		return nil
	}
	return &n
}

func addrPort(s string) (netip.AddrPort, bool) {
	if i := strings.IndexByte(s, '%'); i >= 0 { // interface name
		j := strings.IndexAny(s[i:], "]:")
		if j < 0 {
			return netip.AddrPort{}, false
		}
		s = s[:i] + s[i+j:]
	}
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(a.Addr().Unmap().WithZone(""), a.Port()), true
}

// The notes about static pods, worded as pkg/records words its own.
const (
	staticSocket = "sockets of static pods, whose cgroup holds no pod uid, have no podUid"
	staticUsage  = "cgroups of static pods, whose cgroup holds no pod uid, have no podUid"
)

// owner names the pod or Slurm job of a cgroup path. static is set for a
// static pod, which has no UID, and why for a pod socket that cannot be
// attributed.
func owner(path string) (jobID, podUID string, static bool, why string) {
	if job := telemetry.ParseSlurmCgroup("0::" + path); job != "" {
		return "slurm:" + job, "", false, ""
	}
	uid, _, kind := telemetry.PodCgroup("0::" + path)
	if kind == telemetry.CgroupKubepods {
		if staticPod(path) {
			return "", "", true, ""
		}
		if uid != "" && !unreadable(path) {
			return "", uid, false, ""
		}
	}
	if why := unreadableWhy(path); why != "" {
		return "", "", false, why
	}
	if kind == telemetry.CgroupUnjudged || namedLikePod(path) {
		return "", "", false, "a socket in a cgroup named like a pod's that gives no pod to name (a pod below another unit, or an unknown layout)"
	}
	return "", "", false, ""
}

// PollEvents returns the flow records of the stretches between polls, one for
// each job or pod, peer and port. The first poll only says where the counters
// stood. Connections that opened and closed between two polls are not seen.
func PollEvents(node string, polls []Poll, cluster []netip.Prefix, st *Stats) ([]events.Event, error) {
	if len(polls) < 2 {
		return nil, errors.New("at least two polls are needed")
	}
	type group struct {
		job, uid string
		peer     netip.AddrPort
	}
	type sum struct {
		sent, recv       uint64
		noSent, noRecv   bool
		connections, age int
	}
	var out []events.Event
	// What sockets without an owner have sent is said, so that it does not
	// disappear.
	lost := map[[2]netip.AddrPort]uint64{}
	for _, p := range polls {
		for pair, n := range p.unowned {
			lost[pair] = max(lost[pair], n)
		}
	}
	total, sockets := uint64(0), 0
	for _, n := range lost {
		if n > 0 {
			total, sockets = total+n, sockets+1
		}
	}
	if sockets > 0 {
		why := fmt.Sprintf("socket(s) that can be given to nobody have sent %d bytes in all", total)
		for range sockets {
			st.skip(why)
		}
	}
	first := map[socketKey]time.Time{}
	for k := range polls[0].sockets {
		first[k] = polls[0].Time
	}
	for i := 1; i < len(polls); i++ {
		prev, cur := polls[i-1], polls[i]
		window := cur.Time.Sub(prev.Time)
		if window < time.Second || window > maxWindow {
			return nil, errors.New("the polls must be in order, a second to a day apart")
		}
		groups := map[group]*sum{}
		for k, s := range cur.sockets {
			old, was := prev.sockets[k]
			if !was {
				// After an answer with gaps an older socket keeps its age.
				if _, seen := first[k]; !seen || !prev.gaps && !hidden(prev, k) {
					first[k] = cur.Time
				}
			}
			job, uid, static, why := owner(k.cgroup)
			if why != "" {
				st.skip(why)
				continue
			}
			if static {
				st.note(staticSocket)
			} else if job == "" && uid == "" {
				st.note("sockets outside every pod and Slurm job")
				continue
			}
			g := group{job, uid, k.peer}
			a := groups[g]
			if a == nil {
				a = &sum{}
				groups[g] = a
			}
			a.connections++
			a.age = max(a.age, int(cur.Time.Sub(first[k]).Seconds()))
			// A socket that was not there before has counted everything since
			// the last poll, unless that answer had gaps: then it may be old.
			// A counter that went back is a new connection.
			delta := func(now, then *uint64, total *uint64, unknown *bool) {
				switch {
				case now == nil || was && then == nil || !was && (prev.gaps || hidden(prev, k)):
					*unknown = true
				case was && *now >= *then:
					*total += *now - *then
				default:
					*total += *now
				}
			}
			delta(s.sent, old.sent, &a.sent, &a.noSent)
			delta(s.recv, old.recv, &a.recv, &a.noRecv)
		}
		keys := sortedKeys(groups, func(a, b group) bool {
			switch {
			case a.job != b.job:
				return a.job < b.job
			case a.uid != b.uid:
				return a.uid < b.uid
			}
			return a.peer.Compare(b.peer) < 0
		})
		for _, g := range keys {
			a := groups[g]
			class := events.ClassifyIP(g.peer.Addr().String(), cluster)
			direction := "egress"
			if class == "cluster" {
				direction = "internal"
			}
			f := &events.Flow{Direction: direction, Proto: "tcp", DstIP: g.peer.Addr().String(), DstPort: int(g.peer.Port()),
				DstClass: class, Connections: a.connections, OpenSeconds: a.age, WindowSeconds: int(window.Round(time.Second).Seconds())}
			if !a.noSent {
				f.Bytes = &a.sent
			}
			if !a.noRecv {
				f.BytesReceived = &a.recv
			}
			out = append(out, events.Event{Kind: events.KindFlow, Source: "ss", Time: cur.Time, Node: node, JobID: g.job, PodUID: g.uid, Flow: f})
		}
	}
	return out, nil
}
