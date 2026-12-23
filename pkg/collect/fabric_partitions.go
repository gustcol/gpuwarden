// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"strings"
)

// This follows OpenSM's own parser (opensm/osm_prtn_config.c and
// osm_prtn.c), including the parts its documentation does not mention:
// keywords and flags may be abbreviated, an empty membership ("guid=") means
// full, and a file without any definition, or one it cannot parse, leaves
// every port a full member of the default partition.

// Membership of a port in a partition.
type Membership uint8

// The memberships. "both" counts as full.
const (
	NotMember Membership = iota
	LimitedMember
	FullMember
)

func (m Membership) String() string {
	switch m {
	case LimitedMember:
		return "limited"
	case FullMember:
		return "full"
	}
	return ""
}

const defaultPKey = 0x7fff

// Partition is one P_Key with its members.
type Partition struct {
	PKey uint16 // without the membership bit
	Name string
	// AllCA is what ALL or ALL_CAS gave every channel adapter port.
	AllCA Membership
	// Ports holds the ports set by GUID after the last ALL or ALL_CAS.
	Ports map[uint64]Membership
	// Self is what SELF gave the subnet manager's own port, whose GUID the
	// file does not have to name.
	Self Membership
}

// Membership of a channel adapter port.
func (p *Partition) Membership(guid uint64) Membership {
	if m, ok := p.Ports[guid]; ok {
		return m
	}
	return p.AllCA
}

// Partitions is a parsed partitions.conf.
type Partitions struct {
	List []*Partition
	// Named holds every port GUID written in the file.
	Named map[uint64]bool
	// Empty says the file has no definition, so OpenSM falls back to giving
	// every port full membership.
	Empty bool
	// Gaps are things OpenSM accepts that GPUWarden does not understand.
	Gaps []string
}

type partitionParser struct {
	out       *Partitions
	byPKey    map[uint16]*Partition
	byName    map[string]*Partition // by the part of the name OpenSM keeps
	cur       *Partition            // nil between definitions
	defmember Membership
	generated uint16
	line      int
}

// maxPartitionLine is below the 4096 byte buffer OpenSM reads lines into: a
// longer line reaches it in pieces.
const maxPartitionLine = 4090

// openSMNameLen is how much of a partition name OpenSM keeps (char name[32]).
const openSMNameLen = 31

// ParsePartitionsConf reads partitions.conf. An error means OpenSM would
// reject the file, or that it cannot be read reliably. Errors name the line
// and never quote it: the wrong file may have been saved under this name.
func ParsePartitionsConf(data []byte) (*Partitions, error) {
	p := &partitionParser{
		out:    &Partitions{Named: map[uint64]bool{}},
		byPKey: map[uint16]*Partition{},
		byName: map[string]*Partition{},
	}
	// OpenSM always makes the default partition first. Without a rule for it,
	// ports are limited members and the SM's own port is full.
	def := p.add(defaultPKey, "Default")
	def.AllCA = LimitedMember
	statements := 0
	for i, line := range strings.Split(string(data), "\n") {
		p.line = i + 1
		switch {
		case len(line) > maxPartitionLine:
			return nil, fmt.Errorf("line %d is too long", p.line)
		case strings.ContainsAny(line, "\r\x00"):
			return nil, fmt.Errorf("line %d holds a carriage return or a zero byte, which OpenSM does not treat as space", p.line)
		}
		line, _, _ = strings.Cut(line, "#")
		for {
			line = strings.Trim(line, " \t")
			if line == "" {
				break
			}
			segment, rest, ended := strings.Cut(line, ";")
			// With nothing before a ';', OpenSM steps past it and reads
			// what the line buffer still holds. With no definition open it
			// rejects the file; with one open the outcome depends on the
			// line before.
			if segment == "" && p.cur != nil {
				p.gap("a ';' that starts a line or follows another makes OpenSM read leftover bytes, and it may reject the file")
				p.cur, line = nil, rest
				continue
			}
			if segment == "" {
				return nil, fmt.Errorf("line %d: a ';' with nothing before it", p.line)
			}
			if err := p.segment(segment, ended); err != nil {
				return nil, fmt.Errorf("line %d: %w", p.line, err)
			}
			statements++
			if !ended {
				break
			}
			p.cur = nil
			line = rest
		}
	}
	if statements == 0 {
		p.out.Empty = true
		def.AllCA = FullMember
	}
	return p.out, nil
}

func (p *partitionParser) add(pkey uint16, name string) *Partition {
	part := &Partition{PKey: pkey, Name: name, Ports: map[uint64]Membership{}}
	p.byPKey[pkey] = part
	key := name[:min(len(name), openSMNameLen)]
	if key == "" {
		// OpenSM names it after its P_Key (osm_prtn_new), and a later
		// definition can ask for it by that name.
		key = fmt.Sprintf("%04x", pkey)
	}
	// OpenSM looks through partitions in the order of the P_Key as it is
	// stored, in network byte order.
	if old := p.byName[key]; old == nil || bits.ReverseBytes16(pkey) < bits.ReverseBytes16(old.PKey) {
		p.byName[key] = part
	}
	p.out.List = append(p.out.List, part)
	return part
}

func (p *partitionParser) gap(what string) {
	if len(p.out.Gaps) <= fabricMaxGaps {
		p.out.Gaps = append(p.out.Gaps, fmt.Sprintf("line %d: %s", p.line, what))
	}
}

// segment reads the text of one line up to a ';'. It starts with
// "name=pkey,flags:" unless a definition is still open.
func (p *partitionParser) segment(s string, ended bool) error {
	if p.cur == nil {
		header, members, ok := strings.Cut(s, ":")
		if !ok {
			return errors.New("no partition definition (a ':' is expected)")
		}
		if err := p.header(header); err != nil {
			return err
		}
		s = members
	}
	items := strings.Split(s, ",")
	for i, item := range items {
		name, flag, hasFlag := cutToken(item)
		if name == "mgid" {
			return p.mgid(flag, hasFlag, ended, i == len(items)-1)
		}
		if err := p.member(name, flag, hasFlag); err != nil {
			return err
		}
	}
	return nil
}

// mgid checks a multicast group line. The rest of the line is the group's
// flags and has no effect on membership, with two exceptions that come from
// how OpenSM counts what it has read. For an address that is not multicast it
// drops the group, and then reads flags that are followed by ';' as a new
// definition and rejects the file. For a multicast address with no flags
// before ';', it takes the text after ';' as flags and reads on past the end
// of the line.
func (p *partitionParser) mgid(value string, hasValue, ended, noFlags bool) error {
	if !hasValue {
		return errors.New("mgid without an address")
	}
	addr, err := netip.ParseAddr(value)
	switch {
	case err == nil && addr.Is6() && addr.Zone() == "" && addr.As16()[0] == 0xff:
		if ended && noFlags {
			p.gap("a ';' right after an mgid with no flags makes OpenSM read past the line, so it may drop what follows or reject the file")
		}
	case ended && !noFlags:
		return errors.New("mgid is not a multicast address")
	default:
		p.gap("mgid is not a multicast address, and OpenSM drops the group")
	}
	return nil
}

func cutToken(s string) (name, value string, hasValue bool) {
	name, value, hasValue = strings.Cut(s, "=")
	return strings.Trim(name, " \t"), strings.Trim(value, " \t"), hasValue
}

// abbreviates reports whether OpenSM reads s as the word: it compares only
// the length of what was written.
func abbreviates(s, word string) bool { return strings.HasPrefix(word, s) }

func (p *partitionParser) header(header string) error {
	parts := strings.Split(header, ",")
	name, id, hasID := cutToken(parts[0])
	p.defmember = LimitedMember
	for _, f := range parts[1:] {
		p.flag(cutToken(f))
	}
	if !hasID && name != "" && name[0] >= '0' && name[0] <= '9' {
		name, id, hasID = "", name, true
	}
	var pkey uint16
	if hasID {
		n, ok := opensmNumber(id)
		if !ok || n > 0xffff {
			return errors.New("the P_Key is not a 16 bit number")
		}
		pkey = uint16(n) & 0x7fff
	}
	if pkey == 0 {
		if part := p.byName[name]; part != nil && len(name) <= openSMNameLen {
			p.cur = part
			return nil
		}
		for p.generated < defaultPKey-1 {
			p.generated++
			if p.byPKey[p.generated] == nil {
				pkey = p.generated
				break
			}
		}
		if pkey == 0 {
			return errors.New("no free P_Key is left")
		}
	}
	if p.cur = p.byPKey[pkey]; p.cur == nil {
		p.cur = p.add(pkey, name)
	}
	return nil
}

func (p *partitionParser) flag(name, value string, hasValue bool) {
	for _, group := range []string{"mtu", "rate", "scope", "Q_Key", "TClass", "sl", "FlowLabel", "ipoib"} {
		if abbreviates(name, group) {
			return // multicast group settings, no effect on membership
		}
	}
	switch {
	case abbreviates(name, "defmember"):
		if m, ok := parseMembership(value); hasValue && ok {
			p.defmember = m
			return
		}
		p.gap("defmember has no valid value and is ignored by OpenSM")
	case name != "indx0":
		p.gap("unknown partition flag, ignored by OpenSM")
	}
}

func parseMembership(s string) (Membership, bool) {
	switch {
	case abbreviates(s, "full"), abbreviates(s, "both"): // "" is full
		return FullMember, true
	case abbreviates(s, "limited"):
		return LimitedMember, true
	}
	return LimitedMember, false
}

func (p *partitionParser) member(name, flag string, hasFlag bool) error {
	if name == "" || abbreviates(name, "NONE") {
		return nil
	}
	m := p.defmember
	if hasFlag {
		var ok bool
		if m, ok = parseMembership(flag); !ok {
			p.gap("unknown membership, which OpenSM reads as limited")
		}
	}
	switch {
	case abbreviates(name, "ALL"), abbreviates(name, "ALL_CAS"):
		p.cur.AllCA = m
		p.cur.Self = NotMember // the SM's port is one of them
		if len(p.cur.Ports) > 0 {
			p.cur.Ports = map[uint64]Membership{} // clear() costs the old size
		}
	case abbreviates(name, "ALL_SWITCHES"), abbreviates(name, "ALL_ROUTERS"):
		// Not channel adapters, so no tenant port.
	case abbreviates(name, "SELF"):
		p.cur.Self = m // the subnet manager's own port, infrastructure
	default:
		guid, ok := opensmNumber(name)
		if !ok || guid == 0 {
			return errors.New("a member is neither a port GUID nor a keyword")
		}
		p.out.Named[guid] = true
		p.cur.Ports[guid] = m
	}
	return nil
}
