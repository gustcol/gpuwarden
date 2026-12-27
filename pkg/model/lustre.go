// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "net/netip"

// Resource kinds of a Lustre scan (gpuwarden scan --lustre-dir). The last two
// hold no object: they name the inputs that could not be read.
const (
	KindLustreServer  = "LustreServer"  // one, with a LustreServer in spec.server
	KindLustreNodemap = "LustreNodemap" // one per nodemap, when nodemaps are on
	// KindLustreFSx is one per Lustre file system of Amazon FSx, with a
	// LustreFSx in spec.fileSystem.
	KindLustreFSx = "FSxLustreFileSystem"
	// KindLustreFSxNone stands for saved lists of AWS that hold no Lustre
	// file system.
	KindLustreFSxNone = "FSxFileSystemList"

	KindLustreSettings = "LustreSettings" // it is not known whether nodemaps are on
	KindLustreGaps     = "LustreInput"    // part of the input was not understood
)

// LustreServer is what the servers hold for every client.
type LustreServer struct {
	// Both are set when the input says both: each is then judged.
	NodemapOn, NodemapOff bool
	Targets               []LustreTarget
}

// LustreTarget is the root squash of one metadata target.
type LustreTarget struct {
	Name        string // safe to print
	SquashKnown bool   // root_squash was read
	SquashOff   bool   // user 0 keeps its identity
	ExemptKnown bool   // nosquash_nids was read
	Exempt      []LustreNID
	AdminExempt []string // exempt NIDs that are all declared administration hosts
}

// LustreFSx is the root squash of one file system of Amazon FSx.
type LustreFSx struct {
	SquashKnown bool
	SquashOff   bool // user 0 keeps its identity
	Unset       bool // no root squash is configured, which AWS documents as off
	Exempt      []LustreNID
	AdminExempt []string // exempt NIDs that are all declared administration hosts
}

// LustreNID is one pattern of nosquash_nids.
type LustreNID struct {
	Full string // as the server printed it, which tells two patterns apart
	Text string // Full, safe to print
	Net  string // "tcp", "o2ib1"
	// Octets are the values each octet of an IPv4 address may have, as bit
	// sets. It is nil for a pattern in another form.
	Octets *[4][4]uint64
}

// Overlaps reports whether the pattern may match an address of r. What is not
// understood may.
func (n LustreNID) Overlaps(r LustreRange) bool {
	if !r.First.IsValid() || n.Net == "" {
		return true
	}
	if n.Net != r.Net {
		return false
	}
	if n.Octets == nil || !r.First.Is4() {
		return true
	}
	first, last := r.First.As4(), r.Last.As4()
	var walk func(i int, low, high bool) bool
	walk = func(i int, low, high bool) bool {
		if i == 4 || (!low && !high) {
			return true // every set has a value
		}
		from, to := 0, 255
		if low {
			from = int(first[i])
		}
		if high {
			to = int(last[i])
		}
		for v := from; v <= to; v++ {
			if n.Octets[i][v/64]&(1<<(v%64)) != 0 && walk(i+1, low && v == from, high && v == to) {
				return true
			}
		}
		return false
	}
	return walk(0, true, true)
}

// LustreRange is one NID range of a nodemap. First and Last are not valid for
// a range in a form that is not understood.
type LustreRange struct {
	Key         string // the whole range, which tells two ranges apart
	Text        string // safe to print
	Net         string
	First, Last netip.Addr
}

// LustreNodemap is one nodemap, merged from all files. A nil value was not
// read in some file, and no file has the value that would give a client more.
type LustreNodemap struct {
	Name    string // safe to print
	Default bool

	// AdminOn and AdminOff say which values admin_nodemap was seen with.
	AdminOn, AdminOff, AdminUnknown bool
	Trusted                         *bool
	DenyMount                       bool
	// MapsUID and MapsGID say which IDs map_mode maps. An ID that is not
	// mapped is taken as the client sends it.
	MapsUID *bool
	MapsGID *bool

	SquashUIDs, SquashGIDs []int64
	SquashUnknown          bool
	// RootAs and RootGIDs are what the idmap turns client user 0 and group 0
	// into.
	RootAs, RootGIDs []int64
	IdmapUnknown     bool
	// CapMask names the capabilities that enable_cap_mask gives every user.
	CapMask string

	// Fenced says that every fileset is a folder below the root. It is nil when
	// the fileset was not read.
	Fenced *bool
	// Offset says that some file has IDs moved by an offset, and OffsetOnly
	// that no file has it without one.
	Offset, OffsetOnly bool

	RangesKnown bool
	Ranges      []LustreRange
	AdminOnly   bool // every range is declared as an administration host
}
