// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package model

import "net/netip"

// Resource kinds of an NFS scan (gpuwarden scan --nfs-dir). The last two hold
// no object: they name the inputs that could not be read.
const (
	KindNFSExport = "NFSExport" // one per exported directory

	KindNFSExportList = "NFSExportList" // no export could be read at all
	KindNFSExportGaps = "NFSInput"      // part of the input was not understood
)

// How an NFS export list names a client.
const (
	NFSWorld    = "world"    // <world>, or a pattern that matches every name
	NFSAddress  = "address"  // an IP address or network, in Net
	NFSHostname = "hostname" // one host by name
	NFSWildcard = "wildcard" // a name pattern; who matches it is not known
	NFSNetgroup = "netgroup" // @name; its members are not known
	NFSGSS      = "gss"      // the older gss/krb5 form
	NFSUnknown  = "unknown"  // none of the above
)

// NFSClient is one client of an NFSExport, in spec.clients.
type NFSClient struct {
	Host     string // as the export list has it
	Label    string // Host, safe to print
	Type     string
	Net      netip.Prefix // for NFSAddress
	Admin    bool         // declared as an administration host
	Sec      []NFSSec
	AnonUID  int
	AnonGID  int
	TLSOnly  bool // xprtsec= leaves out "none"
	CrossMnt bool // file systems mounted below the export are handed out too
}

// NFSWide reports whether a network is very wide: more than 65536 IPv4
// addresses, or more than one IPv6 site. The limits are GPUWarden's choice.
func NFSWide(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 16
	}
	return p.Bits() < 48
}

// NFSSec is what one security flavor gives a client.
type NFSSec struct {
	Flavor     string // sys, none, krb5, krb5i or krb5p
	RW         bool
	Insecure   bool // requests may come from a port above 1023
	RootSquash bool
	AllSquash  bool
}
