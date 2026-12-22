// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
)

var (
	cgnat    = netip.MustParsePrefix("100.64.0.0/10") // shared address space, RFC 6598
	thisNet  = netip.MustParsePrefix("0.0.0.0/8")
	reserved = netip.MustParsePrefix("240.0.0.0/4") // includes the broadcast address
)

// parseIP parses an address, without its zone and with an IPv4-mapped IPv6
// address turned into IPv4.
func parseIP(addr string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

// SourceNet returns the /24 of an IPv4 address or the /48 of an IPv6 address,
// and "" when addr is not an address.
func SourceNet(addr string) string {
	a, ok := parseIP(addr)
	if !ok {
		return ""
	}
	bits := 48
	if a.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(a, bits).Masked().String()
}

// ClassifyIP returns "cluster" for an address inside one of the cluster
// prefixes, else "private", "public" or "unknown". It never returns "pod": one
// list of prefixes cannot tell pods from other cluster addresses, so a
// collector that knows the pod sets that itself.
func ClassifyIP(addr string, cluster []netip.Prefix) string {
	a, ok := parseIP(addr)
	if !ok {
		return "unknown"
	}
	for _, p := range cluster {
		if p.Contains(a) {
			return "cluster"
		}
	}
	switch {
	case a.IsUnspecified() || a.IsMulticast() || thisNet.Contains(a) || reserved.Contains(a):
		return "unknown"
	case a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a):
		return "private"
	}
	return "public"
}

// HashSource returns "h:" plus the first 16 hex characters of HMAC-SHA256 of s.
// The key must be a secret: with an empty or known key, addresses can be
// recovered by trying them all, so callers must refuse an empty key.
func HashSource(key []byte, s string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(s))
	return "h:" + hex.EncodeToString(mac.Sum(nil))[:16]
}
