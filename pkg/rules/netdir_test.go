// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import "testing"

func block(cidr string, except ...string) map[string]any {
	ex := make([]any, len(except))
	for i, e := range except {
		ex[i] = e
	}
	b := map[string]any{"cidr": cidr}
	if len(ex) > 0 {
		b["except"] = ex
	}
	return map[string]any{"ipBlock": b}
}

func TestIPBlockBroadnessFollowsTheDirection(t *testing.T) {
	rfc := []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	rfcAndCGNAT := append(append([]string{}, rfc...), "100.64.0.0/10")
	cases := []struct {
		name            string
		list            []map[string]any
		ingress, egress bool
	}{
		// Ingress is traffic from the internet into tenant pods, so total
		// coverage counts as well as private space. Egress only counts
		// private space: internet-only egress stays clean.
		{"internet minus RFC1918", []map[string]any{block("0.0.0.0/0", rfc...)}, true, false},
		{"internet minus RFC1918 and CGNAT", []map[string]any{block("0.0.0.0/0", rfcAndCGNAT...)}, true, false},
		{"everything", []map[string]any{block("0.0.0.0/0")}, true, true},
		{"a public /7", []map[string]any{block("8.0.0.0/7")}, false, false},
		{"all minus metadata", []map[string]any{block("0.0.0.0/0", "169.254.169.254/32")}, true, true},
		{"IPv6 all", []map[string]any{block("::/0")}, true, true},
		// IPv6 egress stays strict: pods may have global unicast addresses,
		// so carving out fc00::/7 does not make ::/0 internet-only.
		{"IPv6 all minus ULA", []map[string]any{block("::/0", "fc00::/7")}, true, true},
		{"IPv6 all minus ULA and link-local", []map[string]any{block("::/0", "fc00::/7", "fe80::/10")}, true, true},
		{"IPv6 ULA", []map[string]any{block("fc00::/7")}, true, true},
		{"IPv6 link-local", []map[string]any{block("fe80::/10")}, true, true},
		{"IPv6 mapped range", []map[string]any{block("::ffff:0:0/96")}, true, true},
		{"IPv6 one ULA /48", []map[string]any{block("fd00:1::/48")}, false, false},
		{"IPv6 low half reaches link-local and mapped", []map[string]any{block("::/1")}, true, true},
		{"IPv6 global unicast /3", []map[string]any{block("2000::/3")}, false, false},
		{"IPv6 halves", []map[string]any{block("::/1"), block("8000::/1")}, true, true},
		{"one private supernet", []map[string]any{block("192.168.0.0/16")}, true, true},
	}
	for _, c := range cases {
		if got := ipBlocksCoverAll(c.list, "ingress"); got != c.ingress {
			t.Errorf("%s: ingress got %v, want %v", c.name, got, c.ingress)
		}
		if got := ipBlocksCoverAll(c.list, "egress"); got != c.egress {
			t.Errorf("%s: egress got %v, want %v", c.name, got, c.egress)
		}
	}
}

// The thresholds: one supernet reached at broadCoverage (0.99), or the
// combined private space (10/8, 172.16/12, 192.168/16, 100.64/10) at
// privateCoverage (0.5). 10/8 is about 76% of that space, 100.64/10 about 19%,
// 172.16/12 about 5% and 192.168/16 about 0.3%.
func TestPrivateSpaceThresholds(t *testing.T) {
	cases := []struct {
		name string
		list []map[string]any
		want bool
	}{
		{"98% of 10/8 alone (evasion of the per-supernet test)", []map[string]any{block("10.0.0.0/8", "10.0.0.0/14")}, true},
		{"98% of 10/8 plus most of 172.16/12", []map[string]any{block("10.0.0.0/8", "10.0.0.0/14"), block("172.16.0.0/12", "172.16.0.0/16")}, true},
		{"99.6% of 172.16/12", []map[string]any{block("172.16.0.0/12", "172.16.0.0/20")}, true},
		{"half of 192.168/16", []map[string]any{block("192.168.0.0/16", "192.168.0.0/17")}, false},
		{"99.6% of 192.168/16", []map[string]any{block("192.168.0.0/16", "192.168.0.0/24")}, true},
		{"half of 10/8 (38% combined)", []map[string]any{block("10.0.0.0/9")}, false},
		{"half of 10/8 plus half of 172.16/12 (40%)", []map[string]any{block("10.0.0.0/9"), block("172.16.0.0/13")}, false},
		{"half of 10/8, half of 172.16/12, quarter of 100.64/10 (49.85%, just under)", []map[string]any{block("10.0.0.0/9"), block("172.16.0.0/13"), block("100.64.0.0/11")}, false},
		{"half of 10/8 plus a quarter more of 10/8 (57%)", []map[string]any{block("10.0.0.0/9"), block("10.128.0.0/10")}, true},
		{"half of 10/8, half of 172.16/12, all of 100.64/10 (59%)", []map[string]any{block("10.0.0.0/9"), block("172.16.0.0/13"), block("100.64.0.0/10")}, true},
		{"all of 172.16/12 alone is a whole supernet", []map[string]any{block("172.16.0.0/12")}, true},
		{"half of 10/8 plus an eighth more (47.5%)", []map[string]any{block("10.0.0.0/9"), block("10.128.0.0/11")}, false},
		{"100.64/10 alone is not enough", []map[string]any{block("100.64.0.0/10")}, false},
		{"all except 10/8 reaches the rest", []map[string]any{block("0.0.0.0/0", "10.0.0.0/8")}, true},
	}
	for _, c := range cases {
		for _, dir := range []string{"ingress", "egress"} {
			if got := ipBlocksCoverAll(c.list, dir); got != c.want {
				t.Errorf("%s (%s): got %v, want %v", c.name, dir, got, c.want)
			}
		}
	}
}
