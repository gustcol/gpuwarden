// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import "testing"

func peers(cidrs ...string) []map[string]any {
	var out []map[string]any
	for _, c := range cidrs {
		out = append(out, map[string]any{"ipBlock": map[string]any{"cidr": c}})
	}
	return out
}

func TestIPBlocksCoverAll(t *testing.T) {
	cases := []struct {
		name string
		list []map[string]any
		want bool
	}{
		{"all v4", peers("0.0.0.0/0"), true},
		{"two halves", peers("0.0.0.0/1", "128.0.0.0/1"), true},
		{"all v6", peers("::/0"), true},
		{"v6 halves", peers("::/1", "8000::/1"), true},
		{"one half reaches 10.0.0.0/8", peers("0.0.0.0/1"), true},
		{"a public range", peers("8.0.0.0/7"), false},
		{"10.0.0.0/8", peers("10.0.0.0/8"), true},
		{"172.16.0.0/12", peers("172.16.0.0/12"), true},
		{"192.168.0.0/16", peers("192.168.0.0/16"), true},
		{"union of the three supernets", peers("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), true},
		{"one /16 of the private space", peers("10.1.0.0/16"), false},
		{"shared address space 100.64.0.0/10", peers("100.64.0.0/10"), false},
		{"all except the three RFC1918 ranges", []map[string]any{{"ipBlock": map[string]any{
			"cidr": "0.0.0.0/0", "except": []any{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}}}}, false},
		{"all except 10/8 only still reaches 172 and 192", []map[string]any{{"ipBlock": map[string]any{
			"cidr": "0.0.0.0/0", "except": []any{"10.0.0.0/8"}}}}, true},
		{"RFC1918 excepted plus a block that reaches 10/8 again", []map[string]any{
			{"ipBlock": map[string]any{"cidr": "0.0.0.0/0", "except": []any{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}}},
			{"ipBlock": map[string]any{"cidr": "10.0.0.0/8"}}}, true},
		{"unparsable", peers("not-a-cidr"), true},
		{"all minus metadata", []map[string]any{{"ipBlock": map[string]any{
			"cidr": "0.0.0.0/0", "except": []any{"169.254.169.254/32"}}}}, true},
		{"all minus half", []map[string]any{{"ipBlock": map[string]any{
			"cidr": "0.0.0.0/0", "except": []any{"0.0.0.0/1"}}}}, true},
		{"except on one peer only", []map[string]any{
			{"ipBlock": map[string]any{"cidr": "0.0.0.0/0", "except": []any{"0.0.0.0/1"}}},
			{"ipBlock": map[string]any{"cidr": "0.0.0.0/1"}}}, true},
		{"4in6 all", peers("::ffff:0.0.0.0/96"), true},
		{"4in6 10/8", peers("::ffff:10.0.0.0/104"), true},
		{"4in6 small", peers("::ffff:10.1.0.0/112"), false},
	}
	for _, c := range cases {
		if got := ipBlocksCoverAll(c.list, "egress"); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPortsAreNarrow(t *testing.T) {
	cases := []struct {
		name  string
		ports []any
		want  bool
	}{
		{"none", nil, false},
		{"dns", []any{map[string]any{"port": 53, "protocol": "UDP"}}, true},
		{"protocol only", []any{map[string]any{"protocol": "TCP"}}, false},
		{"full range", []any{map[string]any{"port": 1, "endPort": 65535}}, false},
		{"small range", []any{map[string]any{"port": 8000, "endPort": 8010}}, true},
		{"many small ranges", []any{
			map[string]any{"port": 1, "endPort": 600},
			map[string]any{"port": 1000, "endPort": 1600}}, false},
		{"reversed range", []any{map[string]any{"port": 9000, "endPort": 80}}, false},
	}
	for _, c := range cases {
		rule := map[string]any{}
		if c.ports != nil {
			rule["ports"] = c.ports
		}
		if got := portsAreNarrow(rule); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestQuotaCoversOnlyRequestsPrefix(t *testing.T) {
	if quotaCovers("nvidia.com/gpu", "nvidia.com/gpu") {
		t.Error("bare name must not count")
	}
	if !quotaCovers("requests.nvidia.com/gpu", "nvidia.com/gpu") {
		t.Error("requests. prefix must count")
	}
}
