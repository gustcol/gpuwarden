// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package lists

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, body string) *Lists {
	t.Helper()
	l, err := Load(write(t, "lists.yaml", body))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

const full = `# operator lists
pools:
  - 203.0.113.50
  - 198.51.100.0/24
  - "203.0.113.60:3333"
  - "[2001:db8::1]:4444"
  - "2001:db8:1::/48"
  - Pool.Example.Com.
  - stratum.example.com:5555
processes:
  - xmrig
  - /opt/example/bin/worker
  - a-very-long-miner-name
gpuShares:
  window: 8h
  tenants:
    tenant-a: 8
    acct-b: 2.5
    nobody: 0
`

func TestLoad(t *testing.T) {
	l := load(t, full)
	p, n, s := l.Counts()
	if p != 7 || n != 3 || s != 3 {
		t.Fatalf("counts %d %d %d", p, n, s)
	}
	if l.Window != 8*time.Hour {
		t.Errorf("window %s", l.Window)
	}
	want := []Share{{Tenant: "acct-b", GPUs: 2.5}, {Tenant: "nobody", GPUs: 0}, {Tenant: "tenant-a", GPUs: 8}}
	if got := l.Shares(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("shares %v", got)
	}
	if l := load(t, "gpuShares:\n  tenants: {a: 1}\n"); l.Window != 24*time.Hour {
		t.Errorf("default window %s", l.Window)
	}
}

func TestPeer(t *testing.T) {
	l := load(t, full)
	for _, c := range []struct {
		peer string
		port int
		want string // the entry that matches, "" for none
	}{
		{"203.0.113.50", 0, "203.0.113.50"},
		{"203.0.113.50", 9, "203.0.113.50"},
		{"::ffff:203.0.113.50", 9, "203.0.113.50"},
		{"203.0.113.51", 9, ""},
		{"198.51.100.200", 1, "198.51.100.0/24"},
		{"198.51.101.1", 1, ""},
		{"203.0.113.60", 3333, "203.0.113.60:3333"},
		{"203.0.113.60", 3334, ""},
		{"203.0.113.60", 0, ""},
		{"2001:db8::1", 4444, "[2001:db8::1]:4444"},
		{"2001:0db8:0:0::1", 4444, "[2001:db8::1]:4444"},
		{"2001:db8:1:2::3", 1, "2001:db8:1::/48"},
		{"pool.example.com", 1, "Pool.Example.Com."},
		{"POOL.EXAMPLE.COM.", 1, "Pool.Example.Com."},
		{"a.pool.example.com", 1, ""},
		{"stratum.example.com", 5555, "stratum.example.com:5555"},
		{"stratum.example.com", 1, ""},
		{"", 1, ""},
		{"not an address", 1, ""},
	} {
		e, ok := l.Peer(c.peer, c.port)
		if got := e.Text; got != c.want || ok != (c.want != "") {
			t.Errorf("%s port %d: %q %v, want %q", c.peer, c.port, got, ok, c.want)
		}
	}
	if e, _ := l.Peer("203.0.113.50", 1); e.Where != "lists.yaml:3" {
		t.Errorf("where %q", e.Where)
	}
}

func TestPortsOfOneAddressAreAllKept(t *testing.T) {
	l := load(t, "pools: [\"203.0.113.1:1\", \"203.0.113.1:2\", \"0.0.0.0/0:3333\"]\n")
	for _, port := range []int{1, 2, 3333} {
		if _, ok := l.Peer("203.0.113.1", port); !ok {
			t.Errorf("port %d", port)
		}
	}
	if _, ok := l.Peer("203.0.113.1", 4); ok {
		t.Error("port 4")
	}
}

func TestProcess(t *testing.T) {
	l := load(t, full)
	for _, c := range []struct {
		comm, exe string
		want      string
		cut       bool
	}{
		{"xmrig", "", "xmrig", false},
		{"XMRig", "", "xmrig", false},
		{"xmrig2", "/usr/bin/xmrig2", "", false},
		{"myxmrig", "", "", false},
		{"python3", "/tmp/xmrig", "xmrig", false},
		{"python3", "/tmp/XMRIG (deleted)", "xmrig", false},
		{"worker", "/opt/example/bin/worker", "/opt/example/bin/worker", false},
		{"worker", "/opt/example/bin/worker (deleted)", "/opt/example/bin/worker", false},
		{"worker", "/opt/Example/bin/worker", "", false},
		{"worker", "", "", false},
		{"a-very-long-min", "", "a-very-long-miner-name", true},
		{"a-very-long-mi", "", "", false},
		{"python3", "/x/a-very-long-miner-name", "a-very-long-miner-name", false},
		{"", "", "", false},
	} {
		e, ok := l.Process(c.comm, c.exe)
		if e.Text != c.want || ok != (c.want != "") || e.CommCut != c.cut {
			t.Errorf("%q %q: %q %v cut=%v, want %q cut=%v", c.comm, c.exe, e.Text, ok, e.CommCut, c.want, c.cut)
		}
	}
}

func TestErrors(t *testing.T) {
	for name, c := range map[string]struct{ body, want string }{
		"empty file":       {"", "no list"},
		"only comments":    {"# x\n", "no list"},
		"not a map":        {"- a\n", ":1:"},
		"unknown key":      {"pools: [203.0.113.1]\npool: []\n", ":2:"},
		"duplicate key":    {"pools: [203.0.113.1]\npools: [203.0.113.2]\n", ":2:"},
		"empty pools":      {"pools: []\n", ":1:"},
		"null pools":       {"pools:\n", ":1:"},
		"pools not a list": {"pools: 203.0.113.1\n", ":1:"},
		"number entry":     {"pools:\n  - 5\n", ":2:"},
		"empty entry":      {"pools:\n  - \"\"\n", ":2:"},
		"space":            {"processes:\n  - \" xmrig\"\n", ":2:"},
		"control":          {"processes:\n  - \"x\\u001bmrig\"\n", ":2:"},
		"relative path":    {"processes:\n  - bin/xmrig\n", ":2:"},
		"glob":             {"processes:\n  - xm*\n", ":2:"},
		"bad cidr":         {"pools:\n  - 203.0.113.0/40\n", ":2:"},
		"host bits":        {"pools:\n  - 203.0.113.5/24\n", ":2:"},
		"everything":       {"pools:\n  - 0.0.0.0/0\n", ":2:"},
		"everything v6":    {"pools:\n  - \"::/0\"\n", ":2:"},
		"bad port":         {"pools:\n  - 203.0.113.1:0\n", ":2:"},
		"big port":         {"pools:\n  - 203.0.113.1:70000\n", ":2:"},
		"port alone":       {"pools:\n  - \":3333\"\n", ":2:"},
		"bad address":      {"pools:\n  - 999.0.113.1\n", ":2:"},
		"url":              {"pools:\n  - stratum+tcp://pool.example.com:3333\n", ":2:"},
		"wildcard name":    {"pools:\n  - \"*.example.com\"\n", ":2:"},
		"alias":            {"pools: &a [203.0.113.1]\nprocesses: *a\n", ":2:"},
		"two documents":    {"pools: [203.0.113.1]\n---\nprocesses: [x]\n", "one document"},
		"no tenants":       {"gpuShares:\n  window: 8h\n", "tenants"},
		"empty tenants":    {"gpuShares:\n  tenants: {}\n", ":2:"},
		"unknown share":    {"gpuShares:\n  tenant: {a: 1}\n", ":2:"},
		"duplicate tenant": {"gpuShares:\n  tenants:\n    a: 1\n    a: 2\n", ":4:"},
		"negative":         {"gpuShares:\n  tenants:\n    a: -1\n", ":3:"},
		"huge":             {"gpuShares:\n  tenants:\n    a: 1000001\n", ":3:"},
		"nan":              {"gpuShares:\n  tenants:\n    a: .nan\n", ":3:"},
		"quoted share":     {"gpuShares:\n  tenants:\n    a: \"1\"\n", ":3:"},
		"null share":       {"gpuShares:\n  tenants:\n    a:\n", ":3:"},
		"bad window":       {"gpuShares:\n  window: 1d\n  tenants: {a: 1}\n", ":2:"},
		"short window":     {"gpuShares:\n  window: 30m\n  tenants: {a: 1}\n", ":2:"},
		"long window":      {"gpuShares:\n  window: 1000h\n  tenants: {a: 1}\n", ":2:"},
		"syntax":           {"pools: [\n", "lists.yaml"},
	} {
		_, err := Load(write(t, "lists.yaml", c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "lists.yaml") {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestFileChecks(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "typo.yaml")); err == nil || !strings.Contains(err.Error(), "typo.yaml") {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Load(""); err == nil {
		t.Error("empty path")
	}
	if _, err := Load(t.TempDir()); err == nil {
		t.Error("directory")
	}
	if _, err := Load(os.DevNull); err == nil {
		t.Error("device")
	}
	big := write(t, "big.yaml", "pools: [203.0.113.1]\n#"+strings.Repeat("x", MaxFileBytes))
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("big file: %v", err)
	}
}

func TestSeveralFiles(t *testing.T) {
	a := write(t, "a.yaml", "pools: [203.0.113.1]\n")
	b := write(t, "b.yaml", "processes: [xmrig]\ngpuShares: {tenants: {t: 1}}\n")
	l, err := Load(a, b, a)
	if err != nil {
		t.Fatal(err)
	}
	if p, n, s := l.Counts(); p != 1 || n != 1 || s != 1 {
		t.Errorf("counts %d %d %d", p, n, s)
	}
	c := write(t, "c.yaml", "gpuShares: {tenants: {u: 1}}\n")
	if _, err := Load(b, c); err == nil || !strings.Contains(err.Error(), "c.yaml:1") {
		t.Errorf("shares in two files: %v", err)
	}
}

// The work per record does not grow with the number of entries.
func TestMatchingCostDoesNotGrowWithTheList(t *testing.T) {
	probes := func(n int) int {
		var b strings.Builder
		b.WriteString("pools:\n")
		for i := range n {
			fmt.Fprintf(&b, "  - 10.%d.%d.%d\n  - 11.%d.%d.0/24\n  - p%d.example.com\n", i>>16&255, i>>8&255, i&255, i>>8&255, i&255, i)
		}
		l := load(t, b.String())
		l.probes.Store(0)
		for range 100 {
			l.Peer("192.0.2.1", 443)
		}
		return int(l.probes.Load())
	}
	small, large := probes(3), probes(3000)
	if small != large || large > 100*4 {
		t.Errorf("probes: %d with 3 entries of a kind, %d with 3000", small, large)
	}
}
