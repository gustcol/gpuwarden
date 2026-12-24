// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package lists

import (
	"slices"
	"strings"
	"testing"
)

func loadErr(t *testing.T, body string) string {
	t.Helper()
	_, err := Load(write(t, "lists.yaml", body))
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestSharesArePlainDecimals(t *testing.T) {
	for _, v := range []string{"010", "0x10", "0b11", "0o17", "1_000", "+1", "1e3", "1.", ".5"} {
		if e := loadErr(t, "gpuShares:\n  tenants:\n    a: "+v+"\n"); !strings.Contains(e, ":3:") || !strings.Contains(e, "plain decimal") {
			t.Errorf("%s: %q", v, e)
		}
	}
	for _, v := range []string{"0", "8", "2.5", "0.25", "10"} {
		if e := loadErr(t, "gpuShares:\n  tenants:\n    a: "+v+"\n"); e != "" {
			t.Errorf("%s: %s", v, e)
		}
	}
}

func TestErrorsDoNotQuoteTheFile(t *testing.T) {
	for _, body := range []string{"pools: *SECRET\n", "pools: [1]\n\tSECRET: x\n", "a: b: SECRET\n", "%SECRET\n---\n"} {
		e := loadErr(t, body)
		if e == "" || strings.Contains(e, "SECRET") || !strings.Contains(e, "lists.yaml") {
			t.Errorf("%q: %q", body, e)
		}
	}
}

func TestPortsThatAreMissingOrUnbracketed(t *testing.T) {
	for entry, want := range map[string]string{
		"1.2.3.4:":           "no port after",
		"\"1.2.3.4:\"":       "no port after",
		"pool.example.com:":  "no port after",
		"\"[2001:db8::1]:\"": "no port after",
		"2001:db8::1:14444":  "[address]:port",
	} {
		if e := loadErr(t, "pools:\n  - "+entry+"\n"); !strings.Contains(e, want) {
			t.Errorf("%s: %q", entry, e)
		}
	}
	// Valid as an address, and likely meant as address and port.
	for entry, warns := range map[string]bool{
		"2001:db8::1:4444": true, "2001:db8::443": true, "\"[2001:db8::1]:4444\"": false,
		"2001:db8::1": false, "2001:db8::beef": false, "\"2001:db8::/48\"": false, "\"::ffff:192.0.2.1\"": false,
	} {
		l := load(t, "pools:\n  - "+entry+"\n")
		w := strings.Join(l.Warnings, "; ")
		if (w != "") != warns || (warns && (!strings.Contains(w, "lists.yaml:2") || !strings.Contains(w, "[address]:port"))) {
			t.Errorf("%s: %q", entry, w)
		}
	}
}

func TestInterpreterNamesAreMarked(t *testing.T) {
	l := load(t, "processes: [python3, python3.12, /usr/bin/bash, sh, java, node, xmrig]\n")
	if len(l.Warnings) != 6 {
		t.Errorf("%q", l.Warnings)
	}
	for comm, want := range map[string]bool{"python3": true, "java": true, "xmrig": false} {
		if e, ok := l.Process(comm, ""); !ok || e.Interpreter != want {
			t.Errorf("%s: %+v %v", comm, e, ok)
		}
	}
}

// comm is set by the tenant, so an interpreter entry is used only when nothing
// else about the process is listed.
func TestAnInterpreterNeverHidesAnotherMatch(t *testing.T) {
	l := load(t, "processes: [python3, /opt/example/miner, customminer, a-very-long-miner-name]\n")
	for _, c := range []struct{ comm, exe, want string }{
		{"python3", "/opt/example/miner", "/opt/example/miner"},
		{"python3", "/tmp/customminer", "customminer"},
		{"customminer", "/usr/bin/python3", "customminer"},
		{"a-very-long-min", "/usr/bin/python3", "a-very-long-miner-name"},
		{"python3", "/usr/bin/python3", "python3"},
	} {
		e, ok := l.Process(c.comm, c.exe)
		if !ok || e.Text != c.want || e.Interpreter != (c.want == "python3") {
			t.Errorf("%s %s: %+v %v", c.comm, c.exe, e, ok)
		}
	}
}

// An exact path outside the system folders is a deliberate entry.
func TestOnlySystemPathsAreInterpreters(t *testing.T) {
	for entry, want := range map[string]bool{
		"python3": true, "/usr/bin/python3": true, "/bin/sh": true, "/usr/local/bin/node": true,
		"/tmp/.x/python3": false, "/opt/app/bin/java": false, "/usr/bin/x/bash": false,
	} {
		l := load(t, "processes: ["+entry+"]\n")
		e, ok := l.Process(entry, entry)
		if !ok || e.Interpreter != want || (len(l.Warnings) == 1) != want {
			t.Errorf("%s: %+v %v %q", entry, e, ok, l.Warnings)
		}
	}
}

func TestShareMargins(t *testing.T) {
	l := load(t, "gpuShares:\n  tenantMarginPercent: {b: 0}\n  tenants: {a: 8, b: 2, c: 1}\n  marginPercent: 12.5\n")
	want := []Share{{"a", 8, 12.5, true}, {"b", 2, 0, true}, {"c", 1, 12.5, true}}
	if got := l.Shares(); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	l = load(t, "gpuShares:\n  tenants: {a: 8, b: 2}\n  tenantMarginPercent: {b: 100}\n")
	want = []Share{{"a", 8, 0, false}, {"b", 2, 100, true}}
	if got := l.Shares(); !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	for _, bad := range []string{
		"marginPercent: -1", "marginPercent: .nan", "marginPercent: .inf", "marginPercent: 100.5",
		"marginPercent: ten", "marginPercent: '10'", "marginPercent: 010", "marginPercent: 1e1",
		"marginPercent:", "marginPercent: {a: 1}", "margin: 10", "marginpercent: 10",
		"marginPercent: 1\n  marginPercent: 2",
		"tenantMarginPercent: {b: 1}", "tenantMarginPercent: {A: 1}", "tenantMarginPercent: {a: -1}",
		"tenantMarginPercent: {a: 101}", "tenantMarginPercent: {a: 1, a: 2}", "tenantMarginPercent: {}",
		"tenantMarginPercent: 5",
	} {
		if msg := loadErr(t, "gpuShares:\n  tenants: {a: 8}\n  "+bad+"\n"); !strings.Contains(msg, "lists.yaml:") {
			t.Errorf("%q: %s", bad, msg)
		}
	}
	// A margin without any share is refused too.
	loadErr(t, "gpuShares:\n  marginPercent: 10\n")
}
