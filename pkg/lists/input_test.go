// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package lists

import (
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
