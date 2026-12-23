// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/report"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func skipsOf(out rules.Outcome, id, reason string) []string {
	var got []string
	for _, s := range out.Skips {
		if s.RuleID == id && s.Reason == reason {
			got = append(got, s.Detail)
		}
	}
	return got
}

func TestNFSExemptedAreListed(t *testing.T) {
	out := nfsRun(t, "adminHosts: [192.0.2.10, 198.51.100.0/24]\n",
		"/a 192.0.2.10 "+rwRoot,
		"/b 192.0.2.10 "+rwRoot,
		"/b 198.51.100.7 "+rwRoot,
		"/c 192.0.2.10 "+rwSquash)
	wantFound(t, out, "GPW-073")
	got := strings.Join(skipsOf(out, "GPW-073", rules.SkipNotCovered), "\n")
	for _, want := range []string{"192.0.2.10 on /a", "192.0.2.10 on /b", "198.51.100.7 on /b"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not listed: %q", want, got)
		}
	}
	if strings.Contains(got, "/c") {
		t.Errorf("nothing was left out on /c: %q", got)
	}
	nested := nfsRun(t, "adminHosts: [192.0.2.10]\n", "/a 192.0.2.10 "+rwRoot, "/a/b 192.0.2.99 "+roSquash)
	if got := strings.Join(skipsOf(nested, "GPW-077", rules.SkipNotCovered), "\n"); !strings.Contains(got, "192.0.2.10") || !strings.Contains(got, "/a/b") {
		t.Errorf("the client left out of GPW-077 is not listed: %q", got)
	}
}

// An outer entry whose members are not known may hold a client of the inner
// export, and then gives it more.
func TestNFSNestedOuterUnknown(t *testing.T) {
	for name, lines := range map[string][]string{
		"netgroup":         {"/a @g " + rwSquash, "/a/b @g " + rwSquash, "/a/b 192.0.2.5 " + roSquash},
		"network and name": {"/a 10.0.0.0/16 " + rwSquash, "/a/b 10.0.0.0/16 " + rwSquash, "/a/b login.example.com " + roSquash},
		"name and network": {"/a login.example.com " + rwSquash, "/a/b 10.0.0.0/16 " + roSquash},
	} {
		out := nfsRun(t, "", lines...)
		if got := strings.Join(skipsOf(out, "GPW-077", rules.SkipNotJudged), "\n"); !strings.Contains(got, "/a/b") {
			t.Errorf("%s: not listed as not judged: %q %v", name, got, nfsFound(out, "GPW-077"))
		}
	}
	// An inner entry that is as loose as the outer one leaves nothing open.
	out := nfsRun(t, "", "/a @g "+roSquash, "/a/b @g "+roSquash, "/a/b 192.0.2.5 "+rwSquash)
	wantFound(t, out, "GPW-077")
	if got := skipsOf(out, "GPW-077", rules.SkipNotJudged); len(got) != 0 {
		t.Errorf("noted: %q", got)
	}
}

func TestNFSNestedUnsure(t *testing.T) {
	for name, c := range map[string]struct {
		lines []string
		found []string
		noted bool
	}{
		// A single host comes before a network in exports(5).
		"name over strict network": {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.0/24 " + roSquash, "/a/b login.example.com " + rwSquash}, nil, true},
		// A netgroup comes after a network, so the network holds.
		"netgroup after network": {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.0/24 " + roSquash, "/a/b @g " + rwSquash}, []string{"/a medium"}, false},
		// The outer network gives more, but a name may hold the address first.
		"outer name over network": {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a login.example.com " + roSquash, "/a/b 192.0.2.1 " + roSquash, "/a/b 192.0.2.0/24 " + rwSquash}, nil, true},
		"netgroup over world":     {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b <world> " + rwSquash, "/a/b @g " + roSquash}, nil, true},
		"same netgroup, world":    {[]string{"/a @g " + rwSquash, "/a/b @g " + rwSquash, "/a/b <world> " + roSquash}, nil, false},
	} {
		out := nfsRun(t, "", c.lines...)
		if got := nfsFound(out, "GPW-077"); !slices.Equal(got, c.found) {
			t.Errorf("%s: got %q, want %q", name, got, c.found)
		}
		if got := skipsOf(out, "GPW-077", rules.SkipNotJudged); (len(got) > 0) != c.noted {
			t.Errorf("%s: notes %q", name, got)
		}
	}
}

// Within a kind of client the first listed entry holds, not the longest network.
func TestNFSNestedFirstListed(t *testing.T) {
	out := nfsRun(t, "",
		"/a 10.0.0.0/16 "+rwSquash, "/a 10.0.1.0/24 "+roSquash,
		"/a/b 10.0.1.0/24 "+roSquash, "/a/b 10.0.0.0/16 "+rwSquash)
	wantFound(t, out, "GPW-077", "/a medium")
	out = nfsRun(t, "",
		"/a 10.0.1.0/24 "+roSquash, "/a 10.0.0.0/16 "+rwSquash,
		"/a/b 10.0.1.0/24 "+roSquash, "/a/b 10.0.0.0/16 "+rwSquash)
	wantFound(t, out, "GPW-077")
}

func TestNFSCrossmnt(t *testing.T) {
	message := func(extra string) string {
		out := nfsRun(t, "", "/a 192.0.2.1 "+extra+rwSquash, "/a/b 192.0.2.9 "+roSquash)
		for _, f := range out.Findings {
			if f.RuleID == "GPW-077" {
				return f.Message
			}
		}
		t.Fatal("no GPW-077")
		return ""
	}
	if m := message(""); !strings.Contains(m, "Unless /a/b is a file system of its own") {
		t.Errorf("without crossmnt: %s", m)
	}
	if m := message("crossmnt,"); strings.Contains(m, "Unless") || !strings.Contains(m, "crossmnt") {
		t.Errorf("with crossmnt: %s", m)
	}
}

func TestNFSWideTogether(t *testing.T) {
	var lines []string
	for i := range 256 {
		lines = append(lines, fmt.Sprintf("/a 10.%d.0.0/16 %s", i, rwSquash))
	}
	wantFound(t, nfsRun(t, "", lines...), "GPW-074", "/a medium")
	// One /16, listed twice or with a part of it, is still one /16.
	wantFound(t, nfsRun(t, "", "/a 10.1.0.0/16 "+rwSquash, "/a 10.1.0.0/16 "+rwSquash, "/a 10.1.2.0/24 "+rwSquash), "GPW-074")
	// Less than the smallest network that is flagged alone: an ordinary export.
	wantFound(t, nfsRun(t, "", "/a 10.20.0.0/16 "+rwSquash, "/a 192.0.2.10 "+rwSquash), "GPW-074")
	wantFound(t, nfsRun(t, "", "/a 2001:db8:1::/48 "+rwSquash, "/a 2001:db8:2::/64 "+rwSquash), "GPW-074")
	wantFound(t, nfsRun(t, "", "/a 10.1.0.0/16 "+rwSquash, "/a 10.2.0.0/16 "+rwSquash), "GPW-074", "/a medium")
	wantFound(t, nfsRun(t, "", "/a 2001:db8:1::/48 "+rwSquash, "/a 2001:db8:2::/48 "+rwSquash), "GPW-074", "/a medium")
}

func TestNFSRootGroup(t *testing.T) {
	out := nfsRun(t, "",
		"/all 192.0.2.1 anongid=0,sec=sys,rw,secure,root_squash,all_squash",
		"/root 192.0.2.1 anongid=0,sec=sys,rw,secure,root_squash,no_all_squash",
		"/other 192.0.2.1 anongid=100,sec=sys,rw,secure,root_squash,all_squash")
	wantFound(t, out, "GPW-073", "/all medium", "/root medium")
}

func TestNFSNoneAsRoot(t *testing.T) {
	out := nfsRun(t, "", "/a 192.0.2.1 anonuid=0,sec=none,rw,secure,root_squash,no_all_squash")
	wantFound(t, out, "GPW-073", "/a high")
}

// Read only as root and writing without it is not a write as root.
func TestNFSRootSeverityPerFlavor(t *testing.T) {
	out := nfsRun(t, "", "/a 192.0.2.1 sec=sys,ro,secure,no_root_squash,no_all_squash,sec=krb5,rw,secure,root_squash,no_all_squash")
	wantFound(t, out, "GPW-073", "/a medium")
}

func TestNFSOneSecSysFinding(t *testing.T) {
	out := nfsRun(t, "", "/a 192.0.2.1 "+rwSquash, "/b 192.0.2.2 "+rwSquash, "/c 192.0.2.2 sec=krb5,rw,secure,root_squash,no_all_squash")
	var got []rules.Finding
	for _, f := range out.Findings {
		if f.RuleID == "GPW-076" {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Kind != "NFSServer" || !strings.Contains(got[0].Message, "/a") ||
		!strings.Contains(got[0].Message, "/b") || strings.Contains(got[0].Message, "/c") {
		t.Errorf("got %+v", got)
	}
}

func fingerprints(out rules.Outcome, id string) []string {
	var got []string
	for _, f := range out.Findings {
		if f.RuleID == id {
			got = append(got, report.Fingerprint(f))
		}
	}
	slices.Sort(got)
	return got
}

// A client added later must not hide behind an accepted finding.
func TestNFSNewClientNewFingerprint(t *testing.T) {
	const insecure = "sec=sys,rw,insecure,root_squash,no_all_squash"
	for id, c := range map[string]struct{ before, added []string }{
		"GPW-075": {[]string{"/a 192.0.2.1 " + insecure}, []string{"/a 192.0.2.2 " + insecure}},
		"GPW-076": {[]string{"/a 192.0.2.1 " + rwSquash}, []string{"/b 192.0.2.1 " + rwSquash}},
		"GPW-077": {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.9 " + roSquash}, []string{"/a 192.0.2.2 " + rwSquash}},
	} {
		before := fingerprints(nfsRun(t, "", c.before...), id)
		after := fingerprints(nfsRun(t, "", append(slices.Clone(c.before), c.added...)...), id)
		if len(before) != 1 || len(after) != 1 || before[0] == after[0] {
			t.Errorf("%s: %v then %v", id, before, after)
		}
		reordered := slices.Concat(c.added, c.before)
		if got := fingerprints(nfsRun(t, "", reordered...), id); !slices.Equal(got, after) && id != "GPW-077" {
			t.Errorf("%s: order changes the fingerprint", id)
		}
	}
}

// Long paths that are cut to the same text keep their own fingerprints.
func TestNFSLongPathFingerprints(t *testing.T) {
	long := "/srv/" + strings.Repeat("x", 90)
	before := nfsRun(t, "", long+"-m <world> "+rwSquash, long+"-z <world> "+rwSquash)
	after := nfsRun(t, "", long+"-a <world> "+rwSquash, long+"-m <world> "+rwSquash, long+"-z <world> "+rwSquash)
	b, a := fingerprints(before, "GPW-074"), fingerprints(after, "GPW-074")
	if len(b) != 2 || len(a) != 3 || b[0] == b[1] {
		t.Fatalf("%v %v", b, a)
	}
	for _, f := range b {
		if !slices.Contains(a, f) {
			t.Errorf("a fingerprint moved when another path was added")
		}
	}
	// Each path keeps its own, however many others are cut to the same text.
	alone := fingerprints(nfsRun(t, "", long+"-z <world> "+rwSquash), "GPW-074")
	if len(alone) != 1 || !slices.Contains(b, alone[0]) || !slices.Contains(a, alone[0]) {
		t.Errorf("the fingerprint of one path depends on the others: %v %v %v", alone, b, a)
	}
}

// Large lists must not take minutes. The limit leaves room for a race build,
// which runs these some ten times slower.
func TestNFSLargeLists(t *testing.T) {
	const opts = "(sync,sec=sys,rw,secure,no_root_squash,no_all_squash)\n"
	const ro = "(sync,sec=sys,ro,secure,root_squash,no_all_squash)\n"
	addr := func(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16, (i>>8)&255, i&255) }
	for name, build := range map[string]func(b *strings.Builder){
		"many clients above many exports": func(b *strings.Builder) {
			for i := range 2000 {
				fmt.Fprintf(b, "/t\t%s%s", addr(i), opts)
				fmt.Fprintf(b, "/t/%d\t%s%s", i, addr(i), ro)
			}
		},
		"netgroups": func(b *strings.Builder) {
			for i := range 4000 {
				fmt.Fprintf(b, "/a\t@g%d%s/a/b\t@h%d%s", i, opts, i, ro)
			}
		},
		"deep nesting": func(b *strings.Builder) {
			p := ""
			for range 1500 {
				p += "/d"
				fmt.Fprintf(b, "%s\t192.0.2.1%s", p, opts)
			}
		},
	} {
		var b strings.Builder
		build(&b)
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, collect.NFSFileExports), []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		done := make(chan rules.Outcome, 1)
		start := time.Now()
		go func() { done <- nfsScan(t, dir) }()
		select {
		case out := <-done:
			t.Logf("%s: %s, %d findings, incomplete=%v", name, time.Since(start), len(out.Findings), rules.Incomplete(out.Skips))
		case <-time.After(2 * time.Minute):
			t.Fatalf("%s: still running after 2 min", name)
		}
	}
}

func TestNFSNestedRootGroup(t *testing.T) {
	const squash = "sec=sys,rw,secure,root_squash,no_all_squash"
	wantFound(t, nfsRun(t, "", "/a 192.0.2.1 anongid=0,"+squash, "/a/b 192.0.2.1 "+squash), "GPW-077", "/a medium")
}

// GPW-076 is accepted for a set of exports, so another client of one of them
// does not bring it back.
func TestNFSSecSysKeyedOnExports(t *testing.T) {
	before := fingerprints(nfsRun(t, "", "/a 192.0.2.1 "+rwSquash), "GPW-076")
	after := fingerprints(nfsRun(t, "", "/a 192.0.2.1 "+rwSquash, "/a 192.0.2.2 "+rwSquash), "GPW-076")
	if len(before) != 1 || !slices.Equal(before, after) {
		t.Errorf("%v then %v", before, after)
	}
}

func TestNFSNestedOneNotePerOuter(t *testing.T) {
	out := nfsRun(t, "adminHosts: [192.0.2.10]\n",
		"/a 192.0.2.10 "+rwRoot, "/a @g "+rwSquash,
		"/a/b @g "+rwSquash, "/a/b 192.0.2.5 "+roSquash,
		"/a/c @g "+rwSquash, "/a/c 192.0.2.5 "+roSquash)
	for reason, want := range map[string]string{rules.SkipNotJudged: "192.0.2.5", rules.SkipNotCovered: "192.0.2.10"} {
		var got []string
		for _, d := range skipsOf(out, "GPW-077", reason) {
			if strings.Contains(d, "/a/") {
				got = append(got, d)
			}
		}
		if len(got) != 1 || !strings.Contains(got[0], "/a/b") || !strings.Contains(got[0], "/a/c") || !strings.Contains(got[0], want) {
			t.Errorf("%s: %q", reason, got)
		}
	}
}

func TestNFSReasonsAndSentences(t *testing.T) {
	message := func(id string, lines ...string) string {
		for _, f := range nfsRun(t, "", lines...).Findings {
			if f.RuleID == id {
				return f.Message
			}
		}
		return ""
	}
	const port = "sec=sys,rw,insecure,root_squash,no_all_squash"
	if m := message("GPW-077", "/a 192.0.2.1 "+port, "/a/b 192.0.2.1 "+rwSquash); !strings.Contains(m, "any source port") {
		t.Errorf("source port: %q", m)
	}
	const kerberos = "offered Kerberos too"
	if m := message("GPW-076", "/a 192.0.2.1 sec=krb5:sys,rw,secure,root_squash,no_all_squash"); !strings.Contains(m, kerberos) {
		t.Errorf("Kerberos: %q", m)
	}
	if m := message("GPW-076", "/a 192.0.2.1 "+rwSquash); m == "" || strings.Contains(m, kerberos) {
		t.Errorf("no Kerberos: %q", m)
	}
	const roThenRW = "sec=sys,ro,secure,root_squash,no_all_squash,sec=krb5,rw,secure,root_squash,no_all_squash"
	if m := message("GPW-074", "/a <world> "+roThenRW); !strings.Contains(m, "read and write") {
		t.Errorf("write through another flavor: %q", m)
	}
}

func TestNFSWorkBudget(t *testing.T) {
	rules.SetNFSBudget(t, 1)
	out := nfsRun(t, "", "/a 192.0.2.1 "+rwSquash, "/a/b 192.0.2.1 "+roSquash, "/a/b/c 192.0.2.1 "+roSquash)
	if got := strings.Join(skipsOf(out, "GPW-077", rules.SkipSetting), " "); !strings.Contains(got, "too large") || !rules.Incomplete(out.Skips) {
		t.Errorf("got %q", got)
	}
}

// Two long paths below one export keep their own findings.
func TestNFSNestedLongPathKeys(t *testing.T) {
	long := "/a/" + strings.Repeat("x", 90)
	out := nfsRun(t, "", "/a 192.0.2.1 "+rwSquash, long+"-1 192.0.2.1 "+roSquash, long+"-2 192.0.2.1 "+roSquash)
	if got := fingerprints(out, "GPW-077"); len(got) != 2 || got[0] == got[1] {
		t.Errorf("got %v", got)
	}
}
