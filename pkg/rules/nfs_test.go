// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/collect"
	"github.com/gustcol/gpuwarden/pkg/rules"
)

func nfsScan(t *testing.T, dir string) rules.Outcome {
	t.Helper()
	rs, err := rules.DefaultNFS()
	if err != nil {
		t.Fatal(err)
	}
	res, err := collect.NFSFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := rules.Run(context.Background(), rs, res.Resources, rules.Options{Platform: rules.PlatformNFS,
		NotCollected: res.NotCollected, PartlyRead: res.PartlyRead, Details: res.Details})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// nfsRun scans an export list given as path, client and options.
func nfsRun(t *testing.T, admin string, lines ...string) rules.Outcome {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	for _, l := range lines {
		f := strings.SplitN(l, " ", 3)
		sync, sec, _ := strings.Cut(f[2], "sec=")
		fmt.Fprintf(&b, "%s\n\t\t%s(sync,%ssec=%s)\n", f[0], f[1], sync, sec)
	}
	if err := os.WriteFile(filepath.Join(dir, collect.NFSFileExports), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	if admin != "" {
		if err := os.WriteFile(filepath.Join(dir, collect.NFSFileAdminHosts), []byte(admin), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return nfsScan(t, dir)
}

// found lists the findings of one rule as "path severity".
func nfsFound(out rules.Outcome, id string) []string {
	var got []string
	for _, f := range out.Findings {
		if f.RuleID == id {
			got = append(got, f.Name+" "+f.Severity)
		}
	}
	slices.Sort(got)
	return got
}

const (
	rwSquash = "sec=sys,rw,secure,root_squash,no_all_squash"
	rwRoot   = "sec=sys,rw,secure,no_root_squash,no_all_squash"
	roSquash = "sec=sys,ro,secure,root_squash,no_all_squash"
)

func wantFound(t *testing.T, out rules.Outcome, id string, want ...string) {
	t.Helper()
	if got := nfsFound(out, id); !slices.Equal(got, want) {
		t.Errorf("%s: got %q, want %q", id, got, want)
	}
}

func notes(out rules.Outcome, id string) string {
	var b strings.Builder
	for _, s := range out.Skips {
		if s.RuleID == id {
			b.WriteString(s.Reason + ": " + s.Detail + "\n")
		}
	}
	return b.String()
}

func TestNFSNoRootSquash(t *testing.T) {
	admin := "adminHosts: [192.0.2.10, admin.example.com, 198.51.100.0/24]\n"
	out := nfsRun(t, admin,
		"/a 192.0.2.1 "+rwRoot,
		"/ro 192.0.2.1 sec=sys,ro,secure,no_root_squash,no_all_squash",
		"/admin-ip 192.0.2.10 "+rwRoot,
		"/admin-name ADMIN.example.com "+rwRoot,
		"/admin-in 198.51.100.8/30 "+rwRoot,
		"/wider 198.51.0.0/16 "+rwRoot,
		"/squashed 192.0.2.1 "+rwSquash,
		"/anon-root 192.0.2.1 anonuid=0,sec=sys,rw,secure,root_squash,all_squash",
		"/all 192.0.2.1 sec=sys,rw,secure,no_root_squash,all_squash",
		"/anonymous 192.0.2.1 sec=none,rw,secure,no_root_squash,no_all_squash",
		"/flavor 192.0.2.1 sec=sys,ro,secure,root_squash,no_all_squash,sec=krb5,rw,secure,no_root_squash,no_all_squash")
	wantFound(t, out, "GPW-073", "/a high", "/anon-root high", "/flavor high", "/ro medium", "/wider high")
}

func TestNFSWideExport(t *testing.T) {
	out := nfsRun(t, "adminHosts: [192.0.2.10]\n",
		"/world <world> "+rwSquash,
		"/world-ro <world> "+roSquash,
		"/star * "+rwSquash,
		"/zero 0.0.0.0/0 "+rwSquash,
		"/zero6 ::/0 "+roSquash,
		"/wide 10.0.0.0/8 "+rwSquash,
		"/mask 198.18.0.0/255.254.0.0 "+rwSquash,
		"/wide6 2001:db8::/32 "+roSquash,
		"/sixteen 198.18.0.0/16 "+rwSquash,
		"/net6 2001:db8:1::/48 "+rwSquash,
		"/host 192.0.2.1 "+rwSquash,
		"/netgroup @tenants "+rwSquash,
		"/names *.example.com "+rwSquash,
		"/gss gss/krb5p "+rwSquash,
		"/badmask 192.0.2.0/255.0.255.0 "+rwSquash,
		"/badlen 192.0.2.0/33 "+rwSquash)
	wantFound(t, out, "GPW-074", "/mask medium", "/star high", "/wide medium", "/wide6 medium",
		"/world high", "/world-ro medium", "/zero high", "/zero6 medium")
	for _, p := range []string{"/netgroup", "/names", "/gss", "/badmask", "/badlen"} {
		if !strings.Contains(notes(out, "GPW-074"), p) {
			t.Errorf("%s must be listed as not judged: %q", p, notes(out, "GPW-074"))
		}
	}
}

func TestNFSInsecureAndSecSys(t *testing.T) {
	out := nfsRun(t, "",
		"/ins 192.0.2.1 sec=sys,rw,insecure,root_squash,no_all_squash",
		"/ins-krb 192.0.2.1 sec=krb5,rw,insecure,root_squash,no_all_squash",
		"/krb 192.0.2.1 sec=krb5:krb5i:krb5p,rw,secure,root_squash,no_all_squash",
		"/mixed 192.0.2.1 sec=krb5:sys,rw,secure,root_squash,no_all_squash",
		"/sys 192.0.2.1 "+rwSquash,
		"/sys 192.0.2.2 "+rwSquash,
		"/gss gss/krb5 "+rwSquash,
		"/everybody-anonymous 192.0.2.1 sec=sys,ro,secure,root_squash,all_squash")
	wantFound(t, out, "GPW-075", "/ins low")
	wantFound(t, out, "GPW-076", "nfs-server low")
	for _, f := range out.Findings {
		if f.RuleID == "GPW-076" && !(strings.Contains(f.Message, "/ins (") && strings.Contains(f.Message, "/mixed (") && strings.Contains(f.Message, "/sys (") && !strings.Contains(f.Message, "/krb (")) {
			t.Errorf("exports listed: %s", f.Message)
		}
	}
	if !strings.Contains(notes(out, "GPW-076"), "/gss") {
		t.Errorf("gss/ client not noted: %q", notes(out, "GPW-076"))
	}
}

func TestNFSNested(t *testing.T) {
	for name, c := range map[string]struct {
		lines []string
		want  []string
	}{
		"inner read only":      {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.1 " + roSquash}, []string{"/a medium"}},
		"inner root squashed":  {[]string{"/a 192.0.2.1 " + rwRoot, "/a/b 192.0.2.1 " + rwSquash}, []string{"/a medium"}},
		"inner for others":     {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.99 " + rwSquash}, []string{"/a medium"}},
		"outer wider":          {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a/b 192.0.2.1 " + rwSquash}, []string{"/a medium"}},
		"one host held back":   {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a/b 192.0.2.0/24 " + rwSquash, "/a/b 192.0.2.5 " + roSquash}, []string{"/a medium"}},
		"inner needs krb5":     {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.1 sec=krb5p,rw,secure,root_squash,no_all_squash"}, []string{"/a medium"}},
		"inner needs tls":      {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.1 " + rwSquash + ",xprtsec=mtls"}, []string{"/a medium"}},
		"a name for one host":  {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a/b login.example.com " + rwSquash}, []string{"/a medium"}},
		"split in two":         {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a/b 192.0.2.0/25 " + rwSquash, "/a/b 192.0.2.128/25 " + rwSquash}, nil},
		"half of it":           {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a/b 192.0.2.0/25 " + rwSquash}, []string{"/a medium"}},
		"host held back twice": {[]string{"/a 192.0.2.0/24 " + rwSquash, "/a 192.0.2.5 " + roSquash, "/a/b 192.0.2.0/24 " + rwSquash, "/a/b 192.0.2.5 " + roSquash}, nil},
		"inner all squash":     {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.1 sec=sys,rw,secure,root_squash,all_squash"}, []string{"/a medium"}},
		"two levels":           {[]string{"/a 192.0.2.1 " + rwSquash, "/a/x/b 192.0.2.1 " + roSquash}, []string{"/a medium"}},
		"root directory":       {[]string{"/ 192.0.2.1 " + rwSquash, "/a 192.0.2.1 " + roSquash}, []string{"/ medium"}},
		"same":                 {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.1 " + rwSquash}, nil},
		"inner looser":         {[]string{"/a 192.0.2.1 " + roSquash, "/a/b 192.0.2.1 " + rwRoot}, nil},
		"inner covers more":    {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b 192.0.2.0/24 " + rwSquash}, nil},
		"inner world":          {[]string{"/a 192.0.2.1 " + rwSquash, "/a/b <world> " + rwSquash}, nil},
		"not nested":           {[]string{"/a 192.0.2.1 " + rwSquash, "/ab 192.0.2.1 " + roSquash}, nil},
		"netgroup both, same":  {[]string{"/a @g " + rwSquash, "/a/b @g " + rwSquash}, nil},
		"netgroup both, tight": {[]string{"/a @g " + rwSquash, "/a/b @g " + roSquash}, []string{"/a medium"}},
	} {
		if got := nfsFound(nfsRun(t, "", c.lines...), "GPW-077"); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
	// What a declared administration host gets through the outer export is meant.
	wantFound(t, nfsRun(t, "adminHosts: [192.0.2.10]\n", "/a 192.0.2.10 "+rwRoot, "/a/b 192.0.2.99 "+roSquash), "GPW-077")
	// A netgroup on the inner export may or may not hold the host.
	out := nfsRun(t, "", "/a 192.0.2.1 "+rwSquash, "/a/b @g "+rwSquash)
	wantFound(t, out, "GPW-077")
	if !strings.Contains(notes(out, "GPW-077"), "/a/b") {
		t.Errorf("unknown overlap not noted: %q", notes(out, "GPW-077"))
	}
}

func TestNFSFixtures(t *testing.T) {
	bad := nfsScan(t, "../../test/fixtures/nfs/bad")
	for _, id := range []string{"GPW-073", "GPW-074", "GPW-075", "GPW-076", "GPW-077"} {
		if len(nfsFound(bad, id)) == 0 {
			t.Errorf("no %s on the bad fixture", id)
		}
	}
	good := nfsScan(t, "../../test/fixtures/nfs/good")
	if len(good.Findings) != 0 || rules.Incomplete(good.Skips) {
		t.Errorf("good fixture: %+v %+v", good.Findings, good.Skips)
	}
}

// A finding keeps its key when lines move and when something that it does not
// speak about is added.
func TestNFSStableKeys(t *testing.T) {
	keys := func(lines ...string) []string {
		var out []string
		for _, f := range nfsRun(t, "", lines...).Findings {
			if f.RuleID != "GPW-076" { // one per server, keyed by all of its sec=sys clients
				out = append(out, f.RuleID+" "+f.Name+" "+f.Key)
			}
		}
		slices.Sort(out)
		return out
	}
	a, b := "/a 192.0.2.1 "+rwRoot, "/a/b 192.0.2.99 "+roSquash
	before := keys(a, b)
	after := keys(b, "/other 192.0.2.3 "+rwSquash, a)
	for _, k := range before {
		if !slices.Contains(after, k) {
			t.Errorf("%q is gone after the change: %q", k, after)
		}
	}
}
