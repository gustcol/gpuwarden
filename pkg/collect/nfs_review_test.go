// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const nfsRootOpts = "(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,no_root_squash,no_all_squash)"

func nfsSecs(res *Result, path string) map[string][]model.NFSSec {
	out := map[string][]model.NFSSec{}
	for _, r := range res.Resources {
		if model.Str(r, "spec", "path") != path {
			continue
		}
		list, _ := model.Map(r, "spec")["clients"].([]model.NFSClient)
		for _, c := range list {
			out[c.Host] = c.Sec
		}
	}
	return out
}

// An export must not disappear into the path of the line after it.
func TestNFSLostPathLine(t *testing.T) {
	res := nfsDir(t, "/a\t192.0.2.1"+nfsRootOpts+"\n\t\t192.0.2.7"+nfsOpts+"\n", "-")
	if !res.PartlyRead[model.KindNFSExportGaps] {
		t.Errorf("no gap: %v %v", res.Details, nfsClients(res))
	}
	if got := nfsSecs(res, "/a")["192.0.2.1"]; len(got) != 1 || got[0].RootSquash {
		t.Errorf("the readable export is gone: %v", nfsClients(res))
	}
}

func TestNFSTwoClientsOnALine(t *testing.T) {
	for name, line := range map[string]string{
		"full options": "/a\t192.0.2.1" + nfsRootOpts + " 192.0.2.2" + nfsOpts + "\n",
		"three":        "/a\t192.0.2.1" + nfsRootOpts + " 192.0.2.3" + nfsOpts + " 192.0.2.2" + nfsOpts + "\n",
	} {
		res := nfsDir(t, line, "-")
		if !res.PartlyRead[model.KindNFSExportGaps] {
			t.Errorf("%s: no gap: %v", name, nfsClients(res))
		}
		if got := nfsSecs(res, "/a")["192.0.2.1"]; len(got) != 1 || got[0].RootSquash {
			t.Errorf("%s: the first client is gone: %v", name, nfsClients(res))
		}
	}
	res := nfsDir(t, "/ok\t192.0.2.9"+nfsOpts+"\n/a 192.0.2.1(rw,no_root_squash) 192.0.2.2"+nfsOpts+"\n", "-")
	if !res.PartlyRead[model.KindNFSExportGaps] {
		t.Errorf("exports style: no gap: %v", nfsClients(res))
	}
}

// A repeated option with another value is a gap, and the weaker value counts.
func TestNFSContradictingOptions(t *testing.T) {
	for name, opts := range map[string]string{
		"squash":   "sec=sys,rw,secure,no_root_squash,no_all_squash,root_squash",
		"write":    "sec=sys,rw,ro,secure,no_root_squash,no_all_squash",
		"port":     "sec=sys,rw,insecure,secure,no_root_squash,no_all_squash",
		"all":      "sec=sys,rw,secure,no_root_squash,no_all_squash,all_squash",
		"anonuid":  "anonuid=0,anonuid=99,sec=sys,rw,secure,root_squash,all_squash",
		"anongid":  "anongid=0,anongid=99,sec=sys,rw,secure,root_squash,all_squash",
		"base too": "no_root_squash,root_squash,sec=sys,rw,secure,no_all_squash",
	} {
		res := nfsDir(t, "/a\t192.0.2.1(sync,"+opts+")\n", "-")
		if !res.PartlyRead[model.KindNFSExportGaps] {
			t.Errorf("%s: no gap", name)
			continue
		}
		secs := nfsSecs(res, "/a")["192.0.2.1"]
		if len(secs) != 1 {
			t.Errorf("%s: %v", name, secs)
			continue
		}
		s := secs[0]
		if (name == "squash" || name == "base too") && s.RootSquash {
			t.Errorf("%s: the weaker value must count: %+v", name, s)
		}
		if (name == "write" && !s.RW) || (name == "port" && !s.Insecure) || (name == "all" && s.AllSquash) {
			t.Errorf("%s: the weaker value must count: %+v", name, s)
		}
		for _, r := range res.Resources {
			c := model.Map(r, "spec")["clients"].([]model.NFSClient)[0]
			if (name == "anonuid" && c.AnonUID != 0) || (name == "anongid" && c.AnonGID != 0) {
				t.Errorf("%s: %+v", name, c)
			}
		}
	}
	// The same option again, and another value for another flavor, are fine.
	res := nfsDir(t, "/a\t192.0.2.1(sync,anonuid=5,anonuid=5,sec=sys,rw,rw,secure,root_squash,no_all_squash,sec=krb5,ro,secure,no_root_squash,no_all_squash)\n", "-")
	if len(res.PartlyRead) != 0 {
		t.Errorf("unexpected gap: %v", res.Details)
	}
}

func TestNFSAdminNetworkTooWide(t *testing.T) {
	list := "/a\t192.0.2.1" + nfsRootOpts + "\n"
	for _, admin := range []string{"192.0.2.0/2", "10.0.0.0/8", "10.0.0.0/255.254.0.0", "2001:db8::/32", "::/0"} {
		res := nfsDir(t, list, "adminHosts: ['"+admin+"']\n")
		if !res.PartlyRead[model.KindNFSExportGaps] || nfsAdmins(res) != 0 {
			t.Errorf("%s: a network this wide must be refused: %v", admin, res.Details)
		}
	}
	for _, admin := range []string{"10.1.0.0/16", "2001:db8:1::/48"} {
		if res := nfsDir(t, list, "adminHosts: ['"+admin+"']\n"); len(res.PartlyRead) != 0 {
			t.Errorf("%s: %v", admin, res.Details)
		}
	}
}

func nfsAdmins(res *Result) int {
	n := 0
	for _, r := range res.Resources {
		for _, c := range model.Map(r, "spec")["clients"].([]model.NFSClient) {
			if c.Admin {
				n++
			}
		}
	}
	return n
}

// An administration network covers only clients that lie inside it.
func TestNFSAdminNetworkContains(t *testing.T) {
	list := "/a\t192.0.0.0/16" + nfsRootOpts + "\n/b\t192.0.2.8/30" + nfsRootOpts + "\n/c\t192.0.3.1" + nfsRootOpts + "\n"
	res := nfsDir(t, list, "adminHosts: [192.0.2.0/24]\n")
	if nfsAdmins(res) != 1 {
		t.Errorf("only /b is inside the admin network, got %d", nfsAdmins(res))
	}
}

func TestNFSCRLF(t *testing.T) {
	res := nfsDir(t, "/a\t192.0.2.1"+nfsOpts+"\r\n/srv/nfs/a-long-path-name\r\n\t\t192.0.2.2"+nfsOpts+"\r\n", "-")
	want := map[string][]string{"/a": {"192.0.2.1"}, "/srv/nfs/a-long-path-name": {"192.0.2.2"}}
	if got := nfsClients(res); !reflect.DeepEqual(got, want) || len(res.PartlyRead) != 0 {
		t.Errorf("got %v, gaps %v", got, res.Details)
	}
}

func TestNFSClientWithoutPath(t *testing.T) {
	res := nfsDir(t, "\t\t192.0.2.2"+nfsOpts+"\n/a\t192.0.2.1"+nfsOpts+"\n", "-")
	if !res.PartlyRead[model.KindNFSExportGaps] || !strings.Contains(res.Details[model.KindNFSExportGaps], "line 1 ") {
		t.Errorf("got %v", res.Details)
	}
}

func TestNFSEntryLimit(t *testing.T) {
	line := "/a\t192.0.2.1" + nfsOpts + "\n"
	if res := nfsDir(t, strings.Repeat(line, nfsMaxEntries), "-"); len(res.PartlyRead) != 0 {
		t.Errorf("at the limit: %v", res.Details)
	}
	res := nfsDir(t, strings.Repeat(line, nfsMaxEntries+1), "-")
	if !res.PartlyRead[model.KindNFSExportGaps] || len(nfsSecs(res, "/a")) != 1 {
		t.Errorf("over the limit: %v", res.Details)
	}
	if n := len(model.Map(res.Resources[0], "spec")["clients"].([]model.NFSClient)); n != nfsMaxEntries {
		t.Errorf("%d entries kept", n)
	}
}

// Releases before nfs-utils 2 print ro and the squash options before sec= too.
func TestNFSOptionsBeforeSec(t *testing.T) {
	res := nfsDir(t, "/a\t192.0.2.1(rw,wdelay,no_root_squash,no_all_squash,secure,sec=sys)\n", "-")
	got := nfsSecs(res, "/a")["192.0.2.1"]
	if len(res.PartlyRead) != 0 || len(got) != 1 || got[0].RootSquash || !got[0].RW || got[0].Insecure {
		t.Errorf("got %v %v", got, res.Details)
	}
}

// Every option the parser knows marks a bracket as an option list, and so
// does a list of words it does not know.
func TestNFSRootClientBeforeOthers(t *testing.T) {
	full := nfsOpts
	for name, c := range map[string]struct{ line, host string }{
		"crossmnt and anonuid": {"/a 192.0.2.1(crossmnt,anonuid=0) 192.0.2.3" + full, "192.0.2.3"},
		"three":                {"/a 192.0.2.1(no_root_squash,fsid=1) 192.0.2.2(crossmnt,fsid=0) 192.0.2.3" + full, "192.0.2.1"},
		"only valued":          {"/a 192.0.2.1(anonuid=0) 192.0.2.3" + full, "192.0.2.3"},
		"only anongid":         {"/a 192.0.2.1(anongid=0) 192.0.2.3" + full, "192.0.2.3"},
		"only nohide":          {"/a 192.0.2.1(nohide) 192.0.2.3" + full, "192.0.2.3"},
		"unknown words":        {"/a 192.0.2.1(frob,nicate) 192.0.2.3" + full, "192.0.2.3"},
		"unknown value":        {"/a 192.0.2.1(frob=1) 192.0.2.3" + full, "192.0.2.3"},
		"no space after":       {"/a 192.0.2.1(no_root_squash,rw)x 192.0.2.3" + full, "192.0.2.3"},
		"then a path line":     {"/a 192.0.2.1(frob,nicate)\n\t\t192.0.2.3" + full, ""},
	} {
		res := nfsDir(t, "/ok\t192.0.2.9"+full+"\n"+c.line+"\n", "-")
		if !res.PartlyRead[model.KindNFSExportGaps] {
			t.Errorf("%s: no gap: %v", name, nfsClients(res))
		}
		if c.host != "" && c.host != "192.0.2.1" && !strings.Contains(fmt.Sprint(nfsClients(res)), c.host) {
			t.Errorf("%s: %s is gone: %v", name, c.host, nfsClients(res))
		}
	}
	// Brackets of a directory name are not an option list.
	for _, path := range []string{"/srv/data (old)", "/srv/my report(v2)", "/srv/a(rw)"} {
		res := nfsDir(t, path+"\t192.0.2.1"+full+"\n", "-")
		if len(res.PartlyRead) != 0 || len(nfsSecs(res, path)) != 1 {
			t.Errorf("%s: %v %v", path, res.Details, nfsClients(res))
		}
	}
}

// exportfs prints one xprtsec list for each set of flavor flags.
func TestNFSXprtsecLists(t *testing.T) {
	for opts, only := range map[string]bool{
		",xprtsec=tls,xprtsec=mtls":  true,
		",xprtsec=none,xprtsec=mtls": false,
		",xprtsec=tls,xprtsec=none":  false,
	} {
		res := nfsDir(t, "/a\t192.0.2.1(sec=sys,rw,secure,root_squash,no_all_squash"+opts+")\n", "-")
		c := model.Map(res.Resources[0], "spec")["clients"].([]model.NFSClient)[0]
		if c.TLSOnly != only || len(res.PartlyRead) != 0 {
			t.Errorf("%s: TLSOnly %v %v", opts, c.TLSOnly, res.Details)
		}
	}
}

// A small administration network must not excuse a larger one around it.
func TestNFSAdminPrefixLength(t *testing.T) {
	list := "/a\t192.0.2.0/24" + nfsRootOpts + "\n/b\t192.0.2.0/29" + nfsRootOpts + "\n"
	if n := nfsAdmins(nfsDir(t, list, "adminHosts: [192.0.2.0/28]\n")); n != 1 {
		t.Errorf("only the /29 lies inside, got %d", n)
	}
	if res := nfsDir(t, list, "adminHosts: ['2001:db8::/47']\n"); len(res.PartlyRead) == 0 {
		t.Error("/47 must be refused")
	}
}

func TestNFSTrailingSlashAndUnprintableClient(t *testing.T) {
	res := nfsDir(t, "/a/\t192.0.2.1"+nfsOpts+"\n/a//\t192.0.2.2"+nfsOpts+"\n/\t192.0.2.3"+nfsOpts+"\n", "-")
	want := map[string][]string{"/a": {"192.0.2.1", "192.0.2.2"}, "/": {"192.0.2.3"}}
	if got := nfsClients(res); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	for _, host := range []string{"bad\x1b[31mhost", "bad\u202ehost", "bad\x00host", "\xff"} {
		res := nfsDir(t, "/ok\t192.0.2.1"+nfsOpts+"\n/a\t"+host+nfsOpts+"\n", "-")
		if !res.PartlyRead[model.KindNFSExportGaps] || len(res.Resources) != 1 || strings.ContainsAny(res.Details[model.KindNFSExportGaps], "\x1b\x00") {
			t.Errorf("%q: %v %v", host, res.Details, nfsClients(res))
		}
	}
}
