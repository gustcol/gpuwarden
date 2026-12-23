// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const nfsOpts = "(sync,wdelay,hide,no_subtree_check,sec=sys,rw,secure,root_squash,no_all_squash)"

func nfsDir(t *testing.T, list, admin string) *Result {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{NFSFileExports: list, NFSFileAdminHosts: admin} {
		if text == "-" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := NFSFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func nfsClients(res *Result) map[string][]string {
	out := map[string][]string{}
	for _, r := range res.Resources {
		list, _ := model.Map(r, "spec")["clients"].([]model.NFSClient)
		for _, c := range list {
			out[model.Str(r, "spec", "path")] = append(out[model.Str(r, "spec", "path")], c.Host)
		}
	}
	return out
}

func TestNFSExportfsLayout(t *testing.T) {
	// exportfs -v puts a path longer than 14 characters on its own line.
	res := nfsDir(t, "/srv/nfs/ro   \t2001:db8::5"+nfsOpts+"\n"+
		"/srv/nfs/a longer (old)\n\t\t<world>"+nfsOpts+"\n"+
		"/srv/nfs/ro   \tlogin.example.com"+nfsOpts+"\n", "-")
	want := map[string][]string{
		"/srv/nfs/ro":             {"2001:db8::5", "login.example.com"},
		"/srv/nfs/a longer (old)": {"<world>"},
	}
	if got := nfsClients(res); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if len(res.NotCollected) != 0 || len(res.PartlyRead) != 0 {
		t.Errorf("unexpected gaps: %v %v %v", res.NotCollected, res.PartlyRead, res.Details)
	}
}

func TestNFSNothingReadIsNotClean(t *testing.T) {
	for name, list := range map[string]string{
		"missing":      "-",
		"empty":        "",
		"blank":        "\n\n",
		"message only": "exportfs: could not open /var/lib/nfs/etab\n",
		"etc exports":  "/srv/nfs/data 192.0.2.0/24(rw)\n",
		"cut off":      "/srv/nfs/a-much-longer-directory\n",
	} {
		res := nfsDir(t, list, "-")
		if !res.NotCollected[model.KindNFSExportList] || res.Details[model.KindNFSExportList] == "" {
			t.Errorf("%s: a list with no readable export must not pass: %v", name, res.NotCollected)
		}
	}
}

func TestNFSPartlyRead(t *testing.T) {
	good := "/srv/a \t192.0.2.1" + nfsOpts + "\n"
	for name, rest := range map[string]string{
		"warning line":    "exportfs: /srv/x does not support NFS export\n",
		"cut in options":  "/srv/b \t192.0.2.1(sync,wdelay,sec=sys,rw",
		"cut after path":  "/srv/nfs/a-much-longer-directory\n",
		"no last newline": "/srv/b \t192.0.2.1" + nfsOpts,
		"unknown option":  "/srv/b \t192.0.2.1(sync,frobnicate,sec=sys,rw,secure,root_squash,no_all_squash)\n",
		"unknown flavor":  "/srv/b \t192.0.2.1(sync,sec=new,rw,secure,root_squash,no_all_squash)\n",
		"bad anonuid":     "/srv/b \t192.0.2.1(sync,anonuid=x,sec=sys,rw,secure,root_squash,no_all_squash)\n",
		"options missing": "/srv/b \t192.0.2.1(rw,sec=sys)\n",
		"no client":       "/srv/b \t" + nfsOpts + "\n",
		"binary":          "\x00\x01\x02\n",
	} {
		res := nfsDir(t, good+rest, "-")
		if !res.PartlyRead[model.KindNFSExportGaps] {
			t.Errorf("%s: not reported as partly read: %v", name, res.Details)
		}
		if len(nfsClients(res)["/srv/a"]) != 1 {
			t.Errorf("%s: the readable line must still be judged", name)
		}
		if strings.ContainsAny(res.Details[model.KindNFSExportGaps], "\x00\x01\n") {
			t.Errorf("%s: detail holds input bytes: %q", name, res.Details[model.KindNFSExportGaps])
		}
	}
}

func TestNFSAdminHosts(t *testing.T) {
	list := "/srv/a \t192.0.2.1" + nfsOpts + "\n"
	if res := nfsDir(t, list, "adminHosts: [192.0.2.10, login.example.com, 2001:db8::/64]\n"); len(res.PartlyRead) != 0 {
		t.Errorf("good file: %v", res.Details)
	}
	for name, admin := range map[string]string{
		"not yaml":      "{",
		"unknown key":   "admins: [192.0.2.10]\n",
		"world":         "adminHosts: ['*']\n",
		"whole network": "adminHosts: [0.0.0.0/0]\n",
		"two documents": "adminHosts: [192.0.2.10]\n---\nadminHosts: []\n",
	} {
		res := nfsDir(t, list, admin)
		if !res.PartlyRead[model.KindNFSExportGaps] {
			t.Errorf("%s: not reported", name)
		}
		for _, r := range res.Resources {
			for _, c := range model.Map(r, "spec")["clients"].([]model.NFSClient) {
				if c.Admin {
					t.Errorf("%s: a refused file must declare no admin host", name)
				}
			}
		}
	}
}

// testdata/nfs holds what exportfs -v of nfs-utils 2.8.3 printed on a test
// server, unchanged.
func TestNFSRecordedOutput(t *testing.T) {
	res, err := NFSFromDir("testdata/nfs")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.NotCollected) != 0 || len(res.PartlyRead) != 0 {
		t.Fatalf("not read in full: %v", res.Details)
	}
	clients := nfsClients(res)
	n := 0
	for _, c := range clients {
		n += len(c)
	}
	if len(clients) != 11 || n != 21 || clients["/srv/nfs/with space"] == nil {
		t.Errorf("got %d paths and %d clients: %v", len(clients), n, clients)
	}
}
