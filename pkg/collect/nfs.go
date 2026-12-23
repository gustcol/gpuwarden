// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// File names inside a --nfs-dir directory.
const (
	NFSFileExports    = "exportfs-v.txt"   // exportfs -v, run as root on the NFS server
	NFSFileAdminHosts = "admin-hosts.yaml" // optional, written by the administrator
)

const (
	nfsMaxExports = 16 << 20
	// nfsMaxEntries bounds the work: nested exports are compared client by
	// client.
	nfsMaxEntries = 8192
	nfsAnonUID    = 65534
)

// NFSFromDir reads a saved NFS export list from dir. It never contacts the
// server. What is missing or not understood ends up in NotCollected or
// PartlyRead, so it can never read as a clean server.
//
// The layout is the one dump() of utils/exportfs/exportfs.c prints, in
// nfs-utils 2.8.4: the path, then a tab, the client and its options in
// parentheses. A path longer than 14 characters has a line of its own.
func NFSFromDir(dir string) (*Result, error) {
	if _, err := os.ReadDir(dir); err != nil {
		return nil, err
	}
	res := &Result{NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Details: map[string]string{}}
	var g gaps
	admins, err := nfsAdminHosts(dir)
	if err != nil {
		g.add("%v, so no client is taken as an administration host", err)
	}

	data, err := readFabricFile(dir, NFSFileExports, nfsMaxExports)
	var exports map[string][]model.NFSClient
	if err == nil {
		exports = parseExportfs(data, admins, &g)
		if len(exports) == 0 {
			err = fmt.Errorf("%s holds no line of exportfs -v output", NFSFileExports)
		}
	}
	if err != nil {
		res.NotCollected[model.KindNFSExportList] = true
		res.Details[model.KindNFSExportList] = append(gaps{err.Error()}, g...).String()
		return res, nil
	}
	if len(g) > 0 {
		res.PartlyRead[model.KindNFSExportGaps] = true
		res.Details[model.KindNFSExportGaps] = g.String()
	}

	paths := make([]string, 0, len(exports))
	for p := range exports {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	names := labels(paths)
	for _, p := range paths {
		res.Resources = append(res.Resources, model.Resource{
			"kind":     model.KindNFSExport,
			"metadata": map[string]any{"name": names[p]},
			"spec":     map[string]any{"path": p, "clients": exports[p]},
		})
	}
	return res, nil
}

// parseExportfs returns the clients of every exported path. Messages name a
// line by its number and never quote it.
func parseExportfs(data []byte, admins adminHosts, g *gaps) map[string][]model.NFSClient {
	out := map[string][]model.NFSClient{}
	if len(data) > 0 && data[len(data)-1] != '\n' {
		g.add("the last line of %s has no end, so the list may be cut off", NFSFileExports)
	}
	lines := strings.Split(string(data), "\n")
	indented := func(s string) bool { return strings.HasPrefix(s, "\t") || strings.HasPrefix(s, " ") }
	bad := func(n int, why string) { g.add("line %d of %s %s", n+1, NFSFileExports, why) }
	entries, path, pathLine := 0, "", 0
	for n, line := range lines {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var at, rest string
		switch {
		case indented(line):
			if path == "" {
				bad(n, "has a client without a path")
				continue
			}
			at, rest, path = path, strings.TrimSpace(line), ""
		default:
			if path != "" {
				bad(pathLine, "has a path without a client")
				path = ""
			}
			if n+1 < len(lines) && indented(lines[n+1]) && strings.TrimSpace(lines[n+1]) != "" {
				path, pathLine = line, n
				continue
			}
			open := strings.LastIndexByte(line, '(')
			sep := -1
			if open > 0 {
				sep = strings.LastIndexAny(line[:open], " \t")
			}
			if sep < 0 {
				bad(n, "is not an export")
				continue
			}
			at, rest = strings.TrimRight(line[:sep], " \t"), line[sep+1:]
		}
		if !strings.HasPrefix(at, "/") || !utf8.ValidString(at) {
			bad(n, "is not an export")
			continue
		}
		client, why := parseNFSClient(rest)
		if why != "" {
			bad(n, why)
		}
		if client == nil {
			continue
		}
		if entries++; entries > nfsMaxEntries {
			g.add("%s holds more than %d entries, and the rest was not read", NFSFileExports, nfsMaxEntries)
			break
		}
		client.Admin = admins.has(*client)
		if at != "/" {
			at = strings.TrimRight(at, "/")
		}
		out[at] = append(out[at], *client)
	}
	if path != "" {
		bad(pathLine, "has a path without a client")
	}
	return out
}

// nfsIgnored are the options exportfs -v prints that no rule reads.
var nfsIgnored = map[string]bool{"sync": true, "async": true, "wdelay": true, "no_wdelay": true,
	"hide": true, "nohide": true, "crossmnt": true, "no_subtree_check": true, "subtree_check": true,
	"insecure_locks": true, "nordirplus": true, "security_label": true, "no_acl": true, "pnfs": true}

var nfsFlavors = map[string]string{"sys": "sys", "unix": "sys", "none": "none", "null": "none",
	"krb5": "krb5", "krb5i": "krb5i", "krb5p": "krb5p"}

// parseNFSClient reads "client(options)". It returns what it could read and,
// when that is not all of it, why.
func parseNFSClient(s string) (*model.NFSClient, string) {
	host, opts, ok := strings.Cut(s, "(")
	opts, closed := strings.CutSuffix(opts, ")")
	if !ok || !closed || strings.ContainsAny(opts, "()") {
		return nil, "has no complete option list"
	}
	if host == "" || !utf8.ValidString(host) || strings.ContainsAny(host, " \t") || strings.ContainsFunc(host, unfit) {
		return nil, "has no readable client"
	}
	c := &model.NFSClient{Host: host, Label: Printable(host), AnonUID: nfsAnonUID}
	c.Type, c.Net = nfsClientType(host)
	why := ""
	// exportfs prints the options of the export first, then each sec= list
	// followed by what holds for those flavors. Older releases print ro and
	// the squash options before sec= too.
	base := map[string]bool{}
	type group struct {
		flavors []string
		set     map[string]bool
	}
	var groups []group
	set := func(name string, v bool) {
		if len(groups) == 0 {
			base[name] = v
		} else {
			groups[len(groups)-1].set[name] = v
		}
	}
	for _, o := range strings.Split(opts, ",") {
		key, value, _ := strings.Cut(o, "=")
		switch {
		case o == "rw" || o == "ro":
			set("rw", o == "rw")
		case o == "insecure" || o == "secure":
			set("insecure", o == "insecure")
		case o == "root_squash" || o == "no_root_squash":
			set("root_squash", o == "root_squash")
		case o == "all_squash" || o == "no_all_squash":
			set("all_squash", o == "all_squash")
		case nfsIgnored[o], key == "fsid", key == "anongid", key == "reexport", key == "mountpoint", key == "refer", key == "replicas":
		case key == "anonuid":
			uid, err := strconv.Atoi(value)
			if err != nil {
				why = "has an anonuid that is not a number"
				continue
			}
			c.AnonUID = uid
		case key == "sec":
			gr := group{set: map[string]bool{}}
			for _, f := range strings.Split(value, ":") {
				if nfsFlavors[f] == "" {
					why = "has a security flavor that is not known"
					continue
				}
				gr.flavors = append(gr.flavors, nfsFlavors[f])
			}
			groups = append(groups, gr)
		case key == "xprtsec":
			modes := strings.Split(value, ":")
			for _, m := range modes {
				if m != "none" && m != "tls" && m != "mtls" {
					why = "has an xprtsec mode that is not known"
				}
			}
			c.TLSOnly = !slices.Contains(modes, "none")
		default:
			why = "has an option that is not known"
		}
	}
	for _, gr := range groups {
		have := func(name string) (bool, bool) {
			if v, ok := gr.set[name]; ok {
				return v, true
			}
			v, ok := base[name]
			return v, ok
		}
		rw, a := have("rw")
		insecure, b := have("insecure")
		root, d := have("root_squash")
		all, e := have("all_squash")
		if !a || !b || !d || !e {
			why = "lacks options that exportfs -v always prints"
			continue
		}
		for _, f := range gr.flavors {
			c.Sec = append(c.Sec, model.NFSSec{Flavor: f, RW: rw, Insecure: insecure, RootSquash: root, AllSquash: all})
		}
	}
	if len(c.Sec) == 0 {
		return nil, "lacks options that exportfs -v always prints"
	}
	return c, why
}

// nfsClientType follows the client formats of exports(5).
func nfsClientType(host string) (string, netip.Prefix) {
	none := netip.Prefix{}
	switch {
	case host == "<world>":
		return model.NFSWorld, none
	case strings.HasPrefix(host, "@"):
		return model.NFSNetgroup, none
	case strings.HasPrefix(host, "gss/"):
		return model.NFSGSS, none
	}
	if p, ok := nfsPrefix(host); ok {
		return model.NFSAddress, p
	}
	switch {
	case strings.Contains(host, "/"):
		return model.NFSUnknown, none
	case strings.Trim(host, "*?.") == "" && strings.Contains(host, "*"):
		return model.NFSWorld, none
	case strings.ContainsAny(host, "*?["):
		return model.NFSWildcard, none
	}
	return model.NFSHostname, none
}

// nfsPrefix reads an address, address/length or address/netmask.
func nfsPrefix(s string) (netip.Prefix, bool) {
	addr, size, masked := strings.Cut(s, "/")
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	bits := a.BitLen()
	if masked {
		if n, err := strconv.Atoi(size); err == nil {
			bits = n
		} else {
			m, err := netip.ParseAddr(size)
			if err != nil || m.BitLen() != a.BitLen() {
				return netip.Prefix{}, false
			}
			if bits = maskBits(m.AsSlice()); bits < 0 {
				return netip.Prefix{}, false
			}
		}
	}
	p, err := a.Prefix(bits)
	return p, err == nil
}

// maskBits is the length of a netmask, or -1 when its ones are not contiguous.
func maskBits(mask []byte) int {
	bits, done := 0, false
	for _, b := range mask {
		for i := 7; i >= 0; i-- {
			switch one := b&(1<<i) != 0; {
			case one && done:
				return -1
			case one:
				bits++
			default:
				done = true
			}
		}
	}
	return bits
}

// adminHosts are the clients the administrator declared, by name and by
// network.
type adminHosts struct {
	names map[string]bool
	nets  []netip.Prefix
}

func (a adminHosts) has(c model.NFSClient) bool {
	if a.names[strings.ToLower(c.Host)] {
		return true
	}
	return c.Type == model.NFSAddress && slices.ContainsFunc(a.nets, func(p netip.Prefix) bool {
		return p.Bits() <= c.Net.Bits() && p.Contains(c.Net.Addr())
	})
}

// nfsAdminHosts reads admin-hosts.yaml. No file means no host is declared. A
// file that is refused declares none either.
func nfsAdminHosts(dir string) (adminHosts, error) {
	var none adminHosts
	if _, err := os.Lstat(filepath.Join(dir, NFSFileAdminHosts)); errors.Is(err, fs.ErrNotExist) {
		return none, nil
	}
	data, err := readFabricFile(dir, NFSFileAdminHosts, fabricMaxFile)
	if err != nil {
		return none, err
	}
	var f struct {
		AdminHosts []string `yaml:"adminHosts"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return none, fmt.Errorf("%s is not in the expected format", NFSFileAdminHosts)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return none, fmt.Errorf("%s holds more than one document", NFSFileAdminHosts)
	}
	out := adminHosts{names: map[string]bool{}}
	for _, h := range f.AdminHosts {
		kind, p := nfsClientType(h)
		if h == "*" || kind == model.NFSWorld || (kind == model.NFSAddress && p.Bits() == 0) {
			return none, fmt.Errorf("%s declares every machine an administration host", NFSFileAdminHosts)
		}
		out.names[strings.ToLower(h)] = true
		if kind == model.NFSAddress {
			out.nets = append(out.nets, p)
		}
	}
	return out, nil
}
