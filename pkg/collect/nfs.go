// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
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
	for _, p := range paths {
		res.Resources = append(res.Resources, model.Resource{
			"kind":     model.KindNFSExport,
			"metadata": map[string]any{"name": nfsName(p)},
			"spec":     map[string]any{"path": p, "clients": exports[p]},
		})
	}
	return res, nil
}

// nfsName is the printable form of a path. A form that was cut or quoted gets
// a part of the path's hash, so that two paths stay apart and the name of one
// does not depend on which others are listed.
func nfsName(path string) string {
	name := Printable(path)
	if name != path {
		sum := sha256.Sum256([]byte(path))
		name = fmt.Sprintf("%s #%x", name, sum[:4])
	}
	return name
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
	// add reads the client(options) text s of the export at. It reports
	// whether there is room for more.
	add := func(n int, at, s string) bool {
		client, why := parseNFSClient(s)
		if why != "" {
			bad(n, why)
		}
		if client == nil {
			return true
		}
		if entries == nfsMaxEntries {
			g.add("%s holds more than %d entries, and the rest was not read", NFSFileExports, nfsMaxEntries)
			return false
		}
		entries++
		client.Admin = admins.has(*client)
		if at != "/" {
			at = strings.TrimRight(at, "/")
		}
		out[at] = append(out[at], *client)
		return true
	}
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
			// A line that ends in a client is not a path line, whatever
			// follows it: taking it as one would drop its export.
			_, last := cutNFSClient(line)
			if last == "" && n+1 < len(lines) && indented(lines[n+1]) && strings.TrimSpace(lines[n+1]) != "" {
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
		// exportfs prints one client on a line. More of them are still read.
		var more []string
		for _, s := range []*string{&rest, &at} {
			for {
				head, client := cutNFSClient(*s)
				if client == "" || head == "" {
					break
				}
				*s, more = head, append(more, client)
				if len(more) > nfsMaxEntries {
					break
				}
			}
		}
		if len(more) > 0 {
			bad(n, "holds more than one client")
		}
		if !strings.HasPrefix(at, "/") || !utf8.ValidString(at) {
			bad(n, "is not an export")
			continue
		}
		if nfsHidesClient(at) {
			bad(n, "holds text like a client in its path")
		}
		slices.Reverse(more)
		full := false
		for _, s := range append(more, rest) {
			if full = !add(n, at, s); full {
				break
			}
		}
		if full {
			break
		}
	}
	if path != "" {
		bad(pathLine, "has a path without a client")
	}
	return out
}

// cutNFSClient takes a client(options) off the end of s, after white space. It
// returns "" as the client when s does not end in one.
func cutNFSClient(s string) (head, client string) {
	s = strings.TrimRight(s, " \t")
	if !strings.HasSuffix(s, ")") {
		return s, ""
	}
	open := strings.LastIndexByte(s, '(')
	if open < 0 {
		return s, ""
	}
	sep := strings.LastIndexAny(s[:open], " \t")
	if sep < 0 || sep == open-1 {
		return s, ""
	}
	if !nfsOptionList(s[open+1 : len(s)-1]) {
		return s, ""
	}
	return strings.TrimRight(s[:sep], " \t"), s[sep+1:]
}

// nfsOptions are the options the parser knows, and whether each takes a value.
// It is the one list for reading a client and for finding one.
var nfsOptions = map[string]bool{
	"rw": false, "ro": false, "secure": false, "insecure": false, "root_squash": false, "no_root_squash": false,
	"all_squash": false, "no_all_squash": false, "crossmnt": false,
	// exportfs -v prints these too, and no rule reads them.
	"sync": false, "async": false, "wdelay": false, "no_wdelay": false, "hide": false, "nohide": false,
	"no_subtree_check": false, "subtree_check": false, "insecure_locks": false, "nordirplus": false,
	"security_label": false, "no_acl": false, "pnfs": false,
	"fsid": true, "reexport": true, "mountpoint": true, "refer": true, "replicas": true,
	"anonuid": true, "anongid": true, "sec": true, "xprtsec": true}

func nfsKnown(option string) bool {
	key, _, valued := strings.Cut(option, "=")
	takes, ok := nfsOptions[key]
	// mountpoint is also written without a value.
	return ok && (valued == takes || key == "mountpoint")
}

// nfsOptionShape is how an option is written, known or not.
var nfsOptionShape = regexp.MustCompile(`^[a-z][a-z0-9_]*(=[^ \t()]*)?$`)

// nfsOptionList reports whether the text between brackets reads as an option
// list: it holds an option the parser knows, or it is several words or a
// setting written the way options are.
func nfsOptionList(s string) bool {
	options := strings.Split(s, ",")
	if slices.ContainsFunc(options, nfsKnown) {
		return true
	}
	if len(options) == 1 && !strings.Contains(s, "=") {
		return false
	}
	return !slices.ContainsFunc(options, func(o string) bool { return !nfsOptionShape.MatchString(o) })
}

// nfsHidesClient reports whether a path holds, after white space, something
// written like a client and its options.
func nfsHidesClient(path string) bool {
	fields := strings.Fields(path)
	for i := 1; i < len(fields); i++ {
		rest := fields[i]
		for first := true; ; first = false {
			open := strings.IndexByte(rest, '(')
			if open < 0 || (first && open == 0) {
				break
			}
			end := strings.IndexByte(rest[open:], ')')
			if end < 0 {
				break
			}
			if nfsOptionList(rest[open+1 : open+end]) {
				return true
			}
			rest = rest[open+end+1:]
		}
	}
	return false
}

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
	c := &model.NFSClient{Host: host, Label: Printable(host), AnonUID: nfsAnonUID, AnonGID: nfsAnonUID}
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
	const repeated = "repeats an option with another value"
	// Where a value is given twice, the one that gives the client more counts.
	weaker := map[string]bool{"rw": true, "insecure": true, "root_squash": false, "all_squash": false}
	set := func(name string, v bool) {
		m := base
		if len(groups) > 0 {
			m = groups[len(groups)-1].set
		}
		if old, ok := m[name]; ok && old != v {
			why, v = repeated, weaker[name]
		}
		m[name] = v
	}
	ids := map[string]int{}
	setID := func(name string, at *int, value string) {
		id, err := strconv.Atoi(value)
		if err != nil {
			why = "has an " + name + " that is not a number"
			return
		}
		if old, ok := ids[name]; ok && old != id {
			why = repeated
			if old == 0 {
				id = 0
			}
		}
		ids[name], *at = id, id
	}
	// The transport modes of every xprtsec= list.
	var modes []string
	for _, o := range strings.Split(opts, ",") {
		key, value, _ := strings.Cut(o, "=")
		switch {
		case !nfsKnown(o):
			why = "has an option that is not known"
		case o == "rw" || o == "ro":
			set("rw", o == "rw")
		case o == "insecure" || o == "secure":
			set("insecure", o == "insecure")
		case o == "root_squash" || o == "no_root_squash":
			set("root_squash", o == "root_squash")
		case o == "all_squash" || o == "no_all_squash":
			set("all_squash", o == "all_squash")
		case o == "crossmnt":
			c.CrossMnt = true
		case key == "anonuid":
			setID("anonuid", &c.AnonUID, value)
		case key == "anongid":
			setID("anongid", &c.AnonGID, value)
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
			for _, m := range strings.Split(value, ":") {
				if m != "none" && m != "tls" && m != "mtls" {
					why = "has an xprtsec mode that is not known"
				}
				modes = append(modes, m)
			}
		}
	}
	c.TLSOnly = len(modes) > 0 && !slices.Contains(modes, "none")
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
	nets  map[netip.Prefix]bool
}

func (a adminHosts) has(c model.NFSClient) bool {
	if a.names[strings.ToLower(c.Host)] {
		return true
	}
	if c.Type != model.NFSAddress {
		return false
	}
	// The client, or a network that holds all of it.
	for bits := c.Net.Bits(); bits >= 0; bits-- {
		if p, err := c.Net.Addr().Prefix(bits); err == nil && a.nets[p] {
			return true
		}
	}
	return false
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
	out := adminHosts{names: map[string]bool{}, nets: map[netip.Prefix]bool{}}
	for _, h := range f.AdminHosts {
		kind, p := nfsClientType(h)
		if h == "*" || kind == model.NFSWorld || (kind == model.NFSAddress && p.Bits() == 0) {
			return none, fmt.Errorf("%s declares every machine an administration host", NFSFileAdminHosts)
		}
		if kind == model.NFSAddress && model.NFSWide(p) {
			return none, fmt.Errorf("%s declares a very wide network an administration host (wider than /16 for IPv4 or /48 for IPv6)", NFSFileAdminHosts)
		}
		out.names[strings.ToLower(h)] = true
		if kind == model.NFSAddress {
			out.nets[p] = true
		}
	}
	return out, nil
}
