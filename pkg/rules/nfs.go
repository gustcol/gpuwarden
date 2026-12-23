// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformNFS is the platform of a scan made with --nfs-dir.
const PlatformNFS = "nfs"

//go:embed nfs.yaml
var nfsCatalogue []byte

// DefaultNFS returns the rules for a saved NFS export list.
func DefaultNFS() ([]Rule, error) { return Load(nfsCatalogue) }

func init() {
	for check, run := range map[string]func(*scanInput) []hit{
		"nfs-root-squash":   checkNFSRoot,
		"nfs-wide-export":   checkNFSWide,
		"nfs-insecure-port": checkNFSInsecure,
		"nfs-sec-sys":       checkNFSSecSys,
		"nfs-nested":        checkNFSNested,
	} {
		scanChecks[check] = scanCheck{run: run}
		checkNeeds[check] = []string{model.KindNFSExportList}
		checkPartial[check] = []string{model.KindNFSExportGaps}
	}
}

type nfsExport struct {
	res     model.Resource
	path    string
	clients []model.NFSClient
}

// label names the export in a message.
func (e nfsExport) label() string { return e.res.Name() }

func nfsExports(c *scanInput) []nfsExport {
	var out []nfsExport
	for _, r := range c.all {
		if r.Kind() != model.KindNFSExport {
			continue
		}
		clients, _ := model.Map(r, "spec")["clients"].([]model.NFSClient)
		out = append(out, nfsExport{res: r, path: model.Str(r, "spec", "path"), clients: clients})
	}
	return out
}

// nfsList joins client names, each once, and cuts a long list.
func nfsList(names []string) string {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	if len(names) > 5 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:5], ", "), len(names)-5)
	}
	return strings.Join(names, ", ")
}

func gssFlavor(f string) bool { return strings.HasPrefix(f, "krb5") }

// nfsIdentity is who the server takes a request to be: 2 user 0 keeps root (or
// is mapped to it), 1 the client's user IDs with user 0 mapped away, 0 one
// anonymous user for everybody.
func nfsIdentity(s model.NFSSec, anonUID int) int {
	switch {
	case s.Flavor == "none":
		return 0 // every request is anonymous
	case s.AllSquash && anonUID == 0:
		return 2
	case s.AllSquash:
		return 0
	case !s.RootSquash || anonUID == 0:
		return 2
	}
	return 1
}

// checkNFSRoot (GPW-073).
func checkNFSRoot(c *scanInput) []hit {
	var out []hit
	for _, e := range nfsExports(c) {
		type found struct {
			label string
			write bool
		}
		roots := map[string]*found{}
		var order []string
		for _, cl := range e.clients {
			if cl.Admin {
				continue
			}
			for _, s := range cl.Sec {
				// anonuid=0 with sec=none makes everybody root, so it is
				// judged here too.
				if nfsIdentity(s, cl.AnonUID) != 2 && !(s.Flavor == "none" && cl.AnonUID == 0) {
					continue
				}
				k := strings.ToLower(cl.Host)
				if roots[k] == nil {
					roots[k] = &found{label: cl.Label}
					order = append(order, k)
				}
				roots[k].write = roots[k].write || s.RW
			}
		}
		for _, k := range order {
			f := roots[k]
			severity, what := "", "read and change"
			if !f.write {
				severity, what = "medium", "read"
			}
			out = append(out, hit{res: e.res, severity: severity, key: "client " + k, message: fmt.Sprintf(
				"%s lets %s act as user 0, so root on that side can %s the files whoever owns them, and %s is not declared as an administration host",
				e.label(), f.label, what, f.label)})
		}
	}
	return out
}

// nfsWideBits are the shortest prefixes that are not called very wide: more
// than 65536 IPv4 addresses, or more than one IPv6 site.
func nfsWide(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 16
	}
	return p.Bits() < 48
}

// checkNFSWide (GPW-074).
func checkNFSWide(c *scanInput) []hit {
	var out []hit
	for _, e := range nfsExports(c) {
		seen := map[string]bool{}
		for _, cl := range e.clients {
			everyone := cl.Type == model.NFSWorld || (cl.Type == model.NFSAddress && cl.Net.Bits() == 0)
			switch cl.Type {
			case model.NFSNetgroup, model.NFSWildcard, model.NFSGSS, model.NFSUnknown:
				c.sc.unknown("%s: how many machines %s stands for is not in the export list", e.label(), cl.Label)
				continue
			case model.NFSHostname:
				continue
			case model.NFSAddress:
				if !everyone && !nfsWide(cl.Net) {
					continue
				}
			}
			write := slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return s.RW })
			key := "client " + strings.ToLower(cl.Host)
			if seen[key] {
				continue
			}
			seen[key] = true
			who, access, severity := "a very wide network, "+cl.Label, "read", "medium"
			if everyone {
				who = "every machine that can reach the server (" + cl.Label + ")"
			}
			if write {
				access = "read and write"
			}
			if everyone && write {
				severity = ""
			}
			out = append(out, hit{res: e.res, severity: severity, key: key, message: fmt.Sprintf(
				"%s is exported to %s, with %s access", e.label(), who, access)})
		}
	}
	return out
}

// checkNFSInsecure (GPW-075). Kerberos requests are left out: exports(5) says
// secure is about requests that do not use gss.
func checkNFSInsecure(c *scanInput) []hit {
	var out []hit
	for _, e := range nfsExports(c) {
		var who []string
		for _, cl := range e.clients {
			if slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return s.Insecure && !gssFlavor(s.Flavor) }) {
				who = append(who, cl.Label)
			}
		}
		if len(who) > 0 {
			out = append(out, hit{res: e.res, key: "insecure", message: fmt.Sprintf(
				"%s accepts requests from any source port from %s, so a process without any privilege there can speak NFS to it",
				e.label(), nfsList(who))})
		}
	}
	return out
}

// checkNFSSecSys (GPW-076).
func checkNFSSecSys(c *scanInput) []hit {
	var out []hit
	for _, e := range nfsExports(c) {
		var who []string
		kerberosToo := false
		for _, cl := range e.clients {
			// Where everybody is one anonymous user, the IDs sent do not matter.
			sys := slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return s.Flavor == "sys" && nfsIdentity(s, cl.AnonUID) > 0 })
			if !sys {
				continue
			}
			if cl.Type == model.NFSGSS {
				c.sc.unknown("%s: exportfs lists sec=sys for %s, which is a Kerberos client name", e.label(), cl.Label)
				continue
			}
			who = append(who, cl.Label)
			kerberosToo = kerberosToo || slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return gssFlavor(s.Flavor) })
		}
		if len(who) == 0 {
			continue
		}
		msg := fmt.Sprintf("%s accepts sec=sys from %s: the server takes the user and group IDs the client sends, so whoever can send requests from there can act as any of those users. "+
			"NFS without Kerberos always works this way, so this is not a leak by itself", e.label(), nfsList(who))
		if kerberosToo {
			msg += "; Kerberos is offered too, but the client chooses"
		}
		out = append(out, hit{res: e.res, key: "sec=sys", message: msg})
	}
	return out
}

var nfsStrength = map[string]int{"none": 1, "sys": 1, "krb5": 2, "krb5i": 3, "krb5p": 4}

// nfsMore lists how the entry outer gives more than the entry inner does.
func nfsMore(outer, inner model.NFSClient) []string {
	var out []string
	for _, o := range outer.Sec {
		var best []string
		eligible := false
		for _, i := range inner.Sec {
			if nfsStrength[i.Flavor] > nfsStrength[o.Flavor] {
				continue
			}
			var more []string
			if o.RW && !i.RW {
				more = append(more, "write access")
			}
			if is := nfsIdentity(o, outer.AnonUID); is > nfsIdentity(i, inner.AnonUID) {
				if is == 2 {
					more = append(more, "user 0 keeps root")
				} else {
					more = append(more, "the user IDs the client sends")
				}
			}
			if o.Insecure && !i.Insecure && !gssFlavor(o.Flavor) {
				more = append(more, "any source port")
			}
			if !eligible || len(more) < len(best) {
				best, eligible = more, true
			}
		}
		if !eligible {
			best = []string{"a weaker security flavor, " + o.Flavor}
		}
		out = append(out, best...)
	}
	if inner.TLSOnly && !outer.TLSOnly {
		out = append(out, "access without TLS")
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func sameHost(a, b model.NFSClient) bool {
	if a.Type == model.NFSAddress && b.Type == model.NFSAddress {
		return a.Net == b.Net
	}
	return a.Type == model.NFSWorld && b.Type == model.NFSWorld || strings.EqualFold(a.Host, b.Host)
}

// nfsRank is how surely an entry covers client, higher winning as in the
// precedence of exports(5): the same name, then the longest network, then
// everyone. -1 means it is not known to cover it.
func nfsRank(entry, client model.NFSClient) int {
	switch {
	case sameHost(entry, client):
		return 1000
	case entry.Type == model.NFSAddress && client.Type == model.NFSAddress &&
		entry.Net.Bits() <= client.Net.Bits() && entry.Net.Contains(client.Net.Addr()):
		return 1 + entry.Net.Bits()
	case entry.Type == model.NFSWorld:
		return 0
	}
	return -1
}

// nfsEntry is the entry of e that holds for client, if one is known to.
func nfsEntry(e nfsExport, client model.NFSClient) (model.NFSClient, int) {
	var best model.NFSClient
	rank := -1
	for _, c := range e.clients {
		if r := nfsRank(c, client); r > rank {
			best, rank = c, r
		}
	}
	return best, rank
}

// nfsPrecedence orders entries as exports(5) does when a client matches more
// than one: a single host, then a network, a name pattern, a netgroup, and
// everyone.
func nfsPrecedence(c model.NFSClient) int {
	switch {
	case c.Type == model.NFSWorld:
		return 0
	case c.Type == model.NFSNetgroup:
		return 1
	case c.Type == model.NFSWildcard:
		return 2
	case c.Type == model.NFSAddress && c.Net.Bits() < c.Net.Addr().BitLen():
		return 3
	}
	return 4
}

// nfsMayHold reports whether it cannot be told if entry holds for client: a
// netgroup or a name pattern may hold any host, and a name may be in any
// network.
func nfsMayHold(entry, client model.NFSClient) bool {
	if entry.Type == model.NFSWorld || client.Type == model.NFSWorld || sameHost(entry, client) {
		return false
	}
	// One name is not all of a network.
	if entry.Type == model.NFSHostname && client.Type == model.NFSAddress && client.Net.Bits() < client.Net.Addr().BitLen() {
		return false
	}
	return entry.Type != model.NFSAddress || client.Type != model.NFSAddress
}

// nfsSplit reports whether the networks of e inside p cover all of it, so that
// each part is judged by its own entry.
func nfsSplit(e nfsExport, p netip.Prefix, depth int) bool {
	overlaps := false
	for _, c := range e.clients {
		if c.Type != model.NFSAddress || !c.Net.Overlaps(p) {
			continue
		}
		if c.Net.Bits() <= p.Bits() {
			return true
		}
		overlaps = true
	}
	if !overlaps || depth == 0 || p.Bits() >= p.Addr().BitLen() {
		return false
	}
	low := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	b := p.Addr().AsSlice()
	b[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	high, _ := netip.AddrFromSlice(b)
	return nfsSplit(e, low, depth-1) && nfsSplit(e, netip.PrefixFrom(high, p.Bits()+1), depth-1)
}

// checkNFSNested (GPW-077). exports(5), Subdirectory Exports, and a test on a
// Linux 6.12 server with nfs-utils 2.8.3: on one file system, a client of the
// outer export reaches the files of the inner one with the outer options.
func checkNFSNested(c *scanInput) []hit {
	exports := nfsExports(c)
	byPath := map[string]nfsExport{}
	for _, e := range exports {
		byPath[e.path] = e
	}
	var out []hit
	for _, inner := range exports {
		for dir := inner.path; dir != "/" && !c.sc.stopped(); {
			dir = path.Dir(dir)
			if outer, ok := byPath[dir]; ok {
				out = append(out, nfsCompare(c.sc, outer, inner)...)
			}
		}
	}
	return out
}

func nfsCompare(sc *scope, outer, inner nfsExport) []hit {
	var who, reasons []string
	for _, client := range slices.Concat(outer.clients, inner.clients) {
		o, rank := nfsEntry(outer, client)
		if rank < 0 || client.Admin {
			continue // not let in, or declared to administer the data
		}
		var more []string
		unsure := false
		i, held := nfsEntry(inner, client)
		if held >= 0 {
			more = nfsMore(o, i)
		} else {
			if client.Type == model.NFSAddress && nfsSplit(inner, client.Net, 16) {
				continue
			}
			more = []string{"access, as that export does not list the client"}
		}
		// An entry whose members are not known may be the one that holds. It
		// only matters when it would change the answer.
		for _, m := range inner.clients {
			if nfsMayHold(m, client) && (held < 0 || nfsPrecedence(m) > nfsPrecedence(i)) && (len(nfsMore(o, m)) == 0) == (len(more) > 0) {
				unsure = true
			}
		}
		if held >= 0 && sameHost(i, client) {
			unsure = false // the same name has the first word
		}
		switch {
		case unsure:
			sc.unknown("%s inside %s: it is not known which entry of the inner export holds for %s", inner.label(), outer.label(), client.Label)
		case len(more) > 0:
			who = append(who, client.Label)
			reasons = append(reasons, more...)
		}
	}
	if len(who) == 0 {
		return nil
	}
	return []hit{{res: outer.res, key: "inner " + inner.path, message: fmt.Sprintf(
		"%s is exported and holds the export %s, and gives %s more than that export does: %s. "+
			"Unless %s is a file system of its own, a client of %s reaches its files with the options of %s. The export list does not show file systems",
		outer.label(), inner.label(), nfsList(who), nfsList(reasons), inner.label(), outer.label(), outer.label())}}
}
