// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"maps"
	"math"
	"net/netip"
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

// key keeps the findings of two paths apart when their names were cut.
func (e nfsExport) key(k string) string {
	if e.label() != e.path {
		k += fmt.Sprintf(" export %q", e.path)
	}
	return k
}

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

// nfsSet names a set of values in a key, so that a client added later gives a
// new finding that an accepted one does not cover.
func nfsSet(values []string) string {
	values = slices.Compact(slices.Sorted(slices.Values(values)))
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q", values)))
}

func nfsHosts(clients []model.NFSClient) []string {
	out := make([]string, len(clients))
	for i, c := range clients {
		out[i] = strings.ToLower(c.Host)
	}
	return out
}

// nfsListed is how many names a message lists.
const nfsListed = 5

// nfsList joins client names, each once, and cuts a long list.
func nfsList(names []string) string {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	if len(names) > nfsListed {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:nfsListed], ", "), len(names)-nfsListed)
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

// checkNFSRoot (GPW-073): user 0 or group 0 on the files.
func checkNFSRoot(c *scanInput) []hit {
	var out []hit
	for _, e := range nfsExports(c) {
		type found struct {
			label              string
			root, write, group bool
		}
		roots := map[string]*found{}
		var order []string
		for _, cl := range e.clients {
			root, write, group := false, false, false
			for _, s := range cl.Sec {
				switch {
				// anonuid=0 with sec=none makes everybody root, so it is
				// judged here too.
				case nfsIdentity(s, cl.AnonUID) == 2 || (s.Flavor == "none" && cl.AnonUID == 0):
					root, write = true, write || s.RW
				// Whoever is mapped to the anonymous user gets its group.
				case cl.AnonGID == 0 && (s.AllSquash || s.RootSquash || s.Flavor == "none"):
					group = true
				}
			}
			if !root && !group {
				continue
			}
			if cl.Admin {
				c.sc.uncovered("%s on %s is declared an administration host, so what it may do as user 0 or group 0 is not reported", cl.Label, e.label())
				continue
			}
			k := strings.ToLower(cl.Host)
			if roots[k] == nil {
				roots[k] = &found{label: cl.Label}
				order = append(order, k)
			}
			f := roots[k]
			f.root, f.write, f.group = f.root || root, f.write || write, f.group || group
		}
		for _, k := range order {
			f := roots[k]
			if !f.root {
				out = append(out, hit{res: e.res, severity: "medium", key: e.key("group " + k), message: fmt.Sprintf(
					"%s gives %s the root group (anongid=0), so it can use whatever group 0 may on the files, and %s is not declared as an administration host",
					e.label(), f.label, f.label)})
				continue
			}
			severity, what := "", "read and change"
			if !f.write {
				severity, what = "medium", "read"
			}
			out = append(out, hit{res: e.res, severity: severity, key: e.key("client " + k), message: fmt.Sprintf(
				"%s lets %s act as user 0, so root on that side can %s the files whoever owns them, and %s is not declared as an administration host",
				e.label(), f.label, what, f.label)})
		}
	}
	return out
}

// nfsDisjoint keeps the networks that no other one holds, in address order.
func nfsDisjoint(nets []netip.Prefix) []netip.Prefix {
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		if d := a.Addr().Compare(b.Addr()); d != 0 {
			return d
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	for _, p := range nets {
		if n := len(out); n == 0 || !out[n-1].Overlaps(p) {
			out = append(out, p)
		}
	}
	return out
}

// nfsTogether reports the networks of one export that are very wide only when
// added up.
func nfsTogether(e nfsExport) []hit {
	var out []hit
	for _, v4 := range []bool{true, false} {
		var nets []netip.Prefix
		write := map[netip.Prefix]bool{}
		for _, cl := range e.clients {
			if cl.Type != model.NFSAddress || model.NFSWide(cl.Net) || cl.Net.Addr().Is4() != v4 {
				continue
			}
			nets = append(nets, cl.Net)
			write[cl.Net] = write[cl.Net] || slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return s.RW })
		}
		// As many as the smallest single network that the rule flags.
		limit, family := math.Ldexp(1, 17), "IPv4 /15"
		if !v4 {
			limit, family = math.Ldexp(1, 81), "IPv6 /47"
		}
		total, access := 0.0, "read"
		var names []string
		for _, p := range nfsDisjoint(nets) {
			total += math.Ldexp(1, p.Addr().BitLen()-p.Bits())
			names = append(names, p.String())
		}
		for _, w := range write {
			if w {
				access = "read and write"
			}
		}
		if total < limit {
			continue
		}
		out = append(out, hit{res: e.res, severity: "medium", key: e.key("together " + nfsSet(names)), message: fmt.Sprintf(
			"%s is exported to %d networks that together hold at least as many addresses as one %s, with %s access", e.label(), len(names), family, access)})
	}
	return out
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
				if !everyone && !model.NFSWide(cl.Net) {
					continue
				}
			}
			write := slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return s.RW })
			key := e.key("client " + strings.ToLower(cl.Host))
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
		out = append(out, nfsTogether(e)...)
	}
	return out
}

// checkNFSInsecure (GPW-075). Kerberos requests are left out: exports(5) says
// secure is about requests that do not use gss.
func checkNFSInsecure(c *scanInput) []hit {
	var out []hit
	for _, e := range nfsExports(c) {
		var who []model.NFSClient
		var names []string
		for _, cl := range e.clients {
			if slices.ContainsFunc(cl.Sec, func(s model.NFSSec) bool { return s.Insecure && !gssFlavor(s.Flavor) }) {
				who, names = append(who, cl), append(names, cl.Label)
			}
		}
		if len(who) > 0 {
			out = append(out, hit{res: e.res, key: e.key("insecure " + nfsSet(nfsHosts(who))), message: fmt.Sprintf(
				"%s accepts requests from any source port from %s, so a process without any privilege there can speak NFS to it",
				e.label(), nfsList(names))})
		}
	}
	return out
}

// nfsShown is how many exports the sec=sys message names.
const nfsShown = 10

// checkNFSSecSys (GPW-076). It is one finding for the server: it says how NFS
// works without Kerberos, and one per export would only repeat that. Its key
// is the set of exports, so that it is accepted for those.
func checkNFSSecSys(c *scanInput) []hit {
	var listed, paths []string
	exports, kerberosToo := 0, false
	for _, e := range nfsExports(c) {
		var who []string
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
		paths = append(paths, e.path)
		if exports++; exports <= nfsShown {
			listed = append(listed, fmt.Sprintf("%s (from %s)", e.label(), nfsList(who)))
		}
	}
	if exports == 0 {
		return nil
	}
	list := strings.Join(listed, "; ")
	if exports > nfsShown {
		list += fmt.Sprintf("; and %d more", exports-nfsShown)
	}
	msg := fmt.Sprintf("sec=sys is accepted on %d of the exports: %s. The server takes the user and group IDs the client sends, so whoever can send requests from there can act as any of those users. "+
		"NFS without Kerberos always works this way, so this is not a leak by itself", exports, list)
	if kerberosToo {
		msg += "; some clients are offered Kerberos too, but the client chooses"
	}
	server := model.Resource{"kind": "NFSServer", "metadata": map[string]any{"name": "nfs-server"}}
	return []hit{{res: server, key: "sec=sys " + nfsSet(paths), message: msg}}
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
			if outer.AnonGID == 0 && inner.AnonGID != 0 && (o.RootSquash || o.AllSquash) {
				more = append(more, "the root group")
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

// nfsPrecedence orders entries as lookup_export of nfs-utils 2.8.4 does when a
// client matches more than one of a path: by the type of client_gettype (one
// host, network, name pattern, netgroup, *, gss), and within a type the first
// listed. exportfs -v prints them in that order.
func nfsPrecedence(c model.NFSClient) int {
	switch {
	case c.Type == model.NFSWorld && (c.Host == "<world>" || c.Host == "*"):
		return 4
	case c.Type == model.NFSWorld || c.Type == model.NFSWildcard:
		return 2
	case c.Type == model.NFSNetgroup:
		return 3
	case c.Type == model.NFSGSS:
		return 5
	case c.Type == model.NFSAddress && strings.Contains(c.Host, "/"):
		return 1
	}
	return 0
}

// nfsRef is an entry of an export with what comparing it needs.
type nfsRef struct {
	c      *model.NFSClient
	id     string // equal for entries that name the same clients
	pos    int    // place in the list
	key    []byte // id as it goes into the hash of a finding's key
	prec   int
	rights int // equal for entries that give the same
}

func (a nfsRef) before(b nfsRef) bool {
	return a.prec < b.prec || (a.prec == b.prec && a.pos < b.pos)
}

func nfsIdent(c model.NFSClient) string {
	switch c.Type {
	case model.NFSAddress:
		return c.Net.String()
	case model.NFSWorld:
		return "<world>"
	}
	return strings.ToLower(c.Host)
}

// The kinds of entries that may hold a client they do not certainly cover.
const (
	nfsKindName    = iota // one host by name
	nfsKindOther          // name patterns, netgroups, gss and the like
	nfsKindNetwork        // addresses and networks
	nfsKinds
)

// nfsIndex answers which entry of one export holds for a client without
// going through the list.
type nfsIndex struct {
	sorted []nfsRef // by id, the entry that holds for each
	nets   map[netip.Prefix]nfsRef
	bits   []int    // the prefix lengths in nets
	world  []nfsRef // at most one
	// spans are the address ranges the networks cover, merged and in order.
	spans [][2]netip.Addr
	// may holds, for each kind, the first entry of each distinct set of rights.
	may [nfsKinds][]nfsRef
}

func nfsLast(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

type nfsNesting struct {
	sc   *scope
	left int
	// rights numbers the distinct sets of rights, and more remembers what one
	// gives beyond another.
	rights map[string]int
	more   map[[2]int][]string
	// open is what was left open below each outer export, in the order met.
	open   map[string]*nfsOpen
	opened []*nfsOpen
}

// nfsOpen gathers the notes of one outer export, so that each is one note.
type nfsOpen struct {
	outer                 string
	unsure, unsureInner   map[string]bool
	admins, exemptedInner map[string]bool
}

func (n *nfsNesting) under(outer nfsExport) *nfsOpen {
	o := n.open[outer.path]
	if o == nil {
		o = &nfsOpen{outer: outer.label(), unsure: map[string]bool{}, unsureInner: map[string]bool{},
			admins: map[string]bool{}, exemptedInner: map[string]bool{}}
		n.open[outer.path] = o
		n.opened = append(n.opened, o)
	}
	return o
}

func (n *nfsNesting) note() {
	keys := func(m map[string]bool) []string { return slices.Sorted(maps.Keys(m)) }
	for _, o := range n.opened {
		if len(o.unsure) > 0 {
			n.sc.unknown("%s: it is not known which entry holds for %s on %s inside it, and so whether %s gives more",
				o.outer, nfsList(keys(o.unsure)), nfsList(keys(o.unsureInner)), o.outer)
		}
		if len(o.admins) > 0 {
			n.sc.uncovered("what %s gives the administration hosts %s beyond the exports inside it (%s) is not reported",
				o.outer, strings.Join(keys(o.admins), ", "), strings.Join(keys(o.exemptedInner), ", "))
		}
	}
}

func (n *nfsNesting) index(e nfsExport) *nfsIndex {
	x := &nfsIndex{nets: map[netip.Prefix]nfsRef{}}
	var seen [nfsKinds]map[int]int
	var nets []netip.Prefix
	for pos := range e.clients {
		c := &e.clients[pos]
		rights := fmt.Sprint(c.Sec, c.AnonUID == 0, c.AnonGID == 0, c.TLSOnly)
		if _, ok := n.rights[rights]; !ok {
			n.rights[rights] = len(n.rights)
		}
		id := nfsIdent(*c)
		r := nfsRef{c: c, id: id, key: fmt.Appendf(nil, "%q", id), pos: pos, prec: nfsPrecedence(*c), rights: n.rights[rights]}
		x.sorted = append(x.sorted, r)
		kind := nfsKindOther
		switch c.Type {
		case model.NFSWorld:
			if len(x.world) == 0 {
				x.world = []nfsRef{r}
			} else if r.before(x.world[0]) {
				x.world[0] = r
			}
			continue
		case model.NFSHostname:
			kind = nfsKindName
		case model.NFSAddress:
			kind = nfsKindNetwork
			nets = append(nets, c.Net)
			if old, ok := x.nets[c.Net]; !ok || r.before(old) {
				x.nets[c.Net] = r
				x.bits = append(x.bits, c.Net.Bits())
			}
		}
		if seen[kind] == nil {
			seen[kind] = map[int]int{}
		}
		if i, ok := seen[kind][r.rights]; !ok {
			seen[kind][r.rights] = len(x.may[kind])
			x.may[kind] = append(x.may[kind], r)
		} else if r.before(x.may[kind][i]) {
			x.may[kind][i] = r
		}
	}
	slices.SortFunc(x.sorted, func(a, b nfsRef) int {
		if d := strings.Compare(a.id, b.id); d != 0 {
			return d
		}
		if a.prec != b.prec {
			return a.prec - b.prec
		}
		return a.pos - b.pos
	})
	x.sorted = slices.CompactFunc(x.sorted, func(a, b nfsRef) bool { return a.id == b.id })
	slices.Sort(x.bits)
	x.bits = slices.Compact(x.bits)
	for _, p := range nfsDisjoint(nets) {
		first, last := p.Addr(), nfsLast(p)
		if k := len(x.spans); k > 0 && x.spans[k-1][1].Next() == first {
			x.spans[k-1][1] = last
			continue
		}
		x.spans = append(x.spans, [2]netip.Addr{first, last})
	}
	return x
}

// holds is the entry that holds for client, if one is known to cover it: the
// same name (the entry same, if there is one), a network around it, or
// everyone.
func (x *nfsIndex) holds(client, same *nfsRef) (best nfsRef, found bool) {
	if same != nil {
		best, found = *same, true
	}
	take := func(r nfsRef) {
		if !found || r.before(best) {
			best, found = r, true
		}
	}
	if client.c.Type == model.NFSAddress {
		for _, bits := range x.bits {
			if bits > client.c.Net.Bits() {
				break
			}
			if p, err := client.c.Net.Addr().Prefix(bits); err == nil {
				if r, ok := x.nets[p]; ok {
					take(r)
				}
			}
		}
	}
	for _, r := range x.world {
		take(r)
	}
	return best, found
}

// covered reports whether the networks together cover all of p, so that each
// part is judged by its own entry.
func (x *nfsIndex) covered(p netip.Prefix) bool {
	i, found := slices.BinarySearchFunc(x.spans, p.Addr(), func(s [2]netip.Addr, a netip.Addr) int { return s[0].Compare(a) })
	if !found {
		i--
	}
	return i >= 0 && x.spans[i][1].Compare(nfsLast(p)) >= 0
}

// nfsKindsFor are the kinds of entries that may hold client without that being
// known: a netgroup or a name pattern may hold any host, a name may be in any
// network and a network may hold any name. One name is not all of a network,
// unless the question is whether some of it gets in.
func nfsKindsFor(client *model.NFSClient, some bool) []int {
	switch {
	case client.Type == model.NFSWorld:
		return nil
	case client.Type != model.NFSAddress:
		return nfsAllKinds
	case some || client.Net.Bits() == client.Net.Addr().BitLen():
		return nfsAllKinds[:nfsKindNetwork]
	}
	return nfsAllKinds[nfsKindOther:nfsKindNetwork]
}

var (
	nfsAllKinds  = []int{nfsKindName, nfsKindOther, nfsKindNetwork}
	nfsNotListed = []string{"access, as that export does not list the client"}
)

// gives is nfsMore, remembered for each pair of rights.
func (n *nfsNesting) gives(outer, inner nfsRef) []string {
	k := [2]int{outer.rights, inner.rights}
	more, ok := n.more[k]
	if !ok {
		more = nfsMore(*outer.c, *inner.c)
		n.more[k] = more
	}
	return more
}

// would reports whether one of the entries that may hold client, and that
// comes before the entry held, would give the answer want.
func (n *nfsNesting) would(x *nfsIndex, kinds []int, held *nfsRef, want bool, excess func(nfsRef) bool) bool {
	for _, k := range kinds {
		for _, m := range x.may[k] {
			n.left--
			if (held == nil || m.before(*held)) && excess(m) == want {
				return true
			}
		}
	}
	return false
}

// nfsSome counts clients and keeps the first few names.
type nfsSome struct {
	first []string
	n     int
}

func (s *nfsSome) add(name string) {
	if s.n++; s.n <= nfsListed {
		s.first = append(s.first, name)
	}
}

func (s nfsSome) String() string {
	if s.n > nfsListed {
		return fmt.Sprintf("%s and %d more", strings.Join(s.first, ", "), s.n-nfsListed)
	}
	return strings.Join(s.first, ", ")
}

type nfsNode struct {
	e nfsExport
	x *nfsIndex
}

// compare judges one pair of nested exports for every client either one names.
func (n *nfsNesting) compare(outer, inner nfsNode) []hit {
	ox, ix := outer.x, inner.x
	var who nfsSome
	var unsureWho, admins []string
	reasons := map[string]bool{}
	ids := sha256.New()
	var counted *string
	crossmnt := false
	// Both lists are in order of id, so one pass meets every client once and
	// sees which list names it.
	for a, b := ox.sorted, ix.sorted; len(a)+len(b) > 0; {
		var client, inA, inB *nfsRef
		switch {
		case len(b) == 0 || (len(a) > 0 && a[0].id < b[0].id):
			inA, a = &a[0], a[1:]
			client = inA
		case len(a) == 0 || b[0].id < a[0].id:
			inB, b = &b[0], b[1:]
			client = inB
		default:
			inA, inB, a, b = &a[0], &b[0], a[1:], b[1:]
			client = inA
		}
		n.left--
		o, outerHolds := ox.holds(client, inA)
		i, innerHolds := ix.holds(client, inB)
		if !outerHolds {
			// The outer export may still let it in.
			if innerHolds && n.would(ox, nfsKindsFor(client.c, true), nil, true,
				func(m nfsRef) bool { return len(n.gives(m, i)) > 0 }) {
				unsureWho = append(unsureWho, client.c.Label)
			}
			continue
		}
		var more []string
		switch {
		case innerHolds:
			more = n.gives(o, i)
		case client.c.Type == model.NFSAddress && ix.covered(client.c.Net):
			continue
		default:
			more = nfsNotListed
		}
		// An entry whose members are not known may be the one that holds, on
		// either side. It only matters when it would change the answer.
		var held *nfsRef
		if innerHolds {
			held = &i
		}
		none := len(more) == 0
		unsure := n.would(ix, nfsKindsFor(client.c, false), held, none,
			func(m nfsRef) bool { return len(n.gives(o, m)) > 0 })
		if !unsure && innerHolds {
			unsure = n.would(ox, nfsKindsFor(client.c, false), &o, none,
				func(m nfsRef) bool { return len(n.gives(m, i)) > 0 })
		}
		switch {
		case unsure:
			unsureWho = append(unsureWho, client.c.Label)
		case none:
		case client.c.Admin:
			admins = append(admins, client.c.Label)
		default:
			who.add(client.c.Label)
			ids.Write(client.key)
			// The same answer comes back for most clients of a large list.
			if seen := &more[0]; seen != counted {
				counted = seen
				for _, r := range more {
					reasons[r] = true
				}
			}
			crossmnt = crossmnt || o.c.CrossMnt
		}
	}
	from, to := outer.e.label(), inner.e.label()
	if len(unsureWho) > 0 {
		o := n.under(outer.e)
		o.unsureInner[to] = true
		for _, c := range unsureWho {
			o.unsure[c] = true
		}
	}
	if len(admins) > 0 {
		o := n.under(outer.e)
		o.exemptedInner[to] = true
		for _, c := range admins {
			o.admins[c] = true
		}
	}
	if who.n == 0 {
		return nil
	}
	limit := fmt.Sprintf("Unless %s is a file system of its own, a client of %s reaches its files with the options of %s. The export list does not show file systems", to, from, from)
	if crossmnt {
		limit = fmt.Sprintf("%s has crossmnt, which also hands out a file system mounted below it with its own options, so making %s a file system of its own does not keep out a client that it does not list", from, to)
	}
	return []hit{{res: outer.e.res, key: outer.e.key(fmt.Sprintf("inner %q %x", inner.e.path, ids.Sum(nil))), message: fmt.Sprintf(
		"%s is exported and holds the export %s, and gives %s more than that export does: %s. %s",
		from, to, who, nfsList(slices.Sorted(maps.Keys(reasons))), limit)}}
}

// nfsBudget bounds the client comparisons of nested exports, so that no list
// takes minutes. It is more than any list the collector keeps needs, unless
// exports are nested very deeply.
var nfsBudget = 40_000_000

// checkNFSNested (GPW-077). exports(5), Subdirectory Exports, and a test on a
// Linux 6.12 server with nfs-utils 2.8.3: on one file system, a client of the
// outer export reaches the files of the inner one with the outer options. With
// crossmnt, path_matches of nfs-utils also hands out a file system mounted
// below the outer export with the outer options.
func checkNFSNested(c *scanInput) []hit {
	exports := nfsExports(c)
	// With "/" sorting first, an export is followed by everything below it.
	order := func(p string) string { return strings.ReplaceAll(p, "/", "\x00") }
	slices.SortFunc(exports, func(a, b nfsExport) int { return strings.Compare(order(a.path), order(b.path)) })
	above := func(a, b string) bool {
		return a != b && (a == "/" || (len(b) > len(a) && b[len(a)] == '/' && b[:len(a)] == a))
	}
	n := &nfsNesting{sc: c.sc, left: nfsBudget, rights: map[string]int{}, more: map[[2]int][]string{}, open: map[string]*nfsOpen{}}
	defer n.note()
	var out []hit
	var stack []nfsNode
	for _, e := range exports {
		for len(stack) > 0 && !above(stack[len(stack)-1].e.path, e.path) {
			stack = stack[:len(stack)-1]
		}
		inner := nfsNode{e, n.index(e)}
		for i := len(stack) - 1; i >= 0; i-- {
			if n.left <= 0 || c.sc.stopped() {
				c.sc.notes = append(c.sc.notes, note{SkipSetting, "the export list is too large to compare every nested export, so some were not judged"})
				return out
			}
			out = append(out, n.compare(stack[i], inner)...)
		}
		stack = append(stack, inner)
	}
	return out
}
