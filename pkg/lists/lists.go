// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

// Package lists reads the operator's own lists for `gpuwarden correlate`:
// mining pool endpoints, process names and the GPU share agreed with each
// tenant (docs/GUIDE.md#operator-lists). Nothing is shipped or downloaded,
// and no name is resolved.
//
// Errors name the file and the line. They do not quote the file: the wrong
// file may be given.
package lists

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Limits.
const (
	MaxFileBytes  = 4 << 20
	DefaultWindow = 24 * time.Hour
	minWindow     = time.Hour
	maxWindow     = 31 * 24 * time.Hour
	maxShare      = 1_000_000 // GPUs
	// maxMarginPercent is twice the share. A larger margin is more likely a
	// mistake than an agreement.
	maxMarginPercent = 100
	// commLen is what the kernel keeps of a process name: TASK_COMM_LEN is
	// 16, with the closing NUL.
	commLen = 15
	// deletedMark is appended by the kernel to the /proc/<pid>/exe link of a
	// file that was removed.
	deletedMark = " (deleted)"
)

var (
	// A share is written as a plain decimal. YAML would read 010 as 8.
	plainDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.[0-9]+)?$`)
	interpreter  = regexp.MustCompile(`^(python[0-9.]*|bash|sh|dash|zsh|java|node|perl|ruby)$`)
	// The last group of an IPv6 address that looks like a port.
	portLike = regexp.MustCompile(`:(443|[0-9]{4})$`)
	yamlLine = regexp.MustCompile(`line ([0-9]+)`)
)

// Entry is the list entry that matched.
type Entry struct {
	Text  string // as the operator wrote it
	Where string // "file:line"
	// CommCut is set when the entry is longer than the kernel's process name
	// and only its first 15 bytes could be compared.
	CommCut bool
	// Interpreter is set for the name of a program that runs other programs,
	// such as python3: ordinary training matches it too.
	Interpreter bool
}

// Share is the number of GPUs agreed with one tenant.
type Share struct {
	Tenant string
	GPUs   float64
	// MarginPercent is how far over GPUs, in percent of it, is accepted. It is
	// meant only when HasMargin is set: the operator stated one for this
	// tenant or a default for all, which may be 0.
	MarginPercent float64
	HasMargin     bool
}

// ports holds the entries of one address, block or name.
type ports struct {
	any    *Entry
	byPort map[int]Entry
}

// Lists is the content of the list files. Build it with Load.
type Lists struct {
	// Window is the time over which the GPU shares are agreed.
	Window time.Duration
	// Warnings say what was taken but is probably not what was meant. Like
	// errors they name the line and do not quote it.
	Warnings []string

	addrs        map[netip.Addr]*ports
	nets         map[netip.Prefix]*ports
	bits4, bits6 []int // prefix lengths in use, longest first
	names        map[string]*ports
	procs        map[string]Entry // lower case names
	cut          map[string]Entry // the first 15 bytes of longer names
	paths        map[string]Entry
	shares       map[string]float64
	margin       *float64           // the default margin in percent
	margins      map[string]float64 // by tenant, over the default
	pools, nproc int

	probes atomic.Int64 // map lookups made, for the tests of the matching cost
}

// Counts returns the number of pool entries, process entries and tenants.
func (l *Lists) Counts() (pools, processes, tenants int) { return l.pools, l.nproc, len(l.shares) }

// NameEntries returns how many pool entries are names and not addresses.
func (l *Lists) NameEntries() int {
	n := 0
	for _, p := range l.names {
		n += len(p.byPort)
		if p.any != nil {
			n++
		}
	}
	return n
}

// Shares returns the agreed shares, sorted by tenant.
func (l *Lists) Shares() []Share {
	out := make([]Share, 0, len(l.shares))
	for t, g := range l.shares {
		s := Share{Tenant: t, GPUs: g}
		if m, ok := l.margins[t]; ok {
			s.MarginPercent, s.HasMargin = m, true
		} else if l.margin != nil {
			s.MarginPercent, s.HasMargin = *l.margin, true
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tenant < out[j].Tenant })
	return out
}

func (l *Lists) lookup(p *ports, port int) (Entry, bool) {
	if p == nil {
		return Entry{}, false
	}
	if e, ok := p.byPort[port]; ok {
		return e, true
	}
	if p.any != nil {
		return *p.any, true
	}
	return Entry{}, false
}

// Peer matches the peer of a flow record, an address or a name, and its port
// (0 when the record has none). An entry with a port matches only that port.
func (l *Lists) Peer(peer string, port int) (Entry, bool) {
	if peer == "" || l.pools == 0 {
		return Entry{}, false
	}
	a, err := netip.ParseAddr(peer)
	if err != nil {
		l.probes.Add(1)
		return l.lookup(l.names[hostName(peer)], port)
	}
	a = a.Unmap().WithZone("")
	l.probes.Add(1)
	if e, ok := l.lookup(l.addrs[a], port); ok {
		return e, true
	}
	bits := l.bits4
	if a.Is6() {
		bits = l.bits6
	}
	for _, b := range bits {
		p, err := a.Prefix(b)
		if err != nil {
			continue
		}
		l.probes.Add(1)
		if e, ok := l.lookup(l.nets[p], port); ok {
			return e, true
		}
	}
	return Entry{}, false
}

// Process matches the comm and exe of a process record. A path entry must
// equal the executable. A name entry must equal comm or the file name of the
// executable, whatever the letter case. The kernel keeps 15 bytes of comm, so
// a comm of that length also matches a longer name that starts with it.
//
// comm is set by the tenant. All of these are looked at, and an interpreter
// entry is returned only when nothing else matched, so no comm can turn a
// match into a weaker one.
func (l *Lists) Process(comm, exe string) (Entry, bool) {
	exe = strings.TrimSuffix(exe, deletedMark)
	var weak Entry
	found := false
	// try reports whether key is listed with an entry that counts in full.
	try := func(m map[string]Entry, key string) (Entry, bool) {
		if key == "" {
			return Entry{}, false
		}
		l.probes.Add(1)
		e, ok := m[key]
		if ok && e.Interpreter {
			if !found {
				weak, found = e, true
			}
			return Entry{}, false
		}
		return e, ok
	}
	if e, ok := try(l.paths, exe); ok {
		return e, true
	}
	c := strings.ToLower(comm)
	if e, ok := try(l.procs, c); ok {
		return e, true
	}
	if e, ok := try(l.procs, strings.ToLower(exe[strings.LastIndex(exe, "/")+1:])); ok {
		return e, true
	}
	if len(comm) == commLen {
		if e, ok := try(l.cut, c); ok {
			e.CommCut = true
			return e, true
		}
	}
	return weak, found
}

// isInterpreter reports whether an entry names a program that runs other
// programs: a bare name, or a path in a system folder. An exact path anywhere
// else is a deliberate entry and counts in full.
func isInterpreter(entry string) bool {
	dir, name := "", entry
	if i := strings.LastIndex(entry, "/"); i >= 0 {
		dir, name = entry[:i], entry[i+1:]
		if dir != "/usr/bin" && dir != "/bin" && dir != "/usr/local/bin" {
			return false
		}
	}
	return interpreter.MatchString(strings.ToLower(name))
}

func hostName(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// Load reads one or more list files. Pool and process entries of all files
// count together. The GPU shares must be in one file.
func Load(files ...string) (*Lists, error) {
	l := &Lists{
		addrs: map[netip.Addr]*ports{}, nets: map[netip.Prefix]*ports{}, names: map[string]*ports{},
		procs: map[string]Entry{}, cut: map[string]Entry{}, paths: map[string]Entry{},
	}
	for _, file := range files {
		if err := l.load(file); err != nil {
			return nil, err
		}
	}
	return l, nil
}

func read(file string) ([]byte, error) {
	if file == "" {
		return nil, errors.New("empty file name")
	}
	regular := func(st os.FileInfo) error {
		if !st.Mode().IsRegular() { // a pipe would block the read
			return fmt.Errorf("%s: not a regular file", file)
		}
		return nil
	}
	st, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	if err := regular(st); err != nil {
		return nil, err
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err = f.Stat(); err != nil {
		return nil, err
	}
	if err := regular(st); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("%s: larger than %d MiB", file, MaxFileBytes>>20)
	}
	return data, nil
}

// parser is the state of one file.
type parser struct {
	l           *Lists
	file, label string
}

func (p parser) warnf(n *yaml.Node, format string, args ...any) {
	p.l.Warnings = append(p.l.Warnings, fmt.Sprintf("%s:%d: "+format, append([]any{p.file, n.Line}, args...)...))
}

// notYAML reports a file the YAML reader refuses. Its own message can quote
// the file, which may be the wrong one, so only the line is taken from it.
func notYAML(file string, err error) error {
	if m := yamlLine.FindStringSubmatch(err.Error()); m != nil {
		file += ":" + m[1]
	}
	return fmt.Errorf("%s: not valid YAML", file)
}

func (p parser) errf(n *yaml.Node, format string, args ...any) error {
	return fmt.Errorf("%s:%d: "+format, append([]any{p.file, n.Line}, args...)...)
}

// pairs returns the keys and values of a mapping and refuses a repeated key.
func (p parser) pairs(n *yaml.Node, what string) ([][2]*yaml.Node, error) {
	if n.Kind != yaml.MappingNode || len(n.Content) == 0 {
		return nil, p.errf(n, "%s must be a mapping with at least one key", what)
	}
	seen := map[string]int{}
	var out [][2]*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!null" {
			return nil, p.errf(k, "%s: a key must be a plain value", what)
		}
		if first := seen[k.Value]; first != 0 {
			return nil, p.errf(k, "%s: this key is already set on line %d", what, first)
		}
		if v.Kind == yaml.AliasNode {
			return nil, p.errf(v, "%s: YAML aliases are not allowed", what)
		}
		seen[k.Value] = k.Line
		out = append(out, [2]*yaml.Node{k, v})
	}
	return out, nil
}

// text checks a name taken from the file.
func (p parser) text(n *yaml.Node, s string) error {
	switch {
	case s == "":
		return p.errf(n, "empty entry")
	case s != strings.TrimSpace(s):
		return p.errf(n, "the entry starts or ends with a space")
	case len(s) > 4096:
		return p.errf(n, "the entry is too long")
	case strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }):
		return p.errf(n, "the entry holds a control or invisible character")
	}
	return nil
}

// strings returns the entries of a list of strings.
func (p parser) strings(n *yaml.Node, what string) ([]*yaml.Node, error) {
	if n.Kind != yaml.SequenceNode || len(n.Content) == 0 {
		return nil, p.errf(n, "%s must be a list with at least one entry", what)
	}
	for _, e := range n.Content {
		if e.Kind == yaml.MappingNode && len(e.Content) == 2 && e.Content[1].Tag == "!!null" {
			// "- 1.2.3.4:" is a map to YAML, not a string.
			return nil, p.errf(e, "%s: an entry ends with \":\" and there is no port after it; leave the \":\" out", what)
		}
		if e.Kind != yaml.ScalarNode || e.Tag != "!!str" {
			return nil, p.errf(e, "%s: every entry must be a string", what)
		}
		if err := p.text(e, e.Value); err != nil {
			return nil, err
		}
	}
	return n.Content, nil
}

func (l *Lists) load(file string) error {
	data, err := read(file)
	if err != nil {
		return err
	}
	label := filepath.Base(file)
	if strings.ContainsFunc(label, func(r rune) bool { return !unicode.IsPrint(r) }) {
		label = strconv.Quote(label)
	}
	p := parser{l, file, label}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc, next yaml.Node
	if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: the file holds no list (pools, processes, gpuShares)", file)
	} else if err != nil {
		return notYAML(file, err)
	}
	if err := dec.Decode(&next); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: only one document is allowed", file)
	}
	if len(doc.Content) == 0 || doc.Content[0].Tag == "!!null" {
		return fmt.Errorf("%s: the file holds no list (pools, processes, gpuShares)", file)
	}
	top, err := p.pairs(doc.Content[0], "the file")
	if err != nil {
		return err
	}
	for _, kv := range top {
		switch k, v := kv[0], kv[1]; k.Value {
		case "pools":
			err = p.pools(v)
		case "processes":
			err = p.processes(v)
		case "gpuShares":
			err = p.gpuShares(k, v)
		default:
			err = p.errf(k, "unknown key (want pools, processes or gpuShares)")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (p parser) pools(v *yaml.Node) error {
	entries, err := p.strings(v, "pools")
	if err != nil {
		return err
	}
	for _, n := range entries {
		if err := p.pool(n); err != nil {
			return err
		}
	}
	return nil
}

// pool reads "host", "host:port", "block/bits:port", "[v6]:port" or a bare
// IPv6 address or block.
func (p parser) pool(n *yaml.Node) error {
	host, portText, hasPort := n.Value, "", false
	switch {
	case strings.HasPrefix(host, "["):
		h, rest, ok := strings.Cut(host[1:], "]")
		if !ok || (rest != "" && !strings.HasPrefix(rest, ":")) || !strings.Contains(h, ":") {
			return p.errf(n, "pools: want [IPv6 address or block] or [IPv6 address or block]:port")
		}
		host = h
		portText, hasPort = strings.CutPrefix(rest, ":")
	case strings.Count(host, ":") == 1:
		host, portText, hasPort = strings.Cut(host, ":")
	}
	port := 0
	if hasPort && portText == "" {
		return p.errf(n, "pools: there is no port after the \":\"; leave the \":\" out, or write address:port")
	}
	if hasPort {
		var err error
		if port, err = strconv.Atoi(portText); err != nil || port < 1 || port > 65535 {
			return p.errf(n, "pools: the port must be a number from 1 to 65535")
		}
	}
	e := Entry{Text: n.Value, Where: fmt.Sprintf("%s:%d", p.label, n.Line)}
	add := func(m *ports) {
		switch {
		case !hasPort && m.any == nil:
			m.any = &e
			p.l.pools++
		case hasPort:
			if _, ok := m.byPort[port]; !ok {
				if m.byPort == nil {
					m.byPort = map[int]Entry{}
				}
				m.byPort[port] = e
				p.l.pools++
			}
		}
	}
	slot := func(m *ports) *ports {
		if m == nil {
			return &ports{}
		}
		return m
	}
	if strings.Contains(host, "/") {
		block, err := netip.ParsePrefix(host)
		switch {
		case err != nil:
			return p.errf(n, "pools: not an address block in CIDR form (a URL is not an entry)")
		case block != block.Masked():
			return p.errf(n, "pools: the block has bits set after its prefix length")
		case block.Bits() == 0 && !hasPort:
			return p.errf(n, "pools: a block of length 0 matches every address; give it a port")
		case block.Addr().Is4In6():
			return p.errf(n, "pools: write an IPv4 block as IPv4")
		}
		p.l.nets[block] = slot(p.l.nets[block])
		add(p.l.nets[block])
		bits := &p.l.bits4
		if block.Addr().Is6() {
			bits = &p.l.bits6
		}
		if !slices.Contains(*bits, block.Bits()) {
			*bits = append(*bits, block.Bits())
			slices.SortFunc(*bits, func(a, b int) int { return b - a })
		}
		return nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return p.errf(n, "pools: an address with a zone is not an entry")
		}
		if !hasPort && !strings.HasPrefix(n.Value, "[") && a.Is6() && !strings.Contains(host, ".") && portLike.MatchString(host) {
			p.warnf(n, "pools: read as one IPv6 address for every port; write [address]:port if its last group is a port")
		}
		a = a.Unmap()
		p.l.addrs[a] = slot(p.l.addrs[a])
		add(p.l.addrs[a])
		return nil
	}
	if strings.Count(host, ":") > 1 && !strings.HasPrefix(n.Value, "[") {
		return p.errf(n, "pools: not an IPv6 address; with a port it is written [address]:port")
	}
	name := hostName(host)
	if !validName(name) {
		return p.errf(n, "pools: not an address, a block or a host name (no URL and no wildcard)")
	}
	p.l.names[name] = slot(p.l.names[name])
	add(p.l.names[name])
	return nil
}

// validName accepts a host name whose last label holds a letter, so that a
// mistyped address is not taken for a name.
func validName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.Trim(l, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return false
		}
	}
	return strings.ContainsAny(labels[len(labels)-1], "abcdefghijklmnopqrstuvwxyz")
}

func (p parser) processes(v *yaml.Node) error {
	entries, err := p.strings(v, "processes")
	if err != nil {
		return err
	}
	for _, n := range entries {
		s := n.Value
		e := Entry{Text: s, Where: fmt.Sprintf("%s:%d", p.label, n.Line)}
		e.Interpreter = isInterpreter(s)
		m, key := p.l.procs, strings.ToLower(s)
		switch {
		case strings.HasPrefix(s, "/"):
			m, key = p.l.paths, s
		case strings.Contains(s, "/"):
			return p.errf(n, "processes: a path must be absolute, and a name holds no slash")
		case strings.ContainsAny(s, "*?"):
			return p.errf(n, "processes: names are exact, patterns are not allowed")
		}
		if _, ok := m[key]; ok {
			continue
		}
		m[key] = e
		p.l.nproc++
		if e.Interpreter {
			p.warnf(n, "processes: an interpreter also runs ordinary training, so a match adds nothing to the severity")
		}
		if !strings.HasPrefix(s, "/") && len(key) > commLen {
			if _, ok := p.l.cut[key[:commLen]]; !ok {
				p.l.cut[key[:commLen]] = e
			}
		}
	}
	return nil
}

func (p parser) gpuShares(key, v *yaml.Node) error {
	if p.l.shares != nil {
		return p.errf(key, "gpuShares is already set in another file")
	}
	kvs, err := p.pairs(v, "gpuShares")
	if err != nil {
		return err
	}
	p.l.Window = DefaultWindow
	var own [][2]*yaml.Node // tenantMarginPercent, checked against the tenants at the end
	for _, kv := range kvs {
		switch k, v := kv[0], kv[1]; k.Value {
		case "window":
			d, err := time.ParseDuration(v.Value)
			if v.Kind != yaml.ScalarNode || v.Tag != "!!str" || err != nil || d < minWindow || d > maxWindow {
				return p.errf(v, "gpuShares.window must be a duration from 1h to 744h, such as 24h")
			}
			p.l.Window = d
		case "tenants":
			tenants, err := p.pairs(v, "gpuShares.tenants")
			if err != nil {
				return err
			}
			p.l.shares = map[string]float64{}
			for _, t := range tenants {
				name, share := t[0], t[1]
				if err := p.text(name, name.Value); err != nil {
					return err
				}
				gpus, ok := number(share, maxShare)
				if !ok {
					return p.errf(share, "gpuShares.tenants: a share is a plain decimal number of GPUs from 0 to %d, such as 8 or 2.5", maxShare)
				}
				p.l.shares[name.Value] = gpus
			}
		case "marginPercent":
			m, ok := number(v, maxMarginPercent)
			if !ok {
				return p.errf(v, "gpuShares.marginPercent: a margin is a plain decimal number of percent from 0 to %d, such as 10 or 2.5", maxMarginPercent)
			}
			p.l.margin = &m
		case "tenantMarginPercent":
			var err error
			if own, err = p.pairs(v, "gpuShares.tenantMarginPercent"); err != nil {
				return err
			}
		default:
			return p.errf(k, "gpuShares: unknown key (want window, tenants, marginPercent or tenantMarginPercent)")
		}
	}
	if p.l.shares == nil {
		return p.errf(v, "gpuShares needs tenants")
	}
	for _, kv := range own {
		name, margin := kv[0], kv[1]
		if _, ok := p.l.shares[name.Value]; !ok {
			return p.errf(name, "gpuShares.tenantMarginPercent: this tenant has no share under gpuShares.tenants")
		}
		m, ok := number(margin, maxMarginPercent)
		if !ok {
			return p.errf(margin, "gpuShares.tenantMarginPercent: a margin is a plain decimal number of percent from 0 to %d, such as 10 or 2.5", maxMarginPercent)
		}
		if p.l.margins == nil {
			p.l.margins = map[string]float64{}
		}
		p.l.margins[name.Value] = m
	}
	return nil
}

// number reads a plain decimal from 0 to limit.
func number(n *yaml.Node, limit float64) (float64, bool) {
	var f float64
	ok := n.Kind == yaml.ScalarNode && plainDecimal.MatchString(n.Value) && (n.Tag == "!!int" || n.Tag == "!!float") &&
		n.Decode(&f) == nil && !math.IsNaN(f) && f >= 0 && f <= limit
	return f, ok
}
