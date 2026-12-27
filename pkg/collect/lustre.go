// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"maps"
	"net/netip"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	lustreMaxFile     = 16 << 20
	lustreMaxTotal    = 64 << 20
	lustreMaxFiles    = 64
	lustreMaxNodemaps = 4096
	lustreMaxTargets  = 1024
	lustreMaxList     = 4096 // ranges of a nodemap, patterns of nosquash_nids
	// The limits over all files. Past one, what is left is not judged.
	lustreMaxPatterns = 4096
	lustreMaxRanges   = 1 << 16
	// lustreMaxSteps bounds the comparisons with the administration hosts.
	// Past it nothing more is taken as one, so findings stay.
	lustreMaxSteps = 1 << 18
)

// lustreParam is one parameter line of lctl get_param: its value, and the
// lines below it until the next one.
type lustreParam struct {
	key, value string
	block      []string
	line       int
	last       string // the last line below it, also when block is cut
	// unsure says that the line may stand inside a list, where a client can
	// have put it, such as in its uuid. It may then only add to what a client
	// gets.
	unsure bool
}

var lustreParamLine = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_*-]*(?:\.[^ \t=]+)*)=(.*)$`)

// LustreFromDir reads saved output of lctl get_param, and of aws fsx
// describe-file-systems, from the files in dir. It never runs either and never
// contacts a server. What is missing or not
// understood ends up in NotCollected or PartlyRead, so it can never read as a
// clean server.
//
// The layout is the one lctl get_param prints on Lustre 2.17.0: name=value,
// and for some parameters lines of their own below an empty value.
func LustreFromDir(dir string) (*Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	res := &Result{NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Details: map[string]string{}}
	var g gaps
	admins, err := nfsAdminHosts(dir)
	if err != nil {
		g.add("%v, so no client is taken as an administration host", err)
	}

	l := &lustreState{g: &g, admins: admins, nodemaps: map[string]*lustreNodemap{}, targets: map[string]*lustreTarget{}, fsxTargets: map[string]*lustreTarget{}, seen: map[string]string{},
		patterns: map[string]bool{}}
	files, total, lctl, aws, awsGaps := 0, 0, 0, 0, 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || name == NFSFileAdminHosts {
			continue
		}
		if files == lustreMaxFiles {
			g.add("the folder holds more than %d files, and the rest was not read", lustreMaxFiles)
			break
		}
		files++
		data, err := readFabricFile(dir, name, lustreMaxFile)
		if err != nil {
			g.add("%v", err)
			continue
		}
		if total += len(data); total > lustreMaxTotal {
			g.add("the files are larger than %d MiB together, and the rest was not read", lustreMaxTotal>>20)
			break
		}
		if isFSx(name, data) {
			aws++
			before := len(g)
			l.fsx(Printable(name), data)
			awsGaps += len(g) - before
			continue
		}
		lctl++
		l.read(Printable(name), string(data))
	}

	res.Resources = l.fsxResources()
	// The lists of AWS were read in full and name no Lustre file system.
	none := model.Resource{"kind": model.KindLustreFSxNone, "metadata": map[string]any{"name": "lustre"}}
	noFSx := aws > 0 && awsGaps == 0 && len(res.Resources) == 0
	// With saved lists of AWS only, the servers of lctl are not missed. A list
	// that was read in full and has no Lustre file system leaves nothing to
	// judge.
	if aws > 0 && lctl == 0 && len(res.Resources) == 0 {
		if len(g) == 0 {
			res.Resources = []model.Resource{none}
		} else {
			res.NotCollected[model.KindLustreSettings] = true
			res.Details[model.KindLustreSettings] = g.String()
		}
		return res, nil
	}
	if !l.activeKnown && len(res.Resources) == 0 {
		res.NotCollected[model.KindLustreSettings] = true
		why := "no file says whether nodemap.active is 0 or 1"
		if files == 0 {
			why = "the folder holds no saved output of lctl get_param"
		}
		res.Details[model.KindLustreSettings] = append(gaps{why}, g...).String()
		return res, nil
	}

	if !l.activeKnown && lctl > 0 {
		g.add("no file says whether nodemap.active is 0 or 1, so the output of lctl get_param was not judged")
	}
	server := model.LustreServer{NodemapOn: l.on, NodemapOff: l.off}
	for _, name := range slices.Sorted(maps.Keys(l.targets)) {
		server.Targets = append(server.Targets, l.target(name))
	}
	if l.activeKnown {
		res.Resources = append(res.Resources, model.Resource{
			"kind":     model.KindLustreServer,
			"metadata": map[string]any{"name": "lustre"},
			"spec":     map[string]any{"server": server},
		})
	}
	if server.NodemapOn {
		if l.nodemaps["default"] == nil {
			g.add("nodemaps are on, and no file holds the default nodemap (nodemap.default.*)")
		}
		for _, name := range slices.Sorted(maps.Keys(l.nodemaps)) {
			nm := l.nodemap(name)
			// A name that is cut or quoted gets a part of its hash, so that
			// its fingerprint does not depend on which others are listed.
			nm.Name = nfsName(name)
			res.Resources = append(res.Resources, model.Resource{
				"kind":     model.KindLustreNodemap,
				"metadata": map[string]any{"name": nm.Name},
				"spec":     map[string]any{"nodemap": nm},
			})
		}
	}
	if noFSx && lctl > 0 {
		res.Resources = append(res.Resources, none)
	}
	if len(g) > 0 {
		res.PartlyRead[model.KindLustreGaps] = true
		res.Details[model.KindLustreGaps] = g.String()
	}
	return res, nil
}

// lustreState merges the parameters of all files. Where a parameter is given
// twice, the value that gives a client more counts, so that a line added to the
// input never takes a finding away.
type lustreState struct {
	g                    *gaps
	admins               adminHosts
	activeKnown, on, off bool
	nodemaps             map[string]*lustreNodemap
	targets              map[string]*lustreTarget
	// fsxTargets are the file systems of Amazon FSx, by their ID.
	fsxTargets map[string]*lustreTarget
	// seen is the first value of each parameter that is read.
	seen map[string]string
	// patterns are the distinct patterns of nosquash_nids, ranges counts the
	// distinct ranges and steps the comparisons with administration hosts.
	patterns      map[string]bool
	ranges, steps int
}

type lustreNodemap struct {
	nm     model.LustreNodemap
	ranges map[string]model.LustreRange
	// The values that were seen.
	admin, trusted, mapsUID, mapsGID, offset map[bool]bool
	rootAs, rootGID, squashUID, squashGID    map[int64]bool
	unfenced, denied, notDenied              bool
	// missing are the properties that a file naming the nodemap lacks or has
	// in a form that is not understood.
	missing map[string]bool
}

type lustreTarget struct {
	off                          bool
	squashUnknown, exemptUnknown bool
	unset                        bool // FSx: no root squash is configured
	exemptions                   map[string]model.LustreNID
	adminExemptions              map[string]string // shown, by the full pattern
}

// lustreFile is what one file says, to tell whether it is complete by itself.
type lustreFile struct {
	active, on bool
	nodemaps   map[string]map[string]bool // the properties of each
	targets    map[string]map[string]bool
}

// The parameters that have lines of their own below them.
var lustreBlocks = []string{"exports", "fileset", "idmap", "offset", "ranges", "enable_cap_mask", "banlist"}

// read splits one file into parameters.
func (l *lustreState) read(file, data string) {
	if data != "" && !strings.HasSuffix(data, "\n") {
		l.g.add("the last line of %s has no end, so it may be cut off", file)
	}
	f := &lustreFile{nodemaps: map[string]map[string]bool{}, targets: map[string]map[string]bool{}}
	var p *lustreParam
	// unsure is set by a list that does not end where it should, and stays for
	// the rest of the file.
	unsure := false
	params, bad, firstBad := 0, 0, 0
	n := 0
	wrong := func(line int) {
		if bad++; bad == 1 {
			firstBad = line
		}
	}
	done := func() {
		if p == nil {
			return
		}
		prop := p.key[strings.LastIndexByte(p.key, '.')+1:]
		if len(p.block) > 0 {
			if p.value != "" || (!slices.Contains(lustreBlocks, prop) && !strings.HasSuffix(prop, "_stats") && p.key != "version") {
				l.g.add("line %d of %s has lines below it that its parameter does not have", p.line, file)
				unsure = true
			}
			open := p.block[0]
			if (open == "[" && p.last != "]") || (open == "{" && p.last != "}") {
				l.g.add("line %d of %s starts a list that is not closed", p.line, file)
				unsure = true
			}
		} else if p.value == "" && (prop == "exports" || prop == "offset" || prop == "idmap") {
			l.g.add("line %d of %s starts a list that is not there", p.line, file)
		}
		p.unsure = p.unsure || unsure
		l.param(file, *p, f)
		p = nil
	}
	for line := range strings.Lines(data) {
		n++
		line = strings.TrimRight(line, " \t\r\n")
		if line == "" {
			continue
		}
		trimmed := strings.TrimLeft(line, " \t")
		if m := lustreParamLine.FindStringSubmatch(trimmed); m != nil {
			indented := trimmed != line
			// An indented line is read as a parameter only when it is one
			// that the rules read. It is reported either way.
			if !indented || strings.HasPrefix(m[1], "nodemap.") || strings.HasPrefix(m[1], "mdt.") {
				if indented {
					wrong(n)
				}
				done()
				params++
				p = &lustreParam{key: m[1], value: strings.TrimSpace(m[2]), line: n, unsure: indented}
				continue
			}
		}
		// What may stand below a parameter: an indented line, a bracket, the
		// counters of a stats file and the lines of an old version string.
		inBlock := p != nil && (trimmed != line || slices.Contains([]string{"[", "]", "{", "}"}, line) ||
			strings.HasSuffix(p.key, "_stats") || p.key == "version" || strings.HasSuffix(p.key, ".enable_cap_mask"))
		if !inBlock || strings.HasPrefix(line, "error:") {
			wrong(n)
			continue
		}
		p.last = trimmed
		if len(p.block) <= lustreMaxList+2 {
			p.block = append(p.block, strings.TrimSpace(line))
		}
	}
	done()
	if params == 0 {
		l.g.add("%s holds no line of lctl get_param output", file)
		return
	}
	if bad > 0 {
		l.g.add("%d lines of %s were not understood, the first is line %d", bad, file, firstBad)
	}
	l.complete(file, f)
}

// The properties of a nodemap that the rules need. The default nodemap has no
// ranges and no idmap.
var (
	lustreNeeded      = []string{"admin_nodemap", "trusted_nodemap", "map_mode", "squash_uid", "squash_gid", "fileset"}
	lustreNeededNamed = []string{"ranges", "idmap"}
)

// complete checks one file by itself: what it lacks is not filled from another.
func (l *lustreState) complete(file string, f *lustreFile) {
	if !f.active {
		l.g.add("%s does not say whether nodemap.active is 0 or 1", file)
	}
	if len(f.targets) == 0 {
		l.g.add("%s names no metadata target (mdt.*.root_squash)", file)
	}
	for _, name := range slices.Sorted(maps.Keys(f.targets)) {
		t, have := l.targets[name], f.targets[name]
		for prop, unknown := range map[string]*bool{"root_squash": &t.squashUnknown, "nosquash_nids": &t.exemptUnknown} {
			if !have[prop] {
				*unknown = true
				l.g.add("%s has no %s for %s", file, prop, Printable(name))
			}
		}
	}
	// With nodemaps off their settings give nothing.
	if f.active && !f.on {
		return
	}
	if f.active && f.nodemaps["default"] == nil {
		l.g.add("nodemaps are on, and %s does not hold the default nodemap (nodemap.default.*)", file)
	}
	for _, name := range slices.Sorted(maps.Keys(f.nodemaps)) {
		s, have := l.nodemaps[name], f.nodemaps[name]
		need := lustreNeeded
		if name != "default" {
			need = slices.Concat(lustreNeeded, lustreNeededNamed)
		}
		for _, prop := range need {
			if !have[prop] {
				s.missing[prop] = true
				l.g.add("%s has no usable %s for nodemap %s", file, prop, Printable(name))
			}
		}
		// Releases without deny_mount let every nodemap mount.
		if !have["deny_mount"] {
			s.notDenied = true
		}
	}
}

// same reports a parameter that the files give two values.
func (l *lustreState) same(key, value string) {
	if old, ok := l.seen[key]; !ok {
		l.seen[key] = value
	} else if old != value {
		l.g.add("the files give %s two values, and the one that gives clients more counts", Printable(key))
		l.seen[key] = value
	}
}

var lustreRead = []string{"admin_nodemap", "trusted_nodemap", "deny_mount", "map_mode", "squash_uid", "squash_gid", "fileset", "ranges", "idmap", "offset", "enable_cap_mask"}

func (l *lustreState) param(file string, p lustreParam, f *lustreFile) {
	bad := func(why string) { l.g.add("line %d of %s %s", p.line, file, why) }
	flag := func() (bool, bool) {
		if p.value == "0" || p.value == "1" {
			return p.value == "1", true
		}
		bad("is not 0 or 1")
		return false, false
	}
	parts := strings.Split(p.key, ".")
	switch {
	case p.key == "nodemap.active":
		if on, ok := flag(); ok {
			l.same(p.key, p.value)
			l.activeKnown, f.active = true, f.active || !p.unsure
			f.on = f.on || on
			l.on, l.off = l.on || on, l.off || !on
		}
	case parts[0] == "mdt" && len(parts) == 3 && (parts[2] == "root_squash" || parts[2] == "nosquash_nids"):
		name, prop := parts[1], parts[2]
		t := l.targets[name]
		if t == nil {
			if len(l.targets) == lustreMaxTargets {
				bad("names more metadata targets than are read")
				return
			}
			t = &lustreTarget{exemptions: map[string]model.LustreNID{}, adminExemptions: map[string]string{}}
			l.targets[name] = t
		}
		if f.targets[name] == nil {
			f.targets[name] = map[string]bool{}
		}
		l.same(p.key, p.value)
		if prop == "root_squash" {
			uid, gid, _ := strings.Cut(p.value, ":")
			u, err := strconv.ParseUint(uid, 10, 32)
			if _, gerr := strconv.ParseUint(gid, 10, 32); err != nil || gerr != nil {
				bad("has a root_squash that is not uid:gid")
				return
			}
			t.off = t.off || u == 0
			if !p.unsure {
				f.targets[name][prop] = true
			}
			return
		}
		switch {
		case !l.exempt(t, p.value, bad):
			t.exemptUnknown = true
		case !p.unsure:
			f.targets[name][prop] = true
		}
	case parts[0] == "nodemap" && len(parts) >= 3:
		name, prop := strings.Join(parts[1:len(parts)-1], "."), parts[len(parts)-1]
		s := l.nodemaps[name]
		if s == nil {
			if len(l.nodemaps) == lustreMaxNodemaps {
				bad("names more nodemaps than are read")
				return
			}
			s = &lustreNodemap{ranges: map[string]model.LustreRange{}, admin: map[bool]bool{}, trusted: map[bool]bool{},
				mapsUID: map[bool]bool{}, mapsGID: map[bool]bool{}, offset: map[bool]bool{}, rootAs: map[int64]bool{},
				rootGID: map[int64]bool{}, squashUID: map[int64]bool{}, squashGID: map[int64]bool{}, missing: map[string]bool{}}
			s.nm.Default = name == "default"
			l.nodemaps[name] = s
		}
		if f.nodemaps[name] == nil {
			f.nodemaps[name] = map[string]bool{}
		}
		if !slices.Contains(lustreRead, prop) {
			return
		}
		l.same(p.key, p.value+"\n"+strings.Join(p.block, "\n"))
		// A file whose value is unsure lacks the property.
		if l.property(s, prop, p, bad) && !p.unsure {
			f.nodemaps[name][prop] = true
		}
	}
}

// property reads one property of a nodemap, and reports whether it did.
func (l *lustreState) property(s *lustreNodemap, prop string, p lustreParam, bad func(string)) bool {
	flag := func(seen map[bool]bool) bool {
		if p.value != "0" && p.value != "1" {
			bad("is not 0 or 1")
			return false
		}
		seen[p.value == "1"] = true
		return true
	}
	id := func(seen map[int64]bool) bool {
		u, err := strconv.ParseUint(p.value, 10, 32)
		if err != nil {
			bad("has a " + prop + " that is not a number")
			return false
		}
		seen[int64(u)] = true
		return true
	}
	switch prop {
	case "admin_nodemap":
		return flag(s.admin)
	case "trusted_nodemap":
		return flag(s.trusted)
	case "deny_mount":
		seen := map[bool]bool{}
		ok := flag(seen)
		s.denied, s.notDenied = s.denied || (seen[true] && !p.unsure), s.notDenied || seen[false]
		return ok
	case "map_mode":
		uid, gid, ok := lustreMapMode(p.value)
		if !ok {
			bad("has a map_mode that is not known")
			return false
		}
		s.mapsUID[uid], s.mapsGID[gid] = true, true
	case "squash_uid":
		return id(s.squashUID)
	case "squash_gid":
		return id(s.squashGID)
	case "fileset":
		fenced, set, ok := lustreFileset(p)
		if !ok {
			bad("has a fileset that is not understood")
			return false
		}
		s.unfenced = s.unfenced || !set || !fenced
	case "ranges":
		return l.readRanges(s, p, bad)
	case "idmap":
		return l.idmap(s, p, bad)
	case "offset":
		// 2.17 prints a block. Another form moves nothing that is known.
		if p.value != "" {
			bad("starts an offset that is not understood")
			return false
		}
		moved := false
		for _, line := range p.block {
			key, value, ok := strings.Cut(strings.TrimRight(line, ","), ":")
			switch {
			case line == "{" || line == "}":
			case ok && strings.HasSuffix(key, "_projid"):
			case ok && (strings.HasSuffix(key, "_uid") || strings.HasSuffix(key, "_gid")):
				moved = moved || strings.TrimSpace(value) != "0"
			default:
				bad("starts an offset that is not understood")
				return false
			}
		}
		// An offset only ever takes away, so an unsure one is left out.
		if !p.unsure {
			s.offset[moved] = true
		}
	case "enable_cap_mask":
		s.nm.CapMask = lustreCapMask(p, s.nm.CapMask)
	}
	return true
}

// lustreCapMask names the capabilities that "set" gives every user of a
// nodemap, or returns old. "mask" only limits, and 0 is no capability.
func lustreCapMask(p lustreParam, old string) string {
	if p.value == "off" && p.block == nil {
		return old
	}
	var typ, caps string
	for _, line := range p.block {
		switch key, value, _ := strings.Cut(line, ":"); key {
		case "type":
			typ = strings.TrimSpace(value)
		case "caps":
			caps = strings.TrimSpace(value)
		}
	}
	read := p.value == "" && len(p.block) == 2 && caps != ""
	switch {
	case read && (typ == "mask" || (typ == "set" && caps == "0")):
		return old
	case read && typ == "set":
		return max(old, Printable(caps))
	}
	return max(old, "capabilities in a form that is not understood")
}

// lustreMapMode says which IDs a map_mode maps.
func lustreMapMode(s string) (uid, gid, ok bool) {
	ok = true
	for _, m := range strings.Split(s, ",") {
		switch strings.TrimSuffix(m, "_only") {
		case "all":
			uid, gid = true, true
		case "both":
			uid, gid = true, true
		case "uid":
			uid = true
		case "gid":
			gid = true
		case "projid":
		default:
			ok = false
		}
	}
	return uid, gid, ok
}

// A path may hold a comma. After it, only the mode is known.
var lustreFilesetLine = regexp.MustCompile(`^\{ *[a-z_]+: *(/.*?)(?:, mode: r[ow])? *\},?$`)

// lustreFileset reads both forms: a plain path (2.12 to 2.16) and a list
// (2.17). set says that there is a fileset, and fenced that none of its
// folders is the root.
func lustreFileset(p lustreParam) (fenced, set, ok bool) {
	var paths []string
	if p.value != "" && (p.value != "[]" || p.block != nil) {
		if !strings.HasPrefix(p.value, "/") || p.block != nil {
			return false, false, false
		}
		paths = []string{p.value}
	}
	for i, line := range p.block {
		if (i == 0 && line == "[") || (i == len(p.block)-1 && line == "]") {
			continue
		}
		m := lustreFilesetLine.FindStringSubmatch(line)
		if m == nil || strings.Contains(m[1], ", ") || strings.Contains(m[1], " ,") {
			return false, false, false
		}
		paths = append(paths, m[1])
	}
	// A list that was cut off may have lost a folder.
	if len(p.block) > 0 && p.block[len(p.block)-1] != "]" {
		return false, false, false
	}
	return !slices.ContainsFunc(paths, func(s string) bool { return path.Clean(s) == "/" }), len(paths) > 0, true
}

var lustreRangeLine = regexp.MustCompile(`^\{ *id: *\d+, *start_nid: *([^ ,}]+), *end_nid: *([^ ,}]+) *\},?$`)

// lustreNet cuts a NID into address and network. tcp0 is tcp.
func lustreNet(nid string) (addr, net string) {
	i := strings.LastIndexByte(nid, '@')
	if i < 0 {
		return nid, ""
	}
	net = nid[i+1:]
	if t := strings.TrimRight(net, "0"); t != net && t != "" && (t[len(t)-1] < '0' || t[len(t)-1] > '9') {
		net = t
	}
	return nid[:i], net
}

// readRanges adds the ranges of a nodemap, and reports whether it read them.
func (l *lustreState) readRanges(s *lustreNodemap, p lustreParam, bad func(string)) bool {
	// 2.17 prints an empty list as []. No value and no list is not one.
	if p.value == "[]" && p.block == nil {
		return true
	}
	if len(p.block) < 2 || p.block[0] != "[" || p.block[len(p.block)-1] != "]" || p.value != "" {
		bad("starts a list of ranges that is not understood or not complete")
		return false
	}
	for i, line := range p.block[1 : len(p.block)-1] {
		var r model.LustreRange
		key, text := line, line
		if m := lustreRangeLine.FindStringSubmatch(line); m != nil {
			a, an := lustreNet(m[1])
			b, bn := lustreNet(m[2])
			first, err1 := netip.ParseAddr(a)
			last, err2 := netip.ParseAddr(b)
			if err1 == nil && err2 == nil && an == bn && an != "" && first.Zone() == "" && first.BitLen() == last.BitLen() && first.Compare(last) <= 0 {
				r = model.LustreRange{Net: an, First: first, Last: last}
			}
			key, text = m[1]+" "+m[2], m[1]+" to "+m[2]
		}
		// A range in another form is kept too: the nodemap applies to someone.
		r.Key, r.Text = key, Printable(text)
		if _, ok := s.ranges[key]; !ok {
			if i == lustreMaxList || l.ranges == lustreMaxRanges {
				bad("starts more ranges than are read")
				return false
			}
			l.ranges++
		}
		s.ranges[key] = r
	}
	return true
}

var lustreIdmapLine = regexp.MustCompile(`^\{ *idtype: *([a-z]+), *client_id: *(\d+), *fs_id: *(\d+) *\},?$`)

// idmap reads what the idmap turns client user 0 and group 0 into.
func (l *lustreState) idmap(s *lustreNodemap, p lustreParam, bad func(string)) bool {
	lines := p.block
	if len(lines) >= 2 && lines[0] == "[" && lines[len(lines)-1] == "]" {
		lines = lines[1 : len(lines)-1]
	} else if p.value != "[]" {
		bad("starts an idmap that is not understood or not complete")
		return false
	}
	ok := true
	if len(p.block) > lustreMaxList {
		ok = false
		bad("starts a longer idmap than is read")
	}
	for _, line := range lines {
		m := lustreIdmapLine.FindStringSubmatch(line)
		if m == nil {
			bad("starts an idmap with an entry that is not understood")
			return false
		}
		if m[2] != "0" || (m[1] != "uid" && m[1] != "gid") {
			continue
		}
		id, err := strconv.ParseUint(m[3], 10, 32)
		if err != nil {
			bad("starts an idmap with an entry that is not understood")
			return false
		}
		if m[1] == "uid" {
			s.rootAs[int64(id)] = true
		} else {
			s.rootGID[int64(id)] = true
		}
	}
	return ok
}

// exempt reads nosquash_nids, and reports whether it understood all of it.
// NIDs of the loopback network are the server itself.
func (l *lustreState) exempt(t *lustreTarget, value string, bad func(string)) bool {
	fields := strings.Fields(value)
	if len(fields) == 0 || len(fields) > lustreMaxList {
		bad("has a nosquash_nids that is empty or too long")
		return false
	}
	if len(fields) == 1 && fields[0] == "NONE" {
		return true
	}
	why := ""
	for _, f := range fields {
		if _, ok := t.exemptions[f]; ok {
			continue
		}
		if _, ok := t.adminExemptions[f]; ok {
			continue
		}
		addr, net := lustreNet(f)
		if net == "" || addr == "" || strings.Contains(addr, "@") {
			why = "has a nosquash_nids entry that is not one address@network"
			continue
		}
		if strings.TrimRight(net, "0123456789") == "lo" {
			if addr != "0" && addr != "*" {
				why = "has a nosquash_nids entry on lo that is not the server"
			}
			continue
		}
		if !l.patterns[f] {
			if len(l.patterns) == lustreMaxPatterns {
				bad("has more nosquash_nids patterns than are compared")
				return false
			}
			l.patterns[f] = true
		}
		n := model.LustreNID{Full: f, Text: Printable(f), Net: net}
		var admin bool
		if strings.Contains(addr, "/") {
			// A network, or a step inside brackets.
			if p, err := netip.ParsePrefix(addr); err == nil {
				first, last := p.Masked().Addr(), nfsLastAddr(p.Masked())
				n.Octets, admin = lustreSpanOctets(first, last), l.adminRange(first, last)
			} else if n.Octets = lustreOctets(addr); n.Octets != nil {
				admin = l.adminPattern(n.Octets)
			} else {
				why = "has a nosquash_nids entry in a form that is not understood"
				continue
			}
		} else if n.Octets = lustreOctets(addr); n.Octets != nil {
			admin = l.adminPattern(n.Octets)
		} else if a, err := netip.ParseAddr(addr); err == nil {
			admin = l.adminRange(a, a)
		}
		if admin {
			t.adminExemptions[f] = n.Text
			continue
		}
		t.exemptions[f] = n
	}
	if why != "" {
		bad(why)
	}
	return why == ""
}

// lustreSpanOctets are the octets of an IPv4 network, nil for another one.
func lustreSpanOctets(first, last netip.Addr) *[4][4]uint64 {
	if !first.Is4() {
		return nil
	}
	a, b := first.As4(), last.As4()
	var out [4][4]uint64
	for i := range out {
		for v := int(a[i]); v <= int(b[i]); v++ {
			out[i][v/64] |= 1 << (v % 64)
		}
	}
	return &out
}

// lustreOctets reads an IPv4 NID expression: a number, * or [1-3,5,8-20/4] in
// each place, or * alone for every address. A step is read only inside
// brackets. It returns nil for another form.
func lustreOctets(s string) *[4][4]uint64 {
	parts := strings.Split(s, ".")
	if s == "*" {
		parts = []string{"*", "*", "*", "*"}
	}
	if len(parts) != 4 {
		return nil
	}
	var out [4][4]uint64
	for i, p := range parts {
		list, bracket := strings.CutPrefix(p, "[")
		if bracket {
			var closed bool
			if list, closed = strings.CutSuffix(list, "]"); !closed {
				return nil
			}
		}
		for _, item := range strings.SplitN(list, ",", 257) {
			item, step, stepped := strings.Cut(item, "/")
			from, to, ranged := strings.Cut(item, "-")
			if item == "*" {
				from, to, ranged = "0", "255", true
			}
			if !ranged {
				to = from
			}
			a, err1 := strconv.ParseUint(from, 10, 8)
			b, err2 := strconv.ParseUint(to, 10, 8)
			by := uint64(1)
			var err3 error
			if stepped {
				by, err3 = strconv.ParseUint(step, 10, 8)
			}
			if err1 != nil || err2 != nil || err3 != nil || by == 0 || a > b || (stepped && !bracket) {
				return nil
			}
			for v := a; v <= b; v += by {
				out[i][v/64] |= 1 << (v % 64)
			}
		}
	}
	return &out
}

// adminPattern reports whether every address of a pattern is declared as an
// administration host.
func (l *lustreState) adminPattern(octets *[4][4]uint64) bool {
	var values [4][]byte
	count := 1
	for i := range octets {
		for v := range 256 {
			if octets[i][v/64]&(1<<(v%64)) != 0 {
				values[i] = append(values[i], byte(v))
			}
		}
		if count *= len(values[i]); count == 0 || count > lustreMaxSteps {
			return false
		}
	}
	if len(l.admins.nets) == 0 {
		return false
	}
	for _, a := range values[0] {
		for _, b := range values[1] {
			for _, c := range values[2] {
				for _, d := range values[3] {
					ip := netip.AddrFrom4([4]byte{a, b, c, d})
					if !l.adminRange(ip, ip) {
						return false
					}
				}
			}
		}
	}
	return true
}

// adminRange reports whether the declared networks together hold every address
// from first to last.
func (l *lustreState) adminRange(first, last netip.Addr) bool {
	if len(l.admins.nets) == 0 {
		return false
	}
	for at := first; l.steps < lustreMaxSteps; {
		l.steps++
		var end netip.Addr
		// The widest declared network around at.
		for bits := 0; bits <= at.BitLen(); bits++ {
			if p, err := at.Prefix(bits); err == nil && l.admins.nets[p] {
				end = nfsLastAddr(p)
				break
			}
		}
		switch {
		case !end.IsValid():
			return false
		case end.Compare(last) >= 0:
			return true
		}
		at = end.Next()
	}
	return false
}

// nfsLastAddr is the highest address of a network.
func nfsLastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func (l *lustreState) target(name string) model.LustreTarget {
	t := l.targets[name]
	out := model.LustreTarget{Name: Printable(name), SquashKnown: !t.squashUnknown, SquashOff: t.off, ExemptKnown: !t.exemptUnknown,
		AdminExempt: slices.Sorted(maps.Values(t.adminExemptions))}
	for _, k := range slices.Sorted(maps.Keys(t.exemptions)) {
		out.Exempt = append(out.Exempt, t.exemptions[k])
	}
	return out
}

// either is the value that gives a client more, when it was seen. It is nil
// when it was not and a file lacks the property, or none has it.
func either(seen map[bool]bool, more, missing bool) *bool {
	v := more
	switch {
	case seen[more]:
	case missing || !seen[!more]:
		return nil
	default:
		v = !more
	}
	return &v
}

func (l *lustreState) nodemap(name string) model.LustreNodemap {
	s := l.nodemaps[name]
	out := s.nm
	out.AdminOn, out.AdminOff = s.admin[true], s.admin[false]
	out.AdminUnknown = s.missing["admin_nodemap"] || len(s.admin) == 0
	out.Trusted = either(s.trusted, true, s.missing["trusted_nodemap"])
	out.MapsUID = either(s.mapsUID, false, s.missing["map_mode"])
	out.MapsGID = either(s.mapsGID, false, s.missing["map_mode"])
	no := false
	switch {
	case s.unfenced:
		out.Fenced = &no
	case !s.missing["fileset"]:
		yes := true
		out.Fenced = &yes
	}
	out.DenyMount = s.denied && !s.notDenied
	out.SquashUIDs, out.SquashGIDs = slices.Sorted(maps.Keys(s.squashUID)), slices.Sorted(maps.Keys(s.squashGID))
	out.SquashUnknown = s.missing["squash_uid"] || s.missing["squash_gid"]
	out.RootAs, out.RootGIDs = slices.Sorted(maps.Keys(s.rootAs)), slices.Sorted(maps.Keys(s.rootGID))
	out.IdmapUnknown = s.missing["idmap"]
	// An offset moves IDs away from those that were tried. It only holds a
	// finding back when no file says there is none.
	out.Offset, out.OffsetOnly = s.offset[true], s.offset[true] && !s.offset[false]
	out.RangesKnown = !s.missing["ranges"]
	out.AdminOnly = out.RangesKnown && len(s.ranges) > 0
	for _, k := range slices.Sorted(maps.Keys(s.ranges)) {
		r := s.ranges[k]
		out.Ranges = append(out.Ranges, r)
		out.AdminOnly = out.AdminOnly && r.First.IsValid() && l.adminRange(r.First, r.Last)
	}
	return out
}
