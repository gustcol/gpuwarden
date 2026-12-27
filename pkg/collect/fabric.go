// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// File names inside a --fabric-dir directory. P_Key tables are one file per
// port, smpquery-pkeys-<label>.txt, holding what `smpquery pkeys` printed.
const (
	FabricFilePartitions = "partitions.conf"
	FabricFileOpenSM     = "opensm.conf"
	FabricFileTenants    = "tenants.yaml"

	fabricTablePrefix = "smpquery-pkeys-"
	fabricTableSuffix = ".txt"
)

const (
	fabricMaxPartitions = 4 << 20
	fabricMaxFile       = 1 << 20 // opensm.conf, tenants.yaml, one P_Key table
	fabricMaxTables     = 4096
	fabricMaxGaps       = 5 // reasons quoted in a skip detail
	// fabricMaxJudged bounds the work: rules compare each partition with each
	// port. A real HCA holds 128 P_Keys.
	fabricMaxJudged = 4096
)

// Printable returns a name fit for a terminal or a report. Tenant, partition
// and file names are written by other people: one that holds control or
// formatting characters is quoted, and a long one is cut. The text output also
// breaks CI commands, see Escaped. A report is data and keeps them.
func Printable(s string) string {
	if len(s) > 80 {
		s = strings.ToValidUTF8(s[:80], "") + "..."
	}
	if strings.ContainsFunc(s, unfit) {
		return strconv.QuoteToASCII(s)
	}
	return s
}

// ciMarker starts a command in the logs of several CI systems, such as ##vso[ or
// ##teamcity[, also in the middle of a line. A command that starts with "::" needs a line of its own,
// and a line end never gets through.
var ciMarker = regexp.MustCompile(`##+`)

// Quoted is a name taken from the input, such as a file name, quoted when
// Escaped would change it.
func Quoted(s string) string {
	if Escaped(s) == s {
		return s
	}
	return Escaped(strconv.QuoteToASCII(s))
}

// Escaped is a text with such names in it, without characters that could start
// a line, color a terminal or reorder text, and without a CI command.
func Escaped(s string) string {
	if strings.ContainsFunc(s, unfit) {
		var b strings.Builder
		for _, r := range s {
			if unfit(r) {
				q := strconv.QuoteToASCII(string(r))
				b.WriteString(q[1 : len(q)-1])
			} else {
				b.WriteRune(r)
			}
		}
		s = b.String()
	}
	return ciMarker.ReplaceAllStringFunc(s, func(m string) string { return strings.ReplaceAll(m, "#", `\x23`) })
}

func unfit(r rune) bool { return !unicode.IsPrint(r) || r == unicode.ReplacementChar }

// labels gives each name its printable form. Names are identities and stay
// apart even when their printable forms are cut or quoted to the same text:
// those get a number.
func labels(names []string) map[string]string {
	names = slices.Compact(slices.Sorted(slices.Values(names)))
	count := map[string]int{}
	for _, n := range names {
		count[Printable(n)]++
	}
	out := make(map[string]string, len(names))
	used := map[string]bool{}
	next := map[string]int{}
	for _, n := range names {
		base := Printable(n)
		label := base
		for count[base] > 1 || used[label] {
			next[base]++
			label = fmt.Sprintf("%s #%d", base, next[base])
			if !used[label] {
				break
			}
		}
		used[label] = true
		out[n] = label
	}
	return out
}

func isTableName(name string) bool {
	return strings.HasPrefix(name, fabricTablePrefix) && strings.HasSuffix(name, fabricTableSuffix) &&
		!strings.ContainsAny(name, `/\`)
}

// unendedLine says whether a file does not end with a line break, and then
// returns the last text outside comments and white space.
func unendedLine(data []byte) (last string, open bool) {
	if len(data) == 0 || data[len(data)-1] == '\n' {
		return "", false
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0 && last == ""; i-- {
		last, _, _ = strings.Cut(lines[i], "#")
		last = strings.Trim(last, " \t\r")
	}
	return last, true
}

// readFabricFile reads one saved file. The error never holds file content.
func readFabricFile(dir, name string, limit int64) ([]byte, error) {
	path := filepath.Join(dir, name)
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%s is missing", Printable(name))
	case err != nil || !st.Mode().IsRegular(): // a pipe would block the read
		return nil, fmt.Errorf("%s is not a readable file", Printable(name))
	}
	data, err := readLimited(path, limit)
	if errors.Is(err, errTooLarge) {
		return nil, fmt.Errorf("%s is larger than %d MiB and was not parsed", Printable(name), limit>>20)
	}
	if err != nil {
		return nil, fmt.Errorf("%s could not be read", Printable(name))
	}
	return data, nil
}

// gaps collects why an input is not complete.
type gaps []string

func (g *gaps) add(format string, args ...any) { *g = append(*g, fmt.Sprintf(format, args...)) }

func (g gaps) String() string {
	if len(g) > fabricMaxGaps {
		return fmt.Sprintf("%s; and %d more", strings.Join(g[:fabricMaxGaps], "; "), len(g)-fabricMaxGaps)
	}
	return strings.Join(g, "; ")
}

// FabricFromDir reads saved InfiniBand configuration from dir. Anything that
// is missing or not understood ends up in NotCollected, so it can never read
// as a clean fabric.
func FabricFromDir(dir string) (*Result, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	res := &Result{NotCollected: map[string]bool{}, Details: map[string]string{}}
	missing := func(kind string, g gaps) {
		if len(g) > 0 {
			res.NotCollected[kind] = true
			res.Details[kind] = g.String()
		}
	}
	var partGaps gaps

	// opensm.conf is read first: it can say that OpenSM uses another
	// partitions.conf.
	var sm *OpenSMSettings
	data, smErr := readFabricFile(dir, FabricFileOpenSM, fabricMaxFile)
	if smErr == nil {
		if sm, smErr = ParseOpenSMConf(data); smErr != nil {
			smErr = fmt.Errorf("%s: %w", FabricFileOpenSM, smErr)
		} else if last, open := unendedLine(data); open && last != "" {
			sm.Gaps = append(sm.Gaps, "the last line has no end, so the file may be cut off")
		}
	}
	if sm != nil && sm.PartitionFile != "" {
		path := "a value that is not an absolute path"
		if strings.HasPrefix(sm.PartitionFile, "/") {
			path = Printable(sm.PartitionFile)
		}
		partGaps.add("%s sets partition_config_file to %s, so check that %s here is a copy of that file", FabricFileOpenSM, path, FabricFilePartitions)
	}

	tenants := &Tenants{}
	data, err = readFabricFile(dir, FabricFileTenants, fabricMaxFile)
	if err == nil {
		var t *Tenants
		if t, err = ParseTenants(data); err == nil {
			tenants = t
		}
	}
	if err != nil {
		partGaps.add("%v, so tenant ports cannot be told from infrastructure", err)
	}
	known := map[uint64]bool{}
	for _, p := range tenants.Ports {
		known[p.GUID] = true
	}

	var judged []*Partition
	havePartitions := false
	data, err = readFabricFile(dir, FabricFilePartitions, fabricMaxPartitions)
	if err == nil {
		var p *Partitions
		if p, err = ParsePartitionsConf(data); err != nil {
			err = fmt.Errorf("%s: %w (OpenSM gives every port full membership when it cannot parse this file)", FabricFilePartitions, err)
		} else {
			havePartitions = true
			// OpenSM ends a definition with ';', which shows that a line was
			// written to the end. Without it the line break has to.
			if last, open := unendedLine(data); open && !strings.HasSuffix(last, ";") {
				partGaps.add("%s: the last line has no end, so it may be cut off", FabricFilePartitions)
			}
			for _, gap := range p.Gaps {
				partGaps.add("%s: %s", FabricFilePartitions, gap)
			}
			if p.Empty {
				partGaps.add("%s holds no partition definition; check that the right file was saved", FabricFilePartitions)
			}
			unknown := 0
			for guid := range p.Named {
				if !known[guid] {
					unknown++
				}
			}
			if unknown > 0 {
				partGaps.add("%s names %d port GUIDs that %s does not list", FabricFilePartitions, unknown, FabricFileTenants)
			}
			judged = p.List
			if len(judged) > fabricMaxJudged {
				judged = judged[:fabricMaxJudged]
				partGaps.add("%s has %d partitions and only the first %d partitions were judged", FabricFilePartitions, len(p.List), fabricMaxJudged)
			}
			for _, part := range judged {
				res.Resources = append(res.Resources, partitionResource(part, p.Empty))
			}
		}
	}
	if err != nil {
		partGaps.add("%v", err)
	}

	// Saved P_Key tables, matched to ports through tenants.yaml.
	var files []string
	for _, e := range entries {
		if isTableName(e.Name()) {
			files = append(files, e.Name())
		}
	}
	if len(files) > fabricMaxTables {
		partGaps.add("more than %d P_Key tables; the rest were not read", fabricMaxTables)
		files = files[:fabricMaxTables]
	}
	listed := map[string]bool{}
	for _, p := range tenants.Ports {
		if p.Table != "" {
			listed[p.Table] = true
		}
	}
	for _, f := range files {
		if !listed[f] {
			partGaps.add("%s is not listed in %s", Printable(f), FabricFileTenants)
		}
	}
	var tenantNames, portNames []string
	for _, p := range tenants.Ports {
		tenantNames = append(tenantNames, p.Tenant)
		portNames = append(portNames, portName(p))
	}
	tenantLabels, portLabels := labels(tenantNames), labels(portNames)
	tables := 0
	for _, p := range tenants.Ports {
		spec := map[string]any{"tenant": p.Tenant, "label": tenantLabels[p.Tenant], "guid": fmt.Sprintf("0x%016x", p.GUID)}
		name := portLabels[portName(p)]
		if p.Table != "" {
			data, err := readFabricFile(dir, p.Table, fabricMaxFile)
			var keys []uint16
			if err == nil {
				if keys, err = ParsePkeyTable(data); err != nil {
					err = fmt.Errorf("%s: %w", Printable(p.Table), err)
				}
			}
			if err != nil {
				partGaps.add("%v", err)
			} else {
				var held []any
				for _, k := range keys {
					if k != 0 {
						held = append(held, int(k))
					}
				}
				spec["pkeys"] = held
				tables++
				if havePartitions && !tableMatches(judged, p, keys) {
					partGaps.add("%s does not match %s, so the subnet manager may run with other settings", Printable(p.Table), FabricFilePartitions)
				}
			}
		}
		res.Resources = append(res.Resources, model.NewFabric(model.KindFabricPort, name, spec))
	}
	if tables > 0 {
		res.Resources = append(res.Resources, model.NewFabric(model.KindFabricTables, "smpquery pkeys", map[string]any{}))
	}
	if !havePartitions && tables == 0 {
		missing(model.KindFabricPartitionData, partGaps)
	} else {
		missing(model.KindFabricPartitionGaps, partGaps)
	}

	var smGaps gaps
	if smErr != nil {
		smGaps.add("%v", smErr)
		missing(model.KindFabricSM, smGaps)
		return res, nil
	}
	for _, gap := range sm.Gaps {
		smGaps.add("%s: %s", FabricFileOpenSM, gap)
	}
	missing(model.KindFabricSMGaps, smGaps)
	// Only the state of each key goes on: the values are dropped by the parser.
	res.Resources = append(res.Resources, model.NewFabric(model.KindFabricSM, FabricFileOpenSM, map[string]any{
		"mkey": string(sm.MKey), "smkey": string(sm.SMKey), "sakey": string(sm.SAKey),
		"protection": sm.Protection, "enforce": sm.Enforce, "absent": sm.Absent,
		"partitionFile": Printable(sm.DefaultFile),
	}))
	return res, nil
}

// portName is what a port is called in findings: its table's label, or its
// GUID.
func portName(p FabricPort) string {
	if p.Table == "" {
		return fmt.Sprintf("0x%016x", p.GUID)
	}
	return strings.TrimSuffix(strings.TrimPrefix(p.Table, fabricTablePrefix), fabricTableSuffix)
}

// tableMatches says whether a saved P_Key table holds what partitions.conf
// gives the port. An infrastructure port may be the subnet manager's own,
// which SELF names without a GUID and which OpenSM keeps in the default
// partition.
func tableMatches(partitions []*Partition, port FabricPort, keys []uint16) bool {
	held := map[uint16]Membership{}
	for _, k := range keys {
		base, m := k&0x7fff, LimitedMember
		if k&0x8000 != 0 {
			m = FullMember
		}
		if base != 0 {
			held[base] = max(held[base], m)
		}
	}
	for _, p := range partitions {
		want, got := p.Membership(port.GUID), held[p.PKey]
		delete(held, p.PKey)
		sm := port.Tenant == "" && got != NotMember && (got == p.Self || p.PKey == defaultPKey)
		if got != want && !sm {
			return false
		}
	}
	return len(held) == 0
}

func partitionResource(p *Partition, empty bool) model.Resource {
	ports := map[string]any{}
	guids := make([]uint64, 0, len(p.Ports))
	for g := range p.Ports {
		guids = append(guids, g)
	}
	sort.Slice(guids, func(i, j int) bool { return guids[i] < guids[j] })
	for _, g := range guids {
		ports[fmt.Sprintf("0x%016x", g)] = p.Ports[g].String()
	}
	return model.NewFabric(model.KindFabricPartition, fmt.Sprintf("0x%04x", p.PKey), map[string]any{
		"pkey": int(p.PKey), "label": Printable(p.Name), "allCA": p.AllCA.String(), "ports": ports, "empty": empty,
	})
}
