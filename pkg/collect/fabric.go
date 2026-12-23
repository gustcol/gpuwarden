// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
)

// Printable returns a name fit for a terminal or a report. Tenant, partition
// and file names are written by other people: one that holds control or
// formatting characters is quoted, and a long one is cut.
func Printable(s string) string {
	if len(s) > 80 {
		s = strings.ToValidUTF8(s[:80], "") + "..."
	}
	for _, r := range s {
		if !unicode.IsPrint(r) || r == unicode.ReplacementChar {
			return strconv.QuoteToASCII(s)
		}
	}
	return s
}

func isTableName(name string) bool {
	return strings.HasPrefix(name, fabricTablePrefix) && strings.HasSuffix(name, fabricTableSuffix) &&
		!strings.ContainsAny(name, `/\`)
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

	tenants := &Tenants{}
	data, err := readFabricFile(dir, FabricFileTenants, fabricMaxFile)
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

	havePartitions := false
	data, err = readFabricFile(dir, FabricFilePartitions, fabricMaxPartitions)
	if err == nil {
		var p *Partitions
		if p, err = ParsePartitionsConf(data); err != nil {
			err = fmt.Errorf("%s: %w (OpenSM gives every port full membership when it cannot parse this file)", FabricFilePartitions, err)
		} else {
			havePartitions = true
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
			for _, part := range p.List {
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
	tables := 0
	for _, p := range tenants.Ports {
		spec := map[string]any{"tenant": "", "guid": fmt.Sprintf("0x%016x", p.GUID), "table": Printable(p.Table)}
		if p.Tenant != "" {
			spec["tenant"] = Printable(p.Tenant)
		}
		name := fmt.Sprintf("0x%016x", p.GUID)
		if p.Table != "" {
			name = Printable(strings.TrimSuffix(strings.TrimPrefix(p.Table, fabricTablePrefix), fabricTableSuffix))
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
	data, err = readFabricFile(dir, FabricFileOpenSM, fabricMaxFile)
	var sm *OpenSMSettings
	if err == nil {
		if sm, err = ParseOpenSMConf(data); err != nil {
			err = fmt.Errorf("%s: %w", FabricFileOpenSM, err)
		}
	}
	if err != nil {
		smGaps.add("%v", err)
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
		"protection": sm.Protection, "enforce": sm.Enforce,
	}))
	return res, nil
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
