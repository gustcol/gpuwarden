// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package collect

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gustcol/gpuwarden/pkg/model"
)

const (
	ufmMaxSaved      = 64 << 20
	ufmDefaultPkey   = 0x7fff
	ufmMaxNamedGUIDs = 3
)

// UFM 6.15 to 6.27 have REST API guides with the same shape for what is read.
const ufmMajor, ufmMinorFirst, ufmMinorLast = 6, 15, 27

func formatGUID(n uint64) string { return fmt.Sprintf("0x%016x", n) }

func knownUFMVersion(v string) bool {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(strings.SplitN(parts[1], "-", 2)[0])
	return err1 == nil && err2 == nil && major == ufmMajor && minor >= ufmMinorFirst && minor <= ufmMinorLast
}

// UFMFromDir reads a saved collection and tenants.yaml. Anything missing or
// not understood ends up in NotCollected, so it can never read as a clean
// fabric.
func UFMFromDir(dir string) (*Result, error) {
	if _, err := os.ReadDir(dir); err != nil {
		return nil, err
	}
	res := &Result{NotCollected: map[string]bool{}, PartlyRead: map[string]bool{}, Details: map[string]string{}}
	mark := func(set map[string]bool, kind string, g gaps) {
		if len(g) > 0 {
			set[kind] = true
			res.Details[kind] = g.String()
		}
	}
	missing := func(kind string, g gaps) { mark(res.NotCollected, kind, g) }
	// What UFM did not give, or gave only in part, goes apart from what can't be
	// judged in an answer that is whole.
	var partGaps, smGaps, partly, smPartly gaps

	var manifest ufmManifest
	data, err := readFabricFile(dir, UFMFileManifest, fabricMaxFile)
	if err == nil {
		if decodeOne(data, &manifest) != nil || manifest.Format != ufmFormat {
			err = fmt.Errorf("%s is not a collection of format %d", UFMFileManifest, ufmFormat)
		}
	}
	if err != nil {
		g := gaps{err.Error() + ", so nothing shows that a collection finished"}
		missing(model.KindFabricPartitionData, g)
		missing(model.KindFabricSM, g)
		return res, nil
	}
	status := func(input string, g ...*gaps) {
		s := manifest.Inputs[input]
		if s == ufmOK {
			return
		}
		if s == "" {
			s = "no status"
		}
		for _, list := range g {
			list.add("%s: %s", input, Printable(s))
		}
	}

	if t, err := time.Parse(time.RFC3339, manifest.CollectedAt); err == nil {
		res.CollectedAt = t.UTC().Format(time.RFC3339)
	} else {
		partGaps.add("%s gives no date of the collection", UFMFileManifest)
		smGaps.add("%s gives no date of the collection", UFMFileManifest)
	}
	if len(manifest.Files) == 0 {
		partGaps.add("%s records no file hashes, so collect again", UFMFileManifest)
		smGaps.add("%s records no file hashes, so collect again", UFMFileManifest)
	}
	// saved reads a file of the collection and notes one that is not the file
	// the manifest records.
	saved := func(name string, limit int64, notes ...*gaps) ([]byte, error) {
		data, err := readFabricFile(dir, name, limit)
		if err == nil && len(manifest.Files) > 0 && fileSum(data) != manifest.Files[name] {
			for _, g := range notes {
				g.add("%s is not the file the manifest records: files of two runs may be mixed, or changed since", name)
			}
		}
		return data, err
	}

	// The version comes first: it qualifies everything else.
	var version ufmVersion
	data, err = saved(UFMFileVersion, fabricMaxFile, &partGaps, &smGaps)
	if err == nil {
		version, err = ufmSanitizeVersion(data)
	}
	switch {
	case err != nil:
		partGaps.add("UFM version unknown: %v", err)
		smGaps.add("UFM version unknown: %v", err)
	case !knownUFMVersion(version.Release):
		text := fmt.Sprintf("UFM %s is outside the versions this was written for (%d.%d to %d.%d)",
			version.Release, ufmMajor, ufmMinorFirst, ufmMajor, ufmMinorLast)
		partGaps.add("%s", text)
		smGaps.add("%s", text)
	}
	status(ufmInputVersion, &partGaps, &smGaps)

	// Tenants and partitions: without both there is nothing to judge.
	tenants := &Tenants{}
	data, err = readFabricFile(dir, FabricFileTenants, fabricMaxFile)
	if err == nil {
		var t *Tenants
		if t, err = ParseTenants(data); err == nil {
			tenants = t
		}
	}
	haveTenants := err == nil
	if !haveTenants {
		partGaps.add("%v, so tenant ports cannot be told from infrastructure", err)
	}
	status(ufmInputPkeys, &partly)
	var parts map[string]ufmPartition
	data, err = saved(UFMFilePkeys, ufmMaxSaved, &partGaps)
	if err == nil {
		var bad []string
		if parts, bad, err = ufmSanitizePkeys(data); err != nil {
			err = fmt.Errorf("%s: %w", UFMFilePkeys, err)
		}
		for _, b := range bad {
			partly.add("%s: %s", UFMFilePkeys, b)
		}
	}
	if err != nil {
		partly.add("%v", err)
	}
	usable := haveTenants && parts != nil

	known := map[string]bool{}
	for _, p := range tenants.Ports {
		known[formatGUID(p.GUID)] = true
	}
	unlisted := map[string]bool{}
	if usable {
		res.Resources = append(res.Resources, ufmResources(parts, tenants, known, unlisted, &partGaps, &partly)...)
	}

	// The switch list is what lets a switch port go unlisted.
	status(ufmInputSwitch, &partly)
	switches := map[string]bool{}
	data, err = saved(UFMFileSwitches, ufmMaxSaved, &partGaps)
	if err == nil {
		var list []ufmSystem
		var bad []string
		list, bad, err = ufmSanitizeSystems(data)
		for _, b := range bad {
			partly.add("%s: %s", UFMFileSwitches, b)
		}
		for _, sw := range list {
			switches[sw.GUID] = true
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", UFMFileSwitches, err)
		}
	}
	if err != nil {
		partly.add("%v", err)
	}

	// The port list shows host ports that are in no partition listing.
	status(ufmInputPorts, &partly)
	var ports []ufmPort
	var stray []string
	data, err = saved(UFMFilePorts, ufmMaxSaved, &partGaps)
	if err == nil {
		if err = decodeOne(data, &ports); err != nil {
			err = fmt.Errorf("%s: %w", UFMFilePorts, err)
		}
	}
	if err != nil {
		partly.add("%v", err)
	} else {
		var bad problems
		ports = cleanPorts(ports, &bad)
		for _, b := range bad {
			partly.add("%s: %s", UFMFilePorts, b)
		}
		if len(ports) == 0 {
			partly.add("%s lists no ports", UFMFilePorts)
		}
		stray = unmatchedPorts(ports, known, switches)
	}
	if haveTenants && len(unlisted) > 0 {
		partGaps.add("UFM partitions hold %d port GUIDs that %s does not list (%s)", len(unlisted), FabricFileTenants, some(sortedKeys(unlisted)))
	}
	if haveTenants && len(stray) > 0 {
		partGaps.add("UFM shows %d ports that %s does not account for (%s)", len(stray), FabricFileTenants, some(stray))
	}
	if usable {
		missing(model.KindFabricPartitionGaps, partGaps)
		mark(res.PartlyRead, model.KindFabricPartitionData, partly)
	} else {
		missing(model.KindFabricPartitionData, append(partGaps, partly...))
	}

	status(ufmInputSMConf, &smPartly)
	var sm ufmSM
	data, err = saved(UFMFileSMConf, fabricMaxFile, &smGaps)
	if err == nil {
		if decodeOne(data, &sm) != nil {
			err = fmt.Errorf("%s: %w", UFMFileSMConf, errUFMShape)
		}
	}
	if err != nil {
		smPartly.add("%v", err)
		missing(model.KindFabricSM, append(smGaps, smPartly...))
		return res, nil
	}
	res.Resources = append(res.Resources, ufmSMResource(sm, &smPartly))
	missing(model.KindFabricSMGaps, smGaps)
	mark(res.PartlyRead, model.KindFabricSM, smPartly)
	return res, nil
}

// unmatchedPorts lists the host ports that tenants.yaml does not account for.
// A port has a "guid" field and a name that starts with a GUID. In the guide's
// examples both are the port's GUID; either one is accepted. A listed GUID
// accounts for one port at most, whichever field it shows in: a port takes a
// GUID only when no other port still waiting holds it, so ports that depend on
// the same one are all listed. A port that calls itself a switch port is left
// out only if UFM also lists both values as a switch.
func unmatchedPorts(ports []ufmPort, known, switches map[string]bool) []string {
	var hosts []ufmPort
	var values [][]string // the GUIDs of each host port, each once
	holders := map[string][]int{}
	waiting := map[string]int{} // unmatched ports that hold a GUID
	for _, p := range ports {
		prefix, _, _ := strings.Cut(p.Name, "_")
		start, ok := ufmGUID(prefix)
		if (p.Description == ufmSwitchPort || p.Description == ufmAggregated) &&
			(switches[p.SystemID] || switches[start] && switches[p.GUID]) {
			continue
		}
		own := []string{p.GUID}
		if ok && start != p.GUID {
			own = append(own, start)
		}
		for _, g := range own {
			holders[g] = append(holders[g], len(hosts))
			waiting[g]++
		}
		hosts, values = append(hosts, p), append(values, own)
	}
	var ready []string
	for g, n := range waiting {
		if n == 1 && known["0x"+g] {
			ready = append(ready, g)
		}
	}
	// Matching a port can leave another as the only holder of its second GUID.
	// What can be matched does not depend on the order.
	matched := make([]bool, len(hosts))
	for len(ready) > 0 {
		g := ready[len(ready)-1]
		ready = ready[:len(ready)-1]
		if waiting[g] != 1 {
			continue
		}
		for _, i := range holders[g] {
			if matched[i] {
				continue
			}
			matched[i] = true
			for _, other := range values[i] {
				waiting[other]--
				if waiting[other] == 1 && known["0x"+other] {
					ready = append(ready, other)
				}
			}
			break
		}
	}
	var out []string
	for i, p := range hosts {
		if !matched[i] {
			out = append(out, fmt.Sprintf("port %s, guid 0x%s", p.Name, p.GUID))
		}
	}
	sort.Strings(out)
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// some names the first few of a list.
func some(list []string) string {
	if len(list) > ufmMaxNamedGUIDs {
		list = append(append([]string{}, list[:ufmMaxNamedGUIDs]...), "...")
	}
	return strings.Join(list, "; ")
}

// ufmResources turns partitions and tenant ports into what the rules read.
func ufmResources(parts map[string]ufmPartition, tenants *Tenants, known, unlisted map[string]bool, g, partly *gaps) []model.Resource {
	var out []model.Resource
	names := make([]string, 0, len(parts))
	for name := range parts {
		names = append(names, name)
	}
	sort.Strings(names)
	inDefault := map[string]bool{}
	haveDefault := false
	for _, name := range names {
		pkey, err := strconv.ParseUint(strings.TrimPrefix(name, "0x"), 16, 16)
		if err != nil {
			continue // the parser only returns P_Keys it has read
		}
		members := map[string]any{}
		unknown := 0
		for _, m := range parts[name].Guids {
			guid := "0x" + m.GUID
			if !known[guid] {
				unlisted[guid] = true
			}
			if m.Membership == nil {
				unknown++
				continue
			}
			if members[guid] != "full" { // listed twice, full counts
				members[guid] = *m.Membership
			}
		}
		if unknown > 0 {
			partly.add("partition 0x%04x: %d members come without a membership", pkey, unknown)
		}
		if pkey == ufmDefaultPkey {
			haveDefault = true
			for guid := range members {
				inDefault[guid] = true
			}
		}
		out = append(out, model.NewFabric(model.KindFabricPartition, fmt.Sprintf("0x%04x", pkey), map[string]any{
			"pkey": int(pkey), "ports": members,
		}))
	}
	if !haveDefault {
		partly.add("the answer has no partition 0x%04x, so membership of the default partition is unknown", ufmDefaultPkey)
	}
	var tenantNames []string
	for _, p := range tenants.Ports {
		tenantNames = append(tenantNames, p.Tenant)
	}
	tenantLabels := labels(tenantNames)
	var absent []string
	for _, p := range tenants.Ports {
		guid := formatGUID(p.GUID)
		if p.Tenant != "" {
			if haveDefault && !inDefault[guid] {
				absent = append(absent, guid)
			}
		}
		out = append(out, model.NewFabric(model.KindFabricPort, guid, map[string]any{"tenant": p.Tenant, "label": tenantLabels[p.Tenant], "guid": guid}))
	}
	// Every port belongs to the default partition, so a tenant port that is not
	// in the answer was not seen: a wrong GUID, or a list that is not whole.
	if n := len(absent); n > 0 {
		sort.Strings(absent)
		g.add("%d tenant ports are not shown with a membership in partition 0x%04x (%s); check that these are port GUIDs",
			n, ufmDefaultPkey, some(absent))
	}
	return out
}

// ufmSMResource works out what holds in effect and notes what the answer did
// not say.
func ufmSMResource(sm ufmSM, g *gaps) model.Resource {
	state := func(name, s string) string {
		switch s {
		case "zero", "default", "set":
			return s
		}
		g.add("%s: the answer does not give %s", UFMFileSMConf, name)
		return ""
	}
	mkey, smkey, sakey := state("m_key", sm.MKey), state("sm_key", sm.SMKey), state("sa_key", sm.SAKey)
	protection := -1
	if p := sm.Protection; p != nil {
		if *p >= 0 && *p <= 3 {
			protection = *p
		} else {
			g.add("%s: m_key_protection_level is not one of 0 to 3", UFMFileSMConf)
		}
	}
	// With m_key_per_port the subnet manager sets a key if there is none and
	// raises level 0 to 2 (UFM user manual, Security Features).
	if sm.PerPort != nil && *sm.PerPort {
		if mkey == "zero" {
			mkey = "set"
		}
		if protection == 0 {
			protection = 2
		}
	}
	if mkey == "set" && protection < 0 {
		g.add("%s: the answer does not give m_key_protection_level", UFMFileSMConf)
	}
	enforce := ""
	switch {
	case sm.NoEnforce != nil && *sm.NoEnforce:
		enforce = "off"
	case sm.PartEnforce == "both" || sm.PartEnforce == "in" || sm.PartEnforce == "out" || sm.PartEnforce == "off":
		enforce = sm.PartEnforce
	default:
		g.add("%s: the answer does not give part_enforce", UFMFileSMConf)
	}
	return model.NewFabric(model.KindFabricSM, UFMFileSMConf, map[string]any{
		"mkey": mkey, "smkey": smkey, "sakey": sakey, "protection": protection, "enforce": enforce,
	})
}
