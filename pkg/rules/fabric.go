// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/gustcol/gpuwarden/pkg/model"
)

// PlatformFabric is the platform of a scan made with --fabric-dir.
const PlatformFabric = "fabric"

//go:embed fabric.yaml
var fabricCatalogue []byte

// DefaultFabric returns the InfiniBand rules built into the binary.
func DefaultFabric() ([]Rule, error) { return Load(fabricCatalogue) }

func init() {
	checks["fabric-partitions"] = checkFabricPartitions
	checks["fabric-opensm"] = checkFabricOpenSM
	checkNeeds["fabric-partitions"] = []string{model.KindFabricPartitionData}
	checkPartial["fabric-partitions"] = []string{model.KindFabricPartitionGaps}
	checkNeeds["fabric-opensm"] = []string{model.KindFabricSM}
	checkPartial["fabric-opensm"] = []string{model.KindFabricSMGaps}
}

const defaultPartition = 0x7fff

// SkipPartitionFile marks a note: which file opensm.conf names as the
// partition file, so the user can tell whether the saved one is it.
const SkipPartitionFile = "partition-file"

// FabricNotes are what a fabric scan says besides findings and skips.
func FabricNotes(resources []model.Resource) []Skip {
	var out []Skip
	for _, r := range resources {
		if f := model.Str(r, "spec", "partitionFile"); r.Kind() == model.KindFabricSM && f != "" {
			out = append(out, Skip{RuleID: "GPW-201", Reason: SkipPartitionFile, Partial: true,
				Detail: "opensm.conf names " + f + " as the partition file, and partitions.conf was read as a copy of it"})
		}
	}
	return out
}

// sharing collects the tenants that hold one partition. Tenants are told
// apart by their name as written; labels are only for messages.
type sharing struct {
	tenants map[string]string // name to label
	full    bool              // some tenant port is a full member
}

func (s *sharing) add(p tenantPort, full bool) {
	if s.tenants == nil {
		s.tenants = map[string]string{}
	}
	s.tenants[p.tenant] = p.label
	s.full = s.full || full
}

// open reports whether two tenants can talk: limited members cannot reach
// each other, so one side has to be full.
func (s *sharing) open() bool { return s.full && len(s.tenants) > 1 }

func (s *sharing) names() string {
	names := make([]string, 0, len(s.tenants))
	for _, label := range s.tenants {
		names = append(names, label)
	}
	sort.Strings(names)
	if len(names) > 8 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:8], ", "), len(names)-8)
	}
	return strings.Join(names, ", ")
}

// key names a partition shared by exactly these tenants, whatever the partition
// is called and wherever the membership was read.
func (s *sharing) key(pkey int) string {
	names := make([]string, 0, len(s.tenants))
	for name := range s.tenants {
		names = append(names, name)
	}
	sort.Strings(names)
	return fmt.Sprintf("partition 0x%04x shared by %q", pkey, names)
}

func specInt(r model.Resource, key string) int {
	n, _ := model.Map(r, "spec")[key].(int)
	return n
}

func specPkeys(r model.Resource) []int {
	list, _ := model.Map(r, "spec")["pkeys"].([]any)
	out := make([]int, 0, len(list))
	for _, v := range list {
		if k, ok := v.(int); ok {
			out = append(out, k)
		}
	}
	return out
}

type tenantPort struct {
	tenant, label, guid string
	// table is what the port's saved P_Key table holds, P_Key to full
	// membership, or nil when there is no table.
	table map[int]bool
}

// fabricPorts is what the partition checks need about the tenant ports, built
// once per scan.
type fabricPorts struct {
	list   []tenantPort
	byGUID map[string]tenantPort
	// held is who holds each partition according to the saved P_Key tables,
	// and holders the ports behind it.
	held    map[int]*sharing
	holders map[int][]tenantPort
	// judged are the partitions that come from partitions.conf.
	judged map[int]bool
}

func (s *scope) fabricPorts(all []model.Resource) *fabricPorts {
	if s.fab != nil {
		return s.fab
	}
	f := &fabricPorts{byGUID: map[string]tenantPort{}, held: map[int]*sharing{}, holders: map[int][]tenantPort{}, judged: map[int]bool{}}
	for _, r := range s.index(all).byKind[model.KindFabricPort] {
		p := tenantPort{tenant: model.Str(r, "spec", "tenant"), label: model.Str(r, "spec", "label"), guid: model.Str(r, "spec", "guid")}
		if p.tenant == "" {
			continue // infrastructure
		}
		if _, saved := model.Map(r, "spec")["pkeys"]; saved {
			p.table = map[int]bool{}
			for _, k := range specPkeys(r) {
				if base := k & 0x7fff; base != 0 {
					p.table[base] = p.table[base] || k&0x8000 != 0
				}
			}
		}
		f.list = append(f.list, p)
		f.byGUID[p.guid] = p
		for base, full := range p.table {
			if f.held[base] == nil {
				f.held[base] = &sharing{}
			}
			f.held[base].add(p, full)
			f.holders[base] = append(f.holders[base], p)
		}
	}
	for _, r := range s.index(all).byKind[model.KindFabricPartition] {
		f.judged[specInt(r, "pkey")] = true
	}
	s.fab = f
	return f
}

// checkFabricPartitions (GPW-201) reads partitions.conf, as InfiniBandPartition
// resources, and the saved P_Key tables of tenant ports.
func checkFabricPartitions(res model.Resource, all []model.Resource, sc *scope) []string {
	switch res.Kind() {
	case model.KindFabricPartition:
		return fabricPartition(res, sc.fabricPorts(all), sc)
	case model.KindFabricPort:
		if model.Str(res, "spec", "tenant") == "" {
			return nil
		}
		for _, k := range specPkeys(res) {
			if k == 0x8000|defaultPartition {
				return []string{sc.key(fmt.Sprintf(
					"the saved smpquery P_Key table of this port of tenant %s holds 0xffff, full membership of the default partition, so it can exchange packets with every port in that partition",
					model.Str(res, "spec", "label")), fullMember(model.Str(res, "spec", "guid"), model.Str(res, "spec", "tenant")))}
			}
		}
	case model.KindFabricTables:
		return fabricTables(sc.fabricPorts(all), sc)
	}
	return nil
}

// fullMember is the key of a tenant port that is a full member of the default
// partition.
func fullMember(guid, tenant string) string {
	return fmt.Sprintf("port %s of tenant %q is a full member of the default partition", guid, tenant)
}

func fabricPartition(res model.Resource, f *fabricPorts, sc *scope) []string {
	pkey := specInt(res, "pkey")
	allCA := model.Str(res, "spec", "allCA")
	members := model.Map(res, "spec", "ports")
	membership := func(p tenantPort) string {
		if m, named := members[p.guid].(string); named {
			return m
		}
		return allCA
	}
	if pkey == defaultPartition {
		if allCA == "full" {
			return fabricBlanket(res, f, membership, sc)
		}
		var out []string
		for _, p := range f.list {
			if membership(p) == "full" {
				out = append(out, sc.key(fmt.Sprintf(
					"partitions.conf makes port %s of tenant %s a full member of the default partition, so it can exchange packets with every port in that partition",
					p.guid, p.label), fullMember(p.guid, p.tenant)))
			}
		}
		return out
	}
	conf, ports := partitionViews(f, pkey, allCA, members, membership)
	label := model.Str(res, "spec", "label")
	if label == "" {
		label = "unnamed"
	}
	if conf.open() {
		return []string{sc.key(fmt.Sprintf(
			"partitions.conf puts ports of tenants %s in partition %s (%s) with at least one of them a full member, so these tenants can reach each other",
			conf.names(), res.Name(), label), conf.key(pkey))}
	}
	if !ports.open() {
		return nil
	}
	return []string{sc.key(fmt.Sprintf(
		"going by the saved P_Key tables, and partitions.conf for ports without one, tenants %s are in partition %s (%s) with at least one of them a full member, so these tenants can reach each other",
		ports.names(), res.Name(), label), ports.key(pkey))}
}

// partitionViews gives who holds a partition other than the default one, two
// ways: what is configured, and what each port has, which is its saved table
// when there is one and the configuration otherwise. Adding the two up would
// report sharing that never existed, when a table was saved before the
// configuration changed. With allCA empty only the ports in members belong.
func partitionViews(f *fabricPorts, pkey int, allCA string, members map[string]any, membership func(tenantPort) string) (conf, ports sharing) {
	for _, p := range f.holders[pkey] {
		ports.add(p, p.table[pkey])
	}
	add := func(p tenantPort) {
		if m := membership(p); m != "" {
			conf.add(p, m == "full")
			if p.table == nil {
				ports.add(p, m == "full")
			}
		}
	}
	if allCA == "" { // only the ports named here are members
		for guid := range members {
			if p, ok := f.byGUID[guid]; ok {
				add(p)
			}
		}
	} else {
		for _, p := range f.list {
			add(p)
		}
	}
	return conf, ports
}

// fabricBlanket is the finding for a default partition that takes every port
// in as a full member. It is high when a tenant port ends up full, or when no
// tenant port is known to say otherwise.
func fabricBlanket(res model.Resource, f *fabricPorts, membership func(tenantPort) string, sc *scope) []string {
	if empty, _ := model.Map(res, "spec")["empty"].(bool); empty {
		return []string{"partitions.conf holds no partition definition, and OpenSM then makes every port a full member of the default partition, tenant ports included, so every port on the fabric can reach every other"}
	}
	const everyPort = "every port is a full member of the default partition"
	for _, p := range f.list {
		if membership(p) == "full" {
			return []string{sc.key(fmt.Sprintf(
				"partitions.conf uses ALL or ALL_CAS to give full membership of the default partition to every channel adapter port it does not set otherwise afterwards, tenant %s among them, so those ports can reach every port on the fabric",
				p.label), everyPort)}
		}
	}
	msg := "partitions.conf uses ALL or ALL_CAS to give full membership of the default partition to every channel adapter port it does not set otherwise afterwards"
	if len(f.list) == 0 {
		return []string{sc.key(msg+", so those ports can reach every port on the fabric", everyPort)}
	}
	return []string{sc.severity(msg+"; every listed tenant port is set otherwise, but a port that is not listed, such as a new node, becomes a full member", "low")}
}

// fabricTables looks for tenants that share a partition partitions.conf does
// not have, going by what the ports hold.
func fabricTables(f *fabricPorts, sc *scope) []string {
	keys := make([]int, 0, len(f.held))
	for k, s := range f.held {
		if k != defaultPartition && !f.judged[k] && s.open() {
			keys = append(keys, k)
		}
	}
	sort.Ints(keys)
	var out []string
	for _, k := range keys {
		out = append(out, sc.key(fmt.Sprintf(
			"the saved P_Key tables show tenants %s in partition 0x%04x with at least one of them a full member, so these tenants can reach each other",
			f.held[k].names(), k), f.held[k].key(k)))
	}
	return out
}

// checkFabricOpenSM (GPW-202) judges the protection settings of opensm.conf.
// It only ever sees the state of a key, never its value.
func checkFabricOpenSM(res model.Resource, _ []model.Resource, sc *scope) []string {
	if res.Kind() != model.KindFabricSM {
		return nil
	}
	var out []string
	// The key leaves out whether the value is written in the file or is the
	// default.
	add := func(severity, key, msg string) {
		sc.key(msg, key)
		if severity != "" {
			msg = sc.severity(msg, severity)
		}
		out = append(out, msg)
	}
	absent, _ := model.Map(res, "spec")["absent"].([]string)
	// is says what an option holds, and whether the file says so.
	is := func(name, value string) string {
		if slices.Contains(absent, name) {
			return fmt.Sprintf("%s is not set in the file, so the default applies (%s)", name, value)
		}
		return fmt.Sprintf("%s is %s", name, value)
	}
	switch model.Str(res, "spec", "mkey") {
	case "zero":
		add("", "m_key zero", is("m_key", "zero")+": M_Key protection is off, so any host that can send subnet management packets can rewrite port settings, P_Key tables included")
	case "set":
		switch specInt(res, "protection") {
		case 0:
			add("", "m_key_protection_level 0", "m_key is set, but "+is("m_key_protection_level", "0")+": queries return the M_Key, so a host that can query a port can learn it and then change the port")
		case 1:
			add("low", "m_key_protection_level 1", "m_key_protection_level is 1: changes need the M_Key, but any host can still read port settings and P_Key tables")
		}
	}
	for _, k := range []struct{ spec, name, harm string }{
		{"smkey", "sm_key", "another subnet manager that uses the public default is taken as one of yours"},
		{"sakey", "sa_key", "anyone on the fabric can send subnet administration requests that OpenSM treats as trusted, P_Key table records included"},
	} {
		switch model.Str(res, "spec", k.spec) {
		case "default":
			add("medium", k.name+" default", is(k.name, "the public value 1")+", so "+k.harm)
		case "zero":
			if k.spec == "smkey" {
				add("medium", "sm_key zero", "sm_key is zero, so OpenSM does not check the SM_Key of other subnet managers")
			} else {
				add("medium", "sa_key zero", "sa_key is zero, so a request with no key at all is treated as trusted for P_Key table records")
			}
		}
	}
	switch model.Str(res, "spec", "enforce") {
	case "off":
		add("medium", "part_enforce off", "partition enforcement is off (part_enforce off or no_partition_enforcement TRUE), so switches do not filter by partition and only the receiving adapter still checks the P_Key: one of two layers is gone")
	case "in", "out":
		add("low", "part_enforce "+model.Str(res, "spec", "enforce"), fmt.Sprintf("part_enforce is %s, so switches filter partitions in one direction only", model.Str(res, "spec", "enforce")))
	}
	return out
}
