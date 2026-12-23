// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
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

// sharing collects the tenants that hold one partition.
type sharing struct {
	tenants map[string]bool
	full    bool // some tenant port is a full member
}

func (s *sharing) add(tenant string, full bool) {
	if s.tenants == nil {
		s.tenants = map[string]bool{}
	}
	s.tenants[tenant] = true
	s.full = s.full || full
}

// open reports whether two tenants can talk: limited members cannot reach
// each other, so one side has to be full.
func (s *sharing) open() bool { return s.full && len(s.tenants) > 1 }

func (s *sharing) names() string {
	names := make([]string, 0, len(s.tenants))
	for n := range s.tenants {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(names) > 8 {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:8], ", "), len(names)-8)
	}
	return strings.Join(names, ", ")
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

// checkFabricPartitions (GPW-201) reads partitions.conf, as InfiniBandPartition
// resources, and the saved P_Key tables of tenant ports.
func checkFabricPartitions(res model.Resource, all []model.Resource, sc *scope) []string {
	switch res.Kind() {
	case model.KindFabricPartition:
		return fabricPartition(res, sc.index(all).byKind[model.KindFabricPort])
	case model.KindFabricPort:
		tenant := model.Str(res, "spec", "tenant")
		if tenant == "" {
			return nil
		}
		for _, k := range specPkeys(res) {
			if k == 0x8000|defaultPartition {
				return []string{fmt.Sprintf(
					"the saved smpquery P_Key table of this port of tenant %s holds 0xffff, full membership of the default partition, so it can exchange packets with every port in that partition",
					tenant)}
			}
		}
	case model.KindFabricTables:
		return fabricTables(sc.index(all).byKind[model.KindFabricPort])
	}
	return nil
}

func fabricPartition(res model.Resource, ports []model.Resource) []string {
	allCA := model.Str(res, "spec", "allCA")
	members := model.Map(res, "spec", "ports")
	if specInt(res, "pkey") == defaultPartition {
		if allCA == "full" {
			if empty, _ := model.Map(res, "spec")["empty"].(bool); empty {
				return []string{"partitions.conf holds no partition definition, and OpenSM then makes every port a full member of the default partition, tenant ports included, so every port on the fabric can reach every other"}
			}
			return []string{"partitions.conf uses ALL or ALL_CAS to give full membership of the default partition to every channel adapter port it does not set otherwise afterwards, so those ports can reach every port on the fabric"}
		}
		var out []string
		for _, p := range ports {
			tenant, guid := model.Str(p, "spec", "tenant"), model.Str(p, "spec", "guid")
			if tenant != "" && members[guid] == "full" {
				out = append(out, fmt.Sprintf(
					"partitions.conf makes port %s of tenant %s a full member of the default partition, so it can exchange packets with every port in that partition",
					guid, tenant))
			}
		}
		return out
	}
	var s sharing
	for _, p := range ports {
		tenant := model.Str(p, "spec", "tenant")
		if tenant == "" {
			continue
		}
		m, named := members[model.Str(p, "spec", "guid")].(string)
		if !named {
			m = allCA
		}
		if m != "" {
			s.add(tenant, m == "full")
		}
	}
	if !s.open() {
		return nil
	}
	label := model.Str(res, "spec", "label")
	if label == "" {
		label = "unnamed"
	}
	return []string{fmt.Sprintf(
		"partitions.conf puts ports of tenants %s in partition %s (%s) with at least one of them a full member, so these tenants can reach each other",
		s.names(), res.Name(), label)}
}

// fabricTables looks for tenants that share a partition other than the default
// one, going by what the ports hold.
func fabricTables(ports []model.Resource) []string {
	held := map[int]*sharing{}
	for _, p := range ports {
		tenant := model.Str(p, "spec", "tenant")
		if tenant == "" {
			continue
		}
		for _, k := range specPkeys(p) {
			base := k & 0x7fff
			if base == defaultPartition || base == 0 {
				continue
			}
			if held[base] == nil {
				held[base] = &sharing{}
			}
			held[base].add(tenant, k&0x8000 != 0)
		}
	}
	keys := make([]int, 0, len(held))
	for k, s := range held {
		if s.open() {
			keys = append(keys, k)
		}
	}
	sort.Ints(keys)
	var out []string
	for _, k := range keys {
		out = append(out, fmt.Sprintf(
			"the saved P_Key tables show tenants %s in partition 0x%04x with at least one of them a full member, so these tenants can reach each other",
			held[k].names(), k))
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
	add := func(severity, msg string) {
		if severity != "" {
			msg = sc.severity(msg, severity)
		}
		out = append(out, msg)
	}
	switch model.Str(res, "spec", "mkey") {
	case "zero":
		add("", "m_key is zero, the default, so M_Key protection is off: any host that can send subnet management packets can rewrite port settings, P_Key tables included")
	case "set":
		switch specInt(res, "protection") {
		case 0:
			add("", "m_key is set but m_key_protection_level is 0, the default: queries return the M_Key, so a host that can query a port can learn it and then change the port")
		case 1:
			add("low", "m_key_protection_level is 1: changes need the M_Key, but any host can still read port settings and P_Key tables")
		}
	}
	for _, k := range []struct{ spec, name, harm string }{
		{"smkey", "sm_key", "another subnet manager that uses the public default is taken as one of yours"},
		{"sakey", "sa_key", "anyone on the fabric can send subnet administration requests that OpenSM treats as trusted, P_Key table records included"},
	} {
		switch model.Str(res, "spec", k.spec) {
		case "default":
			add("medium", fmt.Sprintf("%s is default, so %s", k.name, k.harm))
		case "zero":
			if k.spec == "smkey" {
				add("medium", "sm_key is zero, so OpenSM does not check the SM_Key of other subnet managers")
			} else {
				add("medium", "sa_key is zero, so a request with no key at all is treated as trusted for P_Key table records")
			}
		}
	}
	switch model.Str(res, "spec", "enforce") {
	case "off":
		add("", "partition enforcement is off (part_enforce off or no_partition_enforcement TRUE), so switches do not filter packets by partition")
	case "in", "out":
		add("low", fmt.Sprintf("part_enforce is %s, so switches filter partitions in one direction only", model.Str(res, "spec", "enforce")))
	}
	return out
}
