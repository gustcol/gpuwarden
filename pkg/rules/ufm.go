// Copyright 2026 Brainiacs B.V.
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	_ "embed"
	"fmt"
	"slices"

	"github.com/gustcol/gpuwarden/pkg/model"
)

//go:embed ufm.yaml
var ufmCatalogue []byte

// DefaultUFM returns the rules for a saved UFM collection.
func DefaultUFM() ([]Rule, error) { return Load(ufmCatalogue) }

func init() {
	checks["ufm-partitions"] = checkUFMPartitions
	checks["ufm-sm"] = checkUFMSM
	checkNeeds["ufm-partitions"] = []string{model.KindFabricPartitionData}
	checkPartial["ufm-partitions"] = []string{model.KindFabricPartitionGaps}
	checkNeeds["ufm-sm"] = []string{model.KindFabricSM}
	checkPartial["ufm-sm"] = []string{model.KindFabricSMGaps}
}

// checkUFMPartitions (GPW-201) reads the partitions and members UFM reports.
func checkUFMPartitions(res model.Resource, all []model.Resource, sc *scope) []string {
	if res.Kind() != model.KindFabricPartition {
		return nil
	}
	f := sc.fabricPorts(all)
	members := model.Map(res, "spec", "ports")
	isDefault := specInt(res, "pkey") == defaultPartition
	if isDefault {
		var out []string
		// Going by the members, not by every tenant port, keeps the work linear.
		for guid, v := range members {
			if p, listed := f.byGUID[guid]; listed && v == "full" {
				out = append(out, sc.key(fmt.Sprintf(
					"UFM lists port %s of tenant %s as a full member of the default partition, so it can exchange packets with every port in that partition",
					p.guid, p.label), fullMember(p.guid, p.tenant)))
			}
		}
		// A fixed order for the messages, whatever the order of the map.
		slices.Sort(out)
		return out
	}
	// The same two views as the OpenSM scan, with UFM's listing in the place of
	// partitions.conf.
	listed, ports := partitionViews(f, specInt(res, "pkey"), "", members, func(p tenantPort) string {
		m, _ := members[p.guid].(string)
		return m
	})
	if listed.open() {
		return []string{sc.key(fmt.Sprintf(
			"UFM lists ports of tenants %s in partition %s with at least one of them a full member, so these tenants can reach each other",
			listed.names(), res.Name()), listed.key(specInt(res, "pkey")))}
	}
	if ports.open() {
		return []string{sc.key(fmt.Sprintf(
			"going by the saved P_Key tables, and UFM's listing for ports without one, tenants %s are in partition %s with at least one of them a full member, so these tenants can reach each other",
			ports.names(), res.Name()), ports.key(specInt(res, "pkey")))}
	}
	return nil
}

// checkUFMSM (GPW-202) judges the subnet manager settings UFM reports. It only
// ever sees the state of a key, never its value.
func checkUFMSM(res model.Resource, _ []model.Resource, sc *scope) []string {
	if res.Kind() != model.KindFabricSM {
		return nil
	}
	var out []string
	add := func(severity, key, msg string) {
		sc.key(msg, key)
		if severity != "" {
			msg = sc.severity(msg, severity)
		}
		out = append(out, msg)
	}
	switch model.Str(res, "spec", "mkey") {
	case "zero":
		add("", "m_key zero", "m_key is zero, so M_Key protection is off: any host that can send subnet management packets can rewrite port settings, P_Key tables included")
	case "set":
		switch specInt(res, "protection") {
		case 0:
			add("", "m_key_protection_level 0", "m_key is set but m_key_protection_level is 0: queries return the M_Key, so a host that can query a port can learn it and then change the port")
		case 1:
			add("low", "m_key_protection_level 1", "m_key_protection_level is 1: changes need the M_Key, but any host can still read port settings and P_Key tables")
		}
	}
	for _, k := range []struct{ spec, name, harm string }{
		{"smkey", "sm_key", "another subnet manager that uses the public default is taken as one of yours"},
		{"sakey", "sa_key", "anyone on the fabric can send subnet administration requests that the subnet manager treats as trusted, P_Key table records included"},
	} {
		switch model.Str(res, "spec", k.spec) {
		case "default":
			add("medium", k.name+" default", fmt.Sprintf("%s is default, so %s", k.name, k.harm))
		case "zero":
			if k.spec == "smkey" {
				add("medium", "sm_key zero", "sm_key is zero, so the subnet manager does not check the SM_Key of other subnet managers")
			} else {
				add("medium", "sa_key zero", "sa_key is zero, so a request with no key at all is treated as trusted for P_Key table records")
			}
		}
	}
	switch e := model.Str(res, "spec", "enforce"); e {
	case "off":
		add("medium", "part_enforce off", "partition enforcement is off, so switches do not filter by partition and only the receiving adapter still checks the P_Key: one of two layers is gone")
	case "in", "out":
		add("low", "part_enforce "+e, fmt.Sprintf("part_enforce is %s, so switches filter partitions in one direction only", e))
	}
	return out
}
